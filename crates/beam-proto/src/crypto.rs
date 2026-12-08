//! Key exchange plus the per-chunk "compress then encrypt" codec.
//!
//! Speed choices:
//! - AEGIS-128L AEAD. It runs on the AES round instructions (ARMv8 / AES-NI)
//!   and is several times faster than AES-GCM or ChaCha20-Poly1305.
//! - 128-bit keys, derived with BLAKE3 from a single ephemeral X25519 exchange.
//! - LZ4 block compression. A chunk that does not shrink by at least ~3% is sent
//!   raw, so already-compressed files (video, zip, jpeg) skip decompression.
//! - No peer identity check: keys are ephemeral and unauthenticated, so an
//!   active man-in-the-middle on the LAN is out of scope.

use aegis::aegis128l::Aegis128L;
use std::io;
use x25519_dalek::{PublicKey, StaticSecret};

pub type Key = [u8; 16];
pub const TAG: usize = 16;
/// Frame header: chunk index (u64), plaintext length (u32), body length (u32, bit 31 = LZ4).
pub const HEADER: usize = 16;
/// Upper bound on a chunk, so a malicious peer can't make us allocate gigabytes.
pub const MAX_CHUNK: usize = 16 << 20;
const LZ4_FLAG: u32 = 1 << 31;

pub struct Keypair {
    secret: StaticSecret,
    pub public: [u8; 32],
}

impl Keypair {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("OS random source unavailable");
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret).to_bytes();
        Keypair { secret, public }
    }

    #[cfg(test)]
    pub fn from_secret(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret).to_bytes();
        Keypair { secret, public }
    }

    /// Derives the session key. Both sides pass the keys in the same
    /// (sender, receiver) order so they get the same result.
    pub fn session_key(&self, theirs: &[u8; 32], sender: &[u8; 32], receiver: &[u8; 32]) -> io::Result<Key> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*theirs));
        if !shared.was_contributory() {
            return Err(invalid("peer sent a low-order public key"));
        }
        let mut h = blake3::Hasher::new_derive_key("beam v1 session key");
        h.update(shared.as_bytes());
        h.update(sender);
        h.update(receiver);
        let mut key = [0u8; 16];
        key.copy_from_slice(&h.finalize().as_bytes()[..16]);
        Ok(key)
    }
}

fn nonce(idx: u64) -> [u8; 16] {
    // The key is fresh for every transfer, so the chunk index is a unique nonce.
    let mut n = [0u8; 16];
    n[..8].copy_from_slice(&idx.to_le_bytes());
    n
}

/// Compresses and encrypts one chunk. Returns the full wire frame (header + body + tag).
pub fn seal(key: &Key, idx: u64, plain: &[u8]) -> Vec<u8> {
    let max = lz4_flex::block::get_maximum_output_size(plain.len());
    let mut out = vec![0u8; HEADER + max.max(plain.len()) + TAG];
    let (head, body) = out.split_at_mut(HEADER);

    let compressed = match lz4_flex::block::compress_into(plain, body) {
        Ok(n) if n < plain.len() - plain.len() / 32 => Some(n),
        _ => None,
    };
    let body_len = match compressed {
        Some(n) => n,
        None => {
            body[..plain.len()].copy_from_slice(plain);
            plain.len()
        }
    };
    let flag = if compressed.is_some() { LZ4_FLAG } else { 0 };
    head[..8].copy_from_slice(&idx.to_le_bytes());
    head[8..12].copy_from_slice(&(plain.len() as u32).to_le_bytes());
    head[12..16].copy_from_slice(&((body_len + TAG) as u32 | flag).to_le_bytes());

    let tag = Aegis128L::<TAG>::new(key, &nonce(idx)).encrypt_in_place(&mut body[..body_len], head);
    body[body_len..body_len + TAG].copy_from_slice(&tag);
    out.truncate(HEADER + body_len + TAG);
    out
}

pub struct FrameHeader {
    pub idx: u64,
    pub plain_len: usize,
    pub body_len: usize,
    pub compressed: bool,
}

pub fn parse_header(h: &[u8; HEADER]) -> io::Result<FrameHeader> {
    let idx = u64::from_le_bytes(h[..8].try_into().unwrap());
    let plain_len = u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize;
    let raw = u32::from_le_bytes(h[12..16].try_into().unwrap());
    let body_len = (raw & !LZ4_FLAG) as usize;
    if plain_len > MAX_CHUNK || body_len > MAX_CHUNK + MAX_CHUNK / 255 + 64 || body_len < TAG {
        return Err(invalid("frame size out of range"));
    }
    Ok(FrameHeader { idx, plain_len, body_len, compressed: raw & LZ4_FLAG != 0 })
}

/// Authenticates, decrypts and decompresses one frame body. `body` holds ciphertext + tag.
pub fn open(key: &Key, head: &[u8; HEADER], mut body: Vec<u8>) -> io::Result<Vec<u8>> {
    let h = parse_header(head)?;
    if body.len() != h.body_len {
        return Err(invalid("frame length mismatch"));
    }
    let ct_len = body.len() - TAG;
    let tag: [u8; TAG] = body[ct_len..].try_into().unwrap();
    Aegis128L::<TAG>::new(key, &nonce(h.idx))
        .decrypt_in_place(&mut body[..ct_len], &tag, head)
        .map_err(|_| invalid("authentication failed: data was tampered with or the key is wrong"))?;
    body.truncate(ct_len);

    if h.compressed {
        lz4_flex::block::decompress(&body, h.plain_len).map_err(|e| invalid(&format!("lz4: {e}")))
    } else if body.len() == h.plain_len {
        Ok(body)
    } else {
        Err(invalid("raw chunk length mismatch"))
    }
}

/// Encrypts a standalone blob under `key` with a random nonce: nonce || ciphertext || tag.
/// Used for data at rest (profile state, wrapped file keys).
pub fn seal_blob(key: &Key, plain: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).expect("OS random source unavailable");
    let mut out = Vec::with_capacity(16 + plain.len() + TAG);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(plain);
    let tag = Aegis128L::<TAG>::new(key, &nonce).encrypt_in_place(&mut out[16..], b"beam blob");
    out.extend_from_slice(&tag);
    out
}

pub fn open_blob(key: &Key, blob: &[u8]) -> io::Result<Vec<u8>> {
    if blob.len() < 16 + TAG {
        return Err(invalid("blob too short"));
    }
    let nonce: [u8; 16] = blob[..16].try_into().unwrap();
    let tag: [u8; TAG] = blob[blob.len() - TAG..].try_into().unwrap();
    let mut body = blob[16..blob.len() - TAG].to_vec();
    Aegis128L::<TAG>::new(key, &nonce)
        .decrypt_in_place(&mut body, &tag, b"beam blob")
        .map_err(|_| invalid("cannot decrypt: wrong key or corrupted data"))?;
    Ok(body)
}

pub fn random_key() -> Key {
    let mut k = [0u8; 16];
    getrandom::fill(&mut k).expect("OS random source unavailable");
    k
}

pub fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(frame: Vec<u8>) -> ([u8; HEADER], Vec<u8>) {
        (frame[..HEADER].try_into().unwrap(), frame[HEADER..].to_vec())
    }

    #[test]
    fn key_exchange_and_roundtrip() {
        let (a, b) = (Keypair::generate(), Keypair::generate());
        let ka = a.session_key(&b.public, &a.public, &b.public).unwrap();
        let kb = b.session_key(&a.public, &a.public, &b.public).unwrap();
        assert_eq!(ka, kb);

        let text = b"hello hello hello hello hello hello hello hello".repeat(1000);
        let mut noise = vec![0u8; 100_000];
        getrandom::fill(&mut noise).unwrap();
        for (i, plain) in [&text[..], &noise[..], &[][..]].into_iter().enumerate() {
            let frame = seal(&ka, i as u64, plain);
            let (head, body) = split(frame);
            assert_eq!(open(&kb, &head, body).unwrap(), plain);
        }
        // Compressible data must actually be compressed; random data must not grow past the tag.
        assert!(seal(&ka, 0, &text).len() < text.len() / 10);
        assert_eq!(seal(&ka, 0, &noise).len(), noise.len() + HEADER + TAG);
    }

    #[test]
    fn tampering_is_rejected() {
        let k = [7u8; 16];
        let (head, body) = split(seal(&k, 3, b"attack at dawn"));

        let mut flipped = body.clone();
        flipped[0] ^= 1;
        assert!(open(&k, &head, flipped).is_err());

        let mut moved = head;
        moved[0] = 4; // replay the chunk at another index
        assert!(open(&k, &moved, body.clone()).is_err());

        assert!(open(&[8u8; 16], &head, body).is_err());
    }
}
