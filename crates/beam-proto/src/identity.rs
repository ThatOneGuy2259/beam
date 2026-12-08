//! Long-term device identity for BEAM02.
//!
//! A profile owns one X25519 static keypair. Everything else is derived from the
//! public half:
//! - the peer ID, 32 lowercase hex characters of `blake3(static_pub)[..16]`;
//! - the safety number two devices compare in person, see [`fingerprint`].
//!
//! The secret never appears in `Debug` output or errors. It is exposed only via
//! [`IdentityKeypair::secret_bytes`], for sealing into the profile and for
//! building Noise handshakes.

use std::fmt;
use x25519_dalek::StaticSecret;

pub const KEY_LEN: usize = 32;
/// Hex length of an encoded public key.
pub const PUBLIC_HEX_LEN: usize = KEY_LEN * 2;
/// Hex length of a peer ID (16 bytes).
#[cfg(test)]
pub const PEER_ID_HEX_LEN: usize = 32;

const FINGERPRINT_PREFIX: &[u8] = b"beam v2 fingerprint";
const FINGERPRINT_MODULUS: u64 = 10_000_000_000_000_000; // 10^16

/// A peer's static X25519 public key. Construction outside this module goes
/// through [`decode_public_key`] or [`PublicKey::from_bytes`], which reject
/// low-order points.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey([u8; KEY_LEN]);

impl PublicKey {
    /// Accepts raw key bytes, rejecting noncontributory (low-order) points.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self, KeyError> {
        if is_low_order(&bytes) {
            return Err(KeyError::LowOrder);
        }
        Ok(PublicKey(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// 64 lowercase hex characters, the beacon `static_pub` encoding.
    pub fn to_hex(self) -> String {
        hex(&self.0)
    }

    pub fn peer_id(&self) -> String {
        peer_id(self)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_hex())
    }
}

/// The local device's static keypair.
pub struct IdentityKeypair {
    secret: StaticSecret, // zeroized on drop by x25519-dalek
    public: PublicKey,
}

impl IdentityKeypair {
    /// Generates a fresh identity with snow's key generator (OS randomness).
    pub fn generate() -> Self {
        let kp = snow::Builder::new(crate::auth::noise_params())
            .generate_keypair()
            .expect("OS random source unavailable");
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&kp.private);
        let id = Self::from_secret_bytes(bytes);
        debug_assert_eq!(id.public.as_bytes()[..], kp.public[..]);
        id
    }

    /// Rebuilds an identity from the secret saved in the profile. Any 32 bytes
    /// are a valid X25519 scalar after clamping, and a clamped scalar never
    /// yields a low-order public key.
    pub fn from_secret_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey(x25519_dalek::PublicKey::from(&secret).to_bytes());
        IdentityKeypair { secret, public }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub fn peer_id(&self) -> String {
        peer_id(&self.public)
    }

    /// The raw secret, for sealing into the profile and keying Noise. Callers
    /// must not log or display it.
    pub fn secret_bytes(&self) -> &[u8; KEY_LEN] {
        self.secret.as_bytes()
    }

    /// X25519 between our static secret and `other`'s static key: the same 32
    /// bytes on both devices. Refuses a low-order `other`, whose result would
    /// not depend on our secret.
    pub fn static_dh(&self, other: &PublicKey) -> Result<[u8; KEY_LEN], KeyError> {
        let shared = self.secret.diffie_hellman(&x25519_dalek::PublicKey::from(*other.as_bytes()));
        if !shared.was_contributory() {
            return Err(KeyError::LowOrder);
        }
        Ok(shared.to_bytes())
    }
}

impl fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeypair").field("public", &self.public).field("secret", &"<redacted>").finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// Not exactly 64 characters.
    Length,
    /// Contains a character other than `0-9a-f`.
    Encoding,
    /// A small-order point; Diffie-Hellman with it is noncontributory.
    LowOrder,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::Length => "public key must be 64 hex characters",
            KeyError::Encoding => "public key must be lowercase hex",
            KeyError::LowOrder => "public key is a low-order point",
        })
    }
}

impl std::error::Error for KeyError {}

/// Strictly decodes a beacon `static_pub`: exactly 64 lowercase hex characters
/// naming a contributory X25519 point.
pub fn decode_public_key(s: &str) -> Result<PublicKey, KeyError> {
    if s.len() != PUBLIC_HEX_LEN {
        return Err(KeyError::Length);
    }
    let mut bytes = [0u8; KEY_LEN];
    for (out, pair) in bytes.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *out = (nibble(pair[0]).ok_or(KeyError::Encoding)? << 4) | nibble(pair[1]).ok_or(KeyError::Encoding)?;
    }
    PublicKey::from_bytes(bytes)
}

/// `hex(blake3(static_pub)[..16])`, 32 lowercase hex characters.
pub fn peer_id(key: &PublicKey) -> String {
    hex(&blake3::hash(key.as_bytes()).as_bytes()[..16])
}

/// The 16-digit safety number for a pair of devices, as "dddd dddd dddd dddd".
/// Both sides compute the same value: the keys are hashed in lexicographic order.
pub fn fingerprint(a: &PublicKey, b: &PublicKey) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut h = blake3::Hasher::new();
    h.update(FINGERPRINT_PREFIX);
    h.update(lo.as_bytes());
    h.update(hi.as_bytes());
    let digest = h.finalize();
    let n = u64::from_be_bytes(digest.as_bytes()[..8].try_into().unwrap());
    format_fingerprint(n % FINGERPRINT_MODULUS)
}

fn format_fingerprint(n: u64) -> String {
    debug_assert!(n < FINGERPRINT_MODULUS);
    let digits = format!("{n:016}");
    let groups: Vec<&str> = (0..4).map(|i| &digits[i * 4..i * 4 + 4]).collect();
    groups.join(" ")
}

/// True when `key` lies in the small-order subgroup of Curve25519 or its twist,
/// including non-canonical encodings. A clamped scalar is a multiple of the
/// cofactor, so multiplying by any one of them yields zero exactly for these.
pub(crate) fn is_low_order(key: &[u8; KEY_LEN]) -> bool {
    const PROBE: [u8; KEY_LEN] = [1; KEY_LEN];
    let probe = StaticSecret::from(PROBE);
    !probe.diffie_hellman(&x25519_dalek::PublicKey::from(*key)).was_contributory()
}

fn hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(DIGITS[(x >> 4) as usize] as char);
        s.push(DIGITS[(x & 15) as usize] as char);
    }
    s
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// RFC 7748 §6.1 Alice and Bob.
    pub(crate) const ALICE_SECRET: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    pub(crate) const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    pub(crate) const BOB_SECRET: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    pub(crate) const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";

    /// Small-order encodings, including non-canonical ones (libsodium's blocklist).
    pub(crate) const LOW_ORDER: [&str; 7] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    pub(crate) fn raw(s: &str) -> [u8; 32] {
        let mut b = [0u8; 32];
        for (i, out) in b.iter_mut().enumerate() {
            *out = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        b
    }

    pub(crate) fn alice() -> IdentityKeypair {
        IdentityKeypair::from_secret_bytes(raw(ALICE_SECRET))
    }

    pub(crate) fn bob() -> IdentityKeypair {
        IdentityKeypair::from_secret_bytes(raw(BOB_SECRET))
    }

    #[test]
    fn rfc7748_public_keys_are_reconstructed() {
        assert_eq!(alice().public().to_hex(), ALICE_PUBLIC);
        assert_eq!(bob().public().to_hex(), BOB_PUBLIC);
    }

    #[test]
    fn peer_id_vectors() {
        let a = decode_public_key(ALICE_PUBLIC).unwrap();
        // Independent recomputation of the definition.
        let expect = blake3::hash(&raw(ALICE_PUBLIC)).to_hex()[..32].to_string();
        assert_eq!(peer_id(&a), expect);
        assert_eq!(a.peer_id(), alice().peer_id());
        // Pinned regression vectors.
        assert_eq!(peer_id(&a), PINNED_ALICE_ID);
        assert_eq!(bob().peer_id(), PINNED_BOB_ID);
        for id in [PINNED_ALICE_ID, PINNED_BOB_ID] {
            assert_eq!(id.len(), PEER_ID_HEX_LEN);
            assert!(id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        }
    }

    const PINNED_ALICE_ID: &str = "c120c662fd009e925d9934ed0ab882ab";
    const PINNED_BOB_ID: &str = "b62d0dc0ab0c851a6e34e79d1f3f15d3";
    const PINNED_FINGERPRINT: &str = "6745 2217 2237 2652";

    #[test]
    fn fingerprint_vector_and_key_order() {
        let (a, b) = (*alice().public(), *bob().public());
        let fp = fingerprint(&a, &b);
        assert_eq!(fp, fingerprint(&b, &a), "both sides must see the same number");

        // Independent recomputation of the definition.
        let (lo, hi) = if raw(ALICE_PUBLIC) < raw(BOB_PUBLIC) { (ALICE_PUBLIC, BOB_PUBLIC) } else { (BOB_PUBLIC, ALICE_PUBLIC) };
        let mut input = b"beam v2 fingerprint".to_vec();
        input.extend_from_slice(&raw(lo));
        input.extend_from_slice(&raw(hi));
        let n = u64::from_be_bytes(blake3::hash(&input).as_bytes()[..8].try_into().unwrap()) % 10u64.pow(16);
        assert_eq!(fp.replace(' ', ""), format!("{n:016}"));

        assert_eq!(fp, PINNED_FINGERPRINT);
        assert_eq!(fp.len(), 19);
        assert_eq!(fp.split(' ').map(str::len).collect::<Vec<_>>(), [4, 4, 4, 4]);
    }

    #[test]
    fn fingerprint_zero_pads() {
        assert_eq!(format_fingerprint(0), "0000 0000 0000 0000");
        assert_eq!(format_fingerprint(42), "0000 0000 0000 0042");
        assert_eq!(format_fingerprint(FINGERPRINT_MODULUS - 1), "9999 9999 9999 9999");
        // A real key pair whose number starts with a zero keeps all 16 digits.
        let a = *alice().public();
        let padded = (0u8..=255)
            .map(|i| fingerprint(&a, IdentityKeypair::from_secret_bytes([i; 32]).public()))
            .find(|fp| fp.starts_with('0'))
            .expect("about one key in ten gives a leading zero");
        assert_eq!(padded.len(), 19);
    }

    #[test]
    fn changed_key_changes_id_and_fingerprint() {
        let (a, b) = (alice(), bob());
        let other = IdentityKeypair::generate();
        assert_ne!(other.peer_id(), b.peer_id());
        assert_ne!(fingerprint(a.public(), other.public()), fingerprint(a.public(), b.public()));
        // A single flipped bit is enough.
        let mut flipped = *b.public().as_bytes();
        flipped[31] ^= 0x01;
        let flipped = PublicKey::from_bytes(flipped).unwrap();
        assert_ne!(flipped.peer_id(), b.peer_id());
        assert_ne!(fingerprint(a.public(), &flipped), fingerprint(a.public(), b.public()));
    }

    #[test]
    fn strict_key_encoding() {
        assert!(decode_public_key(ALICE_PUBLIC).is_ok());
        assert_eq!(decode_public_key(&ALICE_PUBLIC.to_uppercase()), Err(KeyError::Encoding));
        assert_eq!(decode_public_key(&ALICE_PUBLIC[..62]), Err(KeyError::Length));
        assert_eq!(decode_public_key(&format!("{ALICE_PUBLIC}00")), Err(KeyError::Length));
        assert_eq!(decode_public_key(""), Err(KeyError::Length));
        assert_eq!(decode_public_key(&format!("0x{}", &ALICE_PUBLIC[2..])), Err(KeyError::Encoding));
        assert_eq!(decode_public_key(&format!(" {}", &ALICE_PUBLIC[1..])), Err(KeyError::Encoding));
        // Multi-byte UTF-8 of the right byte length must not slip through.
        assert_eq!(decode_public_key(&format!("é{}", &ALICE_PUBLIC[2..])), Err(KeyError::Encoding));
        for bad in LOW_ORDER {
            assert_eq!(decode_public_key(bad), Err(KeyError::LowOrder), "{bad}");
        }
    }

    #[test]
    fn generated_keys_roundtrip_and_stay_secret() {
        let id = IdentityKeypair::generate();
        let again = IdentityKeypair::from_secret_bytes(*id.secret_bytes());
        assert_eq!(id.public(), again.public());
        assert_eq!(decode_public_key(&id.public().to_hex()).unwrap(), *id.public());
        let shown = format!("{id:?}");
        assert!(shown.contains("<redacted>"));
        assert!(!shown.contains(&hex(id.secret_bytes())));
        assert!(!format!("{:?}", alice()).contains(ALICE_SECRET));
    }
}
