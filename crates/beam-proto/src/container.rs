//! The at-rest container for received files.
//!
//! A received file is stored exactly as it arrived: the compressed, encrypted
//! frames. The transfer key is wrapped with the profile's master key and kept in
//! the header. Storing costs nothing extra, and the data stays compressed on disk.
//!
//!   "BEAMFIL1" | wrapped key (nonce 16 + key 16 + tag 16) | plaintext size u64 | frames...

use crate::crypto::{self, invalid, Key};
use crate::net::receive_chunks;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::AtomicU64;

const MAGIC: &[u8; 8] = b"BEAMFIL1";

pub(crate) fn write_header(w: &mut dyn Write, master: &Key, key: &Key, size: u64) -> io::Result<()> {
    w.write_all(MAGIC)?;
    w.write_all(&crypto::seal_blob(master, key))?;
    w.write_all(&size.to_le_bytes())
}

/// Decrypts a stored container into memory (used for image previews).
pub fn decrypt_to_vec(container: &Path, master: &Key) -> io::Result<Vec<u8>> {
    let (f, key, size) = open(container, master)?;
    let mut buf = Vec::with_capacity(size as usize);
    receive_chunks(&key, size, f, &mut buf, false, &AtomicU64::new(0))?;
    Ok(buf)
}

/// Decrypts a stored container into the file `out`, which is created or replaced.
/// A partly written `out` is removed if decryption fails.
pub fn decrypt(container: &Path, master: &Key, out: &Path) -> io::Result<()> {
    // Creating `out` truncates it, so writing over the container would destroy it.
    if let (Ok(a), Ok(b)) = (std::fs::canonicalize(container), std::fs::canonicalize(out))
        && a == b
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot decrypt a file onto itself"));
    }
    let (f, key, size) = open(container, master)?;
    let mut dst = File::create(out)?;
    let r = receive_chunks(&key, size, f, &mut dst, false, &AtomicU64::new(0));
    if r.is_err() {
        drop(dst);
        let _ = std::fs::remove_file(out);
    }
    r
}

fn open(container: &Path, master: &Key) -> io::Result<(File, Key, u64)> {
    let mut f = File::open(container)?;
    let mut head = [0u8; 8 + 48 + 8];
    f.read_exact(&mut head)?;
    if &head[..8] != MAGIC {
        return Err(invalid("not a Beam file"));
    }
    let key: Key = crypto::open_blob(master, &head[8..56])?
        .try_into()
        .map_err(|_| invalid("bad wrapped key"))?;
    Ok((f, key, u64::from_le_bytes(head[56..64].try_into().unwrap())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypting_onto_the_container_itself_is_refused() {
        let path = std::env::temp_dir().join(format!("beam-self-{}.beam", std::process::id()));
        let mut file = Vec::new();
        write_header(&mut file, &[1; 16], &[2; 16], 0).unwrap();
        std::fs::write(&path, &file).unwrap();
        let err = decrypt(&path, &[1; 16], &path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), file, "the container must be left alone");
        let _ = std::fs::remove_file(path);
    }
}
