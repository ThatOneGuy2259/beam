//! The at-rest container for received files.
//!
//! A received file is stored exactly as it arrived: the compressed, encrypted
//! frames. The transfer key is wrapped with the profile's master key and kept in
//! the header. Storing costs nothing extra, and the data stays compressed on disk.
//!
//!   "BEAMFIL1" | wrapped key (nonce 16 + key 16 + tag 16) | plaintext size u64 | frames...
//!
//! Frames from a 1:1 transfer are in order. A relayed room file's frames are
//! in the order its chunks arrived (see [`crate::relay`]), so readers accept
//! any order, as long as every chunk is there exactly once.

use crate::crypto::{self, invalid, Key, HEADER};
use crate::net::CHUNK;
use rayon::prelude::*;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;

const MAGIC: &[u8; 8] = b"BEAMFIL1";

pub(crate) fn write_header(w: &mut dyn Write, master: &Key, key: &Key, size: u64) -> io::Result<()> {
    w.write_all(MAGIC)?;
    w.write_all(&crypto::seal_blob(master, key))?;
    w.write_all(&size.to_le_bytes())
}

/// Decrypts a stored container into memory (used for image previews).
pub fn decrypt_to_vec(container: &Path, master: &Key) -> io::Result<Vec<u8>> {
    let (f, key, size) = open(container, master)?;
    let mut buf = vec![0u8; size as usize];
    read_frames(&key, size, f, &mut |offset, plain| {
        buf[offset as usize..offset as usize + plain.len()].copy_from_slice(plain);
        Ok(())
    })?;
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
    let dst = File::create(out)?;
    let r = dst.set_len(size).and_then(|_| read_frames(&key, size, f, &mut |offset, plain| dst.write_all_at(plain, offset)));
    if r.is_err() {
        drop(dst);
        let _ = std::fs::remove_file(out);
    }
    r
}

/// Reads every frame after the header, in whatever order they were stored,
/// verifies and decrypts each, and hands `put` each chunk's plaintext with
/// its offset in the file. Every chunk must be there exactly once, with the
/// length its position calls for, and nothing may follow the last one.
pub(crate) fn read_frames(key: &Key, size: u64, src: File, put: &mut dyn FnMut(u64, &[u8]) -> io::Result<()>) -> io::Result<()> {
    let n = size.div_ceil(CHUNK as u64);
    let mut seen = vec![false; n as usize];
    let mut r = BufReader::with_capacity(1 << 20, src);
    let batch = rayon::current_num_threads().max(2);
    let mut read = 0u64;
    while read < n {
        let mut frames = Vec::with_capacity(batch);
        while frames.len() < batch && read < n {
            let mut head = [0u8; HEADER];
            r.read_exact(&mut head).map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { invalid("file ends before its last chunk") } else { e })?;
            let h = crypto::parse_header(&head)?;
            if h.idx >= n || seen[h.idx as usize] {
                return Err(invalid("chunk index out of range or repeated"));
            }
            seen[h.idx as usize] = true;
            if h.plain_len as u64 != chunk_len(size, h.idx) {
                return Err(invalid("chunk has the wrong length for its position"));
            }
            let mut body = vec![0u8; h.body_len];
            r.read_exact(&mut body)?;
            frames.push((h.idx, head, body));
            read += 1;
        }
        let opened: Vec<io::Result<(u64, Vec<u8>)>> = frames.into_par_iter().map(|(i, head, body)| crypto::open(key, &head, body).map(|p| (i, p))).collect();
        for o in opened {
            let (i, plain) = o?;
            put(i * CHUNK as u64, &plain)?;
        }
    }
    if r.read(&mut [0u8; 1])? != 0 {
        return Err(invalid("data after the last chunk"));
    }
    Ok(())
}

/// The plaintext length of chunk `idx` of a `size`-byte file.
pub(crate) fn chunk_len(size: u64, idx: u64) -> u64 {
    (size - idx * CHUNK as u64).min(CHUNK as u64)
}

pub(crate) fn open(container: &Path, master: &Key) -> io::Result<(File, Key, u64)> {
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

#[cfg(test)]
mod order_tests {
    use super::*;

    /// A container of `data` under `key`, with its frames in `order`.
    fn container(data: &[u8], key: &Key, master: &Key, order: &[u64]) -> Vec<u8> {
        let mut out = Vec::new();
        write_header(&mut out, master, key, data.len() as u64).unwrap();
        for &i in order {
            let start = i as usize * CHUNK;
            out.extend(crypto::seal(key, i, &data[start..(start + CHUNK).min(data.len())]));
        }
        out
    }

    #[test]
    fn frames_in_any_order_decrypt_exactly_once() {
        let (key, master) = ([3u8; 16], [4u8; 16]);
        let data: Vec<u8> = (0..CHUNK * 2 + 1000).map(|i| (i * 7 % 251) as u8).collect();
        let dir = std::env::temp_dir().join(format!("beam-order-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.beam");
        for (order, ok) in [(vec![0, 1, 2], true), (vec![2, 0, 1], true), (vec![1, 2], false), (vec![0, 1, 1, 2], false), (vec![0, 2, 1, 1], false)] {
            std::fs::write(&path, container(&data, &key, &master, &order)).unwrap();
            let r = decrypt_to_vec(&path, &master);
            assert_eq!(r.is_ok(), ok, "{order:?}");
            if ok {
                assert!(r.unwrap() == data);
                let out = dir.join("out.bin");
                decrypt(&path, &master, &out).unwrap();
                assert!(std::fs::read(&out).unwrap() == data, "{order:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
