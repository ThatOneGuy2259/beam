//! Wire protocol for one transfer over TCP.
//!
//! 1. Sender: magic, then a length-prefixed JSON `Offer` (includes its ephemeral X25519 key).
//! 2. Receiver: 0 = declined, or 1 + its ephemeral X25519 key.
//! 3. Sender: the payload as encrypted chunk frames (see `crypto::seal`), indexes 0..n in order.
//! 4. Receiver: 1 byte ack once everything is verified and written.
//!
//! Both ends run a two-stage pipeline: one thread moves bytes on the socket while
//! the other compresses/encrypts (or decrypts/decompresses) a batch of chunks in
//! parallel on all cores with rayon.

use crate::crypto::{self, invalid, Key, Keypair, HEADER};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

const MAGIC: &[u8; 6] = b"BEAM01";
pub const CHUNK: usize = 4 << 20;
const SOCKET_BUF: usize = 1 << 20;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Offer {
    pub from_id: String,
    pub from_name: String,
    pub kind: OfferKind,
    pub size: u64,
    pub pubkey: [u8; 32],
    /// The sender's listening port, so the receiver can reply. Absent from older builds.
    #[serde(default)]
    pub port: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum OfferKind {
    Text,
    File { name: String },
}

pub enum Payload {
    Text(String),
    File(PathBuf),
}

#[derive(Debug, PartialEq)]
pub enum SendOutcome {
    Delivered,
    Declined,
}

fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK as u64)
}

fn batch_size() -> usize {
    rayon::current_num_threads().max(2)
}

// ---------------------------------------------------------------- sender

pub fn send(
    addr: SocketAddr,
    from_id: &str,
    from_name: &str,
    from_port: u16,
    payload: &Payload,
    progress: &AtomicU64,
    on_accept: &dyn Fn(),
) -> io::Result<SendOutcome> {
    let (kind, size, mut source): (OfferKind, u64, Box<dyn Read + Send>) = match payload {
        Payload::Text(t) => (OfferKind::Text, t.len() as u64, Box::new(io::Cursor::new(t.clone().into_bytes()))),
        Payload::File(p) => {
            let f = File::open(p)?;
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
            (OfferKind::File { name }, f.metadata()?.len(), Box::new(f))
        }
    };

    let mut stream = TcpStream::connect(addr)?;
    stream.set_nodelay(true)?;
    let me = Keypair::generate();
    let offer = Offer { from_id: from_id.into(), from_name: from_name.into(), kind, size, pubkey: me.public, port: from_port };
    let json = serde_json::to_vec(&offer)?;
    stream.write_all(MAGIC)?;
    stream.write_all(&(json.len() as u32).to_le_bytes())?;
    stream.write_all(&json)?;

    // Wait for the human on the other side to accept.
    let mut decision = [0u8; 1];
    stream.read_exact(&mut decision)?;
    if decision[0] == 2 {
        let mut len = [0u8; 2];
        stream.read_exact(&mut len)?;
        let mut reason = vec![0u8; u16::from_le_bytes(len) as usize];
        stream.read_exact(&mut reason)?;
        return Err(io::Error::other(format!("their device couldn't accept it: {}", String::from_utf8_lossy(&reason))));
    }
    if decision[0] != 1 {
        return Ok(SendOutcome::Declined);
    }
    let mut their_pub = [0u8; 32];
    stream.read_exact(&mut their_pub)?;
    let key = me.session_key(&their_pub, &me.public, &their_pub)?;
    on_accept();

    let dropped = |e: io::Error| match e.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => {
            io::Error::new(e.kind(), "their device stopped the transfer (see the error on their side)")
        }
        _ => e,
    };
    stream_chunks(&key, &mut source, size, stream.try_clone()?, progress).map_err(dropped)?;

    let mut ack = [0u8; 1];
    stream.read_exact(&mut ack).map_err(dropped)?;
    if ack[0] != 1 {
        return Err(invalid("receiver reported failure"));
    }
    Ok(SendOutcome::Delivered)
}

fn stream_chunks(key: &Key, source: &mut dyn Read, size: u64, socket: TcpStream, progress: &AtomicU64) -> io::Result<()> {
    let (tx, rx) = crossbeam_channel::bounded::<(Vec<Vec<u8>>, u64)>(2);
    thread::scope(|s| {
        let writer = s.spawn(move || -> io::Result<()> {
            let mut w = BufWriter::with_capacity(SOCKET_BUF, RetryNoBufs(socket));
            for (frames, plain_bytes) in rx {
                for f in &frames {
                    w.write_all(f)?;
                }
                progress.fetch_add(plain_bytes, Ordering::Relaxed);
            }
            w.flush()
        });

        let produce = (|| -> io::Result<()> {
            let n = batch_size();
            let mut remaining = size;
            let mut idx = 0u64;
            while remaining > 0 {
                let mut batch = Vec::with_capacity(n);
                while batch.len() < n && remaining > 0 {
                    let len = remaining.min(CHUNK as u64) as usize;
                    let mut buf = vec![0u8; len];
                    source.read_exact(&mut buf)?;
                    batch.push((idx, buf));
                    idx += 1;
                    remaining -= len as u64;
                }
                let plain_bytes = batch.iter().map(|(_, b)| b.len() as u64).sum();
                let frames = batch.par_iter().map(|(i, b)| crypto::seal(key, *i, b)).collect();
                if tx.send((frames, plain_bytes)).is_err() {
                    break; // writer died; its error is reported below
                }
            }
            Ok(())
        })();
        drop(tx);
        let written = writer.join().expect("writer thread panicked");
        produce.and(written)
    })
}

/// macOS returns ENOBUFS when kernel network buffers run out for a moment.
/// That is transient, so wait briefly and retry instead of failing the transfer.
struct RetryNoBufs(TcpStream);

impl Write for RetryNoBufs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut tries = 0;
        loop {
            match self.0.write(buf) {
                Err(e) if e.raw_os_error() == Some(55) && tries < 1000 => {
                    tries += 1;
                    thread::sleep(std::time::Duration::from_millis(2));
                }
                r => return r,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

// ---------------------------------------------------------------- receiver

/// Reads the handshake from a freshly accepted connection.
pub fn read_offer(stream: &mut TcpStream) -> io::Result<Offer> {
    let mut magic = [0u8; 6];
    stream.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(invalid("not a Beam client"));
    }
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > 64 * 1024 {
        return Err(invalid("offer too large"));
    }
    let mut json = vec![0u8; len];
    stream.read_exact(&mut json)?;
    Ok(serde_json::from_slice(&json)?)
}

pub fn decline(mut stream: TcpStream) {
    let _ = stream.write_all(&[0]);
}

pub enum Received {
    Text(String),
    /// Path of the encrypted container (see `write_container_header`).
    File(PathBuf),
}

/// Accepts the offer and receives the payload. Files are stored encrypted in `dir`.
///
/// The destination file is created before we tell the sender "yes". If that
/// fails, the sender gets the reason (decision byte 2) instead of a dropped connection.
pub fn accept(mut stream: TcpStream, offer: &Offer, dir: &Path, master: &Key, progress: &AtomicU64) -> io::Result<Received> {
    stream.set_nodelay(true)?;
    if matches!(offer.kind, OfferKind::Text) && offer.size > 16 << 20 {
        return Err(refuse(&mut stream, invalid("text message too large")));
    }
    let dest = match &offer.kind {
        OfferKind::Text => None,
        OfferKind::File { name } => {
            let created = std::fs::create_dir_all(dir).and_then(|_| {
                let path = unique_path(dir, &format!("{}.beam", safe_name(name)));
                Ok((File::create(&path)?, path))
            });
            match created {
                Ok(d) => Some(d),
                Err(e) => {
                    let e = io::Error::new(e.kind(), format!("cannot save into {}: {e}", dir.display()));
                    return Err(refuse(&mut stream, e));
                }
            }
        }
    };

    let me = Keypair::generate();
    let key = me.session_key(&offer.pubkey, &offer.pubkey, &me.public)?;
    stream.write_all(&[1])?;
    stream.write_all(&me.public)?;
    let socket = stream.try_clone()?;

    let result = match dest {
        None => {
            let mut buf = Vec::with_capacity(offer.size as usize);
            receive_chunks(&key, offer.size, socket, &mut buf, false, progress)?;
            Received::Text(String::from_utf8_lossy(&buf).into_owned())
        }
        Some((file, path)) => {
            let mut file = BufWriter::with_capacity(SOCKET_BUF, file);
            let received = write_container_header(&mut file, master, &key, offer.size)
                .and_then(|_| receive_chunks(&key, offer.size, socket, &mut file, true, progress));
            if let Err(e) = received {
                drop(file);
                let _ = std::fs::remove_file(&path);
                return Err(e);
            }
            Received::File(path)
        }
    };
    stream.write_all(&[1])?;
    Ok(result)
}

/// Tells the sender we can't take the transfer, and why. Returns the error for our side.
fn refuse(stream: &mut TcpStream, e: io::Error) -> io::Error {
    let reason = e.to_string();
    let reason = &reason.as_bytes()[..reason.len().min(1000)];
    let _ = stream.write_all(&[2]);
    let _ = stream.write_all(&(reason.len() as u16).to_le_bytes());
    let _ = stream.write_all(reason);
    e
}

// ---------------------------------------------------------------- at-rest container
//
// A received file is stored exactly as it arrived: the compressed, encrypted
// frames. The transfer key is wrapped with the profile's master key and kept in
// the header. Storing costs nothing extra, and the data stays compressed on disk.
//
//   "BEAMFIL1" | wrapped key (nonce 16 + key 16 + tag 16) | plaintext size u64 | frames...

const CONTAINER_MAGIC: &[u8; 8] = b"BEAMFIL1";

fn write_container_header(w: &mut dyn Write, master: &Key, key: &Key, size: u64) -> io::Result<()> {
    w.write_all(CONTAINER_MAGIC)?;
    w.write_all(&crypto::seal_blob(master, key))?;
    w.write_all(&size.to_le_bytes())
}

/// Decrypts a stored container into memory (used for image previews).
pub fn decrypt_container_to_vec(container: &Path, master: &Key) -> io::Result<Vec<u8>> {
    let (f, key, size) = open_container(container, master)?;
    let mut buf = Vec::with_capacity(size as usize);
    receive_chunks(&key, size, f, &mut buf, false, &AtomicU64::new(0))?;
    Ok(buf)
}

fn open_container(container: &Path, master: &Key) -> io::Result<(File, Key, u64)> {
    let mut f = File::open(container)?;
    let mut head = [0u8; 8 + 48 + 8];
    f.read_exact(&mut head)?;
    if &head[..8] != CONTAINER_MAGIC {
        return Err(invalid("not a Beam file"));
    }
    let key: Key = crypto::open_blob(master, &head[8..56])?
        .try_into()
        .map_err(|_| invalid("bad wrapped key"))?;
    Ok((f, key, u64::from_le_bytes(head[56..64].try_into().unwrap())))
}

/// Decrypts a stored container into `out`.
pub fn decrypt_container(container: &Path, master: &Key, out: &Path) -> io::Result<()> {
    let (f, key, size) = open_container(container, master)?;
    let mut dst = File::create(out)?;
    let r = receive_chunks(&key, size, f, &mut dst, false, &AtomicU64::new(0));
    if r.is_err() {
        drop(dst);
        let _ = std::fs::remove_file(out);
    }
    r
}

/// Reads `size` bytes worth of frames from `source`, verifying and decrypting
/// batches in parallel. Writes plaintext to `sink`, or the verified original
/// frames when `keep_frames` is set.
fn receive_chunks<R: Read + Send>(
    key: &Key,
    size: u64,
    source: R,
    sink: &mut dyn Write,
    keep_frames: bool,
    progress: &AtomicU64,
) -> io::Result<()> {
    let total = chunk_count(size);
    let (tx, rx) = crossbeam_channel::bounded::<Vec<([u8; HEADER], Vec<u8>)>>(2);
    thread::scope(|s| {
        let reader = s.spawn(move || -> io::Result<()> {
            let mut r = BufReader::with_capacity(SOCKET_BUF, source);
            let n = batch_size();
            let mut idx = 0u64;
            while idx < total {
                let mut batch = Vec::with_capacity(n);
                while batch.len() < n && idx < total {
                    let mut head = [0u8; HEADER];
                    r.read_exact(&mut head)?;
                    let h = crypto::parse_header(&head)?;
                    if h.idx != idx {
                        return Err(invalid("chunk out of order"));
                    }
                    let mut body = vec![0u8; h.body_len];
                    r.read_exact(&mut body)?;
                    batch.push((head, body));
                    idx += 1;
                }
                if tx.send(batch).is_err() {
                    break;
                }
            }
            Ok(())
        });

        let consume = (|| -> io::Result<()> {
            let mut written = 0u64;
            for batch in rx.iter() {
                let opened: Vec<io::Result<(usize, Option<([u8; HEADER], Vec<u8>)>, Vec<u8>)>> = batch
                    .into_par_iter()
                    .map(|(head, body)| {
                        let original = keep_frames.then(|| (head, body.clone()));
                        let plain = crypto::open(key, &head, body)?;
                        Ok((plain.len(), original, plain))
                    })
                    .collect();
                for item in opened {
                    let (len, original, plain) = item?;
                    written += len as u64;
                    if written > size {
                        return Err(invalid("sender sent more data than offered"));
                    }
                    match original {
                        Some((head, body)) => {
                            sink.write_all(&head)?;
                            sink.write_all(&body)?;
                        }
                        None => sink.write_all(&plain)?,
                    }
                    progress.fetch_add(len as u64, Ordering::Relaxed);
                }
            }
            if written != size {
                return Err(invalid("transfer ended early"));
            }
            sink.flush()
        })();
        drop(rx);
        let read = reader.join().expect("reader thread panicked");
        read.and(consume)
    })
}

/// Strips any directory parts from a name a peer sent us.
pub fn safe_name(name: &str) -> String {
    let base = Path::new(name).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if base.is_empty() || base == ".." { "file".to_string() } else { base }
}

/// Picks `dir/name`, or `dir/name (1)` etc. if that exists.
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let base = name.to_string();
    let (stem, ext) = match base.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (base.clone(), String::new()),
    };
    let mut path = dir.join(&base);
    let mut i = 1;
    while path.exists() {
        path = dir.join(format!("{stem} ({i}){ext}"));
        i += 1;
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Instant;

    const MASTER: Key = [42u8; 16];

    /// Full loopback transfer of a multi-chunk file with mixed compressible and random data.
    #[test]
    fn file_transfer_end_to_end() {
        let dir = std::env::temp_dir().join(format!("beam-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("in")).unwrap();

        let mut data = b"compressible line of text\n".repeat(400_000); // ~10 MB
        let mut noise = vec![0u8; 7 << 20];
        getrandom::fill(&mut noise).unwrap();
        data.extend_from_slice(&noise);
        data.extend_from_slice(b"tail"); // last chunk is partial
        let src = dir.join("in").join("sample.bin");
        std::fs::write(&src, &data).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let out_dir = dir.join("out");
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let offer = read_offer(&mut s).unwrap();
            let p = AtomicU64::new(0);
            match accept(s, &offer, &out_dir, &MASTER, &p).unwrap() {
                Received::File(path) => path,
                Received::Text(_) => panic!("expected file"),
            }
        });

        let progress = AtomicU64::new(0);
        let t = Instant::now();
        let outcome = send(addr, "id", "tester", 1, &Payload::File(src), &progress, &|| ()).unwrap();
        eprintln!("{} MB in {:?}", data.len() >> 20, t.elapsed());
        assert_eq!(outcome, SendOutcome::Delivered);
        assert_eq!(progress.load(Ordering::Relaxed), data.len() as u64);

        let stored = server.join().unwrap();
        assert_eq!(stored.file_name().unwrap(), "sample.bin.beam");
        // At rest: the stored file must not contain the plaintext.
        let at_rest = std::fs::read(&stored).unwrap();
        assert!(!at_rest.windows(26).any(|w| w == b"compressible line of text\n"));
        assert!(decrypt_container(&stored, &[1u8; 16], &dir.join("wrong")).is_err());
        let restored = dir.join("restored.bin");
        decrypt_container(&stored, &MASTER, &restored).unwrap();
        assert!(std::fs::read(&restored).unwrap() == data);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Throughput check: `cargo test --release bench_1gb -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_1gb() {
        let dir = std::env::temp_dir().join(format!("beam-bench-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("big.bin");
        // Half text-like (compressible), half random (incompressible).
        let mut half = vec![0u8; 512 << 20];
        getrandom::fill(&mut half).unwrap();
        let text = b"The quick brown fox jumps over the lazy dog 0123456789\n".repeat((512 << 20) / 55 + 1);
        let mut f = File::create(&src).unwrap();
        f.write_all(&text[..512 << 20]).unwrap();
        f.write_all(&half).unwrap();
        drop(f);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let out = dir.join("out");
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let offer = read_offer(&mut s).unwrap();
            accept(s, &offer, &out, &MASTER, &AtomicU64::new(0)).unwrap();
        });
        let t = Instant::now();
        send(addr, "id", "bench", 1, &Payload::File(src), &AtomicU64::new(0), &|| ()).unwrap();
        server.join().unwrap();
        let secs = t.elapsed().as_secs_f64();
        eprintln!("1 GiB end to end (read, compress, encrypt, TCP, decrypt, decompress, write): {secs:.2}s = {:.0} MiB/s", 1024.0 / secs);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Sends a real message to another machine: `BEAM_REMOTE=ip:port cargo test remote_send -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn remote_send() {
        let addr: SocketAddr = std::env::var("BEAM_REMOTE").expect("set BEAM_REMOTE=ip:port").parse().unwrap();
        let text = Payload::Text("Hello from Beam (connectivity test)".into());
        let outcome = send(addr, "beam-remote-test", "Beam test", 0, &text, &AtomicU64::new(0), &|| eprintln!("accepted"));
        eprintln!("outcome: {outcome:?}");
    }

    /// Reproduces "File exists": the save folder path exists but isn't a usable folder.
    /// The sender must get the receiver's reason, not a dropped connection.
    #[test]
    fn receiver_save_failure_is_reported_to_sender() {
        let blocker = std::env::temp_dir().join(format!("beam-blocker-{}", std::process::id()));
        std::fs::write(&blocker, b"not a folder").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = blocker.clone();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let offer = read_offer(&mut s).unwrap();
            accept(s, &offer, &dir, &MASTER, &AtomicU64::new(0)).err().unwrap().to_string()
        });
        let src = std::env::temp_dir().join(format!("beam-src-{}.txt", std::process::id()));
        std::fs::write(&src, b"hello").unwrap();
        let err = send(addr, "id", "tester", 1, &Payload::File(src.clone()), &AtomicU64::new(0), &|| ()).unwrap_err();
        let receiver_err = server.join().unwrap();
        assert!(err.to_string().contains("couldn't accept"), "{err}");
        assert!(err.to_string().contains("File exists"), "{err}");
        assert!(receiver_err.contains("cannot save into"));
        let _ = std::fs::remove_file(blocker);
        let _ = std::fs::remove_file(src);
    }

    #[test]
    fn declined_offer_sends_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let offer = read_offer(&mut s).unwrap();
            decline(s);
            offer
        });
        let p = AtomicU64::new(0);
        let outcome = send(addr, "id", "tester", 1, &Payload::Text("hi".into()), &p, &|| ()).unwrap();
        assert_eq!(outcome, SendOutcome::Declined);
        assert!(matches!(server.join().unwrap().kind, OfferKind::Text));
    }

    /// Checks this implementation against the published vectors (docs/PROTOCOL.md, "Test vectors").
    #[test]
    fn spec_test_vectors() {
        fn unhex(v: &serde_json::Value) -> Vec<u8> {
            let s = v.as_str().unwrap();
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        }
        let v: serde_json::Value = serde_json::from_str(include_str!("../docs/test-vectors.json")).unwrap();

        let kd = &v["key_derivation"];
        let a = Keypair::from_secret(unhex(&kd["sender_secret"]).try_into().unwrap());
        let b = Keypair::from_secret(unhex(&kd["receiver_secret"]).try_into().unwrap());
        assert_eq!(a.public[..], unhex(&kd["sender_public"]));
        assert_eq!(b.public[..], unhex(&kd["receiver_public"]));
        let key = a.session_key(&b.public, &a.public, &b.public).unwrap();
        assert_eq!(key[..], unhex(&kd["session_key"]));
        assert_eq!(b.session_key(&a.public, &a.public, &b.public).unwrap(), key);

        for f in v["frames"].as_array().unwrap() {
            let key: Key = unhex(&f["key"]).try_into().unwrap();
            let (plain, frame) = (unhex(&f["plaintext"]), unhex(&f["frame"]));
            let head: [u8; HEADER] = frame[..HEADER].try_into().unwrap();
            let h = crypto::parse_header(&head).unwrap();
            assert_eq!(h.idx, f["index"].as_u64().unwrap());
            assert_eq!(h.compressed, f["lz4"].as_bool().unwrap());
            assert_eq!(crypto::open(&key, &head, frame[HEADER..].to_vec()).unwrap(), plain);
            if !h.compressed {
                // LZ4 output may differ between encoders, so only raw frames must match byte for byte.
                assert_eq!(crypto::seal(&key, h.idx, &plain), frame);
            }
        }

        let t = &v["transfer"];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.write_all(&unhex(&t["sender_hello"])).unwrap();
        let offer = read_offer(&mut listener.accept().unwrap().0).unwrap();
        assert_eq!(serde_json::to_string(&offer).unwrap(), t["offer_json"].as_str().unwrap());
        assert!(matches!(offer.kind, OfferKind::Text));
        assert_eq!(offer.pubkey, a.public);

        let reply = unhex(&t["receiver_reply"]);
        assert_eq!((reply[0], &reply[1..]), (1, &b.public[..]));
        let payload = t["payload_text"].as_str().unwrap().as_bytes();
        assert_eq!(offer.size, payload.len() as u64);
        let frames = unhex(&t["sender_frames"]);
        assert_eq!(frames, crypto::seal(&key, 0, payload));
        assert_eq!(crypto::open(&key, frames[..HEADER].try_into().unwrap(), frames[HEADER..].to_vec()).unwrap(), payload);
        assert_eq!(unhex(&t["receiver_ack"]), [1]);
    }
}
