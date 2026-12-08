//! Wire protocol for one transfer over TCP.
//!
//! 1. Sender: magic, then a length-prefixed JSON `Offer` (includes its ephemeral X25519 key).
//! 2. Receiver: 0 = declined, 1 + its ephemeral X25519 key = accepted, or
//!    2 + a u16 length + UTF-8 reason = it can't take the transfer.
//! 3. Sender: the payload as encrypted chunk frames (see `crypto::seal`), indexes 0..n in order.
//! 4. Receiver: 1 byte ack once everything is verified and written.
//!
//! Both ends run a two-stage pipeline: one thread moves bytes on the socket while
//! the other compresses/encrypts (or decrypts/decompresses) a batch of chunks in
//! parallel on all cores with rayon.

use crate::container;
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
    /// The group room this belongs to. Absent for a 1:1 message, and then not
    /// serialized at all, so such offers are byte-for-byte what they were before rooms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<Room>,
}

// ---------------------------------------------------------------- rooms

/// Length of a room ID: 16 random bytes as lowercase hex.
pub const ROOM_ID_LEN: usize = 32;
/// Most members a room can list. Keeps the largest room offer well under the
/// 64 KiB offer limit (see `largest_room_offer_fits`).
pub const MAX_ROOM_MEMBERS: usize = 100;
/// Longest room name, and longest member name, in characters.
pub const MAX_ROOM_NAME: usize = 64;
pub const MAX_MEMBER_NAME: usize = 64;
/// Longest member ID, in characters. Same character rule as discovery server IDs.
pub const MAX_MEMBER_ID: usize = 64;

/// A group room, as an offer states it. Everything in it is the sender's
/// unverified claim, like `from_id` and `from_name`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Room {
    /// Random, made by whoever created the room. It names the room and grants nothing.
    pub id: String,
    pub name: String,
    /// The sender's current member list, including the sender.
    pub members: Vec<Member>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Member {
    pub id: String,
    pub name: String,
}

impl Member {
    /// A member entry for a device's ID and display name. Display names have no
    /// length limit elsewhere, so the name is cut to `MAX_MEMBER_NAME` characters
    /// and control characters are dropped.
    pub fn new(id: &str, name: &str) -> Member {
        Member { id: id.into(), name: name.chars().filter(|c| !c.is_control()).take(MAX_MEMBER_NAME).collect() }
    }
}

impl Room {
    /// A new room with a random ID.
    pub fn create(name: &str, members: Vec<Member>) -> Room {
        let id = crypto::random_key().iter().map(|b| format!("{b:02x}")).collect();
        Room { id, name: name.into(), members }
    }

    /// Checks the limits in the spec (docs/PROTOCOL.md, "Rooms"). `sender_id` is
    /// the offer's `from_id`, which must be one of the members.
    pub fn check(&self, sender_id: &str) -> Result<(), String> {
        let is_hex = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c);
        if self.id.len() != ROOM_ID_LEN || !self.id.chars().all(is_hex) {
            return Err(format!("room ID must be {ROOM_ID_LEN} lowercase hex characters"));
        }
        let n = self.name.chars().count();
        if n == 0 || n > MAX_ROOM_NAME || self.name.trim().is_empty() || self.name.chars().any(char::is_control) {
            return Err(format!("room name must be 1 to {MAX_ROOM_NAME} characters, not blank, with no control characters"));
        }
        if self.members.len() > MAX_ROOM_MEMBERS {
            return Err(format!("room has {} members, more than the limit of {MAX_ROOM_MEMBERS}", self.members.len()));
        }
        let id_char = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        for (i, m) in self.members.iter().enumerate() {
            if m.id.is_empty() || m.id.len() > MAX_MEMBER_ID || !m.id.chars().all(id_char) {
                return Err(format!("member ID {:?} must be 1 to {MAX_MEMBER_ID} ASCII letters, digits, '-' or '_'", m.id));
            }
            if m.name.chars().count() > MAX_MEMBER_NAME || m.name.chars().any(char::is_control) {
                return Err(format!("member name {:?} must be at most {MAX_MEMBER_NAME} characters, with no control characters", m.name));
            }
            if self.members[..i].iter().any(|o| o.id == m.id) {
                return Err(format!("member {:?} is listed twice", m.id));
            }
        }
        if !self.members.iter().any(|m| m.id == sender_id) {
            return Err("the sender is not a member of the room".into());
        }
        Ok(())
    }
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

/// What an offer says besides the payload: who sends it, and for which room.
pub struct Envelope<'a> {
    pub from_id: &'a str,
    pub from_name: &'a str,
    /// Our listening port, so the receiver can reach us later. 0 if unknown.
    pub from_port: u16,
    pub room: Option<&'a Room>,
}

pub fn send(
    addr: SocketAddr,
    envelope: &Envelope,
    payload: &Payload,
    progress: &AtomicU64,
    on_accept: &dyn Fn(),
) -> io::Result<SendOutcome> {
    if let Some(room) = envelope.room {
        room.check(envelope.from_id).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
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
    let offer = Offer {
        from_id: envelope.from_id.into(),
        from_name: envelope.from_name.into(),
        kind,
        size,
        pubkey: me.public,
        port: envelope.from_port,
        room: envelope.room.cloned(),
    };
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
///
/// An offer whose room breaks the limits is refused here, with the reason sent
/// to the sender, so nobody is asked about it.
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
    let offer: Offer = serde_json::from_slice(&json)?;
    if let Some(room) = &offer.room
        && let Err(e) = room.check(&offer.from_id)
    {
        return Err(refuse_with(stream, invalid(&format!("bad room in offer: {e}"))));
    }
    Ok(offer)
}

pub fn decline(mut stream: TcpStream) {
    let _ = stream.write_all(&[0]);
}

pub enum Received {
    Text(String),
    /// Path of the encrypted container (see [`container`]).
    File(PathBuf),
}

/// Accepts the offer and receives the payload. Files are stored encrypted in `dir`.
///
/// The destination file is created before we tell the sender "yes". If that
/// fails, the sender gets the reason (decision byte 2) instead of a dropped connection.
pub fn accept(mut stream: TcpStream, offer: &Offer, dir: &Path, master: &Key, progress: &AtomicU64) -> io::Result<Received> {
    stream.set_nodelay(true)?;
    if matches!(offer.kind, OfferKind::Text) && offer.size > 16 << 20 {
        return Err(refuse_with(&mut stream, invalid("text message too large")));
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
                    return Err(refuse_with(&mut stream, e));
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
            let received = container::write_header(&mut file, master, &key, offer.size)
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

/// Turns the offer down with a reason the sender shows to its user, for
/// example when this client can't receive at the moment.
pub fn refuse(mut stream: TcpStream, reason: &str) {
    let _ = refuse_with(&mut stream, io::Error::other(reason.to_string()));
}

/// Tells the sender we can't take the transfer, and why. Returns the error for our side.
fn refuse_with(stream: &mut TcpStream, e: io::Error) -> io::Error {
    let reason = e.to_string();
    let reason = &reason.as_bytes()[..reason.len().min(1000)];
    let _ = stream.write_all(&[2]);
    let _ = stream.write_all(&(reason.len() as u16).to_le_bytes());
    let _ = stream.write_all(reason);
    e
}

/// Reads `size` bytes worth of frames from `source`, verifying and decrypting
/// batches in parallel. Writes plaintext to `sink`, or the verified original
/// frames when `keep_frames` is set.
pub(crate) fn receive_chunks<R: Read + Send>(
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
    const TESTER: Envelope = Envelope { from_id: "id", from_name: "tester", from_port: 1, room: None };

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
        let outcome = send(addr, &TESTER, &Payload::File(src), &progress, &|| ()).unwrap();
        eprintln!("{} MB in {:?}", data.len() >> 20, t.elapsed());
        assert_eq!(outcome, SendOutcome::Delivered);
        assert_eq!(progress.load(Ordering::Relaxed), data.len() as u64);

        let stored = server.join().unwrap();
        assert_eq!(stored.file_name().unwrap(), "sample.bin.beam");
        // At rest: the stored file must not contain the plaintext.
        let at_rest = std::fs::read(&stored).unwrap();
        assert!(!at_rest.windows(26).any(|w| w == b"compressible line of text\n"));
        assert!(container::decrypt(&stored, &[1u8; 16], &dir.join("wrong")).is_err());
        let restored = dir.join("restored.bin");
        container::decrypt(&stored, &MASTER, &restored).unwrap();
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
        send(addr, &TESTER, &Payload::File(src), &AtomicU64::new(0), &|| ()).unwrap();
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
        let from = Envelope { from_id: "beam-remote-test", from_name: "Beam test", from_port: 0, room: None };
        let outcome = send(addr, &from, &text, &AtomicU64::new(0), &|| eprintln!("accepted"));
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
        let err = send(addr, &TESTER, &Payload::File(src.clone()), &AtomicU64::new(0), &|| ()).unwrap_err();
        let receiver_err = server.join().unwrap();
        assert!(err.to_string().contains("couldn't accept"), "{err}");
        assert!(err.to_string().contains("File exists"), "{err}");
        assert!(receiver_err.contains("cannot save into"));
        let _ = std::fs::remove_file(blocker);
        let _ = std::fs::remove_file(src);
    }

    #[test]
    fn refusal_reason_reaches_sender() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            read_offer(&mut s).unwrap();
            refuse(s, "not receiving right now");
        });
        let err = send(addr, &TESTER, &Payload::Text("hi".into()), &AtomicU64::new(0), &|| ()).unwrap_err();
        server.join().unwrap();
        assert!(err.to_string().contains("not receiving right now"), "{err}");
    }

    fn room(members: &[(&str, &str)]) -> Room {
        let members = members.iter().map(|(id, name)| Member::new(id, name)).collect();
        Room { id: "0123456789abcdef0123456789abcdef".into(), name: "Design team".into(), members }
    }

    /// Accepts one connection and returns what `read_offer` made of it.
    fn serve_one() -> (SocketAddr, thread::JoinHandle<io::Result<Offer>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let offer = read_offer(&mut s);
            if offer.is_ok() {
                decline(s);
            }
            offer
        });
        (addr, server)
    }

    #[test]
    fn room_offer_round_trips() {
        let r = room(&[("id", "tester"), ("bob-1", "Bob")]);
        let (addr, server) = serve_one();
        let from = Envelope { room: Some(&r), ..TESTER };
        send(addr, &from, &Payload::Text("hi room".into()), &AtomicU64::new(0), &|| ()).unwrap();
        let offer = server.join().unwrap().unwrap();
        assert_eq!(offer.room, Some(r));
        assert_eq!(offer.from_id, "id");
    }

    #[test]
    fn offer_without_room_is_unchanged() {
        let (addr, server) = serve_one();
        send(addr, &TESTER, &Payload::Text("hi".into()), &AtomicU64::new(0), &|| ()).unwrap();
        let offer = server.join().unwrap().unwrap();
        assert_eq!(offer.room, None);
        assert!(!serde_json::to_string(&offer).unwrap().contains("room"), "no room key on a 1:1 offer");
        // An offer from before rooms existed parses, with no room.
        let old = r#"{"from_id":"a","from_name":"A","kind":"Text","size":1,"pubkey":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"port":1}"#;
        assert_eq!(serde_json::from_str::<Offer>(old).unwrap().room, None);
    }

    #[test]
    fn room_limits() {
        let ok = room(&[("id", "tester"), ("bob", "Bob")]);
        assert_eq!(ok.check("id"), Ok(()));
        let fails = |r: Room, sender: &str, why: &str| {
            let e = r.check(sender).unwrap_err();
            assert!(e.contains(why), "expected {why:?} in {e:?}");
        };
        fails(Room { id: "0123456789ABCDEF0123456789ABCDEF".into(), ..ok.clone() }, "id", "room ID");
        fails(Room { id: "0123".into(), ..ok.clone() }, "id", "room ID");
        fails(Room { name: " ".into(), ..ok.clone() }, "id", "room name");
        fails(Room { name: "x".repeat(MAX_ROOM_NAME + 1), ..ok.clone() }, "id", "room name");
        fails(Room { name: "a\nb".into(), ..ok.clone() }, "id", "room name");
        assert_eq!(Room { name: "é".repeat(MAX_ROOM_NAME), ..ok.clone() }.check("id"), Ok(()), "the limit counts characters, not bytes");
        let many: Vec<String> = (0..=MAX_ROOM_MEMBERS).map(|i| format!("m{i}")).collect();
        let too_many = room(&many.iter().map(|m| (m.as_str(), "x")).collect::<Vec<_>>());
        fails(too_many, "m0", "more than the limit");
        fails(room(&[("id", "tester"), ("bad id", "B")]), "id", "member ID");
        fails(room(&[("id", "tester"), (&"x".repeat(MAX_MEMBER_ID + 1), "B")]), "id", "member ID");
        fails(Room { members: vec![Member { id: "id".into(), name: "a\u{7}".into() }], ..ok.clone() }, "id", "member name");
        fails(room(&[("id", "tester"), ("bob", "B"), ("bob", "B again")]), "id", "listed twice");
        fails(ok.clone(), "mallory", "not a member");
        fails(Room { members: vec![], ..ok }, "id", "not a member");
        // Member::new makes any display name fit.
        let m = Member::new("id", &format!("long\tname {}", "y".repeat(200)));
        assert_eq!(m.name.chars().count(), MAX_MEMBER_NAME);
        assert!(!m.name.contains('\t'));
    }

    #[test]
    fn largest_room_offer_fits() {
        // Every limit at its maximum, with 4-byte characters in every name.
        let wide = "😀".repeat(MAX_MEMBER_NAME);
        let ids: Vec<String> = (0..MAX_ROOM_MEMBERS).map(|i| format!("{i:0>width$}", width = MAX_MEMBER_ID)).collect();
        let r = Room {
            id: "f".repeat(ROOM_ID_LEN),
            name: "😀".repeat(MAX_ROOM_NAME),
            members: ids.iter().map(|id| Member { id: id.clone(), name: wide.clone() }).collect(),
        };
        let offer = Offer {
            from_id: ids[0].clone(),
            from_name: wide.clone(),
            kind: OfferKind::File { name: "n".repeat(255) },
            size: u64::MAX,
            pubkey: [255; 32],
            port: 65535,
            room: Some(r),
        };
        offer.room.as_ref().unwrap().check(&offer.from_id).unwrap();
        let room_len = serde_json::to_vec(&offer.room).unwrap().len();
        assert!(room_len < 36 * 1024, "docs/PROTOCOL.md promises the largest room is under 36 KiB; it is {room_len} bytes");
        let len = serde_json::to_vec(&offer).unwrap().len();
        assert!(len < 48 * 1024, "the largest room offer is {len} bytes; it must leave room under the 64 KiB limit");
    }

    #[test]
    fn bad_room_is_refused_before_anyone_is_asked() {
        // A sender that skips the checks: the receiver refuses with a reason.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            read_offer(&mut s).unwrap_err().to_string()
        });
        let mut bad = room(&[("bob", "Bob")]); // the sender isn't a member
        bad.name = "Design team".into();
        let offer = Offer {
            from_id: "mallory".into(),
            from_name: "Mallory".into(),
            kind: OfferKind::Text,
            size: 1,
            pubkey: [9; 32],
            port: 0,
            room: Some(bad.clone()),
        };
        let json = serde_json::to_vec(&offer).unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(MAGIC).unwrap();
        client.write_all(&(json.len() as u32).to_le_bytes()).unwrap();
        client.write_all(&json).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply[0], 2, "refused, with a reason");
        let reason = String::from_utf8_lossy(&reply[3..]).into_owned();
        assert!(reason.contains("not a member"), "{reason}");
        assert!(server.join().unwrap().contains("not a member"));

        // Our own sender checks before connecting at all.
        let from = Envelope { from_id: "mallory", room: Some(&bad), ..TESTER };
        let err = send(addr, &from, &Payload::Text("x".into()), &AtomicU64::new(0), &|| ()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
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
        let outcome = send(addr, &TESTER, &Payload::Text("hi".into()), &p, &|| ()).unwrap();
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
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../docs/test-vectors.json")).unwrap();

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

        let room_json = v["room_offer"]["offer_json"].as_str().unwrap();
        let offer: Offer = serde_json::from_str(room_json).unwrap();
        let room = offer.room.as_ref().expect("the room offer carries a room");
        assert_eq!(room.check(&offer.from_id), Ok(()));
        assert_eq!((room.id.as_str(), room.name.as_str(), room.members.len()), ("5a1e0f3c9b7d42e6a8c4f0b2d6e8a1c3", "Design team", 2));
        assert_eq!(serde_json::to_string(&offer).unwrap(), room_json);
        // Without the room, it is the plain text offer above.
        let plain = Offer { room: None, ..offer };
        assert_eq!(serde_json::to_string(&plain).unwrap(), t["offer_json"].as_str().unwrap());
    }
}
