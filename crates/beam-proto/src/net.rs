//! Wire protocol for one transfer (BEAM02), over a TCP connection or a QUIC
//! stream on a punched UDP path ([`Conn`]). The bytes are the same on both.
//!
//! 1. Sender: Noise IK message 1 to the receiver's expected static key, carrying
//!    the encrypted JSON `Offer` (see `auth`).
//! 2. Receiver: decline (0x00) or error (0x02), both unauthenticated and
//!    advisory; or, after Accept, Noise message 2, which proves its identity.
//! 3. Sender: a fresh random AEGIS key in a Noise transport record, then the
//!    payload as encrypted chunk frames (see `crypto::seal`), indexes 0..n in order.
//! 4. Receiver: an authenticated acknowledgement once everything is verified and written.
//!
//! Both ends run a two-stage pipeline: one thread moves bytes on the socket while
//! the other compresses/encrypts (or decrypts/decompresses) a batch of chunks in
//! parallel on all cores with rayon. Noise adds fixed work around the transfer
//! and nothing per chunk.

use crate::auth::{self, error_code, Ack, Reply};
use crate::container;
use crate::crypto::{self, invalid, Key, HEADER};
use crate::identity::{IdentityKeypair, PublicKey};
use crate::quic;
use crate::pairing;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

pub const CHUNK: usize = 4 << 20;
const SOCKET_BUF: usize = 1 << 20;
pub const MAX_TEXT: u64 = 16 << 20;
pub const MAX_NAME: usize = 128;
pub const MAX_FILE_NAME: usize = 255;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Receiver: time allowed for message 1 to arrive.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the receiver's user has to decide.
pub const DECISION_WINDOW: Duration = Duration::from_secs(120);
/// Receiver: time allowed between sending Accept and getting the transfer key.
pub(crate) const KEY_TIMEOUT: Duration = Duration::from_secs(10);
/// Data phase over TCP: a read or write that waits this long fails the transfer.
#[cfg(not(test))]
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(test)]
const IDLE_TIMEOUT: Duration = Duration::from_secs(3);

/// The offer as encrypted inside Noise message 1.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Offer {
    pub from_id: String,
    pub from_name: String,
    pub kind: OfferKind,
    pub size: u64,
    /// The sender's listening port, so the receiver can reply. 0 = none.
    pub port: u16,
    /// The group room this belongs to. Absent for a 1:1 message, and then not
    /// serialized at all, so such offers are byte-for-byte what they were before rooms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<Room>,
    /// A room file members relay to each other (see [`crate::relay`]). Only with
    /// a `room` and a `File` kind. Absent otherwise, and then not serialized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayRef>,
}

/// Names the relayed room file an offer is about.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RelayRef {
    /// The file ID: 32 lowercase hex characters.
    pub file: String,
    /// The static public key (64 hex characters) of the member who first sent
    /// the file. Its ID must be in the room. Whoever passes the file on, the
    /// file key and manifest are checked against this key.
    pub origin: String,
}

// ---------------------------------------------------------------- rooms

/// Most members a room can list. With the other room limits, this keeps the
/// largest possible offer under `auth::MAX_OFFER` (see `largest_room_offer_fits`).
pub const MAX_ROOM_MEMBERS: usize = 32;
/// Longest room name, in bytes of UTF-8.
pub const MAX_ROOM_NAME: usize = 64;

/// A group room, as an offer states it. The sender is authenticated; what it
/// says about the room and the other members is its claim.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Room {
    /// 16 random bytes as lowercase hex, made by whoever created the room.
    /// It names the room and grants nothing.
    pub id: String,
    pub name: String,
    /// Device IDs of the sender's current member list, including the sender.
    /// Names and keys come from contacts and discovery: an ID is a hash of a key,
    /// so a key found there can be checked against it.
    pub members: Vec<String>,
}

pub(crate) fn is_hex_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Room {
    /// A new room with a random ID. The name is cut to `MAX_ROOM_NAME` bytes and
    /// loses its control characters, so any display name works.
    pub fn create(name: &str, members: Vec<String>) -> Room {
        let id = crypto::random_key().iter().map(|b| format!("{b:02x}")).collect();
        let name = truncate_utf8(name.chars().filter(|c| !c.is_control()).collect(), MAX_ROOM_NAME);
        Room { id, name, members }
    }

    /// Checks the rules in docs/PROTOCOL.md, "Rooms". `sender_id` is the offer's
    /// `from_id`, which must be one of the members.
    pub fn check(&self, sender_id: &str) -> Result<(), String> {
        if !is_hex_id(&self.id) {
            return Err("room ID must be 32 lowercase hex characters".into());
        }
        if self.name.is_empty() || self.name.len() > MAX_ROOM_NAME || self.name.trim().is_empty() || self.name.chars().any(char::is_control) {
            return Err(format!("room name must be 1 to {MAX_ROOM_NAME} bytes, not blank, with no control characters"));
        }
        if self.members.len() > MAX_ROOM_MEMBERS {
            return Err(format!("room has {} members, more than the limit of {MAX_ROOM_MEMBERS}", self.members.len()));
        }
        for (i, m) in self.members.iter().enumerate() {
            if !is_hex_id(m) {
                return Err(format!("member {m:?} is not a device ID"));
            }
            if self.members[..i].contains(m) {
                return Err(format!("member {m} is listed twice"));
            }
        }
        if !self.members.iter().any(|m| m == sender_id) {
            return Err("the sender is not a member of the room".into());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum OfferKind {
    Text,
    File { name: String },
    /// A room member asks for chunks of a relayed room file it is fetching
    /// (see [`crate::relay`]). Answered without asking the user.
    Chunks { file: String },
}

pub enum Payload {
    Text(String),
    File(PathBuf),
}

#[derive(Debug, PartialEq)]
pub enum SendOutcome {
    /// The receiver's authenticated acknowledgement arrived. `addr` is the TCP
    /// address that worked, or `None` over a punched path, whose address is no
    /// use for a later transfer.
    Delivered { addr: Option<SocketAddr> },
    /// Unauthenticated: the receiver, or anyone on the path, said no.
    Declined,
}

/// One transfer's connection.
pub enum Conn {
    Tcp(TcpStream),
    /// A QUIC stream on a punched UDP path.
    Quic(quic::Stream),
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = if self.is_punched() { "QUIC" } else { "TCP" };
        write!(f, "{kind} connection to {:?}", self.peer_addr())
    }
}

impl From<TcpStream> for Conn {
    fn from(s: TcpStream) -> Conn {
        Conn::Tcp(s)
    }
}

impl Conn {
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            Conn::Tcp(s) => s.peer_addr().ok(),
            Conn::Quic(s) => Some(s.peer_addr()),
        }
    }

    /// Whether this runs over a punched UDP path rather than TCP.
    pub fn is_punched(&self) -> bool {
        matches!(self, Conn::Quic(_))
    }

    pub(crate) fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        match self {
            Conn::Tcp(s) => s.set_read_timeout(t),
            Conn::Quic(s) => {
                s.set_read_timeout(t);
                Ok(())
            }
        }
    }

    /// For the data phase: a TCP read or write fails after [`IDLE_TIMEOUT`]
    /// without progress. QUIC's own idle timeout ends a stalled stream.
    fn set_idle_timeout(&self) -> io::Result<()> {
        match self {
            Conn::Tcp(s) => {
                s.set_read_timeout(Some(IDLE_TIMEOUT))?;
                s.set_write_timeout(Some(IDLE_TIMEOUT))
            }
            Conn::Quic(s) => {
                s.set_read_timeout(None);
                Ok(())
            }
        }
    }

    pub(crate) fn set_nodelay(&self) -> io::Result<()> {
        match self {
            Conn::Tcp(s) => s.set_nodelay(true),
            Conn::Quic(_) => Ok(()),
        }
    }

    pub(crate) fn try_clone(&self) -> io::Result<Conn> {
        Ok(match self {
            Conn::Tcp(s) => Conn::Tcp(s.try_clone()?),
            Conn::Quic(s) => Conn::Quic(s.clone()),
        })
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.read(buf),
            Conn::Quic(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.write(buf),
            Conn::Quic(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Tcp(s) => s.flush(),
            Conn::Quic(s) => s.flush(),
        }
    }
}

/// Opens a punched path to the receiver: the last route, when no address works.
pub type Punch<'a> = &'a (dyn Fn() -> io::Result<Conn> + Sync);

/// Where to reach the receiver: TCP addresses in order, then a punched path.
#[derive(Clone, Copy)]
pub struct Routes<'a> {
    pub addrs: &'a [SocketAddr],
    pub punch: Option<Punch<'a>>,
}

impl<'a> From<&'a [SocketAddr]> for Routes<'a> {
    fn from(addrs: &'a [SocketAddr]) -> Self {
        Routes { addrs, punch: None }
    }
}

impl<'a, const N: usize> From<&'a [SocketAddr; N]> for Routes<'a> {
    fn from(addrs: &'a [SocketAddr; N]) -> Self {
        Routes { addrs, punch: None }
    }
}

impl<'a> From<&'a Vec<SocketAddr>> for Routes<'a> {
    fn from(addrs: &'a Vec<SocketAddr>) -> Self {
        Routes { addrs, punch: None }
    }
}

pub(crate) fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK as u64)
}

fn batch_size() -> usize {
    rayon::current_num_threads().max(2)
}

pub(crate) fn truncate_utf8(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Names a data phase socket timeout (see [`Conn::set_idle_timeout`]).
fn stalled(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => io::Error::new(io::ErrorKind::TimedOut, "the other device stopped responding"),
        _ => e,
    }
}

/// Errors that mean "this endpoint isn't the device we want": try the next one.
fn wrong_endpoint(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
}

// ---------------------------------------------------------------- sender

/// Sends `payload` to the device holding `dest`. The addresses in `routes` are
/// tried in order, then the punched path; a later route is used only if an
/// earlier one can't be reached or isn't `dest`.
#[allow(clippy::too_many_arguments)]
pub fn send<'a>(
    local: &IdentityKeypair,
    dest: &PublicKey,
    routes: impl Into<Routes<'a>>,
    from_name: &str,
    from_port: u16,
    payload: &Payload,
    progress: &AtomicU64,
    on_accept: &dyn Fn(),
) -> io::Result<SendOutcome> {
    send_offer(local, dest, routes.into(), from_name, from_port, None, payload, progress, on_accept)
}

/// Like [`send`], for one member of a group room: the offer carries `room`.
/// A room message is one such transfer to each member.
#[allow(clippy::too_many_arguments)]
pub fn send_room<'a>(
    local: &IdentityKeypair,
    dest: &PublicKey,
    routes: impl Into<Routes<'a>>,
    from_name: &str,
    from_port: u16,
    room: &Room,
    payload: &Payload,
    progress: &AtomicU64,
    on_accept: &dyn Fn(),
) -> io::Result<SendOutcome> {
    room.check(&local.peer_id()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad room: {e}")))?;
    send_offer(local, dest, routes.into(), from_name, from_port, Some(room), payload, progress, on_accept)
}

/// Sends message 1 on `conn` and reads the reply. `None` is a decline.
fn offer_on(mut conn: Conn, local: &IdentityKeypair, dest: &PublicKey, json: &[u8]) -> io::Result<Option<(Conn, auth::Session)>> {
    conn.set_nodelay()?;
    // Fresh Noise state for every connection.
    let (init, msg1) = auth::begin_ik(local, dest, json)?;
    conn.write_all(&msg1)?;
    // Wait for the human on the other side, plus slack for the network.
    conn.set_read_timeout(Some(DECISION_WINDOW + HANDSHAKE_TIMEOUT))?;
    match auth::finish_ik(init, &mut conn)? {
        Reply::Accepted(session) => {
            debug_assert_eq!(session.remote(), dest);
            conn.set_idle_timeout()?;
            Ok(Some((conn, session)))
        }
        Reply::Declined => Ok(None),
        Reply::Refused { code, reason } => Err(io::Error::other(refusal_text(code, &reason))),
    }
}

#[allow(clippy::too_many_arguments)]
fn send_offer(
    local: &IdentityKeypair,
    dest: &PublicKey,
    routes: Routes,
    from_name: &str,
    from_port: u16,
    room: Option<&Room>,
    payload: &Payload,
    progress: &AtomicU64,
    on_accept: &dyn Fn(),
) -> io::Result<SendOutcome> {
    let (kind, size, mut source): (OfferKind, u64, Box<dyn Read + Send>) = match payload {
        Payload::Text(t) => (OfferKind::Text, t.len() as u64, Box::new(io::Cursor::new(t.clone().into_bytes()))),
        Payload::File(p) => {
            let f = File::open(p)?;
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
            (OfferKind::File { name: truncate_utf8(name, MAX_FILE_NAME) }, f.metadata()?.len(), Box::new(f))
        }
    };
    let offer = Offer {
        from_id: local.peer_id(),
        from_name: truncate_utf8(from_name.into(), MAX_NAME),
        kind,
        size,
        port: from_port,
        room: room.cloned(),
        relay: None,
    };
    let Some((mut stream, mut session, addr)) = reach(local, dest, routes, &offer)? else {
        return Ok(SendOutcome::Declined);
    };
    on_accept();

    let dropped = |e: io::Error| match e.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => {
            io::Error::new(e.kind(), "their device stopped the transfer (see the error on their side)")
        }
        _ => stalled(e),
    };
    // A fresh random AEGIS key, carried by Noise, then the frames in the same flight.
    let key = crypto::random_key();
    auth::write_transfer_key(&mut session, &mut stream, &key).map_err(dropped)?;
    stream_chunks(&key, &mut source, size, stream.try_clone()?, progress).map_err(dropped)?;

    match auth::read_ack(&mut session, &mut stream).map_err(dropped)? {
        Ack::Delivered => Ok(SendOutcome::Delivered { addr }),
        Ack::Failed => Err(invalid("their device reported that receiving failed")),
    }
}

/// Makes `offer` to `dest` over the first route that reaches it: the addresses
/// in order, then the punched path. `None` means it was declined. On
/// acceptance, returns the connection, the Noise session and the address used
/// (`None` over a punched path).
pub(crate) fn reach(local: &IdentityKeypair, dest: &PublicKey, routes: Routes, offer: &Offer) -> io::Result<Option<(Conn, auth::Session, Option<SocketAddr>)>> {
    let json = serde_json::to_vec(offer)?;
    let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "no address to reach them on");
    for &addr in routes.addrs {
        let attempt = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).and_then(|s| offer_on(s.into(), local, dest, &json));
        match attempt {
            Ok(Some((stream, session))) => return Ok(Some((stream, session, Some(addr)))),
            Ok(None) => return Ok(None),
            Err(e) if wrong_endpoint(&e) => last_err = e,
            Err(e) => return Err(e),
        }
    }
    // Nothing has reached the receiver yet, so it can't be asked twice.
    if let Some(punch) = routes.punch {
        let tried = if routes.addrs.is_empty() { String::new() } else { format!("{last_err}. ") };
        let conn = punch().map_err(|e| io::Error::new(e.kind(), format!("{tried}No direct path could be opened either: {e}")))?;
        return Ok(offer_on(conn, local, dest, &json)?.map(|(stream, session)| (stream, session, None)));
    }
    Err(last_err)
}

fn refusal_text(code: u16, reason: &str) -> String {
    let what = match code {
        error_code::UNKNOWN_PEER_BLOCKED => "their device only accepts known contacts",
        error_code::INVALID_OFFER => "their device rejected the request",
        error_code::DESTINATION_SETUP_FAILED => "their device couldn't accept it",
        error_code::BUSY => "their device is busy",
        error_code::NOT_AVAILABLE => "their device doesn't have that file",
        _ => "their device couldn't accept it",
    };
    if reason.is_empty() { format!("{what} (unconfirmed reply)") } else { format!("{what} (unconfirmed reply): {reason}") }
}

fn stream_chunks(key: &Key, source: &mut dyn Read, size: u64, socket: Conn, progress: &AtomicU64) -> io::Result<()> {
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
                    source
                        .read_exact(&mut buf)
                        .map_err(|e| io::Error::other(format!("the file changed or couldn't be read while sending: {e}")))?;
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
///
/// When a TCP send timeout fires after part of `buf` was taken, the write
/// returns that partial count, not an error. A partial write that took
/// [`IDLE_TIMEOUT`] waited that long without progress, so it fails here
/// instead of after a second timeout.
struct RetryNoBufs(Conn);

impl Write for RetryNoBufs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut tries = 0;
        loop {
            let start = Instant::now();
            match self.0.write(buf) {
                Err(e) if e.raw_os_error() == Some(55) && tries < 1000 => {
                    tries += 1;
                    thread::sleep(std::time::Duration::from_millis(2));
                }
                Ok(n) if n < buf.len() && matches!(self.0, Conn::Tcp(_)) && start.elapsed() >= IDLE_TIMEOUT => {
                    return Err(io::ErrorKind::TimedOut.into());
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

/// Remembers authenticated message 1 hashes so a recorded offer can't raise a
/// second prompt within the TTL. In memory only; a replay after expiry or a
/// restart may prompt again, but can't complete the fresh responder handshake.
pub struct ReplayCache {
    seen: Mutex<HashMap<[u8; 32], Instant>>,
    ttl: Duration,
    cap: usize,
}

#[derive(Debug, PartialEq)]
pub enum Admit {
    Fresh,
    Replay,
    Full,
}

impl Default for ReplayCache {
    fn default() -> Self {
        ReplayCache::new(DECISION_WINDOW, 4096)
    }
}

impl ReplayCache {
    pub fn new(ttl: Duration, cap: usize) -> Self {
        ReplayCache { seen: Mutex::default(), ttl, cap }
    }

    /// Checks and records `hash` atomically.
    pub fn admit(&self, hash: [u8; 32]) -> Admit {
        let mut seen = self.seen.lock().unwrap();
        seen.retain(|_, t| t.elapsed() < self.ttl);
        if seen.contains_key(&hash) {
            return Admit::Replay;
        }
        if seen.len() >= self.cap {
            return Admit::Full;
        }
        seen.insert(hash, Instant::now());
        Admit::Fresh
    }
}

/// An authenticated offer waiting for a decision. Single use: `accept`,
/// `decline` or `refuse` consumes it; dropping it just closes the connection.
pub struct PendingOffer {
    pub(crate) stream: Conn,
    pub(crate) ik: auth::IkOffer,
    /// The sender's authenticated static key.
    pub sender: PublicKey,
    pub offer: Offer,
}

impl PendingOffer {
    /// The connection's remote address.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr()
    }

    /// Whether the offer came over a punched UDP path, whose address is no use for replying.
    pub fn is_punched(&self) -> bool {
        self.stream.is_punched()
    }

    /// Whether this is a relayed room file or a chunk request (docs/PROTOCOL.md
    /// section 4.12). [`accept`] takes neither: they go to [`crate::relay`].
    pub fn is_relay(&self) -> bool {
        self.offer.relay.is_some() || matches!(self.offer.kind, OfferKind::Chunks { .. })
    }
}

/// Refuses a relayed room file or a chunk request, for a device that doesn't
/// relay room files: error 5 for a chunk request, 2 for a relayed file.
pub fn refuse_relay(p: PendingOffer) {
    let code = if p.offer.relay.is_some() { error_code::INVALID_OFFER } else { error_code::NOT_AVAILABLE };
    refuse(p, code, "this device doesn't take relayed room files yet");
}

/// Reads and authenticates the offer from a freshly accepted connection.
///
/// Bad magic and failed authentication close the connection without a reply.
/// An authenticated but invalid offer gets error 2; a full replay cache, error 4.
pub fn read_offer(local: &IdentityKeypair, replay: &ReplayCache, stream: impl Into<Conn>) -> io::Result<PendingOffer> {
    match read_incoming(local, replay, stream)? {
        Incoming::Offer(p) => Ok(*p),
        Incoming::Pairing(_) => Err(invalid("expected a transfer, got a pairing request")),
    }
}

/// What a device can receive on its transfer port.
pub enum Incoming {
    /// A BEAM02 transfer offer, authenticated and waiting for a decision.
    Offer(Box<PendingOffer>),
    /// A BEAMPA pairing connection. Nothing has been authenticated yet.
    Pairing(PairingRequest),
}

/// A pairing connection whose magic has been read.
pub struct PairingRequest {
    stream: Conn,
}

impl PairingRequest {
    /// Pairs using the code in `slot`. Refuses if there is no current code.
    pub fn accept(mut self, local: &IdentityKeypair, slot: &pairing::PairingSlot, my_name: &str) -> Result<pairing::Paired, pairing::PairingError> {
        self.stream.set_read_timeout(Some(pairing::TIMEOUT))?;
        // A QUIC path has no write timeout; its idle timeout ends a stalled run.
        if let Conn::Tcp(s) = &self.stream {
            s.set_write_timeout(Some(pairing::TIMEOUT))?;
        }
        pairing::accept_pairing(local, &mut self.stream, slot, my_name)
    }

    /// Refuses, for a device that never pairs (such as a running `beam send`).
    pub fn refuse(self, local: &IdentityKeypair) {
        let _ = self.accept(local, &pairing::PairingSlot::default(), "");
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr()
    }
}

/// Reads the first bytes of an incoming connection and routes it: a BEAM02
/// offer is authenticated and checked as in [`read_offer`]; a BEAMPA pairing
/// request is handed back unread past its magic.
pub fn read_incoming(local: &IdentityKeypair, replay: &ReplayCache, stream: impl Into<Conn>) -> io::Result<Incoming> {
    let mut stream = stream.into();
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let mut magic = [0u8; 6];
    stream.read_exact(&mut magic)?;
    if &magic == pairing::MAGIC {
        return Ok(Incoming::Pairing(PairingRequest { stream }));
    }
    let ik = auth::read_ik_offer(local, &mut Read::chain(&magic[..], &mut stream))?;
    stream.set_read_timeout(None)?;
    if ik.sender == *local.public() {
        return Err(invalid("connection claims to be from this device"));
    }
    match replay.admit(ik.msg_hash) {
        Admit::Fresh => {}
        Admit::Replay => return Err(invalid("replayed request")),
        Admit::Full => {
            let _ = stream.write_all(&auth::error_reply(error_code::BUSY, "too many requests"));
            return Err(invalid("too many requests"));
        }
    }
    let offer = match parse_offer(&ik.offer, &ik.sender) {
        Ok(o) => o,
        Err(e) => {
            let _ = stream.write_all(&auth::error_reply(error_code::INVALID_OFFER, &e));
            return Err(invalid(&e));
        }
    };
    Ok(Incoming::Offer(Box::new(PendingOffer { stream, sender: ik.sender, ik, offer })))
}

/// Parses the decrypted offer and checks it against the authenticated key.
pub(crate) fn parse_offer(json: &[u8], sender: &PublicKey) -> Result<Offer, String> {
    let offer: Offer = serde_json::from_slice(json).map_err(|e| format!("malformed request: {e}"))?;
    if offer.from_id != sender.peer_id() {
        return Err("request ID does not match the sender's key".into());
    }
    if offer.from_name.len() > MAX_NAME {
        return Err("sender name is too long".into());
    }
    match &offer.kind {
        OfferKind::Text if offer.size > MAX_TEXT => return Err("text message too large".into()),
        OfferKind::File { name } if name.len() > MAX_FILE_NAME => return Err("file name is too long".into()),
        _ => {}
    }
    if let Some(room) = &offer.room {
        room.check(&offer.from_id).map_err(|e| format!("bad room in offer: {e}"))?;
    }
    match (&offer.kind, &offer.relay, &offer.room) {
        (OfferKind::File { .. }, Some(r), Some(room)) if is_hex_id(&r.file) => {
            let origin = crate::identity::decode_public_key(&r.origin).map_err(|e| format!("bad relay in offer: origin: {e}"))?;
            if !room.members.contains(&origin.peer_id()) {
                return Err("bad relay in offer: the origin is not a member of the room".into());
            }
        }
        (_, Some(_), _) => return Err("bad relay in offer: it needs a room, a file and a 32-character hex file ID".into()),
        (OfferKind::Chunks { file }, None, Some(_)) if is_hex_id(file) && offer.size == 0 => {}
        (OfferKind::Chunks { .. }, ..) => return Err("bad chunk request: it needs a room, a 32-character hex file ID and size 0".into()),
        _ => {}
    }
    Ok(offer)
}

/// Advisory decline (also used when the decision window expires).
pub fn decline(mut p: PendingOffer) {
    let _ = p.stream.write_all(&auth::decline_reply());
}

/// Advisory refusal with one of `auth::error_code`.
pub fn refuse(mut p: PendingOffer, code: u16, reason: &str) {
    let _ = p.stream.write_all(&auth::error_reply(code, reason));
}

pub enum Received {
    Text(String),
    /// Path of the encrypted container (see [`container`]).
    File(PathBuf),
}

/// Accepts the offer and receives the payload. Files are stored encrypted in `dir`.
///
/// The destination file is reserved before we tell the sender "yes". If that
/// fails, the sender gets the reason (error 3) instead of a dropped connection.
/// Any later failure removes the partial file.
pub fn accept(p: PendingOffer, dir: &Path, master: &Key, progress: &AtomicU64) -> io::Result<Received> {
    if p.offer.relay.is_some() || matches!(p.offer.kind, OfferKind::Chunks { .. }) {
        let e = "a relayed room file goes through relay::accept or relay::serve, not net::accept";
        refuse(p, error_code::INVALID_OFFER, e);
        return Err(invalid(e));
    }
    let PendingOffer { mut stream, ik, offer, .. } = p;
    stream.set_nodelay()?;
    let dest = match &offer.kind {
        OfferKind::Text => None,
        OfferKind::Chunks { .. } => unreachable!("refused above"),
        OfferKind::File { name } => {
            match std::fs::create_dir_all(dir).and_then(|_| reserve_unique(dir, &format!("{}.beam", safe_name(name)))) {
                Ok(d) => Some(d),
                Err(e) => {
                    let e = io::Error::new(e.kind(), format!("cannot save into {}: {e}", dir.display()));
                    let _ = stream.write_all(&auth::error_reply(error_code::DESTINATION_SETUP_FAILED, &e.to_string()));
                    return Err(e);
                }
            }
        }
    };
    let cleanup = |dest: &Option<(File, PathBuf)>| {
        if let Some((_, path)) = dest {
            let _ = std::fs::remove_file(path);
        }
    };

    let handshake = (|| -> io::Result<(auth::Session, Key)> {
        let (mut session, msg2) = ik.accept()?;
        stream.write_all(&msg2)?;
        stream.set_read_timeout(Some(KEY_TIMEOUT))?;
        let key = auth::read_transfer_key(&mut session, &mut stream)?;
        stream.set_idle_timeout()?;
        Ok((session, key))
    })();
    let (mut session, key) = match handshake {
        Ok(k) => k,
        Err(e) => {
            cleanup(&dest);
            return Err(e);
        }
    };
    let socket = stream.try_clone()?;

    let result = match dest {
        None => {
            let mut buf = Vec::with_capacity(offer.size as usize);
            receive_chunks(&key, offer.size, socket, &mut buf, false, progress).map(|_| Received::Text(String::from_utf8_lossy(&buf).into_owned()))
        }
        Some((file, path)) => {
            let mut file = BufWriter::with_capacity(SOCKET_BUF, file);
            let received = container::write_header(&mut file, master, &key, offer.size)
                .and_then(|_| receive_chunks(&key, offer.size, socket, &mut file, true, progress));
            match received {
                Ok(()) => Ok(Received::File(path)),
                Err(e) => {
                    let _ = std::fs::remove_file(&path);
                    Err(e)
                }
            }
        }
    };
    let result = result.map_err(stalled);
    let ack = if result.is_ok() { Ack::Delivered } else { Ack::Failed };
    // Best effort: the data is verified and stored whether or not the sender hears.
    let _ = auth::write_ack(&mut session, &mut stream, ack);
    result
}

/// One opened frame: the chunk length, the frame kept for storage, and the plaintext.
type Opened = (usize, Option<([u8; HEADER], Vec<u8>)>, Vec<u8>);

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
                let opened: Vec<io::Result<Opened>> = batch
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

/// Creates `dir/name`, or `dir/name (1)` etc. if that exists, exclusively, so
/// two transfers can never write the same file.
fn reserve_unique(dir: &Path, name: &str) -> io::Result<(File, PathBuf)> {
    let (stem, ext) = split_ext(name);
    for i in 0..10_000 {
        let suffix = if i == 0 { String::new() } else { format!(" ({i})") };
        let path = dir.join(fit_name(stem, &suffix, ext));
        match File::options().write(true).create_new(true).open(&path) {
            Ok(f) => return Ok((f, path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "too many files with this name"))
}

/// Splits "a.txt" into ("a", ".txt"). A name with nothing before its last dot has no extension.
fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    }
}

/// Builds `{stem}{suffix}{ext}`, shortening the stem on a character boundary so
/// the result fits the 255-byte file name limit of APFS and ext4. The stem's
/// own extension, such as ".txt" in "report.txt", is kept when there is room.
fn fit_name(stem: &str, suffix: &str, ext: &str) -> String {
    let room = MAX_FILE_NAME - suffix.len() - ext.len();
    if stem.len() <= room {
        return format!("{stem}{suffix}{ext}");
    }
    let (base, inner) = split_ext(stem);
    let base = truncate_utf8(base.to_string(), room.saturating_sub(inner.len()));
    let stem = if inner.len() < room && !base.is_empty() { base + inner } else { truncate_utf8(stem.to_string(), room) };
    format!("{stem}{suffix}{ext}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;

    const MASTER: Key = [42u8; 16];

    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("beam-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A receiver that authenticates one connection and hands the result to `f`.
    fn serve<T: Send + 'static>(
        receiver: Arc<IdentityKeypair>,
        f: impl FnOnce(io::Result<PendingOffer>) -> T + Send + 'static,
    ) -> (SocketAddr, thread::JoinHandle<T>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            f(read_offer(&receiver, &ReplayCache::default(), s))
        });
        (addr, h)
    }

    fn pair() -> (IdentityKeypair, Arc<IdentityKeypair>) {
        (IdentityKeypair::generate(), Arc::new(IdentityKeypair::generate()))
    }

    fn send_text(from: &IdentityKeypair, to: &PublicKey, addrs: &[SocketAddr], text: &str) -> io::Result<SendOutcome> {
        send(from, to, addrs, "tester", 1, &Payload::Text(text.into()), &AtomicU64::new(0), &|| ())
    }

    fn files_in(dir: &Path) -> usize {
        std::fs::read_dir(dir).map(|d| d.count()).unwrap_or(0)
    }

    /// Full loopback transfer of a multi-chunk file with mixed compressible and random data.
    #[test]
    fn file_transfer_end_to_end() {
        let dir = temp_dir("e2e");
        std::fs::create_dir_all(dir.join("in")).unwrap();
        let mut data = b"compressible line of text\n".repeat(400_000); // ~10 MB
        let mut noise = vec![0u8; 7 << 20];
        getrandom::fill(&mut noise).unwrap();
        data.extend_from_slice(&noise);
        data.extend_from_slice(b"tail"); // last chunk is partial
        let src = dir.join("in").join("sample.bin");
        std::fs::write(&src, &data).unwrap();

        let (alice, bob) = pair();
        let alice_pub = *alice.public();
        let out_dir = dir.join("out");
        let (addr, server) = serve(bob.clone(), move |p| {
            let p = p.unwrap();
            assert_eq!(p.sender, alice_pub, "the authenticated sender");
            assert_eq!(p.offer.from_id, alice_pub.peer_id());
            match accept(p, &out_dir, &MASTER, &AtomicU64::new(0)).unwrap() {
                Received::File(path) => path,
                Received::Text(_) => panic!("expected file"),
            }
        });

        let progress = AtomicU64::new(0);
        let t = Instant::now();
        let outcome = send(&alice, bob.public(), &[addr], "tester", 1, &Payload::File(src), &progress, &|| ()).unwrap();
        eprintln!("{} MB in {:?}", data.len() >> 20, t.elapsed());
        assert_eq!(outcome, SendOutcome::Delivered { addr: Some(addr) });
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

    #[test]
    fn zero_byte_file_is_delivered() {
        let dir = temp_dir("zero");
        let src = dir.join("empty.txt");
        std::fs::write(&src, b"").unwrap();
        let (alice, bob) = pair();
        let out = dir.join("out");
        let (addr, server) = serve(bob.clone(), move |p| accept(p.unwrap(), &out, &MASTER, &AtomicU64::new(0)).unwrap());
        let outcome = send(&alice, bob.public(), &[addr], "t", 1, &Payload::File(src), &AtomicU64::new(0), &|| ()).unwrap();
        assert_eq!(outcome, SendOutcome::Delivered { addr: Some(addr) });
        let Received::File(stored) = server.join().unwrap() else { panic!() };
        let restored = dir.join("restored");
        container::decrypt(&stored, &MASTER, &restored).unwrap();
        assert!(std::fs::read(restored).unwrap().is_empty());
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

        // Identities are created outside the timed section.
        let (alice, bob) = pair();
        let out = dir.join("out");
        let handshake = Arc::new(Mutex::new(None));
        let (addr, server) = serve(bob.clone(), move |p| {
            accept(p.unwrap(), &out, &MASTER, &AtomicU64::new(0)).unwrap();
        });
        let t = Instant::now();
        let hs = handshake.clone();
        send(&alice, bob.public(), &[addr], "bench", 1, &Payload::File(src), &AtomicU64::new(0), &|| *hs.lock().unwrap() = Some(t.elapsed())).unwrap();
        server.join().unwrap();
        let secs = t.elapsed().as_secs_f64();
        let hs = handshake.lock().unwrap().unwrap();
        eprintln!("1 GiB end to end (handshake, read, compress, encrypt, TCP, decrypt, decompress, write): {secs:.2}s = {:.0} MiB/s; handshake {hs:?}", 1024.0 / secs);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Sends a real message to another machine. The destination key must come
    /// from a trusted source (e.g. read off the other screen), never discovery:
    /// `BEAM_REMOTE=ip:port BEAM_REMOTE_KEY=<64 hex> cargo test remote_send -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn remote_send() {
        let addr: SocketAddr = std::env::var("BEAM_REMOTE").expect("set BEAM_REMOTE=ip:port").parse().unwrap();
        let key = std::env::var("BEAM_REMOTE_KEY").expect("set BEAM_REMOTE_KEY to the receiver's static key");
        let key = crate::identity::decode_public_key(&key).expect("BEAM_REMOTE_KEY must be 64 lowercase hex");
        let me = IdentityKeypair::generate();
        let text = Payload::Text("Hello from Beam (connectivity test)".into());
        let outcome = send(&me, &key, &[addr], "Beam test", 0, &text, &AtomicU64::new(0), &|| eprintln!("accepted"));
        eprintln!("outcome: {outcome:?}");
    }

    /// Reproduces "File exists": the save folder path exists but isn't a usable folder.
    /// The sender must get the receiver's reason, not a dropped connection.
    #[test]
    fn receiver_save_failure_is_reported_to_sender() {
        let dir = temp_dir("blocker");
        let blocker = dir.join("not-a-folder");
        std::fs::write(&blocker, b"not a folder").unwrap();
        let (alice, bob) = pair();
        let target = blocker.clone();
        let (addr, server) = serve(bob.clone(), move |p| accept(p.unwrap(), &target, &MASTER, &AtomicU64::new(0)).err().unwrap().to_string());
        let src = dir.join("hello.txt");
        std::fs::write(&src, b"hello").unwrap();
        let err = send(&alice, bob.public(), &[addr], "t", 1, &Payload::File(src), &AtomicU64::new(0), &|| panic!("no accept")).unwrap_err();
        let receiver_err = server.join().unwrap();
        assert!(err.to_string().contains("couldn't accept"), "{err}");
        assert!(err.to_string().contains("unconfirmed"), "{err}");
        assert!(err.to_string().contains("File exists"), "{err}");
        assert!(receiver_err.contains("cannot save into"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A 255-byte name plus ".beam" and " (1)" is too long for APFS and ext4.
    /// The receiver shortens the stem on a character boundary and keeps ".txt".
    #[test]
    fn longest_file_name_is_received_twice() {
        let dir = temp_dir("longname");
        // "a" puts every "é" at an odd offset, so each cut lands inside one.
        let name = format!("a{}.txt", "é".repeat(125));
        assert_eq!(name.len(), MAX_FILE_NAME);
        let src = dir.join(&name);
        std::fs::write(&src, b"long name").unwrap();
        let (alice, bob) = pair();
        let out = dir.join("out");
        let mut stored = Vec::new();
        for _ in 0..2 {
            let out = out.clone();
            let (addr, server) = serve(bob.clone(), move |p| accept(p.unwrap(), &out, &MASTER, &AtomicU64::new(0)).unwrap());
            let outcome = send(&alice, bob.public(), &[addr], "t", 1, &Payload::File(src.clone()), &AtomicU64::new(0), &|| ()).unwrap();
            assert_eq!(outcome, SendOutcome::Delivered { addr: Some(addr) });
            let Received::File(path) = server.join().unwrap() else { panic!("expected file") };
            stored.push(path);
        }
        let names: Vec<String> = stored.iter().map(|p| p.file_name().unwrap().to_str().unwrap().to_string()).collect();
        assert_eq!(names[0], format!("a{}.txt.beam", "é".repeat(122)));
        assert_eq!(names[1], format!("a{}.txt (1).beam", "é".repeat(120)));
        for (path, name) in stored.iter().zip(&names) {
            assert!(name.len() <= MAX_FILE_NAME, "{} bytes", name.len());
            let restored = dir.join("restored");
            container::decrypt(path, &MASTER, &restored).unwrap();
            assert_eq!(std::fs::read(&restored).unwrap(), b"long name");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fit_name_drops_the_inner_extension_only_without_room() {
        assert_eq!(fit_name("report.txt", " (1)", ".beam"), "report.txt (1).beam");
        let long_ext = format!("a.{}", "x".repeat(300));
        let fitted = fit_name(&long_ext, " (1)", ".beam");
        assert_eq!(fitted, format!("a.{} (1).beam", "x".repeat(244)));
        assert_eq!(fitted.len(), MAX_FILE_NAME);
        let no_ext = "€".repeat(100);
        let fitted = fit_name(&no_ext, "", ".beam");
        assert_eq!(fitted, format!("{}.beam", "€".repeat(83)));
    }

    /// One listener takes a pairing request and then an ordinary transfer, as
    /// the app and `beam receive` do, and a device that isn't pairing refuses.
    #[test]
    fn listener_routes_pairing_and_transfers() {
        let (alice, bob) = pair();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let slot = std::sync::Arc::new(pairing::PairingSlot::new(Some(pairing::PairingSession::new())));
        let code = slot.lock().unwrap().as_ref().unwrap().code().to_string();
        let (b, s) = (bob.clone(), slot.clone());
        let server = thread::spawn(move || {
            let replay = ReplayCache::default();
            let mut paired = None;
            let mut text = None;
            for _ in 0..3 {
                let (stream, _) = listener.accept().unwrap();
                match read_incoming(&b, &replay, stream).unwrap() {
                    Incoming::Pairing(p) => {
                        if let Ok(x) = p.accept(&b, &s, "Bob") {
                            paired = Some(x);
                        }
                    }
                    Incoming::Offer(p) => {
                        let dir = temp_dir("route");
                        text = Some(accept(*p, &dir, &MASTER, &AtomicU64::new(0)).unwrap());
                    }
                }
            }
            (paired, text)
        });
        let paired = pairing::pair_with(&alice, addr, &code, "Alice").unwrap();
        assert_eq!(paired.key, *bob.public());
        // The code is used up, so a second pairing is refused.
        let again = pairing::pair_with(&alice, addr, &code, "Alice");
        assert!(matches!(again, Err(pairing::PairingError::Refused { code: pairing::refusal::NOT_PAIRING, .. })), "{again:?}");
        send_text(&alice, bob.public(), &[addr], "after pairing").unwrap();
        let (theirs, text) = server.join().unwrap();
        assert_eq!(theirs.unwrap().key, *alice.public());
        assert!(text.is_some());
    }

    #[test]
    fn refusal_reason_reaches_sender() {
        let (alice, bob) = pair();
        let (addr, server) = serve(bob.clone(), |p| refuse(p.unwrap(), error_code::BUSY, "not receiving right now"));
        let err = send_text(&alice, bob.public(), &[addr], "hi").unwrap_err().to_string();
        server.join().unwrap();
        assert!(err.contains("not receiving right now"), "{err}");
        assert!(err.contains("busy") && err.contains("unconfirmed"), "{err}");
    }

    #[test]
    fn declined_offer_sends_nothing() {
        let (alice, bob) = pair();
        let (addr, server) = serve(bob.clone(), |p| {
            let p = p.unwrap();
            let kind = p.offer.kind.clone();
            let mut raw = p.stream.try_clone().unwrap();
            decline(p);
            // The sender must not follow a decline with anything.
            let mut rest = Vec::new();
            raw.read_to_end(&mut rest).unwrap();
            (kind, rest)
        });
        let outcome = send_text(&alice, bob.public(), &[addr], "hi").unwrap();
        assert_eq!(outcome, SendOutcome::Declined);
        let (kind, rest) = server.join().unwrap();
        assert!(matches!(kind, OfferKind::Text));
        assert!(rest.is_empty(), "nothing may follow a decline");
    }

    #[test]
    fn impersonated_sender_gets_no_prompt() {
        // Carol uses her own key but claims Alice's ID: the offer fails before a prompt.
        let (alice, bob) = pair();
        let carol = IdentityKeypair::generate();
        let (addr, server) = serve(bob.clone(), |p| p.err().map(|e| e.to_string()));
        let offer = Offer { from_id: alice.peer_id(), from_name: "Alice".into(), kind: OfferKind::Text, size: 2, port: 1, room: None, relay: None };
        let (init, msg1) = auth::begin_ik(&carol, bob.public(), &serde_json::to_vec(&offer).unwrap()).unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&msg1).unwrap();
        match auth::finish_ik(init, &mut s).unwrap() {
            Reply::Refused { code, .. } => assert_eq!(code, error_code::INVALID_OFFER),
            _ => panic!("expected refusal"),
        }
        assert!(server.join().unwrap().unwrap().contains("does not match"));
    }

    #[test]
    fn wrong_receiver_key_fails_before_prompt() {
        // Alice expects Bob's key; whoever listens there holds another.
        let (alice, bob) = pair();
        let mallory = Arc::new(IdentityKeypair::generate());
        let (addr, server) = serve(mallory, |p| p.is_ok());
        let err = send_text(&alice, bob.public(), &[addr], "secret").unwrap_err();
        assert!(!server.join().unwrap(), "the substitute must not get an offer");
        assert!(wrong_endpoint(&err), "{err}");
    }

    #[test]
    fn falls_back_to_the_next_address() {
        let (alice, bob) = pair();
        // A closed port and a device with another key come first.
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (other, other_server) = serve(Arc::new(IdentityKeypair::generate()), |p| p.is_ok());
        let (good, server) = serve(bob.clone(), |p| match accept(p.unwrap(), Path::new("/nonexistent"), &MASTER, &AtomicU64::new(0)) {
            Ok(Received::Text(t)) => t,
            _ => panic!(),
        });
        let outcome = send_text(&alice, bob.public(), &[dead, other, good], "hello").unwrap();
        assert_eq!(outcome, SendOutcome::Delivered { addr: Some(good) });
        assert_eq!(server.join().unwrap(), "hello");
        assert!(!other_server.join().unwrap());
    }

    #[test]
    fn tampered_message_1_through_a_proxy_fails() {
        let (alice, bob) = pair();
        let (addr, server) = serve(bob.clone(), |p| p.is_ok());
        // A relay that flips one bit of message 1 on the way through.
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        thread::spawn(move || {
            let (mut client, _) = proxy.accept().unwrap();
            let mut upstream = TcpStream::connect(addr).unwrap();
            let mut buf = [0u8; 4200];
            let n = client.read(&mut buf).unwrap();
            buf[n - 1] ^= 1;
            upstream.write_all(&buf[..n]).unwrap();
            let mut back = upstream.try_clone().unwrap();
            thread::spawn(move || io::copy(&mut back, &mut client));
        });
        assert!(send_text(&alice, bob.public(), &[proxy_addr], "x").is_err());
        assert!(!server.join().unwrap());
    }

    #[test]
    fn replayed_message_1_is_rejected() {
        let (alice, bob) = pair();
        let offer = Offer { from_id: alice.peer_id(), from_name: "Alice".into(), kind: OfferKind::Text, size: 2, port: 1, room: None, relay: None };
        let (_, msg1) = auth::begin_ik(&alice, bob.public(), &serde_json::to_vec(&offer).unwrap()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let replay = ReplayCache::default();
        let mut results = Vec::new();
        for _ in 0..2 {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(&msg1).unwrap();
            let (s, _) = listener.accept().unwrap();
            results.push(read_offer(&bob, &replay, s).map(|_| ()).map_err(|e| e.to_string()));
        }
        assert!(results[0].is_ok());
        assert!(results[1].as_ref().unwrap_err().contains("replayed"));
    }

    #[test]
    fn replay_cache_expires_and_sheds_at_capacity() {
        let cache = ReplayCache::new(Duration::from_millis(50), 2);
        assert_eq!(cache.admit([1; 32]), Admit::Fresh);
        assert_eq!(cache.admit([1; 32]), Admit::Replay);
        assert_eq!(cache.admit([2; 32]), Admit::Fresh);
        assert_eq!(cache.admit([3; 32]), Admit::Full);
        thread::sleep(Duration::from_millis(60));
        assert_eq!(cache.admit([3; 32]), Admit::Fresh);
    }

    #[test]
    fn invalid_offers_are_refused_before_prompt() {
        let alice = IdentityKeypair::generate();
        let key = *alice.public();
        let check = |o: serde_json::Value| parse_offer(&serde_json::to_vec(&o).unwrap(), &key);
        let base = serde_json::json!({"from_id": alice.peer_id(), "from_name": "A", "kind": "Text", "size": 5, "port": 1});
        assert!(check(base.clone()).is_ok());
        let with = |k: &str, v: serde_json::Value| {
            let mut o = base.clone();
            o[k] = v;
            o
        };
        assert!(check(with("size", (MAX_TEXT + 1).into())).is_err(), "text over 16 MiB");
        assert!(check(with("from_name", "n".repeat(129).into())).is_err());
        assert!(check(with("from_id", "00".repeat(16).into())).is_err());
        assert!(check(with("port", 70000.into())).is_err());
        assert!(check(with("size", (-1).into())).is_err());
        assert!(check(with("kind", serde_json::json!({"File": {"name": "x".repeat(256)}}))).is_err());
        assert!(check(with("kind", serde_json::json!({"File": {"name": "ok.txt"}}))).is_ok());
        assert!(parse_offer(b"{nope", &key).is_err());
        let dup = format!(r#"{{"from_id":"{0}","from_id":"{0}","from_name":"A","kind":"Text","size":1,"port":1}}"#, alice.peer_id());
        assert!(parse_offer(dup.as_bytes(), &key).is_err(), "duplicate fields");
        let old = format!(r#"{{"from_id":"{}","from_name":"A","kind":"Text","size":1}}"#, alice.peer_id());
        assert!(parse_offer(old.as_bytes(), &key).is_err(), "port is required");
    }

    fn room_of(ids: &[String]) -> Room {
        Room { id: "0123456789abcdef0123456789abcdef".into(), name: "Design team".into(), members: ids.to_vec() }
    }

    /// Takes one offer and declines it, returning what arrived.
    fn take_offer(receiver: Arc<IdentityKeypair>) -> (SocketAddr, thread::JoinHandle<io::Result<Offer>>) {
        serve(receiver, |r| {
            r.map(|p| {
                let offer = p.offer.clone();
                decline(p);
                offer
            })
        })
    }

    #[test]
    fn room_offer_round_trips() {
        let (alice, bob) = pair();
        let room = room_of(&[alice.peer_id(), bob.peer_id()]);
        let (addr, server) = take_offer(bob.clone());
        let text = Payload::Text("hi room".into());
        let outcome = send_room(&alice, bob.public(), &[addr], "Alice", 1, &room, &text, &AtomicU64::new(0), &|| ()).unwrap();
        assert_eq!(outcome, SendOutcome::Declined);
        assert_eq!(server.join().unwrap().unwrap().room, Some(room));
    }

    #[test]
    fn offer_without_room_is_unchanged() {
        let (alice, bob) = pair();
        let (addr, server) = take_offer(bob.clone());
        send_text(&alice, bob.public(), &[addr], "hi").unwrap();
        let offer = server.join().unwrap().unwrap();
        assert_eq!(offer.room, None);
        assert!(!serde_json::to_string(&offer).unwrap().contains("room"), "no room key on a 1:1 offer");
    }

    #[test]
    fn room_limits() {
        let id = |n: u8| format!("{n:02x}").repeat(16);
        let (me, other) = (id(1), id(0xab));
        let ok = room_of(&[me.clone(), other.clone()]);
        assert_eq!(ok.check(&me), Ok(()));
        let fails = |r: Room, why: &str| {
            let e = r.check(&me).unwrap_err();
            assert!(e.contains(why), "expected {why:?} in {e:?}");
        };
        fails(Room { id: "0123456789ABCDEF0123456789ABCDEF".into(), ..ok.clone() }, "room ID");
        fails(Room { id: "0123".into(), ..ok.clone() }, "room ID");
        fails(Room { name: String::new(), ..ok.clone() }, "room name");
        fails(Room { name: "   ".into(), ..ok.clone() }, "room name");
        fails(Room { name: "x".repeat(MAX_ROOM_NAME + 1), ..ok.clone() }, "room name");
        fails(Room { name: "a\nb".into(), ..ok.clone() }, "room name");
        assert_eq!(Room { name: "x".repeat(MAX_ROOM_NAME), ..ok.clone() }.check(&me), Ok(()));
        let mut many: Vec<String> = (100..100 + MAX_ROOM_MEMBERS as u8).map(id).collect();
        many[0] = me.clone();
        assert_eq!(room_of(&many).check(&me), Ok(()), "exactly the limit");
        many.push(id(200));
        fails(room_of(&many), "more than the limit");
        fails(room_of(&[me.clone(), "Bob".into()]), "not a device ID");
        fails(room_of(&[me.clone(), other.to_uppercase()]), "not a device ID");
        fails(room_of(&[me.clone(), other.clone(), other.clone()]), "listed twice");
        fails(room_of(std::slice::from_ref(&other)), "not a member");
        fails(room_of(&[]), "not a member");
        // Room::create makes any display name fit.
        let made = Room::create(&format!("tab\there {}", "é".repeat(100)), vec![me.clone()]);
        assert_eq!(made.check(&me), Ok(()));
        assert!(made.name.len() <= MAX_ROOM_NAME && !made.name.contains('\t'));
        assert_ne!(made.id, Room::create("x", vec![me.clone()]).id, "room IDs are random");
    }

    #[test]
    fn largest_room_offer_fits() {
        // Every limit at its maximum, and every name made of characters JSON
        // has to escape, so each byte takes as many bytes on the wire as it can.
        let alice = IdentityKeypair::generate();
        let mut members: Vec<String> = (0..MAX_ROOM_MEMBERS - 1).map(|n| format!("{n:032x}")).collect();
        members.push(alice.peer_id());
        let offer = Offer {
            from_id: alice.peer_id(),
            from_name: "\u{1}".repeat(MAX_NAME),
            kind: OfferKind::File { name: "\u{1}".repeat(MAX_FILE_NAME) },
            size: u64::MAX,
            port: 65535,
            room: Some(Room { id: "f".repeat(32), name: "\"".repeat(MAX_ROOM_NAME), members }),
            relay: Some(RelayRef { file: "f".repeat(32), origin: alice.public().to_hex() }),
        };
        let json = serde_json::to_vec(&offer).unwrap();
        assert!(json.len() <= auth::MAX_OFFER, "the largest offer with a room is {} bytes, over the {} limit", json.len(), auth::MAX_OFFER);
        assert!(parse_offer(&json, alice.public()).is_ok());
    }

    #[test]
    fn bad_room_is_refused_before_prompt() {
        let alice = IdentityKeypair::generate();
        let key = *alice.public();
        let not_a_member = room_of(&["ab".repeat(16)]);
        let offer = |room: &Room| {
            serde_json::to_vec(&serde_json::json!({"from_id": alice.peer_id(), "from_name": "A", "kind": "Text", "size": 1, "port": 1, "room": room})).unwrap()
        };
        assert!(parse_offer(&offer(&room_of(&[alice.peer_id()])), &key).is_ok());
        let e = parse_offer(&offer(&not_a_member), &key).unwrap_err();
        assert!(e.starts_with("bad room in offer:") && e.contains("not a member"), "{e}");
        let mut dup = String::from_utf8(offer(&room_of(&[alice.peer_id()]))).unwrap();
        dup = dup.replacen(r#""name":"Design team""#, r#""name":"Design team","name":"Other""#, 1);
        assert!(parse_offer(dup.as_bytes(), &key).is_err(), "duplicate field inside the room");

        // Over the wire: a sender that skips its own checks gets error 2 with the reason,
        // and the receiver never gets an offer to show.
        let bob = Arc::new(IdentityKeypair::generate());
        let (addr, server) = serve(bob.clone(), |r| r.map(|_| ()).unwrap_err().to_string());
        let text = Payload::Text("x".into());
        let err = send_offer(&alice, bob.public(), (&[addr]).into(), "A", 1, Some(&not_a_member), &text, &AtomicU64::new(0), &|| ()).unwrap_err();
        assert!(err.to_string().contains("rejected the request") && err.to_string().contains("not a member"), "{err}");
        assert!(server.join().unwrap().contains("not a member"));

        // Our own sender checks before connecting at all.
        let err = send_room(&alice, bob.public(), &[addr], "A", 1, &not_a_member, &text, &AtomicU64::new(0), &|| ()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// The `room_offer` vector in docs/test-vectors.json (docs/PROTOCOL.md section 12.5).
    #[test]
    fn room_offer_vector() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../docs/test-vectors.json")).unwrap();
        let sender = crate::identity::decode_public_key(v["identity"]["sender_public"].as_str().unwrap()).unwrap();
        let json = v["room_offer"]["offer_json"].as_str().unwrap();
        let offer = parse_offer(json.as_bytes(), &sender).unwrap();
        let room = offer.room.as_ref().expect("the vector carries a room");
        assert_eq!(room.name, "Design team");
        assert_eq!(room.members, [v["identity"]["sender_id"].as_str().unwrap(), v["identity"]["receiver_id"].as_str().unwrap()]);
        assert_eq!(serde_json::to_string(&offer).unwrap(), json);
        let plain = Offer { room: None, ..offer };
        assert_eq!(serde_json::to_string(&plain).unwrap(), v["handshake"]["offer_json"].as_str().unwrap());
    }

    /// Drives the receiver with a hand-rolled sender that misbehaves after Accept.
    fn misbehave(after_accept: impl FnOnce(&mut auth::Session, &mut TcpStream) + Send + 'static) -> (io::Result<Received>, usize) {
        let (alice, bob) = pair();
        let dir = temp_dir("misbehave");
        let out = dir.join("out");
        let out2 = out.clone();
        let (addr, server) = serve(bob.clone(), move |p| accept(p.unwrap(), &out2, &MASTER, &AtomicU64::new(0)));
        let offer = Offer { from_id: alice.peer_id(), from_name: "A".into(), kind: OfferKind::File { name: "f.bin".into() }, size: 10 << 20, port: 1, room: None, relay: None };
        let (init, msg1) = auth::begin_ik(&alice, bob.public(), &serde_json::to_vec(&offer).unwrap()).unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&msg1).unwrap();
        let Reply::Accepted(mut session) = auth::finish_ik(init, &mut s).unwrap() else { panic!() };
        after_accept(&mut session, &mut s);
        drop(s);
        let r = server.join().unwrap();
        let left = files_in(&out);
        std::fs::remove_dir_all(&dir).unwrap();
        (r, left)
    }

    #[test]
    fn partial_files_are_removed_on_failure() {
        // A bad key record.
        let (r, left) = misbehave(|_, s| s.write_all(&[32, 0]).and_then(|_| s.write_all(&[0; 32])).unwrap());
        assert!(r.is_err());
        assert_eq!(left, 0);
        // A valid key, then a truncated stream.
        let (r, left) = misbehave(|session, s| {
            let key = [3u8; 16];
            auth::write_transfer_key(session, s, &key).unwrap();
            let frame = crypto::seal(&key, 0, &vec![7u8; CHUNK]);
            s.write_all(&frame[..frame.len() / 2]).unwrap();
        });
        assert!(r.is_err());
        assert_eq!(left, 0);
        // Disconnect right after Accept.
        let (r, left) = misbehave(|_, _| ());
        assert!(r.is_err());
        assert_eq!(left, 0);
    }

    #[test]
    fn receiver_gives_up_on_a_silent_sender() {
        let (r, left) = misbehave(|session, s| {
            let key = [3u8; 16];
            auth::write_transfer_key(session, s, &key).unwrap();
            let frame = crypto::seal(&key, 0, &vec![7u8; CHUNK]);
            s.write_all(&frame[..frame.len() / 2]).unwrap();
            // Stop writing but keep the connection open.
            thread::sleep(IDLE_TIMEOUT + Duration::from_secs(2));
        });
        let e = r.err().expect("the receiver must fail");
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(e.to_string(), "the other device stopped responding");
        assert_eq!(left, 0, "the partial file is removed");
    }

    #[test]
    fn sender_gives_up_on_a_receiver_that_stops_reading() {
        let dir = temp_dir("stall");
        let src = dir.join("noise.bin");
        // Incompressible, and more than the socket buffers hold.
        let mut data = vec![0u8; 64 << 20];
        getrandom::fill(&mut data).unwrap();
        std::fs::write(&src, &data).unwrap();
        let (alice, bob) = pair();
        let (release, held) = crossbeam_channel::bounded::<()>(0);
        let (addr, server) = serve(bob.clone(), move |p| {
            let PendingOffer { mut stream, ik, .. } = p.unwrap();
            let (mut session, msg2) = ik.accept().unwrap();
            stream.write_all(&msg2).unwrap();
            auth::read_transfer_key(&mut session, &mut stream).unwrap();
            // Read nothing more, and hold the connection open until the sender is done.
            let _ = held.recv();
        });
        let t = Instant::now();
        let e = send(&alice, bob.public(), &[addr], "t", 1, &Payload::File(src), &AtomicU64::new(0), &|| ()).unwrap_err();
        let took = t.elapsed();
        drop(release);
        server.join().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(e.to_string(), "the other device stopped responding");
        assert!(took < IDLE_TIMEOUT + Duration::from_secs(2), "took {took:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_source_read_failure_is_blamed_on_the_file() {
        let dir = temp_dir("shrink");
        let src = dir.join("shrinks.bin");
        std::fs::write(&src, vec![5u8; 3 * CHUNK]).unwrap();
        let (alice, bob) = pair();
        let out = dir.join("out");
        let (addr, server) = serve(bob.clone(), move |p| accept(p.unwrap(), &out, &MASTER, &AtomicU64::new(0)).is_err());
        // The offer said 3 chunks; the file shrinks once the receiver accepts.
        let shrink = || File::options().write(true).open(&src).unwrap().set_len(CHUNK as u64 + 1).unwrap();
        let e = send(&alice, bob.public(), &[addr], "t", 1, &Payload::File(src.clone()), &AtomicU64::new(0), &shrink).unwrap_err();
        assert!(e.to_string().starts_with("the file changed or couldn't be read while sending"), "{e}");
        assert!(server.join().unwrap(), "the receiver fails too");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
