//! Six-digit pairing: an optional way to verify a device without comparing
//! safety numbers (docs/PROTOCOL.md, section 7).
//!
//! One device shows a random six-digit code; the user types it on the other.
//! The devices then:
//!
//! 1. run Noise `XX`, which proves each side holds its static key, with the
//!    version and a random session ID in the prologue;
//! 2. run SPAKE2 over that channel, with the code as the password and both
//!    static keys as the identities;
//! 3. confirm explicitly, in both directions, with MACs keyed by the SPAKE2
//!    secret over a transcript of the session ID, the Noise handshake hash, both
//!    static keys and both SPAKE2 messages.
//!
//! An active attacker gets one guess at the code per run, and the device that
//! shows the code allows [`MAX_ATTEMPTS`] runs per code. Because the
//! confirmation covers the Noise handshake hash and both keys, an attacker who
//! relays the SPAKE2 messages between two separate Noise sessions can't make
//! the devices accept each other's attacker-held keys.
//!
//! SPAKE2 comes from the RustCrypto `spake2` crate, which has had no
//! independent audit, does raw key agreement only, and accepts any point that
//! decompresses. Beam adds the key confirmation and rejects SPAKE2 points
//! outside the prime-order subgroup itself.

use crate::auth::{check_ephemeral, error_reply, noise_err, read_u16};
use crate::crypto::invalid;
use crate::identity::{IdentityKeypair, PublicKey};
use crate::net::Routes;
use curve25519_dalek::edwards::CompressedEdwardsY;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The first bytes of a pairing connection, instead of `BEAM02`.
pub const MAGIC: &[u8; 6] = b"BEAMPA";
pub const VERSION: u8 = 1;
pub const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// How long a displayed code stays valid.
pub const CODE_TTL: Duration = Duration::from_secs(120);
/// Pairing runs allowed per displayed code, successful or not, from any address.
pub const MAX_ATTEMPTS: u8 = 3;
/// Largest transport record on the wire, tag included.
pub const MAX_RECORD: usize = 256;
/// Per-read deadline once a pairing connection has started.
pub const TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_NAME: usize = 128;

const SESSION_ID_LEN: usize = 16;
const TAG_LEN: usize = 16;
const MSG1_LEN: usize = 32;
const MSG2_LEN: usize = 32 + 32 + TAG_LEN + TAG_LEN;
const MSG3_LEN: usize = 32 + TAG_LEN + TAG_LEN;
const PAKE_LEN: usize = 33;
const CONFIRM_LEN: usize = 32;

const REPLY_OK: u8 = 0x01;
const REPLY_REFUSED: u8 = 0x02;
const RESULT_CONFIRMED: u8 = 0x01;
const RESULT_WRONG_CODE: u8 = 0x02;
const RESULT_CANCELLED: u8 = 0x03;

/// Why a device refused to start pairing. Sent before any authentication,
/// so the other side can only treat it as advice.
pub mod refusal {
    /// No code is being shown, or it expired or was cancelled.
    pub const NOT_PAIRING: u16 = 1;
    /// The code has used all its attempts.
    pub const NO_ATTEMPTS_LEFT: u16 = 2;
    /// Another device is pairing right now.
    pub const BUSY: u16 = 3;
    pub const UNSUPPORTED_VERSION: u16 = 4;
}

/// The code a device is showing, kept in memory only.
pub struct PairingSession {
    code: String,
    expires: Instant,
    attempts_left: u8,
    busy: bool,
    nonce: u64,
}

/// Where a device keeps the code it is showing. `None` when it isn't pairing.
pub type PairingSlot = Mutex<Option<PairingSession>>;

impl PairingSession {
    /// A fresh random code, valid for [`CODE_TTL`].
    pub fn new() -> PairingSession {
        Self::with_code(random_code(), Instant::now() + CODE_TTL)
    }

    fn with_code(code: String, expires: Instant) -> PairingSession {
        let mut n = [0u8; 8];
        getrandom::fill(&mut n).expect("OS random source unavailable");
        PairingSession { code, expires, attempts_left: MAX_ATTEMPTS, busy: false, nonce: u64::from_le_bytes(n) }
    }

    /// The six digits to show.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The code shown as two groups of three digits.
    pub fn display_code(&self) -> String {
        format!("{} {}", &self.code[..3], &self.code[3..])
    }

    pub fn expires(&self) -> Instant {
        self.expires
    }

    pub fn attempts_left(&self) -> u8 {
        self.attempts_left
    }

    pub fn expired(&self) -> bool {
        Instant::now() >= self.expires
    }
}

impl Default for PairingSession {
    fn default() -> Self {
        Self::new()
    }
}

/// A uniformly random six-digit code from the OS random source.
fn random_code() -> String {
    // The largest multiple of 10^6 that fits in a u32, so `% 1_000_000` is unbiased.
    const LIMIT: u32 = 4_294_000_000;
    loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).expect("OS random source unavailable");
        let n = u32::from_le_bytes(b);
        if n < LIMIT {
            return format!("{:06}", n % 1_000_000);
        }
    }
}

/// Accepts what a user typed: six ASCII digits, with spaces or dashes anywhere.
pub fn normalize_code(input: &str) -> Option<String> {
    let digits: String = input.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    (digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// The device on the other side of a confirmed pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    /// Its static key, proven by the Noise handshake and bound by the confirmation.
    pub key: PublicKey,
    /// The name it gave, after confirmation.
    pub name: String,
}

#[derive(Debug)]
pub enum PairingError {
    /// The other device refused before authenticating, with a [`refusal`] code.
    Refused { code: u16, reason: String },
    /// The confirmation failed: a mistyped code, or someone in the middle.
    WrongCode,
    /// The showing device cancelled, or its code expired, during this run.
    Cancelled,
    Io(io::Error),
}

impl From<io::Error> for PairingError {
    fn from(e: io::Error) -> Self {
        PairingError::Io(e)
    }
}

impl fmt::Display for PairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PairingError::Refused { code, reason } => {
                let what = match *code {
                    refusal::NOT_PAIRING => "the other device isn't showing a pairing code",
                    refusal::NO_ATTEMPTS_LEFT => "that code has been tried too many times: show a new one",
                    refusal::BUSY => "the other device is pairing with someone else",
                    refusal::UNSUPPORTED_VERSION => "the other device doesn't support this pairing version",
                    _ => "the other device can't pair",
                };
                write!(f, "{what} (unconfirmed reply")?;
                if !reason.is_empty() {
                    write!(f, ": {reason}")?;
                }
                write!(f, ")")
            }
            PairingError::WrongCode => write!(f, "the code didn't match: check it and try again"),
            PairingError::Cancelled => write!(f, "pairing was cancelled or the code expired on the other device"),
            PairingError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for PairingError {}

/// The authenticated channel after the Noise `XX` handshake.
struct Channel {
    ts: snow::TransportState,
    sid: [u8; SESSION_ID_LEN],
    handshake_hash: [u8; 32],
    local: PublicKey,
    remote: PublicKey,
}

impl Channel {
    fn send(&mut self, w: &mut impl Write, plain: &[u8]) -> io::Result<()> {
        let mut buf = [0u8; MAX_RECORD];
        if plain.len() + TAG_LEN > MAX_RECORD {
            return Err(invalid("pairing record too long"));
        }
        let n = self.ts.write_message(plain, &mut buf).map_err(noise_err)?;
        let mut out = Vec::with_capacity(2 + n);
        out.extend_from_slice(&(n as u16).to_le_bytes());
        out.extend_from_slice(&buf[..n]);
        w.write_all(&out)?;
        w.flush()
    }

    fn recv(&mut self, r: &mut impl Read) -> io::Result<Vec<u8>> {
        let len = read_u16(r)? as usize;
        if !(TAG_LEN..=MAX_RECORD).contains(&len) {
            return Err(invalid("pairing record has an invalid length"));
        }
        let mut ct = vec![0u8; len];
        r.read_exact(&mut ct)?;
        let mut plain = vec![0u8; len];
        let n = self.ts.read_message(&ct, &mut plain).map_err(noise_err)?;
        plain.truncate(n);
        Ok(plain)
    }
}

fn prologue(sid: &[u8; SESSION_ID_LEN]) -> Vec<u8> {
    let mut p = Vec::with_capacity(MAGIC.len() + 1 + SESSION_ID_LEN);
    p.extend_from_slice(MAGIC);
    p.push(VERSION);
    p.extend_from_slice(sid);
    p
}

fn builder<'a>(local: &'a IdentityKeypair, prologue: &'a [u8]) -> io::Result<snow::Builder<'a>> {
    snow::Builder::new(NOISE_PARAMS.parse().expect("valid Noise parameters"))
        .local_private_key(local.secret_bytes())
        .and_then(|b| b.prologue(prologue))
        .map_err(noise_err)
}

/// The peer's static key from a finished `XX` exchange, checked.
fn remote_static(hs: &snow::HandshakeState, local: &IdentityKeypair) -> io::Result<PublicKey> {
    let raw: [u8; 32] = hs.get_remote_static().and_then(|s| s.try_into().ok()).ok_or_else(|| invalid("no remote static key"))?;
    // Rejects low-order points.
    let key = PublicKey::from_bytes(raw).map_err(|_| invalid("pairing static key is a low-order point"))?;
    if key == *local.public() {
        return Err(invalid("a device can't pair with itself"));
    }
    Ok(key)
}

fn finish(hs: snow::HandshakeState, local: &IdentityKeypair, sid: [u8; SESSION_ID_LEN]) -> io::Result<Channel> {
    let remote = remote_static(&hs, local)?;
    let handshake_hash: [u8; 32] = hs.get_handshake_hash().try_into().map_err(|_| invalid("unexpected handshake hash length"))?;
    let ts = hs.into_transport_mode().map_err(noise_err)?;
    Ok(Channel { ts, sid, handshake_hash, local: *local.public(), remote })
}

/// Initiator: sends the envelope and Noise messages 1 and 3.
fn handshake_initiator(local: &IdentityKeypair, s: &mut (impl Read + Write)) -> Result<Channel, PairingError> {
    let mut sid = [0u8; SESSION_ID_LEN];
    getrandom::fill(&mut sid).expect("OS random source unavailable");
    handshake_initiator_with(local, s, sid)
}

fn handshake_initiator_with(local: &IdentityKeypair, s: &mut (impl Read + Write), sid: [u8; SESSION_ID_LEN]) -> Result<Channel, PairingError> {
    let prologue = prologue(&sid);
    let mut hs = builder(local, &prologue)?.build_initiator().map_err(noise_err)?;
    let mut buf = [0u8; MSG2_LEN];

    let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
    let mut out = prologue.clone();
    out.extend_from_slice(&(n as u16).to_le_bytes());
    out.extend_from_slice(&buf[..n]);
    s.write_all(&out)?;
    s.flush()?;

    let mut status = [0u8; 1];
    s.read_exact(&mut status)?;
    match status[0] {
        REPLY_OK => {}
        REPLY_REFUSED => {
            let code = read_u16(s)?;
            let len = read_u16(s)? as usize;
            if len > crate::auth::MAX_REASON {
                return Err(invalid("refusal reason too long").into());
            }
            let mut reason = vec![0u8; len];
            s.read_exact(&mut reason)?;
            let reason = String::from_utf8_lossy(&reason).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
            return Err(PairingError::Refused { code, reason });
        }
        _ => return Err(invalid("unexpected pairing reply").into()),
    }
    if read_u16(s)? as usize != MSG2_LEN {
        return Err(invalid("pairing message 2 has an invalid length").into());
    }
    let mut msg2 = [0u8; MSG2_LEN];
    s.read_exact(&mut msg2)?;
    check_ephemeral(&msg2)?;
    hs.read_message(&msg2, &mut []).map_err(noise_err)?;
    // Check the responder's static key before proving our own.
    remote_static(&hs, local)?;

    let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
    let mut out = Vec::with_capacity(2 + n);
    out.extend_from_slice(&(n as u16).to_le_bytes());
    out.extend_from_slice(&buf[..n]);
    s.write_all(&out)?;
    s.flush()?;
    Ok(finish(hs, local, sid)?)
}

/// Responder, after the 6-byte magic: reads Noise message 1, asks `admit`
/// whether to continue, then finishes the `XX` exchange. A refusal from
/// `admit` is sent unauthenticated and ends the connection.
fn handshake_responder<T>(
    local: &IdentityKeypair,
    s: &mut (impl Read + Write),
    admit: impl FnOnce() -> Result<T, u16>,
) -> Result<(Channel, T), PairingError> {
    let mut version = [0u8; 1];
    s.read_exact(&mut version)?;
    let mut sid = [0u8; SESSION_ID_LEN];
    s.read_exact(&mut sid)?;
    if version[0] != VERSION {
        let _ = s.write_all(&error_reply(refusal::UNSUPPORTED_VERSION, ""));
        return Err(invalid("unsupported pairing version").into());
    }
    if read_u16(s)? as usize != MSG1_LEN {
        return Err(invalid("pairing message 1 has an invalid length").into());
    }
    let mut msg1 = [0u8; MSG1_LEN];
    s.read_exact(&mut msg1)?;
    check_ephemeral(&msg1)?;

    let admitted = match admit() {
        Ok(t) => t,
        Err(code) => {
            let _ = s.write_all(&error_reply(code, ""));
            return Err(PairingError::Refused { code, reason: String::new() });
        }
    };

    let prologue = prologue(&sid);
    let mut hs = builder(local, &prologue)?.build_responder().map_err(noise_err)?;
    hs.read_message(&msg1, &mut []).map_err(noise_err)?;
    let mut buf = [0u8; MSG2_LEN];
    let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
    let mut out = Vec::with_capacity(3 + n);
    out.push(REPLY_OK);
    out.extend_from_slice(&(n as u16).to_le_bytes());
    out.extend_from_slice(&buf[..n]);
    s.write_all(&out)?;
    s.flush()?;

    if read_u16(s)? as usize != MSG3_LEN {
        return Err(invalid("pairing message 3 has an invalid length").into());
    }
    let mut msg3 = [0u8; MSG3_LEN];
    s.read_exact(&mut msg3)?;
    hs.read_message(&msg3, &mut []).map_err(noise_err)?;
    Ok((finish(hs, local, sid)?, admitted))
}

/// Checks a received SPAKE2 message: the expected side byte and a point in the
/// prime-order subgroup. The crate itself only checks that the point decompresses.
fn check_pake_message(msg: &[u8], side: u8) -> io::Result<()> {
    if msg.len() != PAKE_LEN || msg[0] != side {
        return Err(invalid("invalid SPAKE2 message"));
    }
    let point = CompressedEdwardsY(msg[1..].try_into().unwrap()).decompress().ok_or_else(|| invalid("invalid SPAKE2 point"))?;
    if point.is_small_order() || !point.is_torsion_free() {
        return Err(invalid("SPAKE2 point is not in the prime-order subgroup"));
    }
    Ok(())
}

const SIDE_A: u8 = b'A';
const SIDE_B: u8 = b'B';

/// The transcript both confirmations cover. The initiator is SPAKE2 side A.
fn transcript(c: &Channel, initiator: &PublicKey, responder: &PublicKey, pake_a: &[u8], pake_b: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("beam v2 pairing transcript");
    h.update(MAGIC);
    h.update(&[VERSION]);
    h.update(&c.sid);
    h.update(&c.handshake_hash);
    h.update(initiator.as_bytes());
    h.update(responder.as_bytes());
    h.update(pake_a);
    h.update(pake_b);
    *h.finalize().as_bytes()
}

/// The initiator's and the responder's confirmation MACs.
fn confirmations(secret: &[u8], transcript: &[u8; 32]) -> (blake3::Hash, blake3::Hash) {
    let key = blake3::derive_key("beam v2 pairing confirmation", secret);
    let mac = |role: &[u8]| {
        let mut h = blake3::Hasher::new_keyed(&key);
        h.update(role);
        h.update(transcript);
        h.finalize()
    };
    (mac(b"initiator"), mac(b"responder"))
}

/// Compares in constant time.
fn mac_matches(got: &[u8], want: &blake3::Hash) -> bool {
    <[u8; CONFIRM_LEN]>::try_from(got).is_ok_and(|g| blake3::Hash::from_bytes(g) == *want)
}

fn name_bytes(name: &str) -> &[u8] {
    let mut end = name.len().min(MAX_NAME);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name.as_bytes()[..end]
}

fn parse_name(b: &[u8]) -> io::Result<String> {
    if b.len() > MAX_NAME {
        return Err(invalid("pairing name too long"));
    }
    String::from_utf8(b.to_vec()).map_err(|_| invalid("pairing name is not UTF-8"))
}

/// Initiator's SPAKE2 and confirmation over an established channel.
fn initiator_pake(c: &mut Channel, s: &mut (impl Read + Write), code: &str, my_name: &str) -> Result<Paired, PairingError> {
    let (local, remote) = (c.local, c.remote);
    let (spake, pake_a) = Spake2::<Ed25519Group>::start_a(&Password::new(code.as_bytes()), &Identity::new(local.as_bytes()), &Identity::new(remote.as_bytes()));
    c.send(s, &pake_a)?;
    let pake_b = c.recv(s)?;
    check_pake_message(&pake_b, SIDE_B)?;
    let secret = spake.finish(&pake_b).map_err(|_| invalid("invalid SPAKE2 message"))?;
    let (mine, theirs) = confirmations(&secret, &transcript(c, &local, &remote, &pake_a, &pake_b));

    let mut rec = mine.as_bytes().to_vec();
    rec.extend_from_slice(name_bytes(my_name));
    c.send(s, &rec)?;

    let reply = c.recv(s)?;
    match reply.first() {
        Some(&RESULT_CONFIRMED) if reply.len() > CONFIRM_LEN => {
            if !mac_matches(&reply[1..1 + CONFIRM_LEN], &theirs) {
                return Err(PairingError::WrongCode);
            }
            Ok(Paired { key: remote, name: parse_name(&reply[1 + CONFIRM_LEN..])? })
        }
        Some(&RESULT_WRONG_CODE) => Err(PairingError::WrongCode),
        Some(&RESULT_CANCELLED) => Err(PairingError::Cancelled),
        _ => Err(invalid("unexpected pairing result").into()),
    }
}

/// Responder's SPAKE2 and confirmation. `still_valid` is asked once the
/// initiator's confirmation checks out, and consumes the code if it says yes.
fn responder_pake(
    c: &mut Channel,
    s: &mut (impl Read + Write),
    code: &str,
    my_name: &str,
    still_valid: impl FnOnce() -> bool,
) -> Result<Paired, PairingError> {
    let (local, remote) = (c.local, c.remote);
    let pake_a = c.recv(s)?;
    check_pake_message(&pake_a, SIDE_A)?;
    let (spake, pake_b) = Spake2::<Ed25519Group>::start_b(&Password::new(code.as_bytes()), &Identity::new(remote.as_bytes()), &Identity::new(local.as_bytes()));
    c.send(s, &pake_b)?;
    let secret = spake.finish(&pake_a).map_err(|_| invalid("invalid SPAKE2 message"))?;
    let (theirs, mine) = confirmations(&secret, &transcript(c, &remote, &local, &pake_a, &pake_b));

    let rec = c.recv(s)?;
    if rec.len() < CONFIRM_LEN || !mac_matches(&rec[..CONFIRM_LEN], &theirs) {
        let _ = c.send(s, &[RESULT_WRONG_CODE]);
        return Err(PairingError::WrongCode);
    }
    let name = parse_name(&rec[CONFIRM_LEN..])?;
    if !still_valid() {
        let _ = c.send(s, &[RESULT_CANCELLED]);
        return Err(PairingError::Cancelled);
    }
    let mut out = vec![RESULT_CONFIRMED];
    out.extend_from_slice(mine.as_bytes());
    out.extend_from_slice(name_bytes(my_name));
    c.send(s, &out)?;
    Ok(Paired { key: remote, name })
}

/// Pairs with the device showing `code`, over a connection already open to it.
/// Returns the device only once both confirmations have checked out.
pub fn start_pairing(local: &IdentityKeypair, s: &mut (impl Read + Write), code: &str, my_name: &str) -> Result<Paired, PairingError> {
    let code = normalize_code(code).ok_or_else(|| invalid("the code must be six digits"))?;
    let mut c = handshake_initiator(local, s)?;
    initiator_pake(&mut c, s, &code, my_name)
}

/// Connects to `addr` and pairs with the device there using `code`.
pub fn pair_with(local: &IdentityKeypair, addr: SocketAddr, code: &str, my_name: &str) -> Result<Paired, PairingError> {
    pair_with_any(local, &[addr], code, my_name).map(|(p, _)| p)
}

/// Pairs over the first of `routes.addrs` that accepts a TCP connection, or
/// failing all of them over a punched path. Returns the address it reached,
/// or `None` for a punched path. Only a failed connect moves on to the next
/// route, so a run never spends more than one of the code's attempts.
pub fn pair_with_any<'a>(
    local: &IdentityKeypair,
    routes: impl Into<Routes<'a>>,
    code: &str,
    my_name: &str,
) -> Result<(Paired, Option<SocketAddr>), PairingError> {
    let routes = routes.into();
    if normalize_code(code).is_none() {
        return Err(invalid("the code must be six digits").into());
    }
    let mut last = None;
    for &addr in routes.addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(mut stream) => {
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                stream.set_nodelay(true)?;
                return start_pairing(local, &mut stream, code, my_name).map(|p| (p, Some(addr)));
            }
            Err(e) => last = Some(e),
        }
    }
    if let Some(punch) = routes.punch {
        let tried = last.map(|e| format!("{e}. ")).unwrap_or_default();
        let mut conn = punch().map_err(|e| io::Error::new(e.kind(), format!("{tried}No direct path could be opened either: {e}")))?;
        conn.set_read_timeout(Some(TIMEOUT))?;
        return start_pairing(local, &mut conn, code, my_name).map(|p| (p, None));
    }
    Err(last.unwrap_or_else(|| invalid("no address to reach the device at")).into())
}

/// Clears the busy mark on the slot's session when a run ends, however it ends.
struct Reservation<'a> {
    slot: &'a PairingSlot,
    nonce: u64,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Some(p) = self.slot.lock().unwrap().as_mut()
            && p.nonce == self.nonce
        {
            p.busy = false;
        }
    }
}

/// Takes one attempt from the code in `slot`, if there is one to take.
fn reserve(slot: &PairingSlot) -> Result<(Reservation<'_>, String), u16> {
    let mut guard = slot.lock().unwrap();
    let Some(p) = guard.as_mut() else { return Err(refusal::NOT_PAIRING) };
    if p.expired() {
        *guard = None;
        return Err(refusal::NOT_PAIRING);
    }
    if p.attempts_left == 0 {
        return Err(refusal::NO_ATTEMPTS_LEFT);
    }
    if p.busy {
        return Err(refusal::BUSY);
    }
    p.busy = true;
    p.attempts_left -= 1;
    Ok((Reservation { slot, nonce: p.nonce }, p.code.clone()))
}

/// Uses up the code once a run has confirmed, unless it was cancelled,
/// replaced or expired in the meantime.
fn consume(slot: &PairingSlot, nonce: u64) -> bool {
    let mut guard = slot.lock().unwrap();
    match guard.as_ref() {
        Some(p) if p.nonce == nonce && !p.expired() => {
            *guard = None;
            true
        }
        _ => false,
    }
}

/// Answers a pairing connection, after its 6-byte magic has been read, using
/// the code in `slot`. Every run that gets past the version check takes one
/// of the code's attempts. On success the code is used up.
pub fn accept_pairing(local: &IdentityKeypair, s: &mut (impl Read + Write), slot: &PairingSlot, my_name: &str) -> Result<Paired, PairingError> {
    // `held` keeps the code marked busy until this function returns.
    let (mut c, (held, code)) = handshake_responder(local, s, || reserve(slot))?;
    let nonce = held.nonce;
    responder_pake(&mut c, s, &code, my_name, || consume(slot, nonce))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::tests::{alice, bob};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    const CODE: &str = "123456";

    fn slot_with(code: &str) -> Arc<PairingSlot> {
        Arc::new(Mutex::new(Some(PairingSession::with_code(code.into(), Instant::now() + CODE_TTL))))
    }

    /// Runs `accept_pairing` as Bob on a loopback listener, once per incoming connection.
    fn bob_accepts(slot: Arc<PairingSlot>, runs: usize) -> (SocketAddr, thread::JoinHandle<Vec<Result<Paired, PairingError>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = thread::spawn(move || {
            (0..runs)
                .map(|_| {
                    let (mut s, _) = listener.accept().unwrap();
                    s.set_read_timeout(Some(TIMEOUT)).unwrap();
                    let mut magic = [0u8; 6];
                    s.read_exact(&mut magic).unwrap();
                    assert_eq!(&magic, MAGIC);
                    accept_pairing(&bob(), &mut s, &slot, "Bob")
                })
                .collect()
        });
        (addr, t)
    }

    #[test]
    fn correct_code_pairs_both_devices() {
        let slot = slot_with(CODE);
        let (addr, bob_side) = bob_accepts(slot.clone(), 1);
        let got = pair_with(&alice(), addr, "123 456", "Alice").unwrap();
        assert_eq!(got, Paired { key: *bob().public(), name: "Bob".into() });
        let theirs = bob_side.join().unwrap().pop().unwrap().unwrap();
        assert_eq!(theirs, Paired { key: *alice().public(), name: "Alice".into() });
        assert!(slot.lock().unwrap().is_none(), "the code is used up");
    }

    #[test]
    fn wrong_code_fails_on_both_sides_and_costs_one_attempt() {
        let slot = slot_with(CODE);
        let (addr, bob_side) = bob_accepts(slot.clone(), 1);
        assert!(matches!(pair_with(&alice(), addr, "123457", "Alice"), Err(PairingError::WrongCode)));
        assert!(matches!(bob_side.join().unwrap()[0], Err(PairingError::WrongCode)));
        let guard = slot.lock().unwrap();
        let p = guard.as_ref().expect("the code stays up after a wrong guess");
        assert_eq!((p.attempts_left(), p.busy), (MAX_ATTEMPTS - 1, false));
    }

    #[test]
    fn attempts_are_capped_even_for_the_right_code() {
        let slot = slot_with(CODE);
        let (addr, bob_side) = bob_accepts(slot.clone(), MAX_ATTEMPTS as usize + 1);
        for _ in 0..MAX_ATTEMPTS {
            assert!(matches!(pair_with(&alice(), addr, "000000", "Alice"), Err(PairingError::WrongCode)));
        }
        let last = pair_with(&alice(), addr, CODE, "Alice");
        assert!(matches!(last, Err(PairingError::Refused { code: refusal::NO_ATTEMPTS_LEFT, .. })), "{last:?}");
        assert!(last.unwrap_err().to_string().contains("unconfirmed"));
        bob_side.join().unwrap();
    }

    #[test]
    fn no_code_expired_code_and_busy_are_refused() {
        let none: Arc<PairingSlot> = Arc::new(Mutex::new(None));
        let (addr, t) = bob_accepts(none, 1);
        assert!(matches!(pair_with(&alice(), addr, CODE, "Alice"), Err(PairingError::Refused { code: refusal::NOT_PAIRING, .. })));
        t.join().unwrap();

        let expired = Arc::new(Mutex::new(Some(PairingSession::with_code(CODE.into(), Instant::now()))));
        let (addr, t) = bob_accepts(expired.clone(), 1);
        assert!(matches!(pair_with(&alice(), addr, CODE, "Alice"), Err(PairingError::Refused { code: refusal::NOT_PAIRING, .. })));
        t.join().unwrap();
        assert!(expired.lock().unwrap().is_none(), "an expired code is dropped");

        let slot = slot_with(CODE);
        let (held, _) = reserve(&slot).unwrap();
        assert_eq!(reserve(&slot).err(), Some(refusal::BUSY));
        drop(held);
        assert!(reserve(&slot).is_ok(), "the busy mark goes when the run ends");
    }

    #[test]
    fn cancelling_or_replacing_the_code_stops_a_run_that_confirms_later() {
        let slot = slot_with(CODE);
        let (r, _) = reserve(&slot).unwrap();
        *slot.lock().unwrap() = None;
        assert!(!consume(&slot, r.nonce), "cancelled");
        *slot.lock().unwrap() = Some(PairingSession::with_code(CODE.into(), Instant::now() + CODE_TTL));
        assert!(!consume(&slot, r.nonce), "replaced by a new code with the same digits");
        let nonce = reserve(&slot).unwrap().0.nonce;
        assert!(consume(&slot, nonce));
        assert!(slot.lock().unwrap().is_none());

        // Over the wire: the responder cancels between confirmation and its reply.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.read_exact(&mut [0u8; 6]).unwrap();
            let (mut c, ()) = handshake_responder(&bob(), &mut s, || Ok(())).unwrap();
            responder_pake(&mut c, &mut s, CODE, "Bob", || false)
        });
        assert!(matches!(pair_with(&alice(), addr, CODE, "Alice"), Err(PairingError::Cancelled)));
        assert!(matches!(t.join().unwrap(), Err(PairingError::Cancelled)));
    }

    #[test]
    fn disconnect_before_confirmation_pairs_nobody() {
        let slot = slot_with(CODE);
        let (addr, bob_side) = bob_accepts(slot.clone(), 1);
        {
            let mut s = TcpStream::connect(addr).unwrap();
            let mut c = handshake_initiator(&alice(), &mut s).unwrap();
            let (_, pake_a) = Spake2::<Ed25519Group>::start_a(&Password::new(CODE), &Identity::new(alice().public().as_bytes()), &Identity::new(bob().public().as_bytes()));
            c.send(&mut s, &pake_a).unwrap();
            c.recv(&mut s).unwrap();
        } // Alice hangs up without confirming.
        assert!(matches!(bob_side.join().unwrap()[0], Err(PairingError::Io(_))));
        let guard = slot.lock().unwrap();
        let p = guard.as_ref().expect("the code survives a disconnect");
        assert_eq!((p.attempts_left(), p.busy), (MAX_ATTEMPTS - 1, false));
    }

    /// An attacker in the middle with its own key runs Noise with each side and
    /// relays the SPAKE2 and confirmation records between them. Even with the
    /// right code on both ends and Alice's session ID copied, the confirmations
    /// cover different handshakes and keys, so neither side accepts.
    #[test]
    fn relay_between_two_noise_sessions_fails_confirmation() {
        let mallory = IdentityKeypair::generate();
        let slot = slot_with(CODE);
        let (bob_addr, bob_side) = bob_accepts(slot.clone(), 1);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mitm_addr = listener.local_addr().unwrap();
        let mitm = thread::spawn(move || {
            let (mut a, _) = listener.accept().unwrap();
            a.read_exact(&mut [0u8; 6]).unwrap();
            let (mut to_alice, ()) = handshake_responder(&mallory, &mut a, || Ok(())).unwrap();
            let mut b = TcpStream::connect(bob_addr).unwrap();
            let mut to_bob = handshake_initiator_with(&mallory, &mut b, to_alice.sid).unwrap();
            for from_alice in [true, false, true, false] {
                let (src, dst, rs, ws): (&mut Channel, &mut Channel, &mut TcpStream, &mut TcpStream) =
                    if from_alice { (&mut to_alice, &mut to_bob, &mut a, &mut b) } else { (&mut to_bob, &mut to_alice, &mut b, &mut a) };
                let Ok(rec) = src.recv(rs) else { return };
                if dst.send(ws, &rec).is_err() {
                    return;
                }
            }
        });
        assert!(matches!(pair_with(&alice(), mitm_addr, CODE, "Alice"), Err(PairingError::WrongCode)));
        assert!(matches!(bob_side.join().unwrap()[0], Err(PairingError::WrongCode)));
        mitm.join().unwrap();
        assert!(slot.lock().unwrap().is_some(), "the code isn't used up");
    }

    #[test]
    fn replayed_initiator_bytes_fail() {
        // Record everything Alice sends in a successful run, then replay it.
        let slot = slot_with(CODE);
        let (bob_addr, bob_side) = bob_accepts(slot.clone(), 2);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let recorder = thread::spawn(move || {
            let (mut a, _) = listener.accept().unwrap();
            let mut b = TcpStream::connect(bob_addr).unwrap();
            let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
            let back = thread::spawn(move || io::copy(&mut b2, &mut a2));
            let mut seen = Vec::new();
            let mut buf = [0u8; 512];
            loop {
                match a.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        seen.extend_from_slice(&buf[..n]);
                        b.write_all(&buf[..n]).unwrap();
                    }
                }
            }
            let _ = b.shutdown(std::net::Shutdown::Write);
            let _ = back.join();
            seen
        });
        pair_with(&alice(), proxy_addr, CODE, "Alice").unwrap();
        let recorded = recorder.join().unwrap();

        *slot.lock().unwrap() = Some(PairingSession::with_code(CODE.into(), Instant::now() + CODE_TTL));
        let mut s = TcpStream::connect(bob_addr).unwrap();
        s.write_all(&recorded).unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let results = bob_side.join().unwrap();
        assert!(results[0].is_ok());
        assert!(matches!(results[1], Err(PairingError::Io(_))), "{:?}", results[1]);
        assert!(slot.lock().unwrap().is_some(), "a replay doesn't use up the code");
    }

    #[test]
    fn confirmations_are_bound_to_role_and_transcript() {
        let secret = [7u8; 32];
        let t = [1u8; 32];
        let (i, r) = confirmations(&secret, &t);
        assert_ne!(i, r, "reflecting a confirmation back must fail");
        let mut t2 = t;
        t2[0] ^= 1;
        assert_ne!(confirmations(&secret, &t2).0, i);
        assert_ne!(confirmations(&[8u8; 32], &t).0, i);
    }

    #[test]
    fn role_swap_and_bad_points_are_rejected() {
        let (_, a) = Spake2::<Ed25519Group>::start_a(&Password::new(CODE), &Identity::new(b"a"), &Identity::new(b"b"));
        check_pake_message(&a, SIDE_A).unwrap();
        assert!(check_pake_message(&a, SIDE_B).is_err(), "a side-A message where side B is expected");
        // The identity point, and a valid point plus a point of order 8.
        let mut identity_point = [0u8; 33];
        identity_point[0] = SIDE_A;
        identity_point[1] = 1;
        assert!(check_pake_message(&identity_point, SIDE_A).is_err());
        let p = CompressedEdwardsY(a[1..].try_into().unwrap()).decompress().unwrap();
        let torsion = curve25519_dalek::constants::EIGHT_TORSION[1];
        let mut mixed = vec![SIDE_A];
        mixed.extend_from_slice((p + torsion).compress().as_bytes());
        assert!(check_pake_message(&mixed, SIDE_A).is_err());
        assert!(check_pake_message(&a[..32], SIDE_A).is_err());
    }

    #[test]
    fn a_device_cannot_pair_with_itself() {
        let slot = Arc::new(Mutex::new(Some(PairingSession::with_code(CODE.into(), Instant::now() + CODE_TTL))));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.read_exact(&mut [0u8; 6]).unwrap();
            accept_pairing(&alice(), &mut s, &slot, "Alice").map(|_| ())
        });
        assert!(pair_with(&alice(), addr, CODE, "Alice").is_err());
        assert!(t.join().unwrap().is_err());
    }

    #[test]
    fn codes_are_six_digits_and_input_is_normalized() {
        for _ in 0..200 {
            let p = PairingSession::new();
            assert!(p.code().len() == 6 && p.code().bytes().all(|b| b.is_ascii_digit()));
            assert_eq!(normalize_code(&p.display_code()).as_deref(), Some(p.code()));
        }
        assert_eq!(normalize_code("012-345").as_deref(), Some("012345"));
        for bad in ["12345", "1234567", "12a456", "１２３４５６", ""] {
            assert_eq!(normalize_code(bad), None, "{bad}");
        }
    }
}
