//! Hole punching: a direct UDP path between two devices behind NATs, for when
//! neither the LAN nor a forwarded TCP port reaches the receiver.
//! docs/PROTOCOL.md sections 3.7 to 3.9.
//!
//! 1. Each side opens a fresh UDP socket and learns its public endpoint with STUN.
//! 2. The sender posts Noise IK message 1 for the receiver to the discovery
//!    server; the receiver posts message 2 back. They carry the endpoints, so the
//!    server relays only ciphertext.
//! 3. Both sides send authenticated probes to each other's endpoints until one
//!    gets through, which opens both NATs.
//! 4. The sender connects with QUIC on the same socket, and the transfer runs
//!    on one QUIC stream exactly as over TCP.

use crate::auth::{self, check_ephemeral, noise_err};
use crate::crypto::invalid;
use crate::discovery_server::{PunchRequest, Server};
use crate::identity::{IdentityKeypair, PublicKey};
use crate::net::{Admit, Conn, ReplayCache};
use crate::quic;
use crate::stun::{self, Nat};
use serde::{Deserialize, Serialize};
use snow::StatelessTransportState;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROLOGUE: &[u8] = b"BEAM02-punch";
/// Largest handshake payload.
const MAX_PAYLOAD: usize = 512;
/// e (32) + encrypted s (32 + 16) + payload tag (16).
const MSG1_OVERHEAD: usize = 96;
/// e (32) + payload tag (16).
const MSG2_OVERHEAD: usize = 48;
const PROBE_MAGIC: &[u8; 6] = b"BEAMP2";
const PROBE_LEN: usize = 6 + 16 + 8 + 1 + 16;
const PROBE: u8 = 0x01;
const ACK: u8 = 0x02;
/// A request older or newer than this, by the receiver's clock, is ignored.
const MAX_CLOCK_SKEW: u64 = 600;
/// Most attempts a receiver runs at once.
const MAX_ATTEMPTS: usize = 2;
/// How often a receiver reads its mailbox.
pub const MAILBOX_POLL: Duration = Duration::from_secs(2);

/// Time limits, shortened in tests.
#[derive(Clone, Debug)]
pub struct Config {
    pub stun: stun::Servers,
    /// Sender: how long to wait for the receiver's answer.
    pub answer_timeout: Duration,
    pub answer_poll: Duration,
    /// How long to probe before giving up: the sender's, then the receiver's.
    pub probe_window: (Duration, Duration),
    pub quic_timeout: Duration,
    /// Sender: the whole attempt, from STUN to an open stream.
    pub deadline: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            stun: stun::Servers::default(),
            answer_timeout: Duration::from_secs(8),
            answer_poll: Duration::from_millis(500),
            probe_window: (Duration::from_secs(6), Duration::from_secs(8)),
            quic_timeout: Duration::from_secs(5),
            deadline: Duration::from_secs(20),
        }
    }
}

/// Message 1's payload: the sender's endpoints.
#[derive(Serialize, Deserialize)]
struct Request {
    token: String,
    udp: SocketAddrV4,
    local: Vec<SocketAddrV4>,
    nat: Nat,
    sent_at: u64,
}

/// Message 2's payload: the receiver's endpoints, or why it won't punch.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Answer {
    Endpoint { udp: SocketAddrV4, local: Vec<SocketAddrV4>, nat: Nat },
    Refused { error: String },
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn punch_id_of(token: &[u8]) -> [u8; 16] {
    blake3::hash(token).as_bytes()[..16].try_into().unwrap()
}

fn prologue(punch_id: &[u8; 16]) -> Vec<u8> {
    [PROLOGUE, punch_id].concat()
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn failed(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// Up to two private IPv4 endpoints of a socket bound to every interface, for a
/// peer behind the same NAT.
fn local_endpoints(port: u16) -> Vec<SocketAddrV4> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.ip() {
            IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_link_local() => Some(SocketAddrV4::new(ip, port)),
            _ => None,
        })
        .take(2)
        .collect()
}

/// Where to send probes: the peer's public endpoint, and first its private ones
/// when both sides share a public address.
fn candidates(my_public: SocketAddrV4, udp: SocketAddrV4, local: &[SocketAddrV4]) -> Vec<SocketAddr> {
    let mut c: Vec<SocketAddr> = Vec::new();
    if my_public.ip() == udp.ip() {
        c.extend(local.iter().take(2).map(|a| SocketAddr::V4(*a)));
    }
    c.push(SocketAddr::V4(udp));
    c.dedup();
    c
}

/// Opens a fresh socket and learns its public endpoint.
fn open_socket(cfg: &Config) -> io::Result<(UdpSocket, stun::Found)> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    let found = stun::query(&socket, &cfg.stun).map_err(failed)?;
    Ok((socket, found))
}

// ---------------------------------------------------------------- sender

/// Sender: opens a punched path to the device holding `dest`, through `server`.
pub fn connect(local: &IdentityKeypair, dest: &PublicKey, server: &Server, cfg: &Config) -> io::Result<Conn> {
    let deadline = Instant::now() + cfg.deadline;
    let left = || deadline.saturating_duration_since(Instant::now());
    let (socket, me) = open_socket(cfg)?;

    let mut token = [0u8; 16];
    getrandom::fill(&mut token).map_err(|e| failed(e.to_string()))?;
    let punch_id = punch_id_of(&token);
    let port = socket.local_addr()?.port();
    let request = Request { token: hex(&token), udp: me.public, local: local_endpoints(port), nat: me.nat, sent_at: now_secs() };
    let payload = serde_json::to_vec(&request)?;
    let pro = prologue(&punch_id);
    let mut hs = snow::Builder::new(auth::noise_params())
        .local_private_key(local.secret_bytes())
        .and_then(|b| b.remote_public_key(dest.as_bytes()))
        .and_then(|b| b.prologue(&pro))
        .and_then(|b| b.build_initiator())
        .map_err(noise_err)?;
    let mut msg1 = vec![0u8; MSG1_OVERHEAD + payload.len()];
    let n = hs.write_message(&payload, &mut msg1).map_err(noise_err)?;
    server.post_punch(&hex(&punch_id), &dest.peer_id(), &hex(&msg1[..n])).map_err(failed)?;

    // Wait for the receiver to read its mailbox and answer.
    let wait_until = Instant::now() + cfg.answer_timeout.min(left());
    let msg2 = loop {
        if let Some(a) = server.answer(&hex(&punch_id)).map_err(failed)? {
            break unhex(&a).ok_or_else(|| invalid("the answer isn't hex"))?;
        }
        if Instant::now() >= wait_until {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "their device didn't answer"));
        }
        thread::sleep(cfg.answer_poll);
    };
    if msg2.len() < MSG2_OVERHEAD || msg2.len() > MSG2_OVERHEAD + MAX_PAYLOAD {
        return Err(invalid("the answer has an invalid length"));
    }
    check_ephemeral(&msg2)?;
    let mut plain = vec![0u8; msg2.len()];
    let n = hs.read_message(&msg2, &mut plain).map_err(noise_err)?;
    let (udp, local_eps, nat) = match serde_json::from_slice::<Answer>(&plain[..n])? {
        Answer::Endpoint { udp, local, nat } => (udp, local, nat),
        Answer::Refused { error } => return Err(failed(refusal_text(&error))),
    };
    if me.nat == Nat::Varies && nat == Nat::Varies {
        return Err(failed("both networks change ports for each connection, so a direct path can't be opened"));
    }
    let ts = hs.into_stateless_transport_mode().map_err(noise_err)?;

    let peer = probe(&socket, &ts, &punch_id, candidates(me.public, udp, &local_eps), cfg.probe_window.0.min(left()), true)?;
    quic::connect(socket, peer, cfg.quic_timeout.min(left()).max(Duration::from_secs(1))).map(Conn::Quic)
}

fn refusal_text(code: &str) -> String {
    match code {
        "contacts_only" => "their device only accepts saved contacts".into(),
        "busy" => "their device is busy with other connection attempts".into(),
        "no_udp" => "their network blocks UDP".into(),
        other => format!("their device refused: {other}"),
    }
}

// ---------------------------------------------------------------- receiver

/// A receiver's memory of punch requests: which it has handled, replays, and
/// how many attempts are running.
pub struct Answering {
    handled: Mutex<HashMap<String, Instant>>,
    replay: ReplayCache,
    /// The senders whose attempts are running.
    attempts: Mutex<HashSet<PublicKey>>,
}

impl Default for Answering {
    fn default() -> Self {
        Answering {
            handled: Mutex::default(),
            replay: ReplayCache::new(Duration::from_secs(MAX_CLOCK_SKEW), 4096),
            attempts: Mutex::default(),
        }
    }
}

impl Answering {
    /// Whether this request is new. Records it, so it is handled once.
    pub fn is_new(&self, request: &PunchRequest) -> bool {
        let mut handled = self.handled.lock().unwrap();
        handled.retain(|_, at| at.elapsed() < Duration::from_secs(120));
        handled.insert(request.punch_id.clone(), Instant::now()).is_none()
    }

    /// Starts an attempt for `sender`, unless too many run or one of its own is running.
    fn start(&self, sender: &PublicKey) -> bool {
        let mut running = self.attempts.lock().unwrap();
        running.len() < MAX_ATTEMPTS && running.insert(*sender)
    }

    fn finish(&self, sender: &PublicKey) {
        self.attempts.lock().unwrap().remove(sender);
    }
}

/// Receiver: answers one request from the mailbox and opens the path.
/// `allowed` says whether a sender may reach this device over the internet.
///
/// A forged, replayed or stale request fails with `InvalidData` and gets no
/// answer. A sender `allowed` refuses fails with `PermissionDenied`.
pub fn answer(
    local: &IdentityKeypair,
    request: &PunchRequest,
    server: &Server,
    cfg: &Config,
    answering: &Answering,
    allowed: &dyn Fn(&PublicKey) -> bool,
) -> io::Result<(PublicKey, Conn)> {
    let punch_id: [u8; 16] = unhex(&request.punch_id).and_then(|b| b.try_into().ok()).ok_or_else(|| invalid("bad punch_id"))?;
    let msg1 = unhex(&request.msg).ok_or_else(|| invalid("bad message"))?;
    if msg1.len() < MSG1_OVERHEAD || msg1.len() > MSG1_OVERHEAD + MAX_PAYLOAD {
        return Err(invalid("message 1 has an invalid length"));
    }
    check_ephemeral(&msg1)?;
    let pro = prologue(&punch_id);
    let mut hs = snow::Builder::new(auth::noise_params())
        .local_private_key(local.secret_bytes())
        .and_then(|b| b.prologue(&pro))
        .and_then(|b| b.build_responder())
        .map_err(noise_err)?;
    let mut plain = vec![0u8; msg1.len()];
    let n = hs.read_message(&msg1, &mut plain).map_err(noise_err)?;
    let raw: [u8; 32] = hs.get_remote_static().and_then(|s| s.try_into().ok()).ok_or_else(|| invalid("no sender key"))?;
    let sender = PublicKey::from_bytes(raw).map_err(|_| invalid("sender key is a low-order point"))?;
    if sender == *local.public() {
        return Err(invalid("request claims to be from this device"));
    }
    let req: Request = serde_json::from_slice(&plain[..n]).map_err(|e| invalid(&format!("malformed request: {e}")))?;
    let token = unhex(&req.token).filter(|t| t.len() == 16).ok_or_else(|| invalid("bad token"))?;
    if punch_id_of(&token) != punch_id {
        return Err(invalid("the token doesn't belong to this request"));
    }
    if now_secs().abs_diff(req.sent_at) > MAX_CLOCK_SKEW {
        return Err(invalid("stale request"));
    }
    if answering.replay.admit(*blake3::hash(&msg1).as_bytes()) != Admit::Fresh {
        return Err(invalid("replayed request"));
    }

    let reply = |answer: &Answer, hs: &mut snow::HandshakeState| -> io::Result<()> {
        let payload = serde_json::to_vec(answer)?;
        let mut msg2 = vec![0u8; MSG2_OVERHEAD + payload.len()];
        let n = hs.write_message(&payload, &mut msg2).map_err(noise_err)?;
        server.post_answer(&req.token, &hex(&msg2[..n])).map_err(failed)
    };
    let refuse = |code: &str, hs: &mut snow::HandshakeState| reply(&Answer::Refused { error: code.into() }, hs);

    if !allowed(&sender) {
        refuse("contacts_only", &mut hs)?;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refused a device that isn't a saved contact"));
    }
    if !answering.start(&sender) {
        refuse("busy", &mut hs)?;
        return Err(failed("too many connection attempts"));
    }
    let result = (|| {
        let (socket, me) = match open_socket(cfg) {
            Ok(s) => s,
            Err(e) => {
                refuse("no_udp", &mut hs)?;
                return Err(e);
            }
        };
        let port = socket.local_addr()?.port();
        reply(&Answer::Endpoint { udp: me.public, local: local_endpoints(port), nat: me.nat }, &mut hs)?;
        let ts = hs.into_stateless_transport_mode().map_err(noise_err)?;
        let peer = probe(&socket, &ts, &punch_id, candidates(me.public, req.udp, &req.local), cfg.probe_window.1, false)?;
        quic::accept(socket, peer, cfg.quic_timeout).map(Conn::Quic)
    })();
    answering.finish(&sender);
    result.map(|conn| (sender, conn))
}

// ---------------------------------------------------------------- probes

fn probe_packet(ts: &StatelessTransportState, punch_id: &[u8; 16], nonce: u64, kind: u8) -> io::Result<Vec<u8>> {
    let mut p = Vec::with_capacity(PROBE_LEN);
    p.extend_from_slice(PROBE_MAGIC);
    p.extend_from_slice(punch_id);
    p.extend_from_slice(&nonce.to_le_bytes());
    let mut ct = [0u8; 17];
    ts.write_message(nonce, &[kind], &mut ct).map_err(noise_err)?;
    p.extend_from_slice(&ct);
    Ok(p)
}

/// The type of a valid packet from the peer, or `None`.
fn read_probe(ts: &StatelessTransportState, punch_id: &[u8; 16], data: &[u8]) -> Option<u8> {
    if data.len() != PROBE_LEN || &data[..6] != PROBE_MAGIC || &data[6..22] != punch_id {
        return None;
    }
    let nonce = u64::from_le_bytes(data[22..30].try_into().unwrap());
    let mut plain = [0u8; 17];
    let n = ts.read_message(nonce, &data[30..], &mut plain).ok()?;
    (n == 1 && matches!(plain[0], PROBE | ACK)).then_some(plain[0])
}

/// Sends probes to `candidates` and answers the peer's, until the path is open.
/// Returns the address the peer's packets come from.
///
/// The sender locks on the first valid packet from the receiver. The receiver
/// locks on an acknowledgement, or on a packet that isn't a probe from an address
/// that has sent a valid one: the sender's first QUIC packet, when the
/// acknowledgement was lost.
fn probe(socket: &UdpSocket, ts: &StatelessTransportState, punch_id: &[u8; 16], mut candidates: Vec<SocketAddr>, window: Duration, is_sender: bool) -> io::Result<SocketAddr> {
    let start = Instant::now();
    let mut nonce = 0u64;
    let mut next_send = start;
    let mut probed_us: Vec<SocketAddr> = Vec::new();
    let mut buf = [0u8; 1500];
    let send = |kind: u8, to: SocketAddr, nonce: &mut u64| -> io::Result<()> {
        let p = probe_packet(ts, punch_id, *nonce, kind)?;
        *nonce += 1;
        // A send can fail while a NAT or the route settles. Keep trying.
        let _ = socket.send_to(&p, to);
        Ok(())
    };
    loop {
        let now = Instant::now();
        if now >= start + window {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no direct path opened: the probes didn't get through"));
        }
        if now >= next_send {
            for &c in &candidates {
                send(PROBE, c, &mut nonce)?;
            }
            next_send = now + if now - start < Duration::from_secs(1) { Duration::from_millis(100) } else { Duration::from_millis(250) };
        }
        let wait = next_send.min(start + window).saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        socket.set_read_timeout(Some(wait))?;
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset) => continue,
            Err(e) => return Err(e),
        };
        match read_probe(ts, punch_id, &buf[..n]) {
            Some(PROBE) => {
                send(ACK, from, &mut nonce)?;
                if is_sender {
                    return Ok(from);
                }
                if !probed_us.contains(&from) {
                    probed_us.push(from);
                }
                if !candidates.contains(&from) {
                    candidates.push(from);
                }
            }
            Some(_) => return Ok(from),
            None if !is_sender && probed_us.contains(&from) => return Ok(from),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{self, Payload, Received, SendOutcome};
    use crate::stun::tests::fake_server;
    use std::net::TcpListener;
    use std::sync::atomic::AtomicU64;
    use std::sync::Arc;

    fn start_server() -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let http = Arc::new(tiny_http::Server::from_listener(listener, None).unwrap());
        thread::spawn(move || beam_server::serve(http, Arc::new(beam_server::Registry::new(Duration::from_secs(60)))));
        Server::new(&format!("http://{addr}"))
    }

    /// Fast limits and fake STUN servers on loopback.
    fn config() -> Config {
        Config {
            stun: stun::Servers { pair: [fake_server(0), fake_server(0)], fallback: fake_server(0) },
            answer_timeout: Duration::from_secs(4),
            answer_poll: Duration::from_millis(50),
            probe_window: (Duration::from_secs(3), Duration::from_secs(4)),
            quic_timeout: Duration::from_secs(3),
            deadline: Duration::from_secs(10),
        }
    }

    /// Registers `who` for punching and answers its mailbox like `beam receive --server`,
    /// handing each opened path to `on_conn`.
    fn receiver(
        who: Arc<IdentityKeypair>,
        server: Arc<Server>,
        allowed: fn(&PublicKey) -> bool,
        on_conn: impl Fn(io::Result<(PublicKey, Conn)>) + Send + Sync + 'static,
    ) {
        let me = crate::discovery::Me { id: who.peer_id(), name: Mutex::new("R".into()), key: *who.public(), port: 1 };
        server.register(&me, 1).unwrap();
        let on_conn = Arc::new(on_conn);
        thread::spawn(move || {
            let answering = Arc::new(Answering::default());
            let cfg = config();
            loop {
                for req in server.mailbox(&who.peer_id()).unwrap_or_default() {
                    if !answering.is_new(&req) {
                        continue;
                    }
                    let (who, server, answering, cfg, on_conn) = (who.clone(), server.clone(), answering.clone(), cfg.clone(), on_conn.clone());
                    thread::spawn(move || on_conn(answer(&who, &req, &server, &cfg, &answering, &allowed)));
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
    }

    #[test]
    fn a_file_goes_over_a_punched_path() {
        let server = Arc::new(start_server());
        let (alice, bob) = (IdentityKeypair::generate(), Arc::new(IdentityKeypair::generate()));
        let alice_pub = *alice.public();
        let dir = std::env::temp_dir().join(format!("beam-punch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut data = vec![0u8; 20 << 20];
        getrandom::fill(&mut data).unwrap();
        std::fs::write(dir.join("big.bin"), &data).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let out = dir.join("out");
        let bob2 = bob.clone();
        receiver(bob.clone(), server.clone(), |_| true, move |r| {
            let (sender, conn) = r.unwrap();
            assert_eq!(sender, alice_pub, "the request's sender is authenticated");
            let pending = net::read_offer(&bob2, &ReplayCache::default(), conn).unwrap();
            assert!(pending.is_punched());
            tx.send(net::accept(pending, &out, &[1; 16], &AtomicU64::new(0)).unwrap()).unwrap();
        });

        let cfg = config();
        let punch = || connect(&alice, bob.public(), &server, &cfg);
        // A dead TCP address first, as a listed but unforwarded port would be.
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let routes = net::Routes { addrs: &[dead], punch: Some(&punch) };
        let outcome = net::send(&alice, bob.public(), routes, "Alice", 0, &Payload::File(dir.join("big.bin")), &AtomicU64::new(0), &|| ()).unwrap();
        assert_eq!(outcome, SendOutcome::Delivered { addr: None }, "a punched path has no address to keep");
        let Received::File(stored) = rx.recv_timeout(Duration::from_secs(10)).unwrap() else { panic!("expected a file") };
        crate::container::decrypt(&stored, &[1; 16], &dir.join("back.bin")).unwrap();
        assert!(std::fs::read(dir.join("back.bin")).unwrap() == data);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Pairing with a code works over a punched path, for devices on different networks.
    #[test]
    fn pairing_goes_over_a_punched_path() {
        use crate::pairing::{self, PairingSession, PairingSlot};
        let server = Arc::new(start_server());
        let (alice, bob) = (IdentityKeypair::generate(), Arc::new(IdentityKeypair::generate()));
        let session = PairingSession::new();
        let code = session.code().to_string();
        let slot = Arc::new(PairingSlot::new(Some(session)));
        let (tx, rx) = std::sync::mpsc::channel();
        let (bob2, slot2) = (bob.clone(), slot.clone());
        receiver(bob.clone(), server.clone(), |_| true, move |r| {
            let (_, conn) = r.unwrap();
            let net::Incoming::Pairing(req) = net::read_incoming(&bob2, &ReplayCache::default(), conn).unwrap() else { panic!("expected pairing") };
            tx.send(req.accept(&bob2, &slot2, "Bob").unwrap()).unwrap();
        });

        let cfg = config();
        let punch = || connect(&alice, bob.public(), &server, &cfg);
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let routes = net::Routes { addrs: &[dead], punch: Some(&punch) };
        let (paired, addr) = pairing::pair_with_any(&alice, routes, &code, "Alice").unwrap();
        assert_eq!((paired.key, paired.name.as_str(), addr), (*bob.public(), "Bob", None));
        let theirs = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!((theirs.key, theirs.name.as_str()), (*alice.public(), "Alice"));
        assert!(slot.lock().unwrap().is_none(), "a successful pairing uses up the code");
    }

    /// A second message right after the first gets its own path, not "busy".
    #[test]
    fn back_to_back_punches_from_one_sender_both_open() {
        let server = Arc::new(start_server());
        let (alice, bob) = (IdentityKeypair::generate(), Arc::new(IdentityKeypair::generate()));
        receiver(bob.clone(), server.clone(), |_| true, |_| ());
        let cfg = config();
        for i in 0..2 {
            connect(&alice, bob.public(), &server, &cfg).unwrap_or_else(|e| panic!("punch {i}: {e}"));
        }
    }

    #[test]
    fn a_stranger_is_refused_when_only_contacts_are_allowed() {
        let server = Arc::new(start_server());
        let (alice, bob) = (IdentityKeypair::generate(), Arc::new(IdentityKeypair::generate()));
        let (tx, rx) = std::sync::mpsc::channel();
        receiver(bob.clone(), server.clone(), |_| false, move |r| tx.send(r.err().unwrap().kind()).unwrap());
        let started = Instant::now();
        let err = connect(&alice, bob.public(), &server, &config()).unwrap_err();
        assert!(err.to_string().contains("only accepts saved contacts"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(rx.recv().unwrap(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn nobody_answering_fails_within_the_limit() {
        let server = Arc::new(start_server());
        let (alice, bob) = (IdentityKeypair::generate(), IdentityKeypair::generate());
        let me = crate::discovery::Me { id: bob.peer_id(), name: Mutex::new("R".into()), key: *bob.public(), port: 1 };
        server.register(&me, 1).unwrap();
        let mut cfg = config();
        cfg.answer_timeout = Duration::from_millis(500);
        let err = connect(&alice, bob.public(), &server, &cfg).unwrap_err();
        assert!(err.to_string().contains("didn't answer"), "{err}");
    }

    #[test]
    fn forged_and_replayed_requests_get_no_answer() {
        let server = start_server();
        let (alice, bob, carol) = (IdentityKeypair::generate(), IdentityKeypair::generate(), IdentityKeypair::generate());
        let answering = Answering::default();
        let cfg = config();
        // A request meant for Carol can't be read by Bob.
        let req = |to: &PublicKey, token: [u8; 16], claimed: Option<[u8; 16]>| {
            let pid = punch_id_of(&claimed.unwrap_or(token));
            let r = Request { token: hex(&token), udp: "127.0.0.1:1".parse().unwrap(), local: vec![], nat: Nat::Fixed, sent_at: now_secs() };
            let pro = prologue(&pid);
            let mut hs = snow::Builder::new(auth::noise_params())
                .local_private_key(alice.secret_bytes())
                .and_then(|b| b.remote_public_key(to.as_bytes()))
                .and_then(|b| b.prologue(&pro))
                .and_then(|b| b.build_initiator())
                .unwrap();
            let mut m = vec![0u8; 1024];
            let n = hs.write_message(&serde_json::to_vec(&r).unwrap(), &mut m).unwrap();
            PunchRequest { punch_id: hex(&pid), msg: hex(&m[..n]) }
        };
        let try_it = |r: &PunchRequest| answer(&bob, r, &server, &cfg, &answering, &|_| true).err().map(|e| (e.kind(), e.to_string()));
        assert_eq!(try_it(&req(carol.public(), [1; 16], None)).unwrap().0, io::ErrorKind::InvalidData);
        // A token that doesn't hash to the punch_id: someone else's request id.
        let e = try_it(&req(bob.public(), [2; 16], Some([3; 16]))).unwrap();
        assert!(e.1.contains("doesn't belong"), "{e:?}");
        // The same message twice: the second is a replay, refused before any answer.
        let r = req(bob.public(), [4; 16], None);
        let first = try_it(&r).unwrap();
        assert!(!first.1.contains("replayed"), "the first one is processed: {first:?}");
        assert!(try_it(&r).unwrap().1.contains("replayed"));
    }

    #[test]
    fn probes_are_bound_to_their_direction_and_request() {
        let (a, b) = (IdentityKeypair::generate(), IdentityKeypair::generate());
        let pid = [7u8; 16];
        let pro = prologue(&pid);
        let mut i = snow::Builder::new(auth::noise_params())
            .local_private_key(a.secret_bytes())
            .and_then(|x| x.remote_public_key(b.public().as_bytes()))
            .and_then(|x| x.prologue(&pro))
            .and_then(|x| x.build_initiator())
            .unwrap();
        let mut r = snow::Builder::new(auth::noise_params())
            .local_private_key(b.secret_bytes())
            .and_then(|x| x.prologue(&pro))
            .and_then(|x| x.build_responder())
            .unwrap();
        let mut m = [0u8; 256];
        let mut p = [0u8; 256];
        let n = i.write_message(b"{}", &mut m).unwrap();
        r.read_message(&m[..n], &mut p).unwrap();
        let n = r.write_message(b"{}", &mut m).unwrap();
        i.read_message(&m[..n], &mut p).unwrap();
        let (si, sr) = (i.into_stateless_transport_mode().unwrap(), r.into_stateless_transport_mode().unwrap());

        let probe = probe_packet(&si, &pid, 5, PROBE).unwrap();
        assert_eq!(probe.len(), PROBE_LEN);
        assert_eq!(read_probe(&sr, &pid, &probe), Some(PROBE));
        assert_eq!(read_probe(&si, &pid, &probe), None, "a reflected probe fails");
        assert_eq!(read_probe(&sr, &[8; 16], &probe), None, "another request's probe is ignored");
        let mut tampered = probe.clone();
        tampered[22] ^= 1;
        assert_eq!(read_probe(&sr, &pid, &tampered), None, "the nonce is authenticated");
        let ack = probe_packet(&sr, &pid, 0, ACK).unwrap();
        assert_eq!(read_probe(&si, &pid, &ack), Some(ACK));
        // An old nonce still decrypts: datagrams arrive in any order.
        assert_eq!(read_probe(&sr, &pid, &probe_packet(&si, &pid, 1, PROBE).unwrap()), Some(PROBE));
    }

    #[test]
    fn candidates_prefer_private_endpoints_behind_one_nat() {
        let me: SocketAddrV4 = "203.0.113.1:4000".parse().unwrap();
        let lan: Vec<SocketAddrV4> = vec!["192.168.1.5:5000".parse().unwrap()];
        let same = candidates(me, "203.0.113.1:5001".parse().unwrap(), &lan);
        assert_eq!(same, vec!["192.168.1.5:5000".parse::<SocketAddr>().unwrap(), "203.0.113.1:5001".parse().unwrap()]);
        let other = candidates(me, "198.51.100.9:5001".parse().unwrap(), &lan);
        assert_eq!(other, vec!["198.51.100.9:5001".parse::<SocketAddr>().unwrap()]);
    }
}
