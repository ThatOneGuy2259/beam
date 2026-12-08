//! The Beam discovery server.
//!
//! Devices register their ID, static public key, display name and transfer
//! port. The server records the public IP address each registration came from,
//! and anyone can list the devices registered in the last [`TTL`]. Transfers
//! never touch the server: it only tells devices where each other are, and
//! which key to expect. The transfer's Noise handshake proves the key.
//!
//! The server speaks HTTP with JSON bodies, so it can sit behind a Cloudflare
//! tunnel. Through a tunnel every request arrives from cloudflared on this
//! machine, so the device's real address comes from the `CF-Connecting-IP`
//! header. That header is trusted only on connections from a loopback address,
//! where nobody outside this machine can set it.
//!
//! Registrations are not signed. The server checks that the ID belongs to the
//! key, but any client can register any device's ID and key with its own
//! address. That can block transfers to the device, not impersonate it: the
//! handshake fails without the device's secret key.
//!
//! The server also relays hole punching requests between devices
//! (docs/PROTOCOL.md section 3.8): a sender posts an opaque Noise message for a
//! device, the device reads its mailbox and posts an opaque answer. The server
//! never sees what the messages carry.

use beam_proto::discovery::MAX_NAME;
use beam_proto::identity::{self, PublicKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server};

/// How long a registration lasts. Clients re-register well within this.
pub const TTL: Duration = Duration::from_secs(60);
/// Largest request body accepted.
pub const MAX_BODY: usize = 4096;
/// Most devices held at once, to bound memory.
pub const MAX_DEVICES: usize = 10_000;
/// Most devices registered from one IP address.
pub const MAX_DEVICES_PER_IP: usize = 32;
/// How long a punch request and its answer last.
pub const PUNCH_TTL: Duration = Duration::from_secs(30);
/// Most live punch requests held at once.
pub const MAX_PUNCHES: usize = 10_000;
/// Most live punch requests for one device, and from one IP address.
pub const MAX_PUNCHES_EACH: usize = 8;
/// Longest relayed Noise message, in bytes before hex encoding.
pub const MAX_PUNCH_MSG: usize = 1024;
/// Longest wait for one read from, or one write to, a client's connection before the server closes it.
pub const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
struct RegisterRequest {
    id: String,
    static_pub: String,
    name: String,
    port: u16,
    /// The device answers punch requests.
    #[serde(default)]
    punch: bool,
}

#[derive(Serialize)]
struct RegisterResponse {
    ip: IpAddr,
    ttl_secs: u64,
}

#[derive(Serialize)]
struct PeerEntry<'a> {
    id: &'a str,
    static_pub: String,
    name: &'a str,
    ip: IpAddr,
    port: u16,
    age_secs: u64,
}

#[derive(Serialize)]
struct PeersResponse<'a> {
    peers: Vec<PeerEntry<'a>>,
}

struct Device {
    key: PublicKey,
    name: String,
    ip: IpAddr,
    port: u16,
    punch: bool,
    seen: Instant,
}

/// A punch request, by its `punch_id`.
struct Punch {
    to: String,
    from_ip: IpAddr,
    msg: String,
    answer: Option<String>,
    posted: Instant,
}

/// The registered devices and live punch requests. Entries older than their TTL are dropped.
pub struct Registry {
    ttl: Duration,
    punch_ttl: Duration,
    devices: Mutex<HashMap<String, Device>>,
    punches: Mutex<HashMap<String, Punch>>,
}

impl Registry {
    pub fn new(ttl: Duration) -> Self {
        Self::with_punch_ttl(ttl, PUNCH_TTL)
    }

    pub fn with_punch_ttl(ttl: Duration, punch_ttl: Duration) -> Self {
        Registry { ttl, punch_ttl, devices: Mutex::default(), punches: Mutex::default() }
    }
}

/// Answers each request on `server` on its own thread. Returns when the server is unblocked.
///
/// Build `server` with [`SOCKET_TIMEOUT`] (`Server::from_listener_with_timeout`, patched into
/// tiny_http). The timeout applies to each read, so a client that sends a byte just before each
/// one runs out can still hold the thread reading its body for minutes. Each request gets its own
/// thread, so that client holds only its own.
pub fn serve(server: Arc<Server>, registry: Arc<Registry>) {
    for req in server.incoming_requests() {
        let registry = registry.clone();
        // If the thread can't start, the request is dropped, and tiny_http answers it with 500.
        let _ = thread::Builder::new().spawn(move || handle(req, &registry));
    }
}

fn handle(mut req: Request, registry: &Registry) {
    let url = req.url().split('?').next().unwrap_or_default().to_string();
    let method = req.method().clone();
    let (status, body) = match (&method, url.as_str()) {
        (Method::Post, "/v1/register") => register(&mut req, registry),
        (Method::Get, "/v1/peers") => peers(registry),
        (Method::Post, "/v1/punch") => post_punch(&mut req, registry),
        (Method::Post, "/v1/punch/answer") => post_answer(&mut req, registry),
        (Method::Get, u) if u.starts_with("/v1/punch/for/") => mailbox(registry, &u["/v1/punch/for/".len()..]),
        (Method::Get, u) if u.starts_with("/v1/punch/") && !u.ends_with("/answer") => answer(registry, &u["/v1/punch/".len()..]),
        (_, "/v1/register" | "/v1/peers" | "/v1/punch" | "/v1/punch/answer") => (405, error("method not allowed")),
        _ => (404, error("not found")),
    };
    let json = Header::from_bytes("Content-Type", "application/json").unwrap();
    // Nothing here may be cached, by Cloudflare's edge or anyone else.
    let no_store = Header::from_bytes("Cache-Control", "no-store").unwrap();
    let _ = req.respond(Response::from_string(body).with_status_code(status).with_header(json).with_header(no_store));
}

/// Reads a JSON body of at most [`MAX_BODY`] bytes.
fn read_json<T: serde::de::DeserializeOwned>(req: &mut Request) -> Result<T, (u16, String)> {
    let mut body = Vec::new();
    if req.as_reader().take(MAX_BODY as u64 + 1).read_to_end(&mut body).is_err() {
        return Err((400, error("cannot read the request body")));
    }
    if body.len() > MAX_BODY {
        return Err((413, error("request body too large")));
    }
    serde_json::from_slice(&body).map_err(|e| (400, error(&format!("invalid JSON: {e}"))))
}

fn register(req: &mut Request, registry: &Registry) -> (u16, String) {
    let Some(ip) = client_ip(req) else {
        return (400, error("cannot tell the client's address"));
    };
    let r: RegisterRequest = match read_json(req) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let key = match validate(&r) {
        Ok(key) => key,
        Err(msg) => return (400, error(&msg)),
    };

    let mut devices = registry.devices.lock().unwrap();
    devices.retain(|_, d| d.seen.elapsed() < registry.ttl);
    if devices.iter().filter(|(id, d)| d.ip == ip && **id != r.id).count() >= MAX_DEVICES_PER_IP {
        return (429, error("too many devices registered from this address"));
    }
    if devices.len() >= MAX_DEVICES && !devices.contains_key(&r.id) {
        return (503, error("the server is full"));
    }
    devices.insert(r.id, Device { key, name: r.name, ip, port: r.port, punch: r.punch, seen: Instant::now() });
    (200, serde_json::to_string(&RegisterResponse { ip, ttl_secs: registry.ttl.as_secs() }).unwrap())
}

fn peers(registry: &Registry) -> (u16, String) {
    let mut devices = registry.devices.lock().unwrap();
    devices.retain(|_, d| d.seen.elapsed() < registry.ttl);
    let mut peers: Vec<PeerEntry> = devices
        .iter()
        .map(|(id, d)| PeerEntry { id, static_pub: d.key.to_hex(), name: &d.name, ip: d.ip, port: d.port, age_secs: d.seen.elapsed().as_secs() })
        .collect();
    peers.sort_by(|a, b| a.id.cmp(b.id));
    (200, serde_json::to_string(&PeersResponse { peers }).unwrap())
}

/// Checks a registration with the beacon's rules (docs/PROTOCOL.md, section 3.2) and returns its key.
fn validate(r: &RegisterRequest) -> Result<PublicKey, String> {
    let key = identity::decode_public_key(&r.static_pub).map_err(|e| format!("static_pub: {e}"))?;
    if r.id != key.peer_id() {
        return Err("id must be the ID of static_pub".into());
    }
    if r.name.trim().is_empty() || r.name.len() > MAX_NAME || r.name.chars().any(char::is_control) {
        return Err(format!("name must be 1 to {MAX_NAME} bytes of UTF-8, not only spaces, with no control characters"));
    }
    if r.port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    Ok(key)
}

/// The device's public address: `CF-Connecting-IP` on loopback connections, otherwise the peer address.
fn client_ip(req: &Request) -> Option<IpAddr> {
    let remote: SocketAddr = *req.remote_addr()?;
    if remote.ip().is_loopback() {
        let forwarded = req.headers().iter().find(|h| h.field.equiv("CF-Connecting-IP"));
        if let Some(ip) = forwarded.and_then(|h| h.value.as_str().trim().parse().ok()) {
            return Some(ip);
        }
    }
    Some(remote.ip())
}

// ---------------------------------------------------------------- punching

#[derive(Deserialize)]
struct PunchRequest {
    punch_id: String,
    to: String,
    msg: String,
}

#[derive(Deserialize)]
struct AnswerRequest {
    token: String,
    msg: String,
}

/// Lowercase hex of exactly `bytes` bytes.
fn is_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Lowercase hex of 1 to [`MAX_PUNCH_MSG`] bytes.
fn is_msg(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_PUNCH_MSG * 2 && s.len().is_multiple_of(2) && is_hex(s, s.len() / 2)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The ID of the punch request a token belongs to: the first 16 bytes of BLAKE3(token), as hex.
pub fn punch_id(token: &[u8]) -> String {
    blake3::hash(token).as_bytes()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn post_punch(req: &mut Request, registry: &Registry) -> (u16, String) {
    let Some(ip) = client_ip(req) else {
        return (400, error("cannot tell the client's address"));
    };
    let r: PunchRequest = match read_json(req) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if !is_hex(&r.punch_id, 16) || !is_hex(&r.to, 16) || !is_msg(&r.msg) {
        return (400, error(&format!("punch_id and to must be 32 lowercase hex characters, msg 1 to {MAX_PUNCH_MSG} bytes of lowercase hex")));
    }
    let reachable = registry.devices.lock().unwrap().get(&r.to).is_some_and(|d| d.punch && d.seen.elapsed() < registry.ttl);
    if !reachable {
        return (404, error("that device isn't registered for hole punching"));
    }
    let mut punches = registry.punches.lock().unwrap();
    punches.retain(|_, p| p.posted.elapsed() < registry.punch_ttl);
    if punches.contains_key(&r.punch_id) {
        return (409, error("punch_id is already in use"));
    }
    if punches.values().filter(|p| p.to == r.to).count() >= MAX_PUNCHES_EACH {
        return (429, error("that device has too many punch requests waiting"));
    }
    if punches.values().filter(|p| p.from_ip == ip).count() >= MAX_PUNCHES_EACH {
        return (429, error("too many punch requests from this address"));
    }
    if punches.len() >= MAX_PUNCHES {
        return (503, error("the server is full"));
    }
    punches.insert(r.punch_id, Punch { to: r.to, from_ip: ip, msg: r.msg, answer: None, posted: Instant::now() });
    (200, serde_json::json!({ "ttl_secs": registry.punch_ttl.as_secs() }).to_string())
}

fn mailbox(registry: &Registry, id: &str) -> (u16, String) {
    if !is_hex(id, 16) {
        return (400, error("device ID must be 32 lowercase hex characters"));
    }
    let mut punches = registry.punches.lock().unwrap();
    punches.retain(|_, p| p.posted.elapsed() < registry.punch_ttl);
    let mut waiting: Vec<(&String, &Punch)> = punches.iter().filter(|(_, p)| p.to == id && p.answer.is_none()).collect();
    waiting.sort_by_key(|(_, p)| std::cmp::Reverse(p.posted.elapsed()));
    let requests: Vec<_> = waiting
        .into_iter()
        .map(|(pid, p)| serde_json::json!({ "punch_id": pid, "msg": p.msg, "age_ms": p.posted.elapsed().as_millis() as u64 }))
        .collect();
    (200, serde_json::json!({ "requests": requests }).to_string())
}

fn post_answer(req: &mut Request, registry: &Registry) -> (u16, String) {
    let r: AnswerRequest = match read_json(req) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if !is_hex(&r.token, 16) || !is_msg(&r.msg) {
        return (400, error(&format!("token must be 32 lowercase hex characters, msg 1 to {MAX_PUNCH_MSG} bytes of lowercase hex")));
    }
    let mut punches = registry.punches.lock().unwrap();
    punches.retain(|_, p| p.posted.elapsed() < registry.punch_ttl);
    match punches.get_mut(&punch_id(&unhex(&r.token))) {
        None => (404, error("no punch request has that token")),
        Some(p) if p.answer.is_some() => (409, error("that request already has an answer")),
        Some(p) => {
            p.answer = Some(r.msg);
            (200, "{}".into())
        }
    }
}

fn answer(registry: &Registry, punch_id: &str) -> (u16, String) {
    if !is_hex(punch_id, 16) {
        return (400, error("punch_id must be 32 lowercase hex characters"));
    }
    let mut punches = registry.punches.lock().unwrap();
    punches.retain(|_, p| p.posted.elapsed() < registry.punch_ttl);
    match punches.get(punch_id) {
        None => (404, error("no such punch request, or it expired")),
        Some(p) => (200, serde_json::json!({ "answer": p.answer }).to_string()),
    }
}

fn error(msg: &str) -> String {
    serde_json::json!({ "error": msg }).to_string()
}
