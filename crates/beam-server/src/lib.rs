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
const WORKERS: usize = 4;

#[derive(Deserialize)]
struct RegisterRequest {
    id: String,
    static_pub: String,
    name: String,
    port: u16,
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
    seen: Instant,
}

/// The registered devices. Entries older than the TTL are dropped.
pub struct Registry {
    ttl: Duration,
    devices: Mutex<HashMap<String, Device>>,
}

impl Registry {
    pub fn new(ttl: Duration) -> Self {
        Registry { ttl, devices: Mutex::new(HashMap::new()) }
    }
}

/// Answers requests on `server` with a few worker threads. Returns when the server is unblocked.
pub fn serve(server: Arc<Server>, registry: Arc<Registry>) {
    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            let (server, registry) = (server.clone(), registry.clone());
            thread::spawn(move || {
                for req in server.incoming_requests() {
                    handle(req, &registry);
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.join();
    }
}

fn handle(mut req: Request, registry: &Registry) {
    let (status, body) = match (req.method(), req.url()) {
        (Method::Post, "/v1/register") => register(&mut req, registry),
        (Method::Get, "/v1/peers") => peers(registry),
        (_, "/v1/register" | "/v1/peers") => (405, error("method not allowed")),
        _ => (404, error("not found")),
    };
    let json = Header::from_bytes("Content-Type", "application/json").unwrap();
    let _ = req.respond(Response::from_string(body).with_status_code(status).with_header(json));
}

fn register(req: &mut Request, registry: &Registry) -> (u16, String) {
    let Some(ip) = client_ip(req) else {
        return (400, error("cannot tell the client's address"));
    };
    let mut body = Vec::new();
    if req.as_reader().take(MAX_BODY as u64 + 1).read_to_end(&mut body).is_err() {
        return (400, error("cannot read the request body"));
    }
    if body.len() > MAX_BODY {
        return (413, error("request body too large"));
    }
    let r: RegisterRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return (400, error(&format!("invalid JSON: {e}"))),
    };
    let key = match validate(&r) {
        Ok(key) => key,
        Err(msg) => return (400, error(&msg)),
    };

    let mut devices = registry.devices.lock().unwrap();
    devices.retain(|_, d| d.seen.elapsed() < registry.ttl);
    if devices.len() >= MAX_DEVICES && !devices.contains_key(&r.id) {
        return (503, error("the server is full"));
    }
    devices.insert(r.id, Device { key, name: r.name, ip, port: r.port, seen: Instant::now() });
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

fn error(msg: &str) -> String {
    serde_json::json!({ "error": msg }).to_string()
}
