//! The client for the discovery server, docs/PROTOCOL.md section 3.5. The app
//! and the CLI use it only when the user turns it on.
//!
//! A server entry is a hint, exactly like a beacon: [`decode`] applies the
//! beacon's checks, and a transfer's handshake proves the key.

use crate::discovery::{Me, Peer, MAX_NAME};
use crate::identity;
use crate::port_mapping::{Mapping, PortMapper};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

/// The published discovery server.
pub const DEFAULT: &str = "https://beam-discovery.mmccann.dev";
/// The server forgets a device after 60 s without a registration.
pub const REREGISTER_EVERY: Duration = Duration::from_secs(20);
/// How often to fetch the list. Entries count as online for `PEER_TIMEOUT`, 5 s.
pub const REFRESH_EVERY: Duration = Duration::from_secs(2);

pub struct Server {
    pub url: String,
    agent: Agent,
}

/// A device on the server's list.
#[derive(Deserialize)]
pub struct Listed {
    pub id: String,
    pub static_pub: String,
    pub name: String,
    pub ip: IpAddr,
    pub port: u16,
}

#[derive(Deserialize)]
struct PeerList {
    peers: Vec<Listed>,
}

#[derive(Deserialize)]
struct Registered {
    ip: IpAddr,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

impl Server {
    pub fn new(url: &str) -> Server {
        let agent = Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .http_status_as_error(false)
            .tls_config(TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build())
            .build()
            .into();
        Server { url: url.trim_end_matches('/').to_string(), agent }
    }

    /// Registers this device with `port` as its transfer port: the router's
    /// forwarded port when it has one. Returns the public IP address the server saw.
    pub fn register(&self, me: &Me, port: u16) -> Result<IpAddr, String> {
        let mut name = me.name.lock().unwrap().clone();
        // The server takes the same names as a beacon.
        while name.len() > MAX_NAME {
            name.pop();
        }
        let body = serde_json::json!({ "id": me.id, "static_pub": me.key.to_hex(), "name": name, "port": port });
        let resp = self.agent.post(format!("{}/v1/register", self.url)).send_json(&body);
        self.read::<Registered>(resp).map(|r| r.ip)
    }

    /// Every device registered on the server.
    pub fn peers(&self) -> Result<Vec<Listed>, String> {
        let resp = self.agent.get(format!("{}/v1/peers", self.url)).call();
        self.read::<PeerList>(resp).map(|l| l.peers)
    }

    fn read<T: serde::de::DeserializeOwned>(&self, resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<T, String> {
        let mut resp = resp.map_err(|e| format!("cannot reach {}: {e}", self.url))?;
        let status = resp.status();
        if !status.is_success() {
            let reason = resp.body_mut().read_json::<ErrorBody>().map(|b| b.error).unwrap_or_default();
            return Err(format!("{} answered {}: {reason}", self.url, status.as_u16()).trim_end_matches(": ").to_string());
        }
        resp.body_mut().read_json::<T>().map_err(|e| format!("unexpected answer from {}: {e}", self.url))
    }
}

/// The entries that pass the beacon's checks (section 3.4, rules 4 to 6), as peers by ID.
pub fn decode(list: Vec<Listed>, my_id: &str) -> HashMap<String, Peer> {
    let now = Instant::now();
    list.into_iter()
        .filter(|d| d.id != my_id && d.port != 0 && d.name.len() <= MAX_NAME)
        .filter_map(|d| {
            let key = identity::decode_public_key(&d.static_pub).ok().filter(|k| k.peer_id() == d.id)?;
            Some((d.id, Peer { name: d.name, key, addr: SocketAddr::new(d.ip, d.port), last_seen: now }))
        })
        .collect()
}

/// The port to register: the router's forwarded port, else the local one.
pub fn advertised_port(local_port: u16, mapper: &PortMapper) -> u16 {
    mapper.current().map_or(local_port, |m| m.external_port)
}

/// One sentence on whether devices on other networks can reach this one, after
/// registering. `seen` is the address the server saw.
pub fn reachability(seen: IpAddr, local_port: u16, mapping: Option<Mapping>, mapping_error: Option<String>) -> String {
    match (mapping, mapping_error) {
        (Some(m), _) if m.external_ip == seen => {
            format!("Listed as {seen}:{}. Your router forwards that port to this device ({}).", m.external_port, m.method)
        }
        (Some(m), _) => format!(
            "Listed as {seen}:{}, but your router's public address is {}, not {seen}. Your provider shares one public address between customers, so devices on other networks can't reach you.",
            m.external_port, m.external_ip
        ),
        (None, Some(e)) => format!(
            "Listed as {seen}:{local_port}, but the router didn't open a port ({e}). Devices on other networks can't reach you."
        ),
        (None, None) => format!("Listed as {seen}:{local_port}. Asking the router to open a port…"),
    }
}
