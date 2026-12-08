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
use ureq::config::IpFamily;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

/// The published discovery server.
pub const DEFAULT: &str = "https://beam-discovery.mmccann.dev";
/// The server forgets a device after 60 s without a registration.
pub const REREGISTER_EVERY: Duration = Duration::from_secs(20);
/// How often to fetch the list. Entries count as online for `PEER_TIMEOUT`, 5 s.
pub const REFRESH_EVERY: Duration = Duration::from_secs(2);
/// A list entry older than this has missed a re-registration, so its device left.
pub const LISTED_FOR: Duration = Duration::from_secs(REREGISTER_EVERY.as_secs() + 10);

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
    /// Seconds since the device last registered.
    pub age_secs: u64,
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

/// A punch request waiting in this device's mailbox. `msg` is hex.
#[derive(Deserialize, Clone, Debug)]
pub struct PunchRequest {
    pub punch_id: String,
    pub msg: String,
}

#[derive(Deserialize)]
struct Mailbox {
    requests: Vec<PunchRequest>,
}

#[derive(Deserialize)]
struct Answer {
    answer: Option<String>,
}

#[derive(Deserialize)]
struct Empty {}

impl Server {
    pub fn new(url: &str) -> Server {
        // IPv4 only, so the server records an IPv4 address: transfers and punching are IPv4 only.
        let agent = Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .http_status_as_error(false)
            .ip_family(IpFamily::Ipv4Only)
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
        // Every registering device polls its mailbox, so it answers punch requests.
        let body = serde_json::json!({ "id": me.id, "static_pub": me.key.to_hex(), "name": name, "port": port, "punch": true });
        let resp = self.agent.post(format!("{}/v1/register", self.url)).send_json(&body);
        self.read::<Registered>(resp).map(|r| r.ip)
    }

    /// Every device registered on the server.
    pub fn peers(&self) -> Result<Vec<Listed>, String> {
        let resp = self.agent.get(format!("{}/v1/peers", self.url)).call();
        self.read::<PeerList>(resp).map(|l| l.peers)
    }

    /// Posts a punch request for the device `to` (section 3.8). `msg` is hex.
    pub fn post_punch(&self, punch_id: &str, to: &str, msg: &str) -> Result<(), String> {
        let body = serde_json::json!({ "punch_id": punch_id, "to": to, "msg": msg });
        let resp = self.agent.post(format!("{}/v1/punch", self.url)).send_json(&body);
        match self.read_status::<serde_json::Value>(resp) {
            Ok(_) => Ok(()),
            Err((Some(404), _)) => Err("their device isn't on the discovery server, or its Beam can't open a direct path".into()),
            Err((_, e)) => Err(e),
        }
    }

    /// The unanswered punch requests for the device `id`, oldest first.
    pub fn mailbox(&self, id: &str) -> Result<Vec<PunchRequest>, String> {
        let resp = self.agent.get(format!("{}/v1/punch/for/{id}", self.url)).call();
        self.read::<Mailbox>(resp).map(|m| m.requests)
    }

    /// Answers the punch request whose ID `token` hashes to. Both are hex.
    pub fn post_answer(&self, token: &str, msg: &str) -> Result<(), String> {
        let body = serde_json::json!({ "token": token, "msg": msg });
        let resp = self.agent.post(format!("{}/v1/punch/answer", self.url)).send_json(&body);
        self.read::<Empty>(resp).map(|_| ())
    }

    /// The answer to a punch request, if there is one yet.
    pub fn answer(&self, punch_id: &str) -> Result<Option<String>, String> {
        let resp = self.agent.get(format!("{}/v1/punch/{punch_id}", self.url)).call();
        self.read::<Answer>(resp).map(|a| a.answer)
    }

    fn read<T: serde::de::DeserializeOwned>(&self, resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<T, String> {
        self.read_status(resp).map_err(|(_, e)| e)
    }

    /// Like `read`, keeping the HTTP status of an error answer.
    fn read_status<T: serde::de::DeserializeOwned>(&self, resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<T, (Option<u16>, String)> {
        let mut resp = resp.map_err(|e| (None, format!("cannot reach {}: {e}", self.url)))?;
        let status = resp.status();
        if !status.is_success() {
            let reason = resp.body_mut().read_json::<ErrorBody>().map(|b| b.error).unwrap_or_default();
            let msg = format!("{} answered {}: {reason}", self.url, status.as_u16()).trim_end_matches(": ").to_string();
            return Err((Some(status.as_u16()), msg));
        }
        resp.body_mut().read_json::<T>().map_err(|e| (None, format!("unexpected answer from {}: {e}", self.url)))
    }
}

/// The entries that pass the beacon's checks (section 3.4, rules 3 to 6) and are
/// younger than [`LISTED_FOR`], as peers by ID.
pub fn decode(list: Vec<Listed>, my_id: &str) -> HashMap<String, Peer> {
    let now = Instant::now();
    list.into_iter()
        .filter(|d| d.id != my_id && d.port != 0 && d.name.len() <= MAX_NAME && d.age_secs <= LISTED_FOR.as_secs())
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
        // An IPv4 and an IPv6 address can't be compared, so a family mismatch isn't a shared address.
        (Some(m), _) if m.external_ip == seen || m.external_ip.is_ipv4() != seen.is_ipv4() => {
            format!("Listed as {seen}:{}. Your router forwards that port to this device ({}).", m.external_port, m.method)
        }
        (Some(m), _) => format!(
            "Listed as {seen}:{}, but your router's public address is {}, not {seen}. Your provider shares one public address between customers, so the forwarded port can't be reached. Devices on other networks will try hole punching instead.",
            m.external_port, m.external_ip
        ),
        (None, Some(e)) => format!(
            "Listed as {seen}:{local_port}, but the router didn't open a port ({e}). Devices on other networks will try hole punching instead."
        ),
        (None, None) => format!("Listed as {seen}:{local_port}. Asking the router to open a port…"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::PEER_TIMEOUT;
    use crate::identity::IdentityKeypair;

    fn listed(age_secs: u64) -> (String, Listed) {
        let k = IdentityKeypair::generate();
        let id = k.peer_id();
        (id.clone(), Listed { id, static_pub: k.public().to_hex(), name: "Bob".into(), ip: "198.51.100.4".parse().unwrap(), port: 50000, age_secs })
    }

    #[test]
    fn decode_drops_entries_that_missed_a_registration() {
        let (fresh, a) = listed(25);
        let (gone, b) = listed(50);
        let peers = decode(vec![a, b], "me");
        assert!(peers[&fresh].last_seen.elapsed() < PEER_TIMEOUT, "a device that registered 25 s ago is online");
        // Not on the decoded list means not online, and no punch route through the server.
        assert!(!peers.contains_key(&gone), "a device that registered 50 s ago left");
    }
}
