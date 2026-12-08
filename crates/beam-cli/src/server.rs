//! The discovery server client, used only with `--server`. The server's
//! protocol is in docs/PROTOCOL.md, section 3.4.

use serde::Deserialize;
use std::net::IpAddr;
use std::time::Duration;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

/// What plain `--server` means.
pub const DEFAULT: &str = "https://beam-discovery.mmccann.dev";
/// The server forgets a device after 60 s without a registration.
pub const REREGISTER_EVERY: Duration = Duration::from_secs(20);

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

    /// Registers this device. Returns the public IP address the server saw.
    pub fn register(&self, id: &str, static_pub: &str, name: &str, port: u16) -> Result<IpAddr, String> {
        let body = serde_json::json!({ "id": id, "static_pub": static_pub, "name": name, "port": port });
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
