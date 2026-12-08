//! Asks the router to forward a TCP port to this device, so devices on other
//! networks can reach it. Tries NAT-PMP (RFC 6886) first, then UPnP IGD.
//!
//! This is between the device and its own router. It is not Beam wire protocol.
//! Mappings are leased for [`LEASE`] and renewed by [`PortMapper`], so a crashed
//! process leaves a forwarded port behind for at most that long. A router that
//! only offers permanent mappings is not used.

use igd_next::{PortMappingProtocol, SearchOptions};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// How long the router keeps a mapping unless renewed.
pub const LEASE: Duration = Duration::from_secs(600);
/// How long to wait before trying again after every method failed.
const RETRY_AFTER: Duration = Duration::from_secs(60);
const NATPMP_PORT: u16 = 5351;
const DESCRIPTION: &str = "Beam";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    NatPmp,
    Upnp,
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Method::NatPmp => "NAT-PMP",
            Method::Upnp => "UPnP",
        })
    }
}

/// A port the router forwards to this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The router's public address, as the router reports it.
    pub external_ip: IpAddr,
    pub external_port: u16,
    pub method: Method,
    /// Where to send renewals and the removal.
    gateway: Gateway,
    local_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gateway {
    NatPmp(SocketAddr),
    /// UPnP keeps no handle: the gateway is found again for each call.
    Upnp,
}

/// Maps `local_port` with the first method that works. `natpmp_gateway`
/// overrides the default route's gateway, for tests.
pub fn map(local_port: u16, natpmp_gateway: Option<SocketAddr>) -> Result<Mapping, String> {
    let pmp = natpmp_gateway.or_else(|| default_gateway().map(|ip| SocketAddr::new(IpAddr::V4(ip), NATPMP_PORT)));
    let pmp_err = match pmp {
        Some(gw) => match natpmp_map(gw, local_port, local_port, LEASE) {
            Ok(m) => return Ok(m),
            Err(e) => e,
        },
        None => "no default gateway".into(),
    };
    if natpmp_gateway.is_some() {
        return Err(format!("NAT-PMP: {pmp_err}"));
    }
    upnp_map(local_port).map_err(|upnp_err| format!("NAT-PMP: {pmp_err}; UPnP: {upnp_err}"))
}

/// Renews `m` for another lease. The router may move it to another external port.
pub fn renew(m: &Mapping) -> Result<Mapping, String> {
    match m.gateway {
        Gateway::NatPmp(gw) => natpmp_map(gw, m.local_port, m.external_port, LEASE),
        Gateway::Upnp => upnp_map_port(m.local_port, m.external_port),
    }
}

/// Removes `m` from the router. Best effort.
pub fn remove(m: &Mapping) {
    match m.gateway {
        Gateway::NatPmp(gw) => {
            let _ = natpmp_map(gw, m.local_port, 0, Duration::ZERO);
        }
        Gateway::Upnp => {
            if let Ok(g) = igd_next::search_gateway(search_options()) {
                let _ = g.remove_port(PortMappingProtocol::TCP, m.external_port);
            }
        }
    }
}

/// Keeps a mapping for one local port alive in the background, and removes it when dropped.
pub struct PortMapper {
    state: Arc<Mutex<MapperState>>,
}

#[derive(Default)]
struct MapperState {
    current: Option<Mapping>,
    last_error: Option<String>,
    stopped: bool,
}

impl PortMapper {
    /// With `BEAM_NO_PORT_MAPPING` set, it never asks the router, so tests
    /// don't open ports on the router of the machine running them. With
    /// `BEAM_NATPMP_GATEWAY` set to an address, it asks only that NAT-PMP
    /// gateway, which tests point at [`fake_gateway`]. That one wins over
    /// `BEAM_NO_PORT_MAPPING`, since neither reaches the real router.
    pub fn start(local_port: u16) -> PortMapper {
        if let Some(gw) = std::env::var("BEAM_NATPMP_GATEWAY").ok().and_then(|g| g.parse().ok()) {
            return Self::start_with(local_port, Some(gw));
        }
        if std::env::var_os("BEAM_NO_PORT_MAPPING").is_some() {
            let state: Arc<Mutex<MapperState>> = Arc::default();
            state.lock().unwrap().last_error = Some("port mapping is turned off by BEAM_NO_PORT_MAPPING".into());
            return PortMapper { state };
        }
        Self::start_with(local_port, None)
    }

    /// Like [`PortMapper::start`], with a NAT-PMP gateway to use instead of the default route's.
    pub fn start_with(local_port: u16, natpmp_gateway: Option<SocketAddr>) -> PortMapper {
        let state: Arc<Mutex<MapperState>> = Arc::default();
        let s = state.clone();
        thread::spawn(move || {
            let mut renew_at = Instant::now();
            loop {
                if s.lock().unwrap().stopped {
                    return;
                }
                if Instant::now() >= renew_at {
                    let current = s.lock().unwrap().current;
                    let result = match current {
                        Some(m) => renew(&m).or_else(|_| map(local_port, natpmp_gateway)),
                        None => map(local_port, natpmp_gateway),
                    };
                    let mut st = s.lock().unwrap();
                    if st.stopped {
                        // Stopped while the request was in flight: don't leave it behind.
                        if let Ok(m) = &result {
                            remove(m);
                        }
                        return;
                    }
                    match result {
                        Ok(m) => {
                            st.current = Some(m);
                            st.last_error = None;
                            renew_at = Instant::now() + LEASE / 2;
                        }
                        Err(e) => {
                            st.current = None;
                            st.last_error = Some(e);
                            renew_at = Instant::now() + RETRY_AFTER;
                        }
                    }
                }
                thread::sleep(Duration::from_millis(250));
            }
        });
        PortMapper { state }
    }

    /// The mapping in force, if any.
    pub fn current(&self) -> Option<Mapping> {
        self.state.lock().unwrap().current
    }

    /// Why the last attempt failed, if it did.
    pub fn last_error(&self) -> Option<String> {
        self.state.lock().unwrap().last_error.clone()
    }

    /// Removes the mapping and stops renewing it. Dropping the mapper does the same;
    /// this is for a process about to exit without running destructors.
    pub fn stop(&self) {
        let mut st = self.state.lock().unwrap();
        st.stopped = true;
        if let Some(m) = st.current.take() {
            remove(&m);
        }
    }
}

impl Drop for PortMapper {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------- NAT-PMP

/// Requests a TCP mapping (or deletes one, with a zero lifetime). RFC 6886, sections 3.2 and 3.3.
fn natpmp_map(gateway: SocketAddr, local_port: u16, wanted_port: u16, lifetime: Duration) -> Result<Mapping, String> {
    let external_ip = natpmp_external_ip(gateway)?;
    let mut req = [0u8; 12];
    req[1] = 2; // map TCP
    req[4..6].copy_from_slice(&local_port.to_be_bytes());
    req[6..8].copy_from_slice(&wanted_port.to_be_bytes());
    req[8..12].copy_from_slice(&(lifetime.as_secs() as u32).to_be_bytes());
    let resp = natpmp_request(gateway, &req, 130, 16)?;
    let internal = u16::from_be_bytes([resp[8], resp[9]]);
    let external_port = u16::from_be_bytes([resp[10], resp[11]]);
    let granted = u32::from_be_bytes(resp[12..16].try_into().unwrap());
    if lifetime.is_zero() {
        return Ok(Mapping { external_ip, external_port: 0, method: Method::NatPmp, gateway: Gateway::NatPmp(gateway), local_port });
    }
    if internal != local_port || external_port == 0 || granted == 0 {
        return Err("the router answered with an unusable mapping".into());
    }
    Ok(Mapping { external_ip, external_port, method: Method::NatPmp, gateway: Gateway::NatPmp(gateway), local_port })
}

/// RFC 6886, section 3.2.
fn natpmp_external_ip(gateway: SocketAddr) -> Result<IpAddr, String> {
    let resp = natpmp_request(gateway, &[0, 0], 128, 12)?;
    Ok(IpAddr::V4(Ipv4Addr::new(resp[8], resp[9], resp[10], resp[11])))
}

/// Sends `req` and waits for a reply with opcode `op` and `len` bytes, retrying
/// at 250 ms, 500 ms and 1 s (RFC 6886 retries for longer; a missing router
/// should not hold up startup).
fn natpmp_request(gateway: SocketAddr, req: &[u8], op: u8, len: usize) -> Result<Vec<u8>, String> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64];
    for wait in [250, 500, 1000] {
        sock.send_to(req, gateway).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(Duration::from_millis(wait))).map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_millis(wait);
        while Instant::now() < deadline {
            let Ok((n, from)) = sock.recv_from(&mut buf) else { break };
            // Only the gateway's own answer counts.
            if from.ip() != gateway.ip() || n < len || buf[0] != 0 || buf[1] != op {
                continue;
            }
            return match u16::from_be_bytes([buf[2], buf[3]]) {
                0 => Ok(buf[..n].to_vec()),
                2 => Err("the router has NAT-PMP turned off".into()),
                3 => Err("the router has no public address".into()),
                code => Err(format!("the router refused (result code {code})")),
            };
        }
    }
    Err("no answer from the router".into())
}

/// The IPv4 gateway of the default route, from `route -n get default` (macOS).
fn default_gateway() -> Option<Ipv4Addr> {
    let out = Command::new("route").args(["-n", "get", "default"]).output().ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("gateway:"))
        .and_then(|g| g.trim().parse().ok())
}

// ---------------------------------------------------------------- UPnP

fn search_options() -> SearchOptions {
    let mut o = SearchOptions::default();
    o.timeout = Some(Duration::from_secs(3));
    o
}

/// Maps `local_port` to the same external port, or any free one if that is taken.
fn upnp_map(local_port: u16) -> Result<Mapping, String> {
    upnp_map_port(local_port, local_port).or_else(|_| {
        let (g, local) = upnp_gateway()?;
        let external_port = g
            .add_any_port(PortMappingProtocol::TCP, SocketAddr::new(local, local_port), LEASE.as_secs() as u32, DESCRIPTION)
            .map_err(|e| e.to_string())?;
        let external_ip = g.get_external_ip().map_err(|e| e.to_string())?;
        Ok(Mapping { external_ip, external_port, method: Method::Upnp, gateway: Gateway::Upnp, local_port })
    })
}

fn upnp_map_port(local_port: u16, external_port: u16) -> Result<Mapping, String> {
    let (g, local) = upnp_gateway()?;
    g.add_port(PortMappingProtocol::TCP, external_port, SocketAddr::new(local, local_port), LEASE.as_secs() as u32, DESCRIPTION)
        .map_err(|e| e.to_string())?;
    let external_ip = g.get_external_ip().map_err(|e| e.to_string())?;
    Ok(Mapping { external_ip, external_port, method: Method::Upnp, gateway: Gateway::Upnp, local_port })
}

/// The UPnP gateway, and this device's address on the way to it.
fn upnp_gateway() -> Result<(igd_next::Gateway, IpAddr), String> {
    let g = igd_next::search_gateway(search_options()).map_err(|e| format!("no UPnP router found ({e})"))?;
    // The local address the OS would use to reach the router.
    let probe = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect(g.addr).and(s.local_addr())).map_err(|e| e.to_string())?;
    Ok((g, probe.ip()))
}

/// A NAT-PMP router on loopback, for tests. It answers every request with
/// `result`, moves the external port by 1000, and returns the requests it saw
/// once it gets a removal or hears nothing for 30 seconds.
#[doc(hidden)]
pub fn fake_gateway(public: [u8; 4], result: u16) -> (SocketAddr, thread::JoinHandle<Vec<Vec<u8>>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut seen = Vec::new();
        let mut buf = [0u8; 64];
        sock.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let req = buf[..n].to_vec();
            let mut resp = vec![0u8, 128 + req[1]];
            resp.extend_from_slice(&result.to_be_bytes());
            resp.extend_from_slice(&7u32.to_be_bytes()); // seconds since epoch
            if req[1] == 0 {
                resp.extend_from_slice(&public);
            } else {
                let internal = u16::from_be_bytes([req[4], req[5]]);
                let wanted = u16::from_be_bytes([req[6], req[7]]);
                // A different port than asked for; ports near the top of the range go down instead.
                let external = if wanted == 0 { 0 } else { wanted.checked_add(1000).unwrap_or(wanted - 1000) };
                resp.extend_from_slice(&internal.to_be_bytes());
                resp.extend_from_slice(&external.to_be_bytes());
                resp.extend_from_slice(&req[8..12]);
            }
            sock.send_to(&resp, from).unwrap();
            let done = req[1] == 2 && req[8..12] == [0, 0, 0, 0];
            seen.push(req);
            if done {
                break;
            }
        }
        seen
    });
    (addr, handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natpmp_maps_and_removes() {
        let (gw, router) = fake_gateway([203, 0, 113, 9], 0);
        let m = map(40000, Some(gw)).unwrap();
        assert_eq!(m.method, Method::NatPmp);
        assert_eq!(m.external_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        assert_eq!(m.external_port, 41000);
        remove(&m);

        let seen = router.join().unwrap();
        let map_req = seen.iter().find(|r| r[1] == 2).unwrap();
        assert_eq!(map_req.len(), 12);
        assert_eq!(&map_req[4..8], &[0x9c, 0x40, 0x9c, 0x40], "internal and suggested port 40000, big-endian");
        assert_eq!(&map_req[8..12], &600u32.to_be_bytes());
        let delete = seen.last().unwrap();
        assert_eq!(&delete[6..12], &[0; 6], "a removal asks for port 0 with a zero lifetime");
    }

    #[test]
    fn natpmp_errors_are_reported() {
        let (gw, _router) = fake_gateway([0; 4], 2);
        assert!(map(40001, Some(gw)).unwrap_err().contains("NAT-PMP turned off"));

        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let err = map(40002, Some(silent.local_addr().unwrap())).unwrap_err();
        assert!(err.contains("no answer"), "{err}");
    }

    #[test]
    fn mapper_keeps_the_mapping_and_removes_it_on_drop() {
        let (gw, router) = fake_gateway([198, 51, 100, 2], 0);
        let mapper = PortMapper::start_with(40003, Some(gw));
        let end = Instant::now() + Duration::from_secs(5);
        while mapper.current().is_none() {
            assert!(Instant::now() < end, "never mapped: {:?}", mapper.last_error());
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(mapper.current().unwrap().external_port, 41003);
        drop(mapper);
        let seen = router.join().unwrap();
        assert_eq!(&seen.last().unwrap()[8..12], &[0; 4], "dropping the mapper removes the mapping");
    }

    #[test]
    fn stop_removes_the_mapping() {
        let (gw, router) = fake_gateway([198, 51, 100, 3], 0);
        let mapper = PortMapper::start_with(40004, Some(gw));
        let end = Instant::now() + Duration::from_secs(5);
        while mapper.current().is_none() {
            assert!(Instant::now() < end, "never mapped: {:?}", mapper.last_error());
            thread::sleep(Duration::from_millis(20));
        }
        mapper.stop();
        assert_eq!(mapper.current(), None);
        let seen = router.join().unwrap();
        assert_eq!(&seen.last().unwrap()[8..12], &[0; 4], "stop removes the mapping");
    }

    #[test]
    fn reachability_names_the_method_and_spots_a_shared_address() {
        use crate::discovery_server::reachability;
        let public = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let m = Mapping { external_ip: public, external_port: 41000, method: Method::Upnp, gateway: Gateway::Upnp, local_port: 40000 };

        let ok = reachability(public, 40000, Some(m), None);
        assert!(ok.contains("203.0.113.9:41000") && ok.contains("UPnP") && !ok.contains("can't"), "{ok}");

        // The server saw another address than the router has: carrier-grade NAT.
        let shared = reachability(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 40000, Some(m), None);
        assert!(shared.contains("shares one public address") && shared.contains("hole punching"), "{shared}");

        // An IPv6 address is never compared with the router's IPv4 one.
        let v6 = reachability("2001:db8::9".parse().unwrap(), 40000, Some(m), None);
        assert!(!v6.contains("shares one public address"), "{v6}");

        let failed = reachability(public, 40000, None, Some("no answer from the router".into()));
        assert!(failed.contains(":40000") && failed.contains("no answer from the router"), "{failed}");

        assert!(reachability(public, 40000, None, None).contains("Asking the router"));
    }
}
