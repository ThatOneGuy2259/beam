//! Learning a UDP socket's public address with STUN binding requests
//! (RFC 8489), for hole punching. docs/PROTOCOL.md section 3.7.
//!
//! Requests carry no attributes, so they don't name Beam. Only IPv4 is used,
//! like discovery.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// A request is sent again at these times after the first, until it is answered.
const RESEND_AT: [Duration; 2] = [Duration::from_millis(500), Duration::from_millis(1500)];
/// How long one round of requests waits for answers.
pub const ROUND: Duration = Duration::from_millis(2500);

/// The STUN servers to ask.
#[derive(Clone, Debug)]
pub struct Servers {
    /// Asked together. Two destinations with different addresses show whether
    /// the NAT keeps one public port for the socket.
    pub pair: [String; 2],
    /// Asked only when neither of `pair` answers.
    pub fallback: String,
}

impl Default for Servers {
    fn default() -> Self {
        Servers {
            pair: ["stun.cloudflare.com:3478".into(), "turn.cloudflare.com:3478".into()],
            fallback: "stun.l.google.com:19302".into(),
        }
    }
}

/// Whether the NAT keeps one public endpoint for a socket, whoever it talks to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Nat {
    /// Both destinations saw the same endpoint.
    Fixed,
    /// The destinations saw different endpoints: the NAT changes ports per destination.
    Varies,
    /// Only one server answered.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    /// The socket's public endpoint, as the first server to answer saw it.
    pub public: SocketAddrV4,
    pub nat: Nat,
}

/// Asks the servers for `socket`'s public endpoint. Leaves the socket's read timeout changed.
pub fn query(socket: &UdpSocket, servers: &Servers) -> Result<Found, String> {
    let pair: Vec<Option<SocketAddr>> = servers.pair.iter().map(|s| resolve(s)).collect();
    let seen = round(socket, &pair)?;
    let found = match (seen[0], seen[1]) {
        (Some(a), Some(b)) => Some(Found { public: a, nat: if a == b { Nat::Fixed } else { Nat::Varies } }),
        (Some(a), None) | (None, Some(a)) => Some(Found { public: a, nat: Nat::Unknown }),
        (None, None) => None,
    };
    if let Some(f) = found {
        return Ok(f);
    }
    match round(socket, &[resolve(&servers.fallback)])?[0] {
        Some(public) => Ok(Found { public, nat: Nat::Unknown }),
        None => Err("UDP is blocked on this network: no STUN server answered".into()),
    }
}

fn resolve(server: &str) -> Option<SocketAddr> {
    server.to_socket_addrs().ok()?.find(SocketAddr::is_ipv4)
}

/// Sends a binding request to each server and collects the answers, for at most [`ROUND`].
fn round(socket: &UdpSocket, servers: &[Option<SocketAddr>]) -> Result<Vec<Option<SocketAddrV4>>, String> {
    let ids: Vec<[u8; 12]> = servers.iter().map(|_| random_id()).collect();
    let mut seen: Vec<Option<SocketAddrV4>> = vec![None; servers.len()];
    let start = Instant::now();
    let mut sends = 0;
    let mut buf = [0u8; 576];
    loop {
        if sends == 0 || (sends <= RESEND_AT.len() && start.elapsed() >= RESEND_AT[sends - 1]) {
            for (i, s) in servers.iter().enumerate() {
                if let (Some(addr), None) = (s, seen[i]) {
                    // A failed send is the same as a lost one.
                    let _ = socket.send_to(&request(&ids[i]), addr);
                }
            }
            sends += 1;
        }
        let pending = servers.iter().zip(&seen).any(|(s, f)| s.is_some() && f.is_none());
        let left = ROUND.saturating_sub(start.elapsed());
        if !pending || left.is_zero() {
            return Ok(seen);
        }
        let next_send = RESEND_AT.get(sends - 1).map_or(left, |at| at.saturating_sub(start.elapsed()));
        socket.set_read_timeout(Some(left.min(next_send).max(Duration::from_millis(1)))).map_err(|e| e.to_string())?;
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                for (i, s) in servers.iter().enumerate() {
                    if *s == Some(from) && seen[i].is_none() {
                        seen[i] = parse_response(&buf[..n], &ids[i]);
                    }
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            // An ICMP error from one server shows up here on some systems. Keep waiting for the others.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
            Err(e) => return Err(format!("STUN: {e}")),
        }
    }
}

fn random_id() -> [u8; 12] {
    let mut id = [0u8; 12];
    getrandom::fill(&mut id).expect("system random number generator");
    id
}

/// A 20-byte binding request with no attributes.
pub fn request(id: &[u8; 12]) -> [u8; 20] {
    let mut r = [0u8; 20];
    r[..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    r[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    r[8..].copy_from_slice(id);
    r
}

/// The mapped IPv4 endpoint in a binding response to the request with `id`.
pub fn parse_response(data: &[u8], id: &[u8; 12]) -> Option<SocketAddrV4> {
    if data.len() < 20
        || u16::from_be_bytes([data[0], data[1]]) != BINDING_RESPONSE
        || data[4..8] != MAGIC_COOKIE.to_be_bytes()
        || &data[8..20] != id
    {
        return None;
    }
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let attrs = data.get(20..20 + len)?;
    let (mut xor_mapped, mut mapped) = (None, None);
    let mut at = 0;
    while at + 4 <= attrs.len() {
        let kind = u16::from_be_bytes([attrs[at], attrs[at + 1]]);
        let alen = u16::from_be_bytes([attrs[at + 2], attrs[at + 3]]) as usize;
        let Some(value) = attrs.get(at + 4..at + 4 + alen) else { break };
        match kind {
            XOR_MAPPED_ADDRESS => xor_mapped = ipv4(value, true),
            MAPPED_ADDRESS => mapped = ipv4(value, false),
            _ => {}
        }
        // Attributes are padded to 4 bytes.
        at += 4 + alen.div_ceil(4) * 4;
    }
    xor_mapped.or(mapped)
}

/// An IPv4 address attribute: reserved byte, family 0x01, port, address.
fn ipv4(v: &[u8], xor: bool) -> Option<SocketAddrV4> {
    if v.len() != 8 || v[1] != 0x01 {
        return None;
    }
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    let mut ip = u32::from_be_bytes([v[4], v[5], v[6], v[7]]);
    if xor {
        port ^= (MAGIC_COOKIE >> 16) as u16;
        ip ^= MAGIC_COOKIE;
    }
    Some(SocketAddrV4::new(Ipv4Addr::from(ip), port))
}

/// A binding response telling the requester the endpoint `to`. For test STUN servers.
pub fn response(request: &[u8], to: SocketAddr) -> Option<Vec<u8>> {
    let IpAddr::V4(ip) = to.ip() else { return None };
    if request.len() < 20 || request[..2] != BINDING_REQUEST.to_be_bytes() {
        return None;
    }
    let mut r = vec![0u8; 32];
    r[..2].copy_from_slice(&BINDING_RESPONSE.to_be_bytes());
    r[2..4].copy_from_slice(&12u16.to_be_bytes());
    r[4..20].copy_from_slice(&request[4..20]);
    r[20..22].copy_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
    r[22..24].copy_from_slice(&8u16.to_be_bytes());
    r[25] = 0x01;
    r[26..28].copy_from_slice(&(to.port() ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes());
    r[28..32].copy_from_slice(&(u32::from(ip) ^ MAGIC_COOKIE).to_be_bytes());
    Some(r)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::thread;

    /// RFC 5769 section 2.2: a response with XOR-MAPPED-ADDRESS 192.0.2.1:32853.
    const RFC5769_RESPONSE: [u8; 80] = [
        0x01, 0x01, 0x00, 0x3c, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae, //
        0x80, 0x22, 0x00, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x20, 0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x20, //
        0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43, //
        0x00, 0x08, 0x00, 0x14, 0x2b, 0x91, 0xf5, 0x99, 0xfd, 0x9e, 0x90, 0xc3, 0x8c, 0x74, 0x89, 0xf9, 0x2a, 0xf9, 0xba, 0x53, 0xf0, 0x6b, 0xe7, 0xd7, //
        0x80, 0x28, 0x00, 0x04, 0xc0, 0x7d, 0x4c, 0x96,
    ];
    const RFC5769_ID: [u8; 12] = [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];

    #[test]
    fn parses_the_rfc_5769_response() {
        assert_eq!(parse_response(&RFC5769_RESPONSE, &RFC5769_ID), Some("192.0.2.1:32853".parse().unwrap()));
    }

    #[test]
    fn rejects_other_responses() {
        let mut other_id = RFC5769_ID;
        other_id[0] ^= 1;
        assert_eq!(parse_response(&RFC5769_RESPONSE, &other_id), None, "another transaction");
        let mut bad_cookie = RFC5769_RESPONSE;
        bad_cookie[4] ^= 1;
        assert_eq!(parse_response(&bad_cookie, &RFC5769_ID), None);
        let mut ipv6 = RFC5769_RESPONSE;
        ipv6[41] = 0x02;
        assert_eq!(parse_response(&ipv6, &RFC5769_ID), None, "IPv6 family");
        assert_eq!(parse_response(&RFC5769_RESPONSE[..30], &RFC5769_ID), None, "truncated");
        let req = request(&RFC5769_ID);
        assert_eq!(parse_response(&req, &RFC5769_ID), None, "a request is not a response");
    }

    #[test]
    fn request_and_test_response_round_trip() {
        let id = random_id();
        let req = request(&id);
        assert_eq!(req.len(), 20);
        let resp = response(&req, "203.0.113.5:40000".parse().unwrap()).unwrap();
        assert_eq!(parse_response(&resp, &id), Some("203.0.113.5:40000".parse().unwrap()));
    }

    /// A STUN server on loopback that reports each request's source, with `shift` added to the port.
    pub(crate) fn fake_server(shift: u16) -> String {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 576];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let seen = SocketAddr::new(from.ip(), from.port().wrapping_add(shift));
                if let Some(r) = response(&buf[..n], seen) {
                    let _ = sock.send_to(&r, from);
                }
            }
        });
        addr.to_string()
    }

    fn silent() -> (UdpSocket, String) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let a = s.local_addr().unwrap().to_string();
        (s, a)
    }

    #[test]
    fn query_reports_how_the_nat_maps() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let me = match socket.local_addr().unwrap() {
            SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let (_quiet, quiet) = silent();

        let fixed = Servers { pair: [fake_server(0), fake_server(0)], fallback: quiet.clone() };
        assert_eq!(query(&socket, &fixed).unwrap(), Found { public: me, nat: Nat::Fixed });

        let varies = Servers { pair: [fake_server(0), fake_server(7)], fallback: quiet.clone() };
        assert_eq!(query(&socket, &varies).unwrap().nat, Nat::Varies);

        let one = Servers { pair: [quiet.clone(), fake_server(0)], fallback: quiet.clone() };
        assert_eq!(query(&socket, &one).unwrap(), Found { public: me, nat: Nat::Unknown });

        let fallback = Servers { pair: [quiet.clone(), "nonexistent.invalid:3478".into()], fallback: fake_server(0) };
        assert_eq!(query(&socket, &fallback).unwrap(), Found { public: me, nat: Nat::Unknown });

        let none = Servers { pair: [quiet.clone(), quiet.clone()], fallback: quiet };
        let started = Instant::now();
        assert!(query(&socket, &none).unwrap_err().contains("UDP is blocked"));
        assert!(started.elapsed() < ROUND * 2 + Duration::from_secs(1));
    }

    /// Asks the real servers. `cargo test -p beam-proto live_stun -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_stun() {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let d = Servers::default();
        for s in [&d.pair[0], &d.pair[1], &d.fallback] {
            let one = Servers { pair: [s.clone(), "nonexistent.invalid:1".into()], fallback: "nonexistent.invalid:1".into() };
            eprintln!("{s}: {:?}", query(&socket, &one).map(|f| f.nat));
        }
        eprintln!("default: {:?}", query(&socket, &d).map(|f| f.nat));
    }
}
