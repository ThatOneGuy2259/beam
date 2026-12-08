//! LAN discovery. Each instance sends a small JSON beacon to UDP port 47999
//! once a second, over every route that might reach another Beam:
//!
//! - multicast to 239.255.42.99 on every IPv4 interface (also finds other
//!   profiles on this machine, via multicast loopback);
//! - the subnet broadcast address of every interface;
//! - unicast to every peer we have heard from, every saved contact and every
//!   address typed in by hand;
//! - every 10 seconds, unicast to each host on our own subnets (only for
//!   subnets of /22 or smaller, so at most ~1000 tiny packets).
//!
//! Many Wi-Fi networks drop multicast and broadcast between clients. Unicast
//! still gets through, and because a peer that hears us starts unicasting back,
//! one direction getting through is enough for both sides to see each other.
//!
//! A BEAM02 beacon carries the device's static public key, and its ID must be
//! derived from that key. A valid beacon is still only a routing hint: anyone
//! can copy one and lie about the address. It never changes saved state, and a
//! transfer only trusts the key after the Noise handshake proves it.

use crate::identity::{self, PublicKey};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 42, 99);
pub const PORT: u16 = 47999;
const INTERVAL: Duration = Duration::from_millis(1000);
const SWEEP_EVERY: u32 = 10;
pub const PEER_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest beacon we send or accept.
pub const MAX_BEACON: usize = 1200;
pub const MAX_NAME: usize = 128;
const VERSION: u32 = 2;
/// Bound on remembered discovery candidates, so beacon floods can't grow memory.
const MAX_PEERS: usize = 256;

#[derive(Serialize, Deserialize)]
struct Beacon {
    app: String,
    v: u32,
    id: String,
    name: String,
    port: u16,
    static_pub: String,
}

/// A device seen through discovery: a hint, not a trusted identity.
#[derive(Clone, Debug)]
pub struct Peer {
    pub name: String,
    pub key: PublicKey,
    pub addr: SocketAddr,
    pub last_seen: Instant,
}

pub type Peers = Arc<Mutex<HashMap<String, Peer>>>;

/// What we announce. The name can change at runtime.
pub struct Me {
    pub id: String,
    pub key: PublicKey,
    pub name: Mutex<String>,
    pub port: u16,
}

/// The one encoder for periodic announcements and immediate replies.
pub fn encode_beacon(me: &Me) -> Vec<u8> {
    let mut name = me.name.lock().unwrap().clone();
    truncate_utf8(&mut name, MAX_NAME);
    let b = Beacon { app: "beam".into(), v: VERSION, id: me.id.clone(), name, port: me.port, static_pub: me.key.to_hex() };
    let msg = serde_json::to_vec(&b).unwrap();
    debug_assert!(msg.len() <= MAX_BEACON);
    msg
}

/// Validates a datagram and returns the advertised ID and peer. `from` is the
/// UDP source; the advertised TCP port is combined with its IP. Returns `None`
/// for anything other than a well-formed v2 beacon from another device.
pub fn decode_beacon(data: &[u8], from: SocketAddr, my_id: &str) -> Option<(String, Peer)> {
    if data.len() > MAX_BEACON {
        return None;
    }
    let b: Beacon = serde_json::from_slice(data).ok()?;
    if b.app != "beam" || b.v != VERSION || b.port == 0 || b.name.len() > MAX_NAME {
        return None;
    }
    let key = identity::decode_public_key(&b.static_pub).ok()?;
    if key.peer_id() != b.id || b.id == my_id {
        return None;
    }
    Some((b.id, Peer { name: b.name, key, addr: SocketAddr::new(from.ip(), b.port), last_seen: Instant::now() }))
}

/// Records a candidate. Returns true if it was not known before. When the
/// table is full, stale entries are dropped first; if none are stale, the new
/// candidate is ignored so known devices can't be displaced.
pub fn remember(peers: &Peers, id: String, peer: Peer) -> bool {
    let mut map = peers.lock().unwrap();
    if !map.contains_key(&id) && map.len() >= MAX_PEERS {
        map.retain(|_, p| p.last_seen.elapsed() < PEER_TIMEOUT);
        if map.len() >= MAX_PEERS {
            return false;
        }
    }
    map.insert(id, peer).is_none()
}

fn truncate_utf8(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

/// Starts the beacon and listener threads. `extra_targets` returns contact and
/// manual addresses to unicast to; `on_new_peer` runs when a device first appears.
pub fn start(
    me: Arc<Me>,
    peers: Peers,
    extra_targets: impl Fn() -> Vec<IpAddr> + Send + 'static,
    on_new_peer: impl Fn() + Send + 'static,
) -> std::io::Result<()> {
    let recv = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    recv.set_reuse_address(true)?;
    recv.set_reuse_port(true)?;
    recv.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT).into())?;
    for ip in std::iter::once(Ipv4Addr::LOCALHOST).chain(interfaces().into_iter().map(|i| i.ip)) {
        let _ = recv.join_multicast_v4(&GROUP, &ip);
    }
    let recv: UdpSocket = recv.into();

    let send = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    send.set_broadcast(true)?;
    send.set_multicast_loop_v4(true)?;
    send.set_multicast_ttl_v4(1)?;
    send.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;

    let send_peers = peers.clone();
    let my_id = me.id.clone();
    let reply = send.try_clone()?;
    let reply_me = me.clone();
    thread::spawn(move || {
        let mut tick = 0u32;
        loop {
            let msg = encode_beacon(&me);
            let to = |ip: Ipv4Addr| SocketAddrV4::new(ip, PORT).into();
            let ifaces = interfaces();

            for ip in std::iter::once(Ipv4Addr::LOCALHOST).chain(ifaces.iter().map(|i| i.ip)) {
                if send.set_multicast_if_v4(&ip).is_ok() {
                    let _ = send.send_to(&msg, &to(GROUP));
                }
            }
            for i in &ifaces {
                let _ = send.send_to(&msg, &to(i.broadcast));
            }
            let mut targets: Vec<IpAddr> = send_peers.lock().unwrap().values().map(|p| p.addr.ip()).collect();
            targets.extend(extra_targets());
            targets.sort();
            targets.dedup();
            for ip in targets {
                if let IpAddr::V4(v4) = ip {
                    let _ = send.send_to(&msg, &to(v4));
                }
            }
            if tick.is_multiple_of(SWEEP_EVERY) {
                for i in ifaces.iter().filter(|i| i.prefix >= 22) {
                    let net = u32::from(i.ip) & u32::from(i.mask);
                    let hosts = !u32::from(i.mask);
                    for h in 1..hosts {
                        let ip = Ipv4Addr::from(net | h);
                        if ip != i.ip {
                            let _ = send.send_to(&msg, &to(ip));
                        }
                        if h % 32 == 0 {
                            thread::sleep(Duration::from_millis(5)); // spread the sweep out
                        }
                    }
                }
            }
            tick = tick.wrapping_add(1);
            thread::sleep(INTERVAL);
        }
    });

    thread::spawn(move || {
        // Bigger than MAX_BEACON, so an oversize datagram is seen as oversize, not truncated into range.
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, from)) = recv.recv_from(&mut buf) else { continue };
            let Some((id, peer)) = decode_beacon(&buf[..n], from, &my_id) else { continue };
            if remember(&peers, id, peer) {
                on_new_peer();
                // Answer right away so they see us without waiting for our next beacon.
                let _ = reply.send_to(&encode_beacon(&reply_me), &SocketAddr::new(from.ip(), PORT).into());
            }
        }
    });
    Ok(())
}

struct Iface {
    ip: Ipv4Addr,
    mask: Ipv4Addr,
    prefix: u8,
    broadcast: Ipv4Addr,
}

/// Up, non-loopback IPv4 interfaces with a broadcast address (skips VPN tunnels).
fn interfaces() -> Vec<Iface> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.is_loopback())
        .filter_map(|i| match i.addr {
            if_addrs::IfAddr::V4(v4) => Some(Iface {
                ip: v4.ip,
                mask: v4.netmask,
                prefix: v4.prefixlen,
                broadcast: v4.broadcast?,
            }),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityKeypair;

    fn me(id: &IdentityKeypair, name: &str) -> Me {
        Me { id: id.peer_id(), key: *id.public(), name: Mutex::new(name.into()), port: 4242 }
    }

    const FROM: &str = "10.0.0.7:5555";

    #[test]
    fn beacon_roundtrip_uses_source_ip_and_advertised_port() {
        let them = IdentityKeypair::generate();
        let msg = encode_beacon(&me(&them, "Laptop"));
        let v: serde_json::Value = serde_json::from_slice(&msg).unwrap();
        assert_eq!(v["v"], 2);
        assert_eq!(v["static_pub"], them.public().to_hex());
        let (id, peer) = decode_beacon(&msg, FROM.parse().unwrap(), "me").unwrap();
        assert_eq!(id, them.peer_id());
        assert_eq!(peer.key, *them.public());
        assert_eq!(peer.addr, "10.0.0.7:4242".parse().unwrap());
        assert_eq!(peer.name, "Laptop");
    }

    #[test]
    fn invalid_beacons_are_ignored() {
        let them = IdentityKeypair::generate();
        let other = IdentityKeypair::generate();
        let good: serde_json::Value = serde_json::from_slice(&encode_beacon(&me(&them, "x"))).unwrap();
        let from = FROM.parse().unwrap();
        let try_with = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = good.clone();
            f(&mut v);
            decode_beacon(&serde_json::to_vec(&v).unwrap(), from, "me")
        };
        assert!(try_with(&|_| ()).is_some());
        // Claimed ID with a different key: ID validation fails.
        assert!(try_with(&|v| v["static_pub"] = other.public().to_hex().into()).is_none());
        assert!(try_with(&|v| v["id"] = other.peer_id().into()).is_none());
        assert!(try_with(&|v| v["v"] = 1.into()).is_none());
        assert!(try_with(&|v| v["app"] = "other".into()).is_none());
        assert!(try_with(&|v| v["port"] = 0.into()).is_none());
        assert!(try_with(&|v| v["port"] = 70000.into()).is_none());
        assert!(try_with(&|v| v["name"] = "n".repeat(129).into()).is_none());
        assert!(try_with(&|v| v["static_pub"] = them.public().to_hex().to_uppercase().into()).is_none());
        assert!(try_with(&|v| { v.as_object_mut().unwrap().remove("static_pub"); }).is_none());
        // v1 beacons are ignored.
        let v1 = format!(r#"{{"app":"beam","id":"{}","name":"x","port":1}}"#, them.peer_id());
        assert!(decode_beacon(v1.as_bytes(), from, "me").is_none());
        // Self, malformed JSON, oversize datagram.
        assert!(decode_beacon(&encode_beacon(&me(&them, "x")), from, &them.peer_id()).is_none());
        assert!(decode_beacon(b"{not json", from, "me").is_none());
        let mut big = serde_json::to_vec(&good).unwrap();
        big.extend(std::iter::repeat_n(b' ', MAX_BEACON));
        assert!(decode_beacon(&big, from, "me").is_none());
    }

    #[test]
    fn long_names_are_truncated_on_send() {
        let them = IdentityKeypair::generate();
        let msg = encode_beacon(&me(&them, &"é".repeat(100)));
        assert!(msg.len() <= MAX_BEACON);
        let (_, peer) = decode_beacon(&msg, FROM.parse().unwrap(), "me").unwrap();
        assert_eq!(peer.name.len(), 128);
    }

    #[test]
    fn peer_table_is_bounded_and_keeps_live_entries() {
        let peers: Peers = Arc::default();
        let key = *IdentityKeypair::generate().public();
        let peer = |ago: Duration| Peer { name: "p".into(), key, addr: FROM.parse().unwrap(), last_seen: Instant::now() - ago };
        for i in 0..MAX_PEERS {
            assert!(remember(&peers, format!("live{i}"), peer(Duration::ZERO)));
        }
        assert!(!remember(&peers, "flood".into(), peer(Duration::ZERO)), "a full table of live peers is not displaced");
        assert_eq!(peers.lock().unwrap().len(), MAX_PEERS);
        // Refreshing a known peer always works.
        assert!(!remember(&peers, "live0".into(), peer(Duration::ZERO)));
        // Stale entries make room.
        peers.lock().unwrap().get_mut("live1").unwrap().last_seen -= PEER_TIMEOUT * 2;
        assert!(remember(&peers, "newcomer".into(), peer(Duration::ZERO)));
        assert!(!peers.lock().unwrap().contains_key("live1"));
    }
}
