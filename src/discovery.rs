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

#[derive(Serialize, Deserialize)]
struct Beacon {
    app: String,
    id: String,
    name: String,
    port: u16,
}

#[derive(Clone)]
pub struct Peer {
    pub name: String,
    pub addr: SocketAddr,
    pub last_seen: Instant,
}

pub type Peers = Arc<Mutex<HashMap<String, Peer>>>;

/// What we announce. The name can change at runtime.
pub struct Me {
    pub id: String,
    pub name: Mutex<String>,
    pub port: u16,
}

/// Starts the beacon and listener threads. `extra_targets` returns contact and
/// manual addresses to unicast to; `on_peer` runs for every beacon received.
pub fn start(
    me: Arc<Me>,
    peers: Peers,
    extra_targets: impl Fn() -> Vec<IpAddr> + Send + 'static,
    on_peer: impl Fn(&str, &Peer) + Send + 'static,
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
            let beacon = Beacon { app: "beam".into(), id: me.id.clone(), name: me.name.lock().unwrap().clone(), port: me.port };
            let msg = serde_json::to_vec(&beacon).unwrap();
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
            if tick % SWEEP_EVERY == 0 {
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
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, from)) = recv.recv_from(&mut buf) else { continue };
            let Ok(b) = serde_json::from_slice::<Beacon>(&buf[..n]) else { continue };
            if b.app != "beam" || b.id == my_id {
                continue;
            }
            let peer = Peer { name: b.name, addr: SocketAddr::new(from.ip(), b.port), last_seen: Instant::now() };
            on_peer(&b.id, &peer);
            let is_new = peers.lock().unwrap().insert(b.id, peer).is_none();
            if is_new {
                // Answer right away so they see us without waiting for our next beacon.
                let beacon = Beacon { app: "beam".into(), id: reply_me.id.clone(), name: reply_me.name.lock().unwrap().clone(), port: reply_me.port };
                let _ = reply.send_to(&serde_json::to_vec(&beacon).unwrap(), &SocketAddr::new(from.ip(), PORT).into());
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
