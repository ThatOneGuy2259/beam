//! What `peers`, `send` and `receive` share: the open profile, a TCP listener,
//! and discovery running under this profile's identity. With `--server`, devices
//! on the discovery server's list are added to the devices heard on the LAN.

use beam_proto::discovery::{self, Me, Peer, Peers, PEER_TIMEOUT};
use crate::server::Server;
use beam_proto::net;
use beam_store::{Profile, State};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub struct Session {
    pub profile: Profile,
    pub state: Mutex<State>,
    pub me: Arc<Me>,
    pub peers: Peers,
    /// The discovery server, with `--server`.
    pub server: Option<Server>,
    /// IDs in `peers` whose address came from the discovery server, not a LAN beacon.
    remote: Arc<Mutex<HashSet<String>>>,
}

/// How often to fetch the server's list while a command runs.
const SERVER_REFRESH: Duration = Duration::from_secs(2);

impl Session {
    /// Opens the profile (taking its lock) and starts announcing ourselves.
    /// `extra_targets` are addresses to send beacons to directly, on top of
    /// saved contacts and the addresses added by hand in the app. `server` is
    /// the discovery server's URL, with `--server`.
    pub fn start(profile: &str, extra_targets: Vec<IpAddr>, server: Option<&str>) -> Result<(Arc<Session>, TcpListener), String> {
        let (profile, state, warning) = Profile::open(profile).map_err(|e| format!("cannot open profile \"{profile}\": {e}"))?;
        if let Some(w) = warning {
            eprintln!("beam: {w}");
        }
        // Beacons announce this port, so peers that see us can reach us.
        let listener = TcpListener::bind("0.0.0.0:0").map_err(|e| format!("cannot open a TCP port: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let me = Arc::new(Me { id: state.my_id.clone(), name: Mutex::new(state.my_name.clone()), port });

        let mut targets: Vec<IpAddr> = state.contacts.iter().filter_map(|c| c.addr.map(|a| a.ip())).collect();
        targets.extend(&state.manual_ips);
        targets.extend(extra_targets);
        let remote: Arc<Mutex<HashSet<String>>> = Arc::default();
        let server = server.map(Server::new);
        let session = Arc::new(Session { profile, state: Mutex::new(state), me, peers: Arc::default(), server, remote: remote.clone() });
        // A LAN beacon replaces the server's address for that device.
        let on_beacon = move |id: &str, _: &Peer| {
            remote.lock().unwrap().remove(id);
        };
        if let Err(e) = discovery::start(session.me.clone(), session.peers.clone(), move || targets.clone(), on_beacon) {
            eprintln!("beam: discovery unavailable ({e}). Only IP:PORT targets will work.");
        }
        if session.server.is_some() {
            let s = session.clone();
            thread::spawn(move || s.follow_server());
        }
        Ok((session, listener))
    }

    /// Adds the server's devices to `peers` every few seconds, for as long as the command runs.
    /// A device heard on the LAN keeps its LAN address.
    fn follow_server(&self) {
        let Some(server) = &self.server else { return };
        let mut failing = false;
        loop {
            match server.peers() {
                Ok(list) => {
                    failing = false;
                    let mut peers = self.peers.lock().unwrap();
                    let mut remote = self.remote.lock().unwrap();
                    for d in list.into_iter().filter(|d| d.id != self.me.id) {
                        let on_lan = peers.get(&d.id).is_some_and(|p| !remote.contains(&d.id) && p.last_seen.elapsed() < PEER_TIMEOUT);
                        if !on_lan {
                            let peer = Peer { name: d.name, addr: SocketAddr::new(d.ip, d.port), last_seen: Instant::now() };
                            peers.insert(d.id.clone(), peer);
                            remote.insert(d.id);
                        }
                    }
                }
                Err(e) if !failing => {
                    failing = true;
                    eprintln!("beam: discovery server unavailable: {e}");
                }
                Err(_) => {}
            }
            thread::sleep(SERVER_REFRESH);
        }
    }

    /// Whether the address we have for `id` came from the discovery server.
    pub fn via_server(&self, id: &str) -> bool {
        self.remote.lock().unwrap().contains(id)
    }

    /// Turns away anyone who tries to send to us, with a reason they see.
    /// For commands that announce themselves but don't receive.
    pub fn refuse_incoming(listener: TcpListener) {
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    if net::read_offer(&mut stream).is_ok() {
                        net::refuse(stream, "Beam isn't receiving on that device right now");
                    }
                });
            }
        });
    }

    /// Mutates the profile state, then saves it.
    pub fn update<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let mut s = self.state.lock().unwrap();
        let r = f(&mut s);
        if let Err(e) = self.profile.save(&s) {
            eprintln!("beam: could not save history: {e}");
        }
        r
    }

    /// Peers heard from recently, as (id, peer), sorted by name.
    pub fn online(&self) -> Vec<(String, Peer)> {
        let mut list: Vec<_> = self
            .peers
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, p)| p.last_seen.elapsed() < PEER_TIMEOUT)
            .map(|(id, p)| (id.clone(), p.clone()))
            .collect();
        list.sort_by(|a, b| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()).then(a.0.cmp(&b.0)));
        list
    }

    /// Whether `who` (a name or ID, as typed by the user) means the peer `id` called `name`.
    pub fn matches(&self, who: &str, id: &str, name: &str) -> bool {
        let who = who.trim().to_lowercase();
        let saved = self.state.lock().unwrap().contact(id).map(|c| c.name.to_lowercase());
        who == id || who == name.to_lowercase() || saved.is_some_and(|n| n == who)
    }
}

/// `beam peers`.
pub fn peers(profile: &str, wait: Duration, server: Option<&str>) -> Result<(), String> {
    let (session, listener) = Session::start(profile, Vec::new(), server)?;
    Session::refuse_incoming(listener);
    eprintln!("Looking for Beam devices for {}s…", wait.as_secs());
    thread::sleep(wait);

    let online = session.online();
    if online.is_empty() {
        eprintln!("No Beam devices found. If you know someone's IP address, try `beam send <IP> …`.");
        return Ok(());
    }
    let state = session.state.lock().unwrap();
    let rows: Vec<[String; 4]> = online
        .iter()
        .map(|(id, p)| {
            let saved = if state.contact(id).is_some() { "contact" } else { "new" };
            let saved = if session.via_server(id) { format!("{saved}, via server") } else { saved.to_string() };
            [p.name.clone(), p.addr.to_string(), id.clone(), saved]
        })
        .collect();
    let header = ["NAME", "ADDRESS", "ID", ""].map(String::from);
    let width = |col: usize| rows.iter().chain([&header]).map(|r| r[col].chars().count()).max().unwrap_or(0);
    let (w0, w1, w2) = (width(0), width(1), width(2));
    for r in std::iter::once(&header).chain(&rows) {
        let line = format!("{:<w0$}  {:<w1$}  {:<w2$}  {}", r[0], r[1], r[2], r[3]);
        println!("{}", line.trim_end());
    }
    Ok(())
}

/// What the user typed to say who to send to.
pub enum Target {
    Addr(SocketAddr),
    Ip(IpAddr),
    Name(String),
}

impl Target {
    pub fn parse(s: &str) -> Target {
        if let Ok(a) = s.parse() {
            Target::Addr(a)
        } else if let Ok(ip) = s.parse() {
            Target::Ip(ip)
        } else {
            Target::Name(s.trim().to_string())
        }
    }
}

/// A peer to send to. `id` is None for an IP:PORT that never sent a beacon.
pub struct Found {
    pub id: Option<String>,
    pub name: String,
    pub addr: SocketAddr,
    /// The address came from the discovery server, not the LAN.
    pub via_server: bool,
}

/// How long to keep listening once a name matches, so a second device with the
/// same name can show up and make the name ambiguous. Beacons come every second.
const SETTLE: Duration = Duration::from_millis(1200);

/// Finds the peer `target` names, listening for up to `wait`.
pub fn find(session: &Session, target: &Target, wait: Duration) -> Result<Found, String> {
    let deadline = Instant::now() + wait;
    if let Target::Addr(addr) = target {
        // A beacon tells us who is at this address, for the history. Don't wait
        // long for one: IP:PORT is for networks where beacons don't get through.
        let until = Instant::now() + wait.min(Duration::from_secs(2));
        loop {
            if let Some((id, p)) = session.online().into_iter().find(|(_, p)| p.addr == *addr) {
                return Ok(Found { via_server: session.via_server(&id), id: Some(id), name: p.name, addr: *addr });
            }
            if Instant::now() >= until {
                return Ok(Found { id: None, name: addr.to_string(), addr: *addr, via_server: false });
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    let mut first_match: Option<Instant> = None;
    loop {
        let online = session.online();
        let matches: Vec<&(String, Peer)> = online
            .iter()
            .filter(|(id, p)| match target {
                Target::Ip(ip) => p.addr.ip() == *ip,
                Target::Name(who) => session.matches(who, id, &p.name),
                Target::Addr(_) => unreachable!(),
            })
            .collect();
        // An exact ID is unique: no need to wait for more.
        let exact = matches.iter().find(|(id, _)| matches!(target, Target::Name(who) if who == id));
        if let Some((id, p)) = exact {
            return Ok(Found { id: Some(id.clone()), name: p.name.clone(), addr: p.addr, via_server: session.via_server(id) });
        }
        if !matches.is_empty() {
            first_match.get_or_insert_with(Instant::now);
        }
        let settled = first_match.is_some_and(|t| t.elapsed() >= SETTLE);
        if settled || Instant::now() >= deadline {
            return match matches.as_slice() {
                [(id, p)] => Ok(Found { id: Some(id.clone()), name: p.name.clone(), addr: p.addr, via_server: session.via_server(id) }),
                [] => Err(not_found(session, target, wait)),
                several => {
                    let list: Vec<String> = several.iter().map(|(id, p)| format!("  {}  {}  {id}", p.name, p.addr)).collect();
                    Err(format!("more than one device matches. Use an ID instead:\n{}", list.join("\n")))
                }
            };
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn not_found(session: &Session, target: &Target, wait: Duration) -> String {
    let secs = wait.as_secs();
    match target {
        Target::Ip(ip) => format!("no Beam device answered from {ip} within {secs}s. Is Beam running there?"),
        Target::Name(who) => {
            let state = session.state.lock().unwrap();
            let saved = state.contacts.iter().any(|c| c.id == *who || c.name.to_lowercase() == who.to_lowercase());
            if saved {
                format!("\"{who}\" is a saved contact but didn't answer within {secs}s. Is Beam running there?")
            } else {
                format!("no Beam device called \"{who}\" answered within {secs}s. Run `beam peers` to see who is around, or use an IP address.")
            }
        }
        Target::Addr(_) => unreachable!(),
    }
}
