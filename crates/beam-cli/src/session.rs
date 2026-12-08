//! What `peers`, `send`, `receive` and `verify` share: the open profile, a TCP
//! listener, and discovery running under this profile's identity. With
//! `--server`, devices on the discovery server's list join the devices heard on
//! the LAN. Like a beacon, a server entry is only a hint: the transfer's
//! handshake proves the key.

use beam_proto::auth::error_code;
use beam_proto::discovery::{self, Me, Peer, Peers, PEER_TIMEOUT};
use beam_proto::discovery_server::{self, Server};
use beam_proto::identity::PublicKey;
use beam_proto::net::{self, ReplayCache};
use beam_proto::{punch, stun};
use beam_store::{DialPlan, Profile, State};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub struct Session {
    pub profile: Profile,
    pub state: Mutex<State>,
    pub me: Arc<Me>,
    pub peers: Peers,
    pub replay: ReplayCache,
    /// The discovery server, with `--server`.
    pub server: Option<Server>,
    /// The server's latest list, by ID. A device heard on the LAN keeps its LAN entry.
    from_server: Mutex<HashMap<String, Peer>>,
    /// Hole punching's time limits and STUN servers.
    pub punch: punch::Config,
    /// The punch requests `receive` has answered.
    pub answering: punch::Answering,
}

/// The hole punching settings. `BEAM_STUN`, three comma-separated `host:port`
/// STUN servers, replaces the public ones, so tests can use their own.
fn punch_config() -> punch::Config {
    let mut cfg = punch::Config::default();
    if let Some(list) = std::env::var("BEAM_STUN").ok()
        && let [a, b, c] = list.split(',').map(str::to_string).collect::<Vec<_>>().as_slice()
    {
        cfg.stun = stun::Servers { pair: [a.clone(), b.clone()], fallback: c.clone() };
    }
    cfg
}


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
        let me = Arc::new(Me { id: state.my_id.clone(), key: *profile.identity.public(), name: Mutex::new(state.my_name.clone()), port });

        let mut targets: Vec<IpAddr> = state.contacts.iter().filter_map(|c| c.addr.map(|a| a.ip())).collect();
        targets.extend(&state.manual_ips);
        targets.extend(extra_targets);
        let session = Arc::new(Session {
            profile,
            state: Mutex::new(state),
            me,
            peers: Arc::default(),
            replay: ReplayCache::default(),
            server: server.map(Server::new),
            from_server: Mutex::default(),
            punch: punch_config(),
            answering: punch::Answering::default(),
        });
        if let Err(e) = discovery::start(session.me.clone(), session.peers.clone(), move || targets.clone(), || ()) {
            eprintln!("beam: discovery unavailable ({e}). Only saved contacts' last addresses will work.");
        }
        if session.server.is_some() {
            let s = session.clone();
            thread::spawn(move || s.follow_server());
        }
        Ok((session, listener))
    }

    /// Replaces `from_server` with the server's list every few seconds, for as long as the command runs.
    fn follow_server(&self) {
        let Some(server) = &self.server else { return };
        let mut failing = false;
        loop {
            match server.peers() {
                Ok(list) => {
                    failing = false;
                    *self.from_server.lock().unwrap() = discovery_server::decode(list, &self.me.id);
                }
                Err(e) if !failing => {
                    failing = true;
                    eprintln!("beam: discovery server unavailable: {e}");
                }
                Err(_) => {}
            }
            thread::sleep(discovery_server::REFRESH_EVERY);
        }
    }

    /// Whether `id` is on the discovery server's latest list.
    pub fn on_server(&self, id: &str) -> bool {
        self.from_server.lock().unwrap().contains_key(id)
    }

    /// Whether `id` is known only from the discovery server, not from the LAN.
    pub fn via_server(&self, id: &str) -> bool {
        let on_lan = self.peers.lock().unwrap().get(id).is_some_and(|p| p.last_seen.elapsed() < PEER_TIMEOUT);
        !on_lan && self.from_server.lock().unwrap().contains_key(id)
    }

    /// Turns away anyone who tries to send to us, with a reason they see.
    /// For commands that announce themselves but don't receive.
    pub fn refuse_incoming(self: &Arc<Self>, listener: TcpListener) {
        let session = self.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let session = session.clone();
                thread::spawn(move || {
                    match net::read_incoming(&session.profile.identity, &session.replay, stream) {
                        Ok(net::Incoming::Offer(p)) => net::refuse(*p, error_code::BUSY, "Beam isn't receiving on that device right now"),
                        Ok(net::Incoming::Pairing(req)) => req.refuse(&session.profile.identity),
                        Err(_) => {}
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
            eprintln!("beam: could not save history: {e}. Recent messages and new contacts will be lost.");
        }
        r
    }

    /// Peers heard from recently, as (id, peer), sorted by name. With
    /// `--server`, devices on the server's list that weren't heard on the LAN are added.
    pub fn online(&self) -> Vec<(String, Peer)> {
        let mut list: Vec<_> = self
            .peers
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, p)| p.last_seen.elapsed() < PEER_TIMEOUT)
            .map(|(id, p)| (id.clone(), p.clone()))
            .collect();
        let remote: Vec<_> = self
            .from_server
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, p)| p.last_seen.elapsed() < PEER_TIMEOUT && !list.iter().any(|(lan, _)| lan == *id))
            .map(|(id, p)| (id.clone(), p.clone()))
            .collect();
        list.extend(remote);
        list.sort_by(|a, b| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()).then(a.0.cmp(&b.0)));
        list
    }

    /// Whether `who` (a name or ID, as typed by the user) means the peer `id`
    /// called `name`. A pinned contact matches by its saved name, not by the
    /// name its beacon claims; a device that isn't a contact matches by the
    /// beacon name.
    pub fn matches(&self, who: &str, id: &str, name: &str) -> bool {
        let who = who.trim().to_lowercase();
        if who == id {
            return true;
        }
        match self.state.lock().unwrap().contact(id) {
            Some(c) => c.name.to_lowercase() == who,
            None => name.to_lowercase() == who,
        }
    }

    /// "verified", "known (TOFU)" or "new device", for `key`.
    pub fn trust_label(&self, key: &PublicKey) -> &'static str {
        match self.state.lock().unwrap().pinned(key) {
            Some(c) if c.verified => "verified",
            Some(_) => "known (TOFU)",
            None => "new device",
        }
    }
}

/// A short, stable tag for a key, to tell apart devices with the same name.
pub fn key_tag(key: &PublicKey) -> String {
    key.peer_id()[..8].to_string()
}

/// `beam peers`.
pub fn peers(profile: &str, wait: Duration, server: Option<&str>) -> Result<(), String> {
    let (session, listener) = Session::start(profile, Vec::new(), server)?;
    session.refuse_incoming(listener);
    eprintln!("Looking for Beam devices for {}s…", wait.as_secs());
    thread::sleep(wait);

    let online = session.online();
    if online.is_empty() {
        eprintln!("No Beam devices found. If you know someone's IP address, try `beam send <IP> …`.");
        return Ok(());
    }
    let state = session.state.lock().unwrap();
    let mut warnings = Vec::new();
    let rows: Vec<[String; 4]> = online
        .iter()
        .map(|(id, p)| {
            let trust = match state.pinned(&p.key) {
                Some(c) if c.verified => "verified",
                Some(_) => "contact",
                None => "new",
            };
            // A saved contact shows under its saved name.
            let name = state.pinned(&p.key).map(|c| c.name.clone()).unwrap_or_else(|| p.name.clone());
            if trust == "new" && state.contacts.iter().any(|c| c.name.to_lowercase() == p.name.to_lowercase()) {
                warnings.push(format!(
                    "\"{}\" ({id}) has the same name as a saved contact but a different key: their device with a changed key, or a different device.",
                    p.name
                ));
            }
            let trust = if session.via_server(id) { format!("{trust}, via server") } else { trust.to_string() };
            [name, p.addr.to_string(), id.clone(), trust]
        })
        .collect();
    let header = ["NAME", "ADDRESS", "ID", ""].map(String::from);
    let width = |col: usize| rows.iter().chain([&header]).map(|r| r[col].chars().count()).max().unwrap_or(0);
    let (w0, w1, w2) = (width(0), width(1), width(2));
    for r in std::iter::once(&header).chain(&rows) {
        let line = format!("{:<w0$}  {:<w1$}  {:<w2$}  {}", r[0], r[1], r[2], r[3]);
        println!("{}", line.trim_end());
    }
    for w in warnings {
        eprintln!("Warning: {w}");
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

/// A peer to send to: its ID, and who and where to dial (see `State::dial_plan`).
pub struct Found {
    pub id: String,
    pub plan: DialPlan,
    /// The address came from the discovery server, not the LAN.
    pub via_server: bool,
}

/// How long to keep listening once a name matches, so a second device with the
/// same name can show up and make the name ambiguous. Beacons come every second.
const SETTLE: Duration = Duration::from_millis(1200);

/// Finds the peer `target` names, listening for up to `wait`. The key to send
/// to is the pinned key of a saved contact, or the key from a beacon for a
/// device that isn't one yet. An address alone never supplies a key.
pub fn find(session: &Session, target: &Target, wait: Duration) -> Result<Found, String> {
    let deadline = Instant::now() + wait;
    let resolve = |id: &str, beacon: Option<&Peer>| -> Result<Found, String> {
        let plan = session.state.lock().unwrap().dial_plan(id, beacon.map(|p| (&p.key, p.addr, p.name.as_str())))?;
        Ok(Found { id: id.to_string(), plan, via_server: beacon.is_some() && session.via_server(id) })
    };

    if let Target::Addr(addr) = target {
        loop {
            if let Some((id, p)) = session.online().into_iter().find(|(_, p)| p.addr == *addr) {
                return resolve(&id, Some(&p));
            }
            if Instant::now() >= deadline {
                // A saved contact last reached at this address still has a pinned key.
                let id = session.state.lock().unwrap().contacts.iter().find(|c| c.addr == Some(*addr) && !c.archived()).map(|c| c.id.clone());
                return match id {
                    Some(id) => resolve(&id, None),
                    None => Err(format!(
                        "no Beam device announced itself from {addr} within {}s, so its key is unknown. Beam only sends to a device whose key it has.",
                        wait.as_secs()
                    )),
                };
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
        if let Some((id, p)) = matches.iter().find(|(id, _)| matches!(target, Target::Name(who) if who == id)) {
            return resolve(id, Some(p));
        }
        if !matches.is_empty() {
            first_match.get_or_insert_with(Instant::now);
        }
        let settled = first_match.is_some_and(|t| t.elapsed() >= SETTLE);
        if settled || Instant::now() >= deadline {
            return match matches.as_slice() {
                [(id, p)] => resolve(id, Some(p)),
                [] => saved_contact(session, target).map_or_else(|| Err(not_found(session, target, wait)), |id| resolve(&id, None)),
                several => {
                    let list: Vec<String> = several.iter().map(|(id, p)| format!("  {}  {}  {id}", p.name, p.addr)).collect();
                    Err(format!("more than one device matches. Use an ID instead:\n{}", list.join("\n")))
                }
            };
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// A saved contact `target` names, for when no beacon answered: its last
/// authenticated address may still work.
fn saved_contact(session: &Session, target: &Target) -> Option<String> {
    let state = session.state.lock().unwrap();
    let hits: Vec<&beam_store::Contact> = state
        .contacts
        .iter()
        .filter(|c| match target {
            Target::Name(who) => c.id == *who || c.name.to_lowercase() == who.to_lowercase(),
            Target::Ip(ip) => c.addr.is_some_and(|a| a.ip() == *ip),
            Target::Addr(_) => false,
        })
        .collect();
    match hits.as_slice() {
        // An archived contact gives dial_plan's "needs re-pairing" error.
        [c] if c.addr.is_some() || c.archived() => Some(c.id.clone()),
        _ => None,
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
