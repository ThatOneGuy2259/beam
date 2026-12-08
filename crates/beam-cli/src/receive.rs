//! `beam receive`.

use crate::rooms;
use crate::session::{self, Session};
use crate::term::{human_bytes, Progress, Prompter};
use beam_proto::auth::error_code;
use beam_proto::discovery::{self, Peer};
use beam_proto::identity::PublicKey;
use beam_proto::net::{self, Conn, OfferKind, Received};
use beam_proto::punch;
use beam_store::{Body, State, Status};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

/// Most incoming connections handled at once; more are dropped.
const MAX_CONNECTIONS: usize = 64;
/// Most offers waiting for a decision at once, as in the app; more get "busy".
const MAX_PROMPTS: usize = 16;
/// Offers asked about and not yet decided.
static PROMPTS: AtomicUsize = AtomicUsize::new(0);
const BLOCKED_REASON: &str = "this device only accepts known contacts";

pub fn run(profile: &str, accept_from: Vec<String>, accept_room: Vec<String>, server: Option<&str>) -> Result<(), String> {
    let (session, listener) = Session::start(profile, Vec::new(), server)?;
    // Resolved once, to exact keys: a name never authorizes anything by itself.
    let trusted = Arc::new(resolve_accept_from(&session.state.lock().unwrap(), &accept_from)?);
    // Rooms are resolved to IDs; their members are checked by key on each offer.
    let trusted_rooms = {
        let s = session.state.lock().unwrap();
        let ids = accept_room.iter().map(|r| rooms::resolve(&s, r).map_err(|e| format!("--accept-room {r}: {e}"))).collect::<Result<Vec<_>, _>>()?;
        Arc::new(ids)
    };
    let prompter = Prompter::new(net::DECISION_WINDOW);
    eprintln!(
        "Receiving as \"{}\" (ID {}) on port {}, profile \"{profile}\". Press Ctrl-C to stop.",
        session.me.name.lock().unwrap(),
        session.me.id,
        session.me.port
    );
    eprintln!("This device's key: {}", session.me.key.to_hex());
    if session.state.lock().unwrap().only_accept_from_contacts {
        eprintln!("Only accepting from saved contacts (`beam contacts-only off` to change).");
    }
    if !trusted.is_empty() {
        eprintln!("Accepting without asking from: {}.", accept_from.join(", "));
    }
    if !trusted_rooms.is_empty() {
        let s = session.state.lock().unwrap();
        let names: Vec<&str> = trusted_rooms.iter().filter_map(|id| s.room(id)).map(|r| r.name.as_str()).collect();
        eprintln!("Accepting files and messages without asking from the members of: {}.", names.join(", "));
    }
    let _forward = if session.server.is_some() {
        let (s, p, t, r, name) = (session.clone(), prompter.clone(), trusted.clone(), trusted_rooms.clone(), profile.to_string());
        thread::spawn(move || answer_punches(&s, &p, &t, &r, &name));
        Some(list_on_server(&session)?)
    } else {
        None
    };
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if active.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let (session, prompter, trusted, trusted_rooms, active) = (session.clone(), prompter.clone(), trusted.clone(), trusted_rooms.clone(), active.clone());
        let profile = profile.to_string();
        thread::spawn(move || {
            handle(&session, &prompter, &trusted, &trusted_rooms, &profile, stream);
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Err("stopped listening for connections".into())
}

/// Asks the router to forward our port and keeps this device listed on the
/// discovery server until the process ends. The router's forward is removed
/// when the returned guard is dropped, or on Ctrl-C.
pub(crate) fn list_on_server(session: &Arc<Session>) -> Result<Forward, String> {
    let mapper = Arc::new(beam_proto::port_mapping::PortMapper::start(session.me.port));
    let forward = Forward(mapper.clone());
    let m = mapper.clone();
    // Ctrl-C, kill or a closed terminal ends the process without running destructors,
    // so remove the router's forward here. Otherwise the router keeps it until the lease runs out.
    ctrlc::set_handler(move || {
        m.stop();
        std::process::exit(130);
    })
    .map_err(|e| format!("cannot handle Ctrl-C: {e}"))?;
    let s = session.clone();
    thread::spawn(move || keep_registered(&s, &mapper));
    Ok(forward)
}

/// Removes the router's forward when dropped. The command that listed the
/// device holds it until it returns, on success or error.
pub(crate) struct Forward(Arc<beam_proto::port_mapping::PortMapper>);

impl Drop for Forward {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Asks the router to forward our port, and keeps us registered with the
/// discovery server: every 20 seconds, and at once when the forwarded port changes.
fn keep_registered(session: &Session, mapper: &beam_proto::port_mapping::PortMapper) {
    use beam_proto::discovery_server::{advertised_port, reachability, REREGISTER_EVERY};
    let Some(server) = &session.server else { return };
    eprintln!("Listing this device on {}, where anyone can read its name, key and public IP address.", server.url);
    let mut last: Option<(Instant, u16)> = None;
    let mut said = String::new();
    loop {
        let port = advertised_port(session.me.port, mapper);
        if last.is_none_or(|(at, p)| p != port || at.elapsed() >= REREGISTER_EVERY) {
            last = Some((Instant::now(), port));
            let line = match server.register(&session.me, port) {
                Ok(ip) => reachability(ip, session.me.port, mapper.current(), mapper.last_error()),
                Err(e) => format!("beam: cannot register with the discovery server: {e}"),
            };
            // Say what changed, not every attempt.
            if line != said {
                eprintln!("{line}");
                said = line;
            }
        }
        thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// Turns each `--accept-from` value into the key of exactly one pinned contact,
/// matched by ID, saved name or last address. Unknown, archived and ambiguous
/// values are errors, so a typo can't silently trust someone else.
pub fn resolve_accept_from(state: &State, entries: &[String]) -> Result<Vec<PublicKey>, String> {
    entries
        .iter()
        .map(|who| {
            let w = who.trim();
            let ip: Option<IpAddr> = w.parse().ok();
            let hits: Vec<_> = state
                .contacts
                .iter()
                .filter(|c| c.id == w || c.name.to_lowercase() == w.to_lowercase() || (ip.is_some() && c.addr.map(|a| a.ip()) == ip))
                .collect();
            match hits.as_slice() {
                [] => Err(format!("--accept-from {who}: no saved contact has that name, ID or address. Exchange something with it first, or run `beam verify`.")),
                [c] => c.key().ok_or_else(|| format!("--accept-from {who}: {} needs re-pairing, so its identity can't be checked.", c.name)),
                several => {
                    let list: Vec<String> = several.iter().map(|c| format!("  {}  {}", c.name, c.id)).collect();
                    Err(format!("--accept-from {who}: more than one contact matches. Use an ID instead:\n{}", list.join("\n")))
                }
            }
        })
        .collect()
}

/// Reads this device's mailbox on the discovery server and answers each punch
/// request, so devices that can't reach the forwarded port can still connect.
/// An opened path is handled like a TCP connection.
fn answer_punches(session: &Arc<Session>, prompter: &Prompter, trusted: &Arc<Vec<PublicKey>>, trusted_rooms: &Arc<Vec<String>>, profile: &str) {
    let Some(server) = &session.server else { return };
    loop {
        for req in server.mailbox(&session.me.id).unwrap_or_default() {
            if !session.answering.is_new(&req) {
                continue;
            }
            let (session, prompter, trusted, trusted_rooms, profile) = (session.clone(), prompter.clone(), trusted.clone(), trusted_rooms.clone(), profile.to_string());
            thread::spawn(move || {
                let server = session.server.as_ref().expect("on the server");
                let allowed = |k: &PublicKey| session.state.lock().unwrap().allows_incoming(k);
                match punch::answer(&session.profile.identity, &req, server, &session.punch, &session.answering, &allowed) {
                    Ok((_, conn)) => handle(&session, &prompter, &trusted, &trusted_rooms, &profile, conn),
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        eprintln!("Refused a connection over the internet from a device that isn't a saved contact.");
                    }
                    // A forged or replayed request isn't worth a line.
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {}
                    Err(e) => eprintln!("A device tried to connect over the internet, but no direct path opened: {e}"),
                }
            });
        }
        thread::sleep(punch::MAILBOX_POLL);
    }
}

/// The room an offer is for, as this profile knows it.
struct RoomCtx {
    name: String,
    /// We are in it.
    joined: bool,
    /// The sender is a member of our copy of it.
    member: bool,
    accept_files: bool,
    left: bool,
    members: usize,
}

fn handle(session: &Session, prompter: &Prompter, trusted: &[PublicKey], trusted_rooms: &[String], profile: &str, stream: impl Into<Conn>) {
    let pending = match net::read_incoming(&session.profile.identity, &session.replay, stream) {
        Ok(net::Incoming::Offer(p)) => *p,
        // `receive` never shows a code; `beam pair show` does.
        Ok(net::Incoming::Pairing(req)) => return req.refuse(&session.profile.identity),
        Err(_) => return,
    };
    if pending.is_relay() {
        return net::refuse_relay(pending);
    }
    let sender = pending.sender;
    let offer = pending.offer.clone();

    // Policy runs before anything is asked, shown or saved.
    let (pinned_name, conflict, allowed) = {
        let s = session.state.lock().unwrap();
        let pinned = s.pinned(&sender).map(|c| c.name.clone());
        let conflict = pinned.is_none() && s.contact(&sender.peer_id()).is_some();
        (pinned, conflict, s.allows_incoming(&sender))
    };
    if conflict {
        return;
    }
    let from = pinned_name.clone().unwrap_or_else(|| offer.from_name.clone());
    let what = match &offer.kind {
        OfferKind::Text => "a message".to_string(),
        OfferKind::File { name } => format!("\"{name}\" ({})", human_bytes(offer.size)),
        OfferKind::Chunks { .. } => unreachable!("refused on arrival"),
    };
    if !allowed {
        eprintln!("Refused {what} from {from}, a device that isn't a saved contact.");
        return net::refuse(pending, error_code::UNKNOWN_PEER_BLOCKED, BLOCKED_REASON);
    }
    let room = offer.room.as_ref().map(|r| {
        let s = session.state.lock().unwrap();
        let ours = s.room(&r.id);
        RoomCtx {
            name: ours.map_or_else(|| r.name.clone(), |x| x.name.clone()),
            joined: ours.is_some(),
            member: ours.is_some_and(|x| x.member(&sender.peer_id()).is_some()),
            accept_files: ours.is_some_and(|x| x.accept_files),
            left: s.has_left(&r.id),
            members: r.members.len(),
        }
    });
    let in_room = room.as_ref().map(|r| format!(" in {}", r.name)).unwrap_or_default();
    if let Some(r) = &room
        && r.left
    {
        eprintln!("Declined {what} from {from} in {}, a room you left.", r.name);
        return net::decline(pending);
    }

    // A room member's text is accepted without asking, as in the app; their
    // files too if the room says so, or with --accept-room.
    let room_auto = room.as_ref().is_some_and(|r| {
        r.member && (matches!(offer.kind, OfferKind::Text) || r.accept_files || offer.room.as_ref().is_some_and(|o| trusted_rooms.contains(&o.id)))
    });
    let auto = trusted.contains(&sender) || room_auto;
    if !auto && PROMPTS.fetch_add(1, Ordering::Relaxed) >= MAX_PROMPTS {
        PROMPTS.fetch_sub(1, Ordering::Relaxed);
        eprintln!("Refused {what} from {from}{in_room}: too many offers are waiting for an answer.");
        return net::refuse(pending, error_code::BUSY, "too many requests waiting");
    }
    let accepted = if auto {
        eprintln!("Accepting {what} from {from}{in_room}.");
        true
    } else {
        let trust = session.trust_label(&sender);
        let detail = match &pinned_name {
            Some(_) => format!(" ({trust})"),
            None => {
                let collides = session.state.lock().unwrap().contacts.iter().any(|c| c.name.to_lowercase() == from.to_lowercase());
                let warn = if collides { " It has the same name as a saved contact but a different key." } else { "" };
                format!(" (new device, key {}).{warn}", session::key_tag(&sender))
            }
        };
        let answer = match &room {
            Some(r) if !r.joined => prompter.ask(&format!(
                "{from}{detail} added you to the room {} ({} members) and wants to send you {what} in it. Join the room and accept?",
                r.name, r.members
            )),
            _ => prompter.ask(&format!("{from}{detail} wants to send you {what}{in_room}. Accept?")),
        };
        PROMPTS.fetch_sub(1, Ordering::Relaxed);
        answer
    };
    // The policy may have changed (in the app) while we asked.
    let still_allowed = session.state.lock().unwrap().allows_incoming(&sender);
    if !accepted || !still_allowed {
        eprintln!("Declined {what} from {from}{in_room}.");
        return net::decline(pending);
    }
    // Accepting a room's offer joins it, or adds the sender's members to it.
    // This fails only if the room was left (in the app) while we asked.
    if let Some(r) = &offer.room {
        let joined = room.as_ref().is_some_and(|c| c.joined);
        match session.update(|s| s.merge_room(r, &sender.peer_id(), &offer.from_name)) {
            Ok(_) if !joined => eprintln!("Joined the room {}.", r.name),
            Ok(_) => {}
            Err(e) => {
                eprintln!("Declined {what} from {from}{in_room}: {e}.");
                return net::decline(pending);
            }
        }
    }
    let room_id = offer.room.as_ref().map(|r| r.id.clone());

    // A punched path's address is the sender's NAT, not a place to reach it later.
    let reply_addr = pending.peer_addr().filter(|_| offer.port != 0 && !pending.is_punched()).map(|a| SocketAddr::new(a.ip(), offer.port));
    if let Some(addr) = reply_addr {
        // Their authenticated connection proves they're online, even if their beacons don't reach us.
        discovery::remember(&session.peers, sender.peer_id(), Peer { name: offer.from_name.clone(), key: sender, addr, last_seen: Instant::now() });
    }
    let body = match &offer.kind {
        OfferKind::Text => Body::Text(String::new()),
        OfferKind::File { name } => Body::File { name: name.clone(), size: offer.size, stored: None, source: None },
        OfferKind::Chunks { .. } => unreachable!("refused on arrival"),
    };
    let record = |s: &mut State| match &room_id {
        Some(r) => s.new_room_message_in(r, &sender.peer_id(), body.clone(), Status::Transferring),
        None => s.new_message(&sender.peer_id(), false, body.clone(), Status::Transferring),
    };
    // A pinned contact's transfer goes into history now; a new device's only
    // once the payload has arrived intact.
    let mut msg = pinned_name.is_some().then(|| session.update(record));

    let progress = Arc::new(AtomicU64::new(0));
    let display = matches!(offer.kind, OfferKind::File { .. }).then(|| Progress::show(format!("Receiving from {from}"), progress.clone(), offer.size));
    let started = Instant::now();
    let result = net::accept(pending, &session.profile.files_dir, &session.profile.master, &progress);
    let secs = started.elapsed().as_secs_f64();
    drop(display);

    if result.is_ok() || msg.is_some() {
        session.update(|s| {
            if result.is_ok()
                && let Err(e) = s.record_authenticated_transfer(&sender, &offer.from_name, reply_addr) {
                    eprintln!("beam: received, but could not save {from} as a contact: {e}");
                }
            let id = *msg.get_or_insert_with(|| record(s));
            let Some(m) = s.message_mut(id) else { return };
            m.secs = Some(secs);
            match &result {
                Ok(Received::Text(text)) => {
                    m.body = Body::Text(text.clone());
                    m.status = Status::Delivered;
                }
                Ok(Received::File(path)) => {
                    if let Body::File { stored, .. } = &mut m.body {
                        *stored = Some(path.clone());
                    }
                    m.status = Status::Delivered;
                }
                Err(e) => m.status = Status::Failed(e.to_string()),
            }
        });
    }

    match result {
        Ok(Received::Text(text)) => println!("Message from {from}{in_room}: {text}"),
        Ok(Received::File(path)) => {
            let name = match &offer.kind {
                OfferKind::File { name } => name.as_str(),
                OfferKind::Text | OfferKind::Chunks { .. } => "",
            };
            println!("File from {from}{in_room}: {name} ({}), saved to {}", human_bytes(offer.size), path.display());
            let flag = if profile == "default" { String::new() } else { format!(" --profile {profile}") };
            eprintln!("  Decrypt it with: beam{flag} decrypt \"{}\" <OUT>", path.display());
        }
        Err(e) => eprintln!("Receiving {what} from {from}{in_room} failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use beam_proto::identity::IdentityKeypair;
    use beam_store::Contact;

    #[test]
    fn accept_from_resolves_to_exactly_one_pinned_key() {
        let mut st = State::default();
        let ana = *IdentityKeypair::generate().public();
        let ana2 = *IdentityKeypair::generate().public();
        let bo = *IdentityKeypair::generate().public();
        st.record_authenticated_transfer(&ana, "Ana", Some("10.0.0.2:5000".parse().unwrap())).unwrap();
        st.record_authenticated_transfer(&bo, "Bo", None).unwrap();
        st.contacts.push(Contact { id: "old".into(), name: "Old".into(), addr: None, static_pub: None, verified: false });

        let one = |st: &State, w: &str| resolve_accept_from(st, &[w.to_string()]);
        assert_eq!(one(&st, "Ana").unwrap(), vec![ana]);
        assert_eq!(one(&st, "ana").unwrap(), vec![ana], "names match without case");
        assert_eq!(one(&st, &ana.peer_id()).unwrap(), vec![ana]);
        assert_eq!(one(&st, "10.0.0.2").unwrap(), vec![ana], "an IP selects a contact by its last authenticated address");
        assert!(one(&st, "Nobody").unwrap_err().contains("no saved contact"));
        assert!(one(&st, "Old").unwrap_err().contains("re-pairing"));
        assert_eq!(resolve_accept_from(&st, &["Ana".into(), "Bo".into()]).unwrap(), vec![ana, bo]);

        // Two pinned contacts with one name: ambiguous, use an ID.
        st.record_authenticated_transfer(&ana2, "Ana", None).unwrap();
        assert!(one(&st, "Ana").unwrap_err().contains("more than one"));
        assert_eq!(one(&st, &ana2.peer_id()).unwrap(), vec![ana2]);
    }
}
