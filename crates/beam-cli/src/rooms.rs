//! `beam rooms` and `beam send --room`.

use crate::send::{self, Content};
use crate::session::Session;
use beam_proto::discovery::Peer;
use beam_proto::net::{self, Payload, Routes, SendOutcome};
use beam_proto::punch;
use beam_store::{Body, Member, Profile, State, Status};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// The room `who` names: its ID, or its name (any case). A name shared by
/// several rooms is an error that lists their IDs.
pub fn resolve(state: &State, who: &str) -> Result<String, String> {
    let w = who.trim();
    let hits: Vec<_> = state.rooms.iter().filter(|r| r.id == w || r.name.to_lowercase() == w.to_lowercase()).collect();
    match hits.as_slice() {
        [] if state.rooms.is_empty() => Err(format!("there is no room called \"{who}\": this profile isn't in any room. Rooms are created in the app.")),
        [] => Err(format!("there is no room called \"{who}\". Run `beam rooms` to see them.")),
        [r] => Ok(r.id.clone()),
        several => {
            let list: Vec<String> = several.iter().map(|r| format!("  {}  {}", r.name, r.id)).collect();
            Err(format!("more than one room is called \"{who}\". Use an ID instead:\n{}", list.join("\n")))
        }
    }
}

/// A device's name for showing: ours, a contact's, one a room taught us, else
/// the name it is online under, else a short ID.
fn name_of(state: &State, id: &str, beacon: Option<&Peer>) -> String {
    state
        .name_of(id)
        .or_else(|| beacon.map(|p| p.name.clone()))
        .unwrap_or_else(|| format!("unknown device {}", &id[..id.len().min(8)]))
}

pub fn list(profile: &str) -> Result<(), String> {
    let (_profile, state, _) = Profile::open(profile).map_err(|e| format!("cannot open profile \"{profile}\": {e}"))?;
    if state.rooms.is_empty() {
        println!("No rooms. Rooms are created in the app, and show up here once this profile is in one.");
        return Ok(());
    }
    for room in &state.rooms {
        let files = if room.accept_files { ", accepts files without asking" } else { "" };
        println!("{}  ({} members{files})  {}", room.name, room.members.len(), room.id);
        for m in &room.members {
            let who = if m.id == state.my_id {
                "you"
            } else {
                match state.contact(&m.id) {
                    Some(c) if c.verified => "verified",
                    Some(c) if c.archived() => "needs re-pairing",
                    Some(_) => "contact",
                    None => "not a contact",
                }
            };
            println!("  {}  {}  {who}", name_of(&state, &m.id, None), m.id);
        }
    }
    Ok(())
}

/// How one member stands, for printing.
fn describe(status: &Status) -> String {
    match status {
        Status::Delivered => "delivered".into(),
        Status::Declined => "declined (unconfirmed: a decline isn't authenticated)".into(),
        Status::Failed(e) => format!("failed: {e}"),
        Status::Offline => "missed: offline".into(),
        Status::Waiting | Status::Transferring => "interrupted".into(),
    }
}

/// Offers `content` to every other member of the room, each as its own
/// transfer carrying the room, all at once. Members not heard on the network
/// within `wait` are tried at a saved address if they have one, else marked
/// offline. Fails only if nobody received it.
pub fn send(profile: &str, room: &str, content: Content, wait: Duration, server: Option<&str>) -> Result<(), String> {
    let (payload, body, _) = send::prepare(content)?;
    let (session, listener) = Session::start(profile, Vec::new(), server)?;
    session.refuse_incoming(listener);
    let room = {
        let s = session.state.lock().unwrap();
        let id = resolve(&s, room)?;
        s.room(&id).cloned().expect("resolved")
    };
    let others: Vec<Member> = room.members.iter().filter(|m| m.id != session.me.id).cloned().collect();
    if others.is_empty() {
        return Err(format!("nobody else is in {}", room.name));
    }

    // Listen for the members until all have been heard, or `wait` runs out.
    let deadline = Instant::now() + wait;
    let online = loop {
        let online = session.online();
        if others.iter().all(|m| online.iter().any(|(id, _)| *id == m.id)) || Instant::now() >= deadline {
            break online;
        }
        thread::sleep(Duration::from_millis(100));
    };

    let what = match &body {
        Body::Text(_) => "the message".to_string(),
        Body::File { name, .. } => format!("\"{name}\""),
    };
    let msg = session.update(|s| s.new_room_message_out(&room.id, body))?;
    eprintln!("Offering {what} to the {} other members of {}…", others.len(), room.name);
    let offer = room.to_offer();
    let my_name = session.me.name.lock().unwrap().clone();
    let results: Vec<(String, Status)> = thread::scope(|scope| {
        let handles: Vec<_> = others
            .iter()
            .map(|m| {
                let beacon = online.iter().find(|(id, _)| *id == m.id).map(|(_, p)| p.clone());
                let (session, offer, payload, my_name) = (&session, &offer, &payload, &my_name);
                scope.spawn(move || {
                    let name = name_of(&session.state.lock().unwrap(), &m.id, beacon.as_ref());
                    let status = deliver(session, &m.id, beacon.as_ref(), offer, payload, my_name);
                    session.update(|s| s.set_delivery(msg, &m.id, status.clone()).ok());
                    (name, status)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("delivery thread")).collect()
    });

    for (name, status) in &results {
        println!("{name}: {}", describe(status));
    }
    let got = results.iter().filter(|(_, s)| *s == Status::Delivered).count();
    let summary = format!("delivered to {got} of {} members of {}", results.len(), room.name);
    if got == 0 {
        return Err(format!("nobody received it: {summary}"));
    }
    println!("Delivered to {got} of {} members of {}.", results.len(), room.name);
    Ok(())
}

/// One member's transfer. Trust is committed like any send: on the
/// receiver's authenticated acknowledgement.
fn deliver(session: &Session, member: &str, beacon: Option<&Peer>, offer: &net::Room, payload: &Payload, my_name: &str) -> Status {
    let plan = {
        let s = session.state.lock().unwrap();
        let archived = s.contact(member).is_some_and(|c| c.archived());
        match s.dial_plan(member, beacon.map(|p| (&p.key, p.addr, p.name.as_str()))) {
            Ok(plan) => plan,
            Err(_) if beacon.is_none() && !archived => return Status::Offline,
            Err(e) => return Status::Failed(e),
        }
    };
    let accepted = AtomicBool::new(false);
    let on_accept = || accepted.store(true, Ordering::Relaxed);
    let progress = AtomicU64::new(0);
    // The last route, as for `beam send`: a punched path to a device on the
    // discovery server whose addresses don't answer.
    let punch = || punch::connect(&session.profile.identity, &plan.key, session.server.as_ref().expect("on the server"), &session.punch);
    let routes = Routes { addrs: &plan.addrs, punch: session.on_server(member).then_some(&punch as net::Punch) };
    match net::send_room(&session.profile.identity, &plan.key, routes, my_name, session.me.port, offer, payload, &progress, &on_accept) {
        Ok(SendOutcome::Delivered { addr }) => {
            if let Err(e) = session.update(|s| s.record_authenticated_transfer(&plan.key, &plan.name, addr)) {
                eprintln!("beam: delivered, but could not save {} as a contact: {e}", plan.name);
            }
            Status::Delivered
        }
        Ok(SendOutcome::Declined) => Status::Declined,
        // Only a saved address to try, and nothing answered there: they're offline.
        Err(_) if beacon.is_none() && !accepted.load(Ordering::Relaxed) => Status::Offline,
        Err(e) => Status::Failed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use beam_proto::identity::IdentityKeypair;

    #[test]
    fn rooms_resolve_by_name_or_id() {
        let mut st = State { my_id: IdentityKeypair::generate().peer_id(), my_name: "Me".into(), ..Default::default() };
        assert!(resolve(&st, "Team").unwrap_err().contains("isn't in any room"));
        let other = Member { id: IdentityKeypair::generate().peer_id(), name: "Ana".into() };
        let team = st.create_room("Team", vec![other.clone()]).unwrap();
        assert_eq!(resolve(&st, "team").unwrap(), team, "names match without case");
        assert_eq!(resolve(&st, &team).unwrap(), team);
        assert!(resolve(&st, "Nope").unwrap_err().contains("beam rooms"));
        let twin = st.create_room("Team", vec![other]).unwrap();
        assert!(resolve(&st, "Team").unwrap_err().contains("more than one"));
        assert_eq!(resolve(&st, &twin).unwrap(), twin);
    }
}
