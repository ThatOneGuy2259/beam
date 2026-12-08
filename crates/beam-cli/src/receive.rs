//! `beam receive`.

use crate::session::Session;
use crate::term::{human_bytes, Progress, Prompter};
use beam_proto::discovery::Peer;
use beam_proto::net::{self, OfferKind, Received};
use beam_store::{Body, Status};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Same as the app: an offer nobody answers within two minutes is declined.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);

pub fn run(profile: &str, accept_from: Vec<String>, server: Option<&str>) -> Result<(), String> {
    let (session, listener) = Session::start(profile, Vec::new(), server)?;
    let prompter = Prompter::new(ANSWER_TIMEOUT);
    let accept_from = Arc::new(accept_from);
    eprintln!(
        "Receiving as \"{}\" (ID {}) on port {}, profile \"{profile}\". Press Ctrl-C to stop.",
        session.me.name.lock().unwrap(),
        session.me.id,
        session.me.port
    );
    if !accept_from.is_empty() {
        eprintln!(
            "Accepting without asking from: {}. Until peers are authenticated, anyone on the network can claim a name or ID.",
            accept_from.join(", ")
        );
    }
    if session.server.is_some() {
        let s = session.clone();
        thread::spawn(move || keep_registered(&s));
    }
    for stream in listener.incoming().flatten() {
        let (session, prompter, accept_from) = (session.clone(), prompter.clone(), accept_from.clone());
        let profile = profile.to_string();
        thread::spawn(move || handle(&session, &prompter, &accept_from, &profile, stream));
    }
    Err("stopped listening for connections".into())
}

/// Registers with the discovery server, and again before the registration runs out.
fn keep_registered(session: &Session) {
    let Some(server) = &session.server else { return };
    // Report changes, not every attempt: being listed, and the first failure in a row.
    let (mut listed, mut failing) = (false, false);
    loop {
        let name = session.me.name.lock().unwrap().clone();
        match server.register(&session.me.id, &name, session.me.port) {
            Ok(ip) => {
                failing = false;
                if !listed {
                    listed = true;
                    eprintln!(
                        "Listed on {} as {ip}:{}. Anyone can read that list. Devices outside this network can reach you only if that port is open to the internet; automatic port mapping isn't built yet.",
                        server.url, session.me.port
                    );
                }
            }
            Err(e) => {
                listed = false;
                if !failing {
                    failing = true;
                    eprintln!("beam: cannot register with the discovery server: {e}");
                }
            }
        }
        thread::sleep(crate::server::REREGISTER_EVERY);
    }
}

fn handle(session: &Session, prompter: &Prompter, accept_from: &[String], profile: &str, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let Ok(offer) = net::read_offer(&mut stream) else { return };
    let _ = stream.set_read_timeout(None);

    let from = offer.from_name.clone();
    let what = match &offer.kind {
        OfferKind::Text => "a message".to_string(),
        OfferKind::File { name } => format!("\"{name}\" ({})", human_bytes(offer.size)),
    };
    let auto = accept_from.iter().any(|who| session.matches(who, &offer.from_id, &from));
    let accepted = if auto {
        eprintln!("Accepting {what} from {from}.");
        true
    } else {
        let known = session.state.lock().unwrap().contact(&offer.from_id).is_some();
        let new = if known { "" } else { " You haven't talked to this device before." };
        prompter.ask(&format!("{from} wants to send you {what}.{new} Accept?"))
    };
    if !accepted {
        eprintln!("Declined {what} from {from}.");
        net::decline(stream);
        return;
    }

    let reply_addr = stream.peer_addr().ok().filter(|_| offer.port != 0).map(|a| SocketAddr::new(a.ip(), offer.port));
    if let Some(addr) = reply_addr {
        // Their connection proves they're online, even if their beacons don't reach us.
        session.peers.lock().unwrap().insert(offer.from_id.clone(), Peer { name: from.clone(), addr, last_seen: Instant::now() });
    }
    let body = match &offer.kind {
        OfferKind::Text => Body::Text(String::new()),
        OfferKind::File { name } => Body::File { name: name.clone(), size: offer.size, stored: None, source: None },
    };
    let msg = session.update(|s| {
        s.upsert_contact(&offer.from_id, &from, reply_addr);
        s.new_message(&offer.from_id, false, body, Status::Transferring)
    });

    let progress = Arc::new(AtomicU64::new(0));
    let display = matches!(offer.kind, OfferKind::File { .. }).then(|| Progress::show(format!("Receiving from {from}"), progress.clone(), offer.size));
    let started = Instant::now();
    let result = net::accept(stream, &offer, &session.profile.files_dir, &session.profile.master, &progress);
    let secs = started.elapsed().as_secs_f64();
    drop(display);

    session.update(|s| {
        let Some(m) = s.message_mut(msg) else { return };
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

    match result {
        Ok(Received::Text(text)) => println!("Message from {from}: {text}"),
        Ok(Received::File(path)) => {
            let name = match &offer.kind {
                OfferKind::File { name } => name.as_str(),
                OfferKind::Text => "",
            };
            println!("File from {from}: {name} ({}), saved to {}", human_bytes(offer.size), path.display());
            let flag = if profile == "default" { String::new() } else { format!(" --profile {profile}") };
            eprintln!("  Decrypt it with: beam{flag} decrypt \"{}\" <OUT>", path.display());
        }
        Err(e) => eprintln!("Receiving {what} from {from} failed: {e}"),
    }
}
