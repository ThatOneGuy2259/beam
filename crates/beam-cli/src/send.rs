//! `beam send`.

use crate::session::{self, Session, Target};
use crate::term::{human_bytes, Progress};
use beam_proto::net::{self, Payload, Routes, SendOutcome};
use beam_proto::punch;
use beam_store::{Body, Status};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub enum Content {
    File(PathBuf),
    Text(String),
}

/// What to send, as the protocol sends it and as history records it, and its size.
pub fn prepare(content: Content) -> Result<(Payload, Body, u64), String> {
    Ok(match content {
        Content::Text(text) => (Payload::Text(text.clone()), Body::Text(text.clone()), text.len() as u64),
        Content::File(path) => {
            let path = std::fs::canonicalize(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let meta = std::fs::metadata(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            if !meta.is_file() {
                return Err(format!("{} is not a file", path.display()));
            }
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let body = Body::File { name, size: meta.len(), stored: None, source: Some(path.clone()) };
            (Payload::File(path), body, meta.len())
        }
    })
}

pub fn run(profile: &str, peer: &str, content: Content, wait: Duration, server: Option<&str>) -> Result<(), String> {
    let (payload, body, size) = prepare(content)?;

    let target = Target::parse(peer);
    let extra = match &target {
        Target::Ip(ip) => vec![*ip],
        Target::Addr(a) => vec![a.ip()],
        Target::Name(_) => Vec::new(),
    };
    let (session, listener) = Session::start(profile, extra, server)?;
    session.refuse_incoming(listener);
    let found = session::find(&session, &target, wait)?;
    let via_server = found.via_server;
    let plan = found.plan;
    let name = &plan.name;

    // Record it in the history the app shows. A contact is only saved once the
    // receiver's authenticated acknowledgement arrives.
    let msg = session.update(|s| s.new_message(&found.id, true, body.clone(), Status::Waiting));
    let set_status = |status: Status, secs: Option<f64>| {
        session.update(|s| {
            if let Some(m) = s.message_mut(msg) {
                m.status = status;
                m.secs = secs.or(m.secs);
            }
        });
    };

    let trust = session.trust_label(&plan.key);
    let tag = if plan.pinned { String::new() } else { format!(", key {}", session::key_tag(&plan.key)) };
    eprintln!("Waiting for {name} ({trust}{tag}) to accept…");
    let progress = Arc::new(AtomicU64::new(0));
    // Set once they accept: when bytes started moving, and the progress line for files.
    let accepted: Mutex<Option<(Instant, Option<Progress>)>> = Mutex::new(None);
    let on_accept = || {
        set_status(Status::Transferring, None);
        let display = matches!(body, Body::File { .. }).then(|| Progress::show(format!("Sending to {name}"), progress.clone(), size));
        *accepted.lock().unwrap() = Some((Instant::now(), display));
    };
    let my_name = session.me.name.lock().unwrap().clone();
    // The last route, for a device on the server whose addresses don't answer.
    let punch = || {
        eprintln!("Opening a direct path to {name} over the internet…");
        punch::connect(&session.profile.identity, &plan.key, session.server.as_ref().expect("on the server"), &session.punch)
    };
    let routes = Routes { addrs: &plan.addrs, punch: session.on_server(&found.id).then_some(&punch as net::Punch) };
    let result = net::send(&session.profile.identity, &plan.key, routes, &my_name, session.me.port, &payload, &progress, &on_accept);
    let secs = accepted.lock().unwrap().take().map(|(started, display)| {
        drop(display);
        started.elapsed().as_secs_f64()
    });

    match result {
        Ok(SendOutcome::Delivered { addr }) => {
            // Trust is committed only now, on the authenticated acknowledgement.
            if let Err(e) = session.update(|s| s.record_authenticated_transfer(&plan.key, name, addr)) {
                eprintln!("beam: delivered, but could not save {name} as a contact: {e}");
            }
            set_status(Status::Delivered, secs);
            let speed = match (secs, &body) {
                (Some(s), Body::File { .. }) if s > 0.0 => format!(" in {s:.2}s ({}/s)", human_bytes((size as f64 / s) as u64)),
                _ => String::new(),
            };
            println!("Delivered to {name}{speed}");
            Ok(())
        }
        Ok(SendOutcome::Declined) => {
            set_status(Status::Declined, None);
            Err(format!("{name} declined (unconfirmed: a decline isn't authenticated)"))
        }
        Err(e) => {
            set_status(Status::Failed(e.to_string()), secs);
            if via_server && secs.is_none() {
                return Err(format!("{e}\n{name} is online but can't be reached from this network. Nothing was sent."));
            }
            Err(e.to_string())
        }
    }
}
