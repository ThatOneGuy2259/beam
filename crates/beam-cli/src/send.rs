//! `beam send`.

use crate::session::{self, Session, Target};
use crate::term::{human_bytes, Progress};
use beam_proto::net::{self, Payload, SendOutcome};
use beam_store::{Body, Status};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub enum Content {
    File(PathBuf),
    Text(String),
}

pub fn run(profile: &str, peer: &str, content: Content, wait: Duration, server: Option<&str>) -> Result<(), String> {
    let (payload, body, size) = match content {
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
    };

    let target = Target::parse(peer);
    let extra = match &target {
        Target::Ip(ip) => vec![*ip],
        Target::Addr(a) => vec![a.ip()],
        Target::Name(_) => Vec::new(),
    };
    let (session, listener) = Session::start(profile, extra, server)?;
    Session::refuse_incoming(listener);
    let found = session::find(&session, &target, wait)?;

    // Record it in the history the app shows, once we know who it is for.
    let msg = found.id.as_ref().map(|id| {
        session.update(|s| {
            s.upsert_contact(id, &found.name, Some(found.addr));
            s.new_message(id, true, body.clone(), Status::Waiting)
        })
    });
    let set_status = |status: Status, secs: Option<f64>| {
        if let Some(msg) = msg {
            session.update(|s| {
                if let Some(m) = s.message_mut(msg) {
                    m.status = status;
                    m.secs = secs.or(m.secs);
                }
            });
        }
    };

    eprintln!("Waiting for {} to accept…", found.name);
    let progress = Arc::new(AtomicU64::new(0));
    // Set once they accept: when bytes started moving, and the progress line for files.
    let accepted: Mutex<Option<(Instant, Option<Progress>)>> = Mutex::new(None);
    let on_accept = || {
        set_status(Status::Transferring, None);
        let display = matches!(body, Body::File { .. }).then(|| Progress::show(format!("Sending to {}", found.name), progress.clone(), size));
        *accepted.lock().unwrap() = Some((Instant::now(), display));
    };
    let name = session.me.name.lock().unwrap().clone();
    let result = net::send(found.addr, &session.me.id, &name, session.me.port, &payload, &progress, &on_accept);
    let secs = accepted.lock().unwrap().take().map(|(started, display)| {
        drop(display);
        started.elapsed().as_secs_f64()
    });

    match result {
        Ok(SendOutcome::Delivered) => {
            set_status(Status::Delivered, secs);
            let speed = match (secs, &body) {
                (Some(s), Body::File { .. }) if s > 0.0 => format!(" in {s:.2}s ({}/s)", human_bytes((size as f64 / s) as u64)),
                _ => String::new(),
            };
            println!("Delivered to {}{speed}", found.name);
            Ok(())
        }
        Ok(SendOutcome::Declined) => {
            set_status(Status::Declined, None);
            Err(format!("{} declined", found.name))
        }
        Err(e) => {
            set_status(Status::Failed(e.to_string()), secs);
            if found.via_server && secs.is_none() {
                return Err(format!(
                    "{e}\n{} was found through the discovery server at {}. It can only be reached if that port is open to the internet. Automatic port mapping isn't built yet.",
                    found.name, found.addr
                ));
            }
            Err(e.to_string())
        }
    }
}
