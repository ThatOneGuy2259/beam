//! `beam pair show` and `beam pair with`: six-digit pairing, the same as
//! "Show your code" and "Type their code" under "Verify" in the app. Pairing verifies both
//! devices, like comparing safety numbers.

use crate::receive;
use crate::session::{self, Session, Target};
use beam_proto::auth::error_code;
use beam_proto::net::{self, Conn, Incoming, Routes};
use beam_proto::punch;
use beam_proto::pairing::{self, Paired, PairingError, PairingSession, PairingSlot};
use std::io::BufRead;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Instant;

/// Shows a code and waits until a device pairs with it, the code runs out of
/// attempts, or it expires.
pub fn show(profile: &str, server: Option<&str>) -> Result<(), String> {
    let (session, listener) = Session::start(profile, Vec::new(), server)?;
    let pairing_code = PairingSession::new();
    let (code, expires) = (pairing_code.display_code(), pairing_code.expires());
    let slot: Arc<PairingSlot> = Arc::new(PairingSlot::new(Some(pairing_code)));
    let my_name = session.me.name.lock().unwrap().clone();
    println!("Pairing code: {code}");
    eprintln!(
        "On the other device, open {my_name:?} and click \"Verify\" (or run `beam pair with {:?}`), then type the code. \
         It expires in {} s. Ctrl-C cancels.",
        my_name,
        pairing::CODE_TTL.as_secs()
    );

    let (tx, rx) = mpsc::channel::<Result<Paired, String>>();
    let (s, slot2, tx2) = (session.clone(), slot.clone(), tx.clone());
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (s, slot, tx) = (s.clone(), slot2.clone(), tx2.clone());
            thread::spawn(move || answer(&s, &slot, &tx, stream));
        }
    });
    let _forward = if session.server.is_some() {
        let (s, slot2) = (session.clone(), slot.clone());
        thread::spawn(move || answer_punches(&s, &slot2, &tx));
        Some(receive::list_on_server(&session)?)
    } else {
        None
    };

    let paired = match rx.recv_timeout(expires.saturating_duration_since(Instant::now())) {
        Ok(r) => r?,
        Err(_) => return Err("the code expired. Run `beam pair show` again for a new one.".into()),
    };
    // This side only saw the other device's outgoing port, so no address is saved.
    session.update(|s| s.record_verified_pairing(&paired.key, &paired.name, None))?;
    println!("Paired with {}: verified.", saved_name(&session, &paired));
    Ok(())
}

/// Pairs with `peer`, which must be showing a code. The code comes from
/// `code`, or is asked for on the terminal.
pub fn with(profile: &str, peer: &str, code: Option<String>, wait: std::time::Duration, server: Option<&str>) -> Result<(), String> {
    let target = Target::parse(peer);
    let extra = match &target {
        Target::Ip(ip) => vec![*ip],
        Target::Addr(a) => vec![a.ip()],
        Target::Name(_) => Vec::new(),
    };
    let (session, listener) = Session::start(profile, extra, server)?;
    session.refuse_incoming(listener);
    let found = session::find(&session, &target, wait)?;
    let plan = found.plan;

    let code = match code {
        Some(c) => c,
        None => {
            eprint!("Code shown on {}: ", plan.name);
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line).map_err(|e| format!("cannot read the code: {e}"))?;
            line
        }
    };
    let code = pairing::normalize_code(code.trim()).ok_or("the code must be six digits")?;
    let my_name = session.me.name.lock().unwrap().clone();
    // As for `beam send`: a device on the server's list can be reached through a punched path.
    let punch = || {
        eprintln!("Opening a direct path to {} over the internet…", plan.name);
        punch::connect(&session.profile.identity, &plan.key, session.server.as_ref().expect("on the server"), &session.punch)
    };
    let routes = Routes { addrs: &plan.addrs, punch: session.on_server(&found.id).then_some(&punch as net::Punch) };
    let (paired, addr) = pairing::pair_with_any(&session.profile.identity, routes, &code, &my_name).map_err(|e| format!("pairing with {} failed: {e}", plan.name))?;
    // The code proves who answered; the address only had to reach it. A punched path has none worth keeping.
    session.update(|s| s.record_verified_pairing(&paired.key, &paired.name, addr))?;
    let shown = saved_name(&session, &paired);
    if paired.key == plan.key {
        println!("Paired with {shown}: verified.");
    } else {
        println!("Paired with {shown}, which isn't the device you picked: it is saved as its own verified contact.");
    }
    Ok(())
}

/// Answers one incoming connection: a pairing run against the code, or a
/// refusal for anything else.
fn answer(s: &Session, slot: &PairingSlot, tx: &mpsc::Sender<Result<Paired, String>>, stream: impl Into<Conn>) {
    match net::read_incoming(&s.profile.identity, &s.replay, stream) {
        Ok(Incoming::Offer(p)) => net::refuse(*p, error_code::BUSY, "Beam isn't receiving on that device right now"),
        Ok(Incoming::Pairing(req)) => {
            let name = s.me.name.lock().unwrap().clone();
            match req.accept(&s.profile.identity, slot, &name) {
                Ok(p) => {
                    let _ = tx.send(Ok(p));
                }
                Err(PairingError::WrongCode) => {
                    let left = slot.lock().unwrap().as_ref().map_or(0, |p| p.attempts_left());
                    eprintln!("A wrong code was entered ({left} attempt(s) left).");
                    if left == 0 {
                        let _ = tx.send(Err("the code was tried too many times. Run `beam pair show` again for a new one.".into()));
                    }
                }
                Err(_) => {}
            }
        }
        Err(_) => {}
    }
}

/// Answers punch requests from the discovery server, so a device on another
/// network can pair. Anyone may open a path while the code is shown: pairing
/// is how a device that isn't a contact yet becomes one.
fn answer_punches(session: &Arc<Session>, slot: &Arc<PairingSlot>, tx: &mpsc::Sender<Result<Paired, String>>) {
    let Some(server) = &session.server else { return };
    loop {
        for req in server.mailbox(&session.me.id).unwrap_or_default() {
            if !session.answering.is_new(&req) {
                continue;
            }
            let (s, slot, tx) = (session.clone(), slot.clone(), tx.clone());
            thread::spawn(move || {
                let server = s.server.as_ref().expect("on the server");
                if let Ok((_, conn)) = punch::answer(&s.profile.identity, &req, server, &s.punch, &s.answering, &|_| true) {
                    answer(&s, &slot, &tx, conn);
                }
            });
        }
        thread::sleep(punch::MAILBOX_POLL);
    }
}

fn saved_name(session: &Session, p: &Paired) -> String {
    session.state.lock().unwrap().pinned(&p.key).map_or_else(|| p.name.clone(), |c| c.name.clone())
}
