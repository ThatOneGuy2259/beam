//! `beam verify` and `beam contacts-only`.

use crate::session::{self, Session, Target};
use crate::term::Prompter;
use beam_proto::identity;
use beam_store::Profile;
use std::time::Duration;

/// How long to wait for the user to compare the numbers.
const COMPARE_TIMEOUT: Duration = Duration::from_secs(300);

/// Shows the safety number for `peer` and, if the user confirms that the other
/// device shows the same one, marks exactly that key as verified.
pub fn run(profile: &str, peer: &str, wait: Duration, server: Option<&str>) -> Result<(), String> {
    let target = Target::parse(peer);
    let extra = match &target {
        Target::Ip(ip) => vec![*ip],
        Target::Addr(a) => vec![a.ip()],
        Target::Name(_) => Vec::new(),
    };
    let (session, listener) = Session::start(profile, extra, server)?;
    session.refuse_incoming(listener);
    let found = session::find(&session, &target, wait)?;
    let (key, name) = (found.plan.key, found.plan.name);

    let number = identity::fingerprint(&session.me.key, &key);
    println!("Safety number with {name}: {number}");
    eprintln!(
        "Run `beam verify` on {name} too. The numbers must be exactly the same. \
         The app doesn't show safety numbers: to verify a device running the app, use `beam pair`."
    );
    let prompter = Prompter::new(COMPARE_TIMEOUT);
    if !prompter.ask(&format!("Does {name} show {number}?")) {
        return Err(format!("{name} is not verified. If the numbers differ, don't send anything sensitive: someone may be impersonating it."));
    }
    // `key` is the key the number was computed from; verification refuses if
    // the saved pin is something else by now.
    session.update(|s| s.verify_contact(&key, &name))?;
    println!("{name} is verified.");
    Ok(())
}

/// Shows or changes "only accept from contacts".
pub fn contacts_only(profile: &str, set: Option<bool>) -> Result<(), String> {
    let (profile, mut state, _) = Profile::open(profile).map_err(|e| format!("cannot open profile \"{profile}\": {e}"))?;
    if let Some(on) = set {
        state.only_accept_from_contacts = on;
        profile.save(&state).map_err(|e| format!("cannot save the setting: {e}"))?;
    }
    println!("{}", if state.only_accept_from_contacts { "on" } else { "off" });
    Ok(())
}
