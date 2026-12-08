//! The CLI and the desktop app send to each other, in both directions.
//!
//! Runs the real `beam` binary against a headless instance of the app in this
//! process. The CLI's profile lives in a temporary HOME with its master key in
//! the fallback key file, so the test never touches the Keychain or real
//! profiles. Uses the real network stack on this machine (UDP 47999 + TCP),
//! like the app's own UI test.

use beam_gui::BeamApp;
use beam_proto::identity::{fingerprint, PublicKey};
use beam_proto::{container, crypto};
use beam_store::{Body, Member, Profile, State, Status};
use eframe::egui::{self, accesskit::Role};
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const CLI_KEY: [u8; 16] = [9; 16];
const GUI_KEY: [u8; 16] = [7; 16];
const TIMEOUT: Duration = Duration::from_secs(30);

/// The tests share UDP port 47999 and see each other's beacons, so they run one at a time.
static NETWORK: Mutex<()> = Mutex::new(());

struct Cli {
    home: PathBuf,
    profile: String,
    dir: PathBuf,
    log: PathBuf,
    id: String,
    key: PublicKey,
}

impl Cli {
    /// A CLI profile with its own identity and a known master key, in its own HOME.
    fn new(root: &Path, name: &str) -> Cli {
        let home = root.join("cli-home");
        let profile = format!("interop-{}", std::process::id());
        let dir = home.join("Library/Application Support/Beam").join(&profile);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join("master.key")).unwrap().write_all(&CLI_KEY).unwrap();
        // Create the profile (and its identity) the way `beam` will open it, then let go of it.
        let (p, mut state, _) = Profile::open_with(&profile, &dir, CLI_KEY).unwrap();
        state.my_name = name.into();
        p.save(&state).unwrap();
        let (id, key) = (state.my_id.clone(), *p.identity.public());
        Cli { log: root.join("cli-stderr.log"), home, profile, dir, id, key }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_beam"));
        c.env("HOME", &self.home).env_remove("BEAM_PROFILE").arg("--profile").arg(&self.profile).args(args);
        let log = std::fs::OpenOptions::new().create(true).append(true).open(&self.log).unwrap();
        c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(log);
        c
    }

    fn state(&self) -> State {
        let blob = std::fs::read(self.dir.join("state.bin")).unwrap();
        serde_json::from_slice(&crypto::open_blob(&CLI_KEY, &blob).unwrap()).unwrap()
    }
}

/// A running `beam` process and the lines it has printed so far. Killed on drop.
struct Running {
    child: Child,
    out: Arc<Mutex<Vec<String>>>,
}

impl Running {
    fn spawn(cmd: Command) -> Running {
        Self::spawn_with_input(cmd, None)
    }

    /// Starts `cmd` with `input` on its stdin, then closes stdin.
    fn spawn_with_input(mut cmd: Command, input: Option<&str>) -> Running {
        if input.is_some() {
            cmd.stdin(Stdio::piped());
        }
        let mut child = cmd.spawn().expect("cannot start the beam binary");
        if let Some(text) = input {
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        }
        let out = Arc::new(Mutex::new(Vec::new()));
        let stdout = child.stdout.take().unwrap();
        let sink = out.clone();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                sink.lock().unwrap().push(line);
            }
        });
        Running { child, out }
    }

    fn line_containing(&self, needle: &str) -> Option<String> {
        self.out.lock().unwrap().iter().find(|l| l.contains(needle)).cloned()
    }

    fn finished_ok(&mut self) -> Option<bool> {
        self.child.try_wait().unwrap().map(|s| s.success())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Steps the app until `done` holds, or panics after `TIMEOUT`.
fn step_until(app: &mut Harness<BeamApp>, cli: &Cli, what: &str, mut done: impl FnMut(&mut Harness<BeamApp>) -> bool) {
    let end = Instant::now() + TIMEOUT;
    loop {
        app.step();
        if done(app) {
            return;
        }
        if Instant::now() > end {
            let log = std::fs::read_to_string(&cli.log).unwrap_or_default();
            panic!("timed out waiting for {what}. CLI stderr:\n{log}");
        }
        thread::sleep(Duration::from_millis(30));
    }
}

/// Steps the app a few frames, so a dialog that just appeared has finished
/// fading in and takes clicks.
fn settle(app: &mut Harness<BeamApp>) {
    for _ in 0..10 {
        app.step();
    }
}

/// The port the CLI's latest `beam receive` said it listens on, from its log.
fn receive_port(cli: &Cli) -> Option<u16> {
    let log = std::fs::read_to_string(&cli.log).unwrap_or_default();
    log.lines().rev().find_map(|l| l.split_once(") on port ")?.1.split_once(',')?.0.parse::<u16>().ok())
}

/// A file dropped onto the app window.
#[derive(Debug)]
struct Dropped(PathBuf);

impl egui::DroppedFile for Dropped {
    fn path(&self) -> &Path {
        &self.0
    }

    fn bytes(&self) -> Result<Vec<u8>, String> {
        std::fs::read(&self.0).map_err(|e| e.to_string())
    }
}

fn sample(len: usize) -> Vec<u8> {
    let mut data = b"line of very compressible text\n".repeat(len / 62);
    let mut noise = vec![0u8; len - data.len()];
    fill_noise(&mut noise);
    data.extend_from_slice(&noise);
    data
}

fn fill_noise(buf: &mut [u8]) {
    // Not security relevant: any varied bytes will do.
    let mut x = 0x2545_f491_4f6c_dd1du64 ^ std::process::id() as u64;
    for b in buf {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
}

#[test]
fn cli_and_app_send_to_each_other() {
    let _net = NETWORK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("beam-interop-{pid}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let (cli_name, gui_name) = (format!("Interop CLI {pid}"), format!("Interop App {pid}"));
    let cli = Cli::new(&root, &cli_name);

    let gui_dir = root.join("gui");
    let (gui_profile, mut gui_state, _) = Profile::open_with("gui", &gui_dir, GUI_KEY).unwrap();
    gui_state.my_name = gui_name.clone();
    let (gui_id, gui_key) = (gui_state.my_id.clone(), *gui_profile.identity.public());
    let mut app = Harness::builder().with_size((1000.0, 700.0)).build_eframe(|cc| BeamApp::new(cc, gui_profile, gui_state, None));

    // ---- --accept-from only trusts a saved contact's key.
    let refused = cli.command(&["receive", "--accept-from", &gui_id]).output().unwrap();
    assert!(!refused.status.success(), "--accept-from must refuse a device that isn't a contact");
    assert!(std::fs::read_to_string(&cli.log).unwrap().contains("no saved contact"));

    // ---- The CLI compares safety numbers with the app and marks it verified.
    let expected = fingerprint(&cli.key, &gui_key);
    let mut verifier = Running::spawn_with_input(cli.command(&["verify", &gui_id]), Some("y\n"));
    step_until(&mut app, &cli, "beam verify to finish", |_| verifier.finished_ok().is_some());
    assert_eq!(verifier.finished_ok(), Some(true), "beam verify failed: {}", std::fs::read_to_string(&cli.log).unwrap_or_default());
    assert!(verifier.line_containing(&format!("Safety number with {gui_name}: {expected}")).is_some(), "the CLI shows the same number as the app");
    assert!(cli.state().pinned(&gui_key).is_some_and(|c| c.verified && c.addr.is_none()));

    // ---- App -> CLI
    let receiver = Running::spawn(cli.command(&["receive", "--accept-from", &gui_id]));
    // `beam verify` just announced this identity on another port; wait until the
    // app has the receiver's own beacon before sending.
    let port = || {
        let log = std::fs::read_to_string(&cli.log).unwrap_or_default();
        log.lines().rev().find_map(|l| l.split_once(") on port ")?.1.split_once(',')?.0.parse::<u16>().ok())
    };
    step_until(&mut app, &cli, "the app to find the CLI receiver", |a| {
        a.query_by_label_contains(&cli_name).is_some() && port().is_some() && a.state().peer_addr(&cli.id).map(|x| x.port()) == port()
    });
    app.get_by_label_contains(&cli_name).click();
    app.step();
    app.step();

    let composer = app.get_by_role(Role::MultilineTextInput);
    composer.focus();
    composer.type_text("hello cli");
    app.step();
    app.get_by_label("Send").click();
    step_until(&mut app, &cli, "the CLI to print the app's message", |_| {
        receiver.line_containing(&format!("Message from {gui_name}: hello cli")).is_some()
    });
    step_until(&mut app, &cli, "the app to show it delivered", |a| a.query_by_label_contains("Delivered").is_some());

    // A file, dropped onto the window like a user would.
    let to_cli = sample(9 << 20); // three chunks, the last one partial
    let src = root.join("to-cli.bin");
    std::fs::write(&src, &to_cli).unwrap();
    app.input_mut().dropped_files.push(Arc::new(Dropped(src)));
    step_until(&mut app, &cli, "the CLI to store the app's file", |_| receiver.line_containing("to-cli.bin").is_some());
    let saved = receiver.line_containing("to-cli.bin").unwrap();
    assert!(saved.starts_with(&format!("File from {gui_name}: to-cli.bin (9.0 MB), saved to ")), "{saved}");
    let stored = PathBuf::from(saved.split_once(", saved to ").unwrap().1);
    drop(receiver); // a profile can be open in only one process at a time
    let out = root.join("decrypted.bin");
    let decrypt = cli.command(&["decrypt", stored.to_str().unwrap(), out.to_str().unwrap()]).output().unwrap();
    assert!(decrypt.status.success(), "beam decrypt failed: {}", std::fs::read_to_string(&cli.log).unwrap_or_default());
    assert!(std::fs::read(&out).unwrap() == to_cli, "the file the CLI received doesn't match what the app sent");
    assert!(!std::fs::read(&stored).unwrap().windows(30).any(|w| w == b"line of very compressible text"), "stored in plaintext");

    // ---- CLI -> App, by ID, then by name
    let mut sender = Running::spawn(cli.command(&["send", &gui_id, "--text", "hello app"]));
    step_until(&mut app, &cli, "the app to ask about the CLI's message", |a| a.query_by_label("Accept").is_some());
    // The app pinned the CLI when the CLI acknowledged the app's first message.
    assert!(app.query_by_label("Known (TOFU) contact").is_some(), "the CLI is a known contact in the app");
    app.get_by_label("Accept").click();
    step_until(&mut app, &cli, "beam send to finish", |_| sender.finished_ok().is_some());
    assert_eq!(sender.finished_ok(), Some(true), "beam send --text failed: {}", std::fs::read_to_string(&cli.log).unwrap_or_default());
    assert!(sender.line_containing(&format!("Delivered to {gui_name}")).is_some());
    step_until(&mut app, &cli, "the CLI's message in the app", |a| a.query_by_label_contains("hello app").is_some());

    let to_app = sample(5 << 20);
    let src = root.join("to-app.bin");
    std::fs::write(&src, &to_app).unwrap();
    let mut sender = Running::spawn(cli.command(&["send", &gui_name, src.to_str().unwrap()]));
    step_until(&mut app, &cli, "the app to ask about the CLI's file", |a| a.query_by_label("Accept").is_some());
    app.get_by_label("Accept").click();
    step_until(&mut app, &cli, "beam send to finish", |_| sender.finished_ok().is_some());
    assert_eq!(sender.finished_ok(), Some(true), "beam send <file> failed: {}", std::fs::read_to_string(&cli.log).unwrap_or_default());
    step_until(&mut app, &cli, "the CLI's file in the app", |a| a.query_by_label_contains("File: to-app.bin").is_some());
    let restored = root.join("restored.bin");
    container::decrypt(&gui_dir.join("files/to-app.bin.beam"), &GUI_KEY, &restored).unwrap();
    assert!(std::fs::read(&restored).unwrap() == to_app, "the file the app received doesn't match what the CLI sent");

    // ---- The CLI kept history in its profile, like the app does.
    let state = cli.state();
    let saved = state.pinned(&gui_key).expect("the app is a pinned contact in the CLI");
    assert!(saved.name == gui_name && saved.verified && saved.addr.is_some());
    let summary: Vec<(bool, String)> = state
        .messages
        .iter()
        .inspect(|m| assert!(m.peer == gui_id && m.status == Status::Delivered))
        .map(|m| match &m.body {
            Body::Text(t) => (m.outgoing, t.clone()),
            Body::File { name, .. } => (m.outgoing, name.clone()),
        })
        .collect();
    let expected = [(false, "hello cli"), (false, "to-cli.bin"), (true, "hello app"), (true, "to-app.bin")];
    assert_eq!(summary, expected.map(|(o, s)| (o, s.to_string())));
    assert!(app.state().core_state(|s| s.pinned(&cli.key).is_some_and(|c| c.id == cli.id)));

    // ---- "Only accept from contacts" is a profile setting the CLI can change.
    for (args, want) in [(vec!["contacts-only"], "off"), (vec!["contacts-only", "on"], "on"), (vec!["contacts-only"], "on")] {
        let out = cli.command(&args).output().unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), want);
    }
    assert!(cli.state().only_accept_from_contacts);

    let _ = std::fs::remove_dir_all(&root);
}

/// Six-digit pairing between the CLI and the app, both ways: the CLI types
/// the app's code at its prompt, then the app types the code `beam pair show`
/// prints. Both sides end up verified, and only the dialling side saves an address.
#[test]
fn cli_and_app_pair_with_codes() {
    let _net = NETWORK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("beam-interop-pair-{pid}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let (cli_name, gui_name) = (format!("Pair CLI {pid}"), format!("Pair App {pid}"));
    let cli = Cli::new(&root, &cli_name);
    let (gui_profile, mut gui_state, _) = Profile::open_with("gui", &root.join("gui"), GUI_KEY).unwrap();
    gui_state.my_name = gui_name.clone();
    let (gui_id, gui_key) = (gui_state.my_id.clone(), *gui_profile.identity.public());
    let mut app = Harness::builder().with_size((1000.0, 700.0)).build_eframe(|cc| BeamApp::new(cc, gui_profile, gui_state, None));

    // ---- The app shows a code; `beam pair with` asks for it on the terminal.
    let code = app.state_mut().show_pairing_code();
    let mut cli_side = Running::spawn_with_input(cli.command(&["pair", "with", &gui_id]), Some(&format!("{} {}\n", &code[..3], &code[3..])));
    step_until(&mut app, &cli, "beam pair with to finish", |_| cli_side.finished_ok().is_some());
    assert_eq!(cli_side.finished_ok(), Some(true), "beam pair with failed: {}", std::fs::read_to_string(&cli.log).unwrap_or_default());
    assert!(cli_side.line_containing(&format!("Paired with {gui_name}: verified.")).is_some());
    step_until(&mut app, &cli, "the app to report the pairing", |a| a.state().notice().is_some_and(|n| n.contains(&format!("Paired with {cli_name}"))));
    let on_cli = cli.state().pinned(&gui_key).cloned().expect("the CLI saved the app");
    assert!(on_cli.verified && on_cli.addr.is_some(), "the CLI dialled, so it keeps the address");
    let on_app = app.state().core_state(|s| s.pinned(&cli.key).cloned()).expect("the app saved the CLI");
    assert!(on_app.verified && on_app.addr.is_none());

    // ---- The CLI shows a code; the app types it.
    let mut shower = Running::spawn(cli.command(&["pair", "show"]));
    step_until(&mut app, &cli, "the CLI's code and beacon", |a| shower.line_containing("Pairing code: ").is_some() && a.state().peer_addr(&cli.id).is_some());
    let line = shower.line_containing("Pairing code: ").unwrap();
    let shown = line.trim_start_matches("Pairing code: ").to_string();
    assert_eq!(shown.len(), 7, "shown as two groups of three: {shown}");
    app.state_mut().pair_with_code(&cli.id, &shown);
    step_until(&mut app, &cli, "beam pair show to finish", |_| shower.finished_ok().is_some());
    assert_eq!(shower.finished_ok(), Some(true), "beam pair show failed: {}", std::fs::read_to_string(&cli.log).unwrap_or_default());
    assert!(shower.line_containing(&format!("Paired with {gui_name}: verified.")).is_some());
    step_until(&mut app, &cli, "the app to report the pairing", |a| a.state().notice().is_some_and(|n| n.contains("verified.") && !n.contains("…")));
    let on_app = app.state().core_state(|s| s.pinned(&cli.key).cloned()).unwrap();
    assert!(on_app.verified && on_app.addr.is_some(), "now the app dialled, so it saves the CLI's address");

    // ---- A wrong code: the CLI reports the mismatch and saves nothing new.
    let code = app.state_mut().show_pairing_code();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    let mut bad = Running::spawn(cli.command(&["pair", "with", &gui_id, "--code", wrong]));
    step_until(&mut app, &cli, "the wrong code to fail", |_| bad.finished_ok().is_some());
    assert_eq!(bad.finished_ok(), Some(false));
    assert!(std::fs::read_to_string(&cli.log).unwrap().contains("didn't match"));
    step_until(&mut app, &cli, "the app to report the wrong code", |a| a.state().notice().is_some_and(|n| n.contains("wrong pairing code")));
    assert_eq!(cli.state().contacts.len(), 1);

    let _ = std::fs::remove_dir_all(&root);
}

/// A group room with the app and the CLI in it: the app creates it and the
/// CLI joins at its prompt; messages go both ways; the CLI sends a file that
/// the app first declines (so `send --room` fails) and then accepts; and
/// `--accept-room` takes the app's file without asking.
#[test]
fn cli_and_app_share_a_room() {
    let _net = NETWORK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("beam-interop-room-{pid}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let (cli_name, gui_name, room_name) = (format!("Room CLI {pid}"), format!("Room App {pid}"), format!("Interop room {pid}"));
    let cli = Cli::new(&root, &cli_name);
    let gui_dir = root.join("gui");
    let (gui_profile, mut gui_state, _) = Profile::open_with("gui", &gui_dir, GUI_KEY).unwrap();
    gui_state.my_name = gui_name.clone();
    let gui_id = gui_state.my_id.clone();
    let mut app = Harness::builder().with_size((1000.0, 700.0)).build_eframe(|cc| BeamApp::new(cc, gui_profile, gui_state, None));
    let log = || std::fs::read_to_string(&cli.log).unwrap_or_default();

    // ---- The app makes a room with the CLI in it. Its first message asks the CLI to join.
    let room_id = app.state_mut().create_room(&room_name, vec![Member { id: cli.id.clone(), name: cli_name.clone() }]).unwrap();
    let receiver = Running::spawn_with_input(cli.command(&["receive"]), Some("y\n"));
    step_until(&mut app, &cli, "the app to find the CLI receiver", |a| {
        receive_port(&cli).is_some() && a.state().peer_addr(&cli.id).map(|x| x.port()) == receive_port(&cli)
    });
    let composer = app.get_by_role(Role::MultilineTextInput);
    composer.focus();
    composer.type_text("hello room cli");
    app.step();
    app.get_by_label("Send").click();
    step_until(&mut app, &cli, "the CLI to print the room message", |_| {
        receiver.line_containing(&format!("Message from {gui_name} in {room_name}: hello room cli")).is_some()
    });
    assert!(log().contains(&format!("added you to the room {room_name} (2 members)")), "the CLI asked to join");
    assert!(log().contains(&format!("Joined the room {room_name}")));
    step_until(&mut app, &cli, "the app to show it delivered", |a| a.query_by_label_contains("Delivered to 1 of 1").is_some());
    drop(receiver); // a profile can be open in only one process at a time

    // The CLI saved the room and the message under it.
    let state = cli.state();
    let room = state.room(&room_id).expect("the CLI joined the room");
    assert_eq!(room.members.len(), 2);
    assert!(state.messages.iter().all(|m| m.is_in_room(&room_id) && m.peer == gui_id));
    let rooms = cli.command(&["rooms"]).output().unwrap();
    let listed = String::from_utf8_lossy(&rooms.stdout);
    assert!(rooms.status.success() && listed.contains(&format!("{room_name}  (2 members)  {room_id}")), "{listed}");
    assert!(listed.contains(&format!("{gui_name}  {gui_id}  contact")) && listed.contains("  you"), "{listed}");

    // ---- CLI -> app: the app takes a member's text without asking.
    let mut sender = Running::spawn(cli.command(&["send", "--room", &room_name, "--text", "hello room app"]));
    step_until(&mut app, &cli, "beam send --room to finish", |_| sender.finished_ok().is_some());
    assert_eq!(sender.finished_ok(), Some(true), "beam send --room --text failed: {}", log());
    assert!(sender.line_containing(&format!("{gui_name}: delivered")).is_some());
    assert!(sender.line_containing(&format!("Delivered to 1 of 1 members of {room_name}.")).is_some());
    step_until(&mut app, &cli, "the CLI's text in the room", |a| a.query_by_label_contains("hello room app").is_some());
    assert!(app.query_by_label(&cli_name).is_some(), "the bubble names the CLI");
    assert!(app.query_by_label("Accept").is_none(), "nobody was asked");

    // ---- A file from the CLI still asks. Declined, nobody received it: exit status 1.
    let to_app = sample(3 << 20);
    let src = root.join("room-file.bin");
    std::fs::write(&src, &to_app).unwrap();
    let mut sender = Running::spawn(cli.command(&["send", "--room", &room_id, src.to_str().unwrap()]));
    step_until(&mut app, &cli, "the app to ask about the file", |a| a.query_by_label("Accept").is_some());
    assert!(app.query_by_label_contains(&format!("in {room_name}")).is_some());
    settle(&mut app);
    app.get_by_label("Decline").click();
    step_until(&mut app, &cli, "beam send --room to fail", |_| sender.finished_ok().is_some());
    assert_eq!(sender.finished_ok(), Some(false), "nobody received it, so beam send --room fails");
    assert!(sender.line_containing(&format!("{gui_name}: declined")).is_some());
    assert!(log().contains(&format!("nobody received it: delivered to 0 of 1 members of {room_name}")));

    // Accepted this time.
    let mut sender = Running::spawn(cli.command(&["send", "--room", &room_name, src.to_str().unwrap()]));
    step_until(&mut app, &cli, "the app to ask about the file again", |a| a.query_by_label("Accept").is_some());
    settle(&mut app);
    app.get_by_label("Accept").click();
    step_until(&mut app, &cli, "beam send --room to finish", |_| sender.finished_ok().is_some());
    assert_eq!(sender.finished_ok(), Some(true), "beam send --room <file> failed: {}", log());
    step_until(&mut app, &cli, "the file in the room", |a| a.query_by_label_contains("File: room-file.bin").is_some());
    let restored = root.join("restored.bin");
    container::decrypt(&gui_dir.join("files/room-file.bin.beam"), &GUI_KEY, &restored).unwrap();
    assert!(std::fs::read(&restored).unwrap() == to_app, "the file the app received doesn't match what the CLI sent");
    app.state().core_state(|s| {
        let from_cli: Vec<_> = s.messages.iter().filter(|m| m.is_in_room(&room_id) && m.peer == cli.id).collect();
        assert_eq!(from_cli.len(), 2, "the text and the accepted file");
        assert!(!s.messages.iter().any(|m| m.is_direct_with(&cli.id)), "nothing in the 1:1 chat");
    });

    // ---- --accept-room: the app's file is taken without asking (stdin is empty, so a prompt would decline).
    let receiver = Running::spawn(cli.command(&["receive", "--accept-room", &room_name]));
    step_until(&mut app, &cli, "the app to find the CLI receiver again", |a| {
        receive_port(&cli).is_some_and(|p| a.state().peer_addr(&cli.id).map(|x| x.port()) == Some(p) && log().matches(") on port ").count() == 2)
    });
    let to_cli = root.join("to-cli-room.bin");
    std::fs::write(&to_cli, sample(1 << 20)).unwrap();
    app.input_mut().dropped_files.push(Arc::new(Dropped(to_cli)));
    step_until(&mut app, &cli, "the CLI to store the room file", |_| {
        receiver.line_containing(&format!("File from {gui_name} in {room_name}: to-cli-room.bin")).is_some()
    });
    assert!(log().contains(&format!("Accepting \"to-cli-room.bin\" (1.0 MB) from {gui_name} in {room_name}.")));
    step_until(&mut app, &cli, "both deliveries in the app", |a| a.query_all_by_label_contains("Delivered to 1 of 1").count() == 2);

    let _ = std::fs::remove_dir_all(&root);
}
