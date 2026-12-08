//! The CLI and the desktop app send to each other, in both directions.
//!
//! Runs the real `beam` binary against a headless instance of the app in this
//! process. The CLI's profile lives in a temporary HOME with its master key in
//! the fallback key file, so the test never touches the Keychain or real
//! profiles. Uses the real network stack on this machine (UDP 47999 + TCP),
//! like the app's own UI test.

use beam_gui::BeamApp;
use beam_proto::{container, crypto};
use beam_store::{Body, Profile, State, Status};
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

struct Cli {
    home: PathBuf,
    profile: String,
    dir: PathBuf,
    log: PathBuf,
}

impl Cli {
    /// A CLI profile with a known identity and master key, in its own HOME.
    fn new(root: &Path, id: &str, name: &str) -> Cli {
        let home = root.join("cli-home");
        let profile = format!("interop-{}", std::process::id());
        let dir = home.join("Library/Application Support/Beam").join(&profile);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join("master.key")).unwrap().write_all(&CLI_KEY).unwrap();
        let state = State { my_id: id.into(), my_name: name.into(), ..Default::default() };
        Profile::with_key(&profile, dir.clone(), CLI_KEY).save(&state).unwrap();
        Cli { log: root.join("cli-stderr.log"), home, profile, dir }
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
    fn spawn(mut cmd: Command) -> Running {
        let mut child = cmd.spawn().expect("cannot start the beam binary");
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
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("beam-interop-{pid}"));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let (cli_id, cli_name) = (format!("interop-cli-{pid}"), format!("Interop CLI {pid}"));
    let (gui_id, gui_name) = (format!("interop-gui-{pid}"), format!("Interop App {pid}"));
    let cli = Cli::new(&root, &cli_id, &cli_name);

    let gui_dir = root.join("gui");
    std::fs::create_dir_all(&gui_dir).unwrap();
    let gui_profile = Profile::with_key("gui", gui_dir.clone(), GUI_KEY);
    let gui_state = State { my_id: gui_id.clone(), my_name: gui_name.clone(), ..Default::default() };
    let mut app = Harness::builder().with_size((1000.0, 700.0)).build_eframe(|cc| BeamApp::new(cc, gui_profile, gui_state, None));

    // ---- App -> CLI
    let receiver = Running::spawn(cli.command(&["receive", "--accept-from", &gui_id]));
    step_until(&mut app, &cli, "the app to find the CLI", |a| a.query_by_label_contains(&cli_name).is_some());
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
    assert!(state.contact(&gui_id).is_some_and(|c| c.name == gui_name));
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

    let _ = std::fs::remove_dir_all(&root);
}
