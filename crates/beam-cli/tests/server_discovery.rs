//! `--server`: the CLI registers with a discovery server and finds devices on it.
//!
//! Runs the real `beam` binary against a `beam-server` in this process, on
//! loopback. Each CLI profile lives in a temporary HOME with its master key in
//! the fallback key file, so the test never touches the Keychain or real profiles.

use beam_proto::identity::{IdentityKeypair, PublicKey};
use beam_proto::net::{self, OfferKind, Received, ReplayCache};
use beam_server::{serve, Registry};
use beam_store::Profile;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const KEY: [u8; 16] = [5; 16];

fn start_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(tiny_http::Server::from_listener(listener, None).unwrap());
    thread::spawn(move || serve(server, Arc::new(Registry::new(Duration::from_secs(60)))));
    format!("http://{addr}")
}

/// A CLI profile with its own identity, in its own HOME.
struct Cli {
    home: PathBuf,
    profile: String,
    id: String,
    key: PublicKey,
}

impl Cli {
    fn new(root: &Path, tag: &str, name: &str) -> Cli {
        let home = root.join(tag);
        let profile = format!("srv-{tag}-{}", std::process::id());
        let dir = home.join("Library/Application Support/Beam").join(&profile);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join("master.key")).unwrap().write_all(&KEY).unwrap();
        // Create the profile (and its identity) the way `beam` will open it, then let go of it.
        let (p, mut state, _) = Profile::open_with(&profile, &dir, KEY).unwrap();
        state.my_name = name.into();
        p.save(&state).unwrap();
        let (id, key) = (state.my_id.clone(), *p.identity.public());
        Cli { home, profile, id, key }
    }

    fn command(&self, server: &str, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_beam"));
        // Never ask the real router to open a port.
        c.env("HOME", &self.home).env_remove("BEAM_PROFILE").env("BEAM_NO_PORT_MAPPING", "1");
        c.arg("--profile").arg(&self.profile).arg(format!("--server={server}")).args(args);
        c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        c
    }
}

/// One HTTP request to the server. Returns the response body.
fn http(server: &str, method: &str, path: &str, body: &str) -> String {
    let mut s = TcpStream::connect(server.trim_start_matches("http://")).unwrap();
    write!(s, "{method} {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    resp.split_once("\r\n\r\n").unwrap().1.to_string()
}

fn register(server: &str, id: &str, key: &PublicKey, name: &str, port: u16) {
    let body = serde_json::json!({"id": id, "static_pub": key.to_hex(), "name": name, "port": port});
    let resp = http(server, "POST", "/v1/register", &body.to_string());
    assert!(resp.contains("ttl_secs"), "registration failed: {resp}");
}

fn listed(server: &str) -> Vec<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(&http(server, "GET", "/v1/peers", "")).unwrap();
    v["peers"].as_array().unwrap().clone()
}

fn text(out: &Output) -> String {
    format!("stdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

#[test]
fn receive_registers_with_the_server() {
    let root = tempdir("receive");
    let server = start_server();
    let cli = Cli::new(&root, "rx", "Server Receiver");
    let child = cli.command(&server, &["receive"]).spawn().unwrap();

    let end = Instant::now() + Duration::from_secs(10);
    let entry = loop {
        if let Some(e) = listed(&server).into_iter().find(|p| p["id"] == cli.id.as_str()) {
            break e;
        }
        assert!(Instant::now() < end, "beam receive never registered");
        thread::sleep(Duration::from_millis(100));
    };
    // Ctrl-C goes through the handler that removes the router's forward.
    Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(130), "{}", text(&out));
    assert_eq!(entry["name"], "Server Receiver");
    assert_eq!(entry["static_pub"], cli.key.to_hex());
    assert_eq!(entry["ip"], "127.0.0.1");
    assert_ne!(entry["port"], 0);
}

#[test]
fn peers_and_send_use_devices_listed_on_the_server() {
    let root = tempdir("send");
    let server = start_server();

    // A device that only the server knows about: no LAN beacon, just a listener.
    let far = TcpListener::bind("127.0.0.1:0").unwrap();
    let far_port = far.local_addr().unwrap().port();
    let far_id = IdentityKeypair::generate();
    let far_peer = far_id.peer_id();
    register(&server, &far_peer, far_id.public(), "Far Away", far_port);

    let cli = Cli::new(&root, "tx", "Server Sender");
    let out = cli.command(&server, &["peers", "--wait", "3"]).output().unwrap();
    let peers = String::from_utf8_lossy(&out.stdout);
    let line = peers.lines().find(|l| l.contains(&far_peer)).unwrap_or_else(|| panic!("not listed. {}", text(&out)));
    assert!(line.contains(&format!("127.0.0.1:{far_port}")) && line.contains("via server"), "{line}");
    assert!(!peers.contains(&cli.id), "a device must not list itself");

    let sender_key = cli.key;
    let receiver = thread::spawn(move || {
        let (stream, _) = far.accept().unwrap();
        // The handshake proves both keys: the sender's, and that this listener holds Far Away's.
        let pending = net::read_offer(&far_id, &ReplayCache::default(), stream).unwrap();
        assert!(matches!(pending.offer.kind, OfferKind::Text));
        assert_eq!(pending.sender, sender_key);
        let dir = std::env::temp_dir();
        match net::accept(pending, &dir, &KEY, &AtomicU64::new(0)).unwrap() {
            Received::Text(t) => t,
            Received::File(_) => panic!("expected text"),
        }
    });
    let out = cli.command(&server, &["send", "Far Away", "--text", "hello over the server"]).output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Delivered to Far Away"), "{}", text(&out));
    assert_eq!(receiver.join().unwrap(), "hello over the server");
}

#[test]
fn a_device_heard_on_the_lan_keeps_its_lan_address() {
    let root = tempdir("lan");
    let server = start_server();
    // A device on the LAN, running without --server, but listed on the server with a wrong port.
    let near = Cli::new(&root, "near", "Near By");
    let mut child = Command::new(env!("CARGO_BIN_EXE_beam"))
        .env("HOME", &near.home)
        .env_remove("BEAM_PROFILE")
        .args(["--profile", &near.profile, "receive"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    register(&server, &near.id, &near.key, "Near By", 1);

    let cli = Cli::new(&root, "look", "Looker");
    let out = cli.command(&server, &["peers", "--wait", "4"]).output().unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let peers = String::from_utf8_lossy(&out.stdout);
    let line = peers.lines().find(|l| l.contains(&near.id)).unwrap_or_else(|| panic!("not listed. {}", text(&out)));
    assert!(!line.contains("via server") && !line.contains(":1 "), "{line}");
}

#[test]
fn unreachable_server_still_works_on_the_lan() {
    let root = tempdir("down");
    // Nothing listens here.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let cli = Cli::new(&root, "down", "Server Down");
    let out = cli.command(&format!("http://{dead}"), &["peers", "--wait", "1"]).output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(String::from_utf8_lossy(&out.stderr).contains("discovery server unavailable"), "{}", text(&out));
}

fn tempdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("beam-srv-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
