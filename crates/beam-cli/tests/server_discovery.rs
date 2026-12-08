//! `--server`: the CLI registers with a discovery server and finds devices on it.
//!
//! Runs the real `beam` binary against a `beam-server` in this process, on
//! loopback. Each CLI profile lives in a temporary HOME with its master key in
//! the fallback key file, so the test never touches the Keychain or real profiles.

use beam_proto::net::{self, OfferKind, Received};
use beam_server::{serve, Registry};
use beam_store::{Profile, State};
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

/// A CLI profile with a known identity, in its own HOME.
struct Cli {
    home: PathBuf,
    profile: String,
}

impl Cli {
    fn new(root: &Path, tag: &str, id: &str, name: &str) -> Cli {
        let home = root.join(tag);
        let profile = format!("srv-{tag}-{}", std::process::id());
        let dir = home.join("Library/Application Support/Beam").join(&profile);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join("master.key")).unwrap().write_all(&KEY).unwrap();
        let state = State { my_id: id.into(), my_name: name.into(), ..Default::default() };
        Profile::with_key(&profile, dir, KEY).save(&state).unwrap();
        Cli { home, profile }
    }

    fn command(&self, server: &str, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_beam"));
        c.env("HOME", &self.home).env_remove("BEAM_PROFILE");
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
    let cli = Cli::new(&root, "rx", "srv-rx-device", "Server Receiver");
    let mut child = cli.command(&server, &["receive"]).spawn().unwrap();

    let end = Instant::now() + Duration::from_secs(10);
    let entry = loop {
        if let Some(e) = listed(&server).into_iter().find(|p| p["id"] == "srv-rx-device") {
            break e;
        }
        assert!(Instant::now() < end, "beam receive never registered");
        thread::sleep(Duration::from_millis(100));
    };
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(entry["name"], "Server Receiver");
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
    let reg = format!(r#"{{"id":"far-away-device","name":"Far Away","port":{far_port}}}"#);
    http(&server, "POST", "/v1/register", &reg);

    let cli = Cli::new(&root, "tx", "srv-tx-device", "Server Sender");
    let out = cli.command(&server, &["peers", "--wait", "3"]).output().unwrap();
    let peers = String::from_utf8_lossy(&out.stdout);
    let line = peers.lines().find(|l| l.contains("far-away-device")).unwrap_or_else(|| panic!("not listed. {}", text(&out)));
    assert!(line.contains(&format!("127.0.0.1:{far_port}")) && line.contains("via server"), "{line}");
    assert!(!peers.contains("srv-tx-device"), "a device must not list itself");

    let receiver = thread::spawn(move || {
        let (mut stream, _) = far.accept().unwrap();
        let offer = net::read_offer(&mut stream).unwrap();
        assert!(matches!(offer.kind, OfferKind::Text));
        assert_eq!(offer.from_id, "srv-tx-device");
        let dir = std::env::temp_dir();
        match net::accept(stream, &offer, &dir, &KEY, &AtomicU64::new(0)).unwrap() {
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
    let near = Cli::new(&root, "near", "srv-near-device", "Near By");
    let mut child = Command::new(env!("CARGO_BIN_EXE_beam"))
        .env("HOME", &near.home)
        .env_remove("BEAM_PROFILE")
        .args(["--profile", &near.profile, "receive"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    http(&server, "POST", "/v1/register", r#"{"id":"srv-near-device","name":"Near By","port":1}"#);

    let cli = Cli::new(&root, "look", "srv-look-device", "Looker");
    let out = cli.command(&server, &["peers", "--wait", "4"]).output().unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let peers = String::from_utf8_lossy(&out.stdout);
    let line = peers.lines().find(|l| l.contains("srv-near-device")).unwrap_or_else(|| panic!("not listed. {}", text(&out)));
    assert!(!line.contains("via server") && !line.contains(":1 "), "{line}");
}

#[test]
fn unreachable_server_still_works_on_the_lan() {
    let root = tempdir("down");
    // Nothing listens here.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let cli = Cli::new(&root, "down", "srv-down-device", "Server Down");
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
