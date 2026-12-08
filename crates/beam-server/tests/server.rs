use beam_proto::identity::IdentityKeypair;
use beam_server::{serve, Registry, MAX_BODY};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn start(ttl: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(tiny_http::Server::from_listener(listener, None).unwrap());
    thread::spawn(move || serve(server, Arc::new(Registry::new(ttl))));
    addr
}

/// Sends one HTTP/1.1 request and returns the status code and the parsed JSON body.
fn call(addr: SocketAddr, method: &str, path: &str, extra_headers: &str, body: &[u8]) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let status = resp[9..12].parse().unwrap();
    let body = resp.split_once("\r\n\r\n").unwrap().1;
    (status, serde_json::from_str(body).unwrap())
}

/// A registration body for a fresh device. Returns it with the device's ID.
fn device(name: &str, port: u16) -> (Value, String) {
    let kp = IdentityKeypair::generate();
    let id = kp.peer_id();
    (json!({"id": id, "static_pub": kp.public().to_hex(), "name": name, "port": port}), id)
}

fn register(addr: SocketAddr, body: Value, headers: &str) -> (u16, Value) {
    call(addr, "POST", "/v1/register", headers, body.to_string().as_bytes())
}

fn peers(addr: SocketAddr) -> Vec<Value> {
    let (status, v) = call(addr, "GET", "/v1/peers", "", b"");
    assert_eq!(status, 200);
    v["peers"].as_array().unwrap().clone()
}

#[test]
fn registered_device_is_listed() {
    let addr = start(Duration::from_secs(60));
    assert!(peers(addr).is_empty());

    let (body, id) = device("Alice", 50000);
    let (status, v) = register(addr, body.clone(), "");
    assert_eq!(status, 200);
    assert_eq!(v, json!({"ip": "127.0.0.1", "ttl_secs": 60}));

    let list = peers(addr);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], json!(id));
    assert_eq!(list[0]["static_pub"], body["static_pub"]);
    assert_eq!((&list[0]["name"], &list[0]["ip"], &list[0]["port"]), (&json!("Alice"), &json!("127.0.0.1"), &json!(50000)));
}

#[test]
fn tunnel_header_gives_the_public_address() {
    let addr = start(Duration::from_secs(60));
    let (bob, _) = device("Bob", 50001);
    let (status, v) = register(addr, bob.clone(), "CF-Connecting-IP: 203.0.113.7\r\n");
    assert_eq!(status, 200);
    assert_eq!(v["ip"], "203.0.113.7");
    assert_eq!(peers(addr)[0]["ip"], "203.0.113.7");

    // A header that isn't an address is ignored.
    let (_, v) = register(addr, bob, "CF-Connecting-IP: nonsense\r\n");
    assert_eq!(v["ip"], "127.0.0.1");
}

#[test]
fn registering_again_replaces_the_entry() {
    let addr = start(Duration::from_secs(60));
    let (mut carol, _) = device("Carol", 50000);
    register(addr, carol.clone(), "");
    carol["name"] = json!("Carol's Mac");
    carol["port"] = json!(50002);
    register(addr, carol, "");
    let list = peers(addr);
    assert_eq!(list.len(), 1);
    assert_eq!((&list[0]["name"], &list[0]["port"]), (&json!("Carol's Mac"), &json!(50002)));
}

#[test]
fn registrations_expire() {
    let addr = start(Duration::from_millis(300));
    register(addr, device("Dan", 50000).0, "");
    assert_eq!(peers(addr).len(), 1);
    thread::sleep(Duration::from_millis(400));
    assert!(peers(addr).is_empty());
}

#[test]
fn bad_requests_are_rejected() {
    let addr = start(Duration::from_secs(60));
    let (good, _) = device("x", 1);
    let (other, _) = device("y", 1);
    let with = |field: &str, value: Value| {
        let mut b = good.clone();
        b[field] = value;
        b
    };
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("static_pub");
    let bad = [
        with("id", other["id"].clone()),                       // another key's ID
        with("id", json!("")),
        with("static_pub", json!("ab".repeat(31))),            // too short
        with("static_pub", json!(good["static_pub"].as_str().unwrap().to_uppercase())),
        with("static_pub", json!("00".repeat(32))),            // low-order point
        missing,
        with("name", json!("  ")),
        with("name", json!("a\nb")),
        with("name", json!("n".repeat(129))),
        with("port", json!(0)),
        with("port", json!(70000)),
    ];
    for body in bad {
        let (status, v) = register(addr, body.clone(), "");
        assert_eq!(status, 400, "{body}");
        assert!(v["error"].is_string());
    }
    let (status, _) = call(addr, "POST", "/v1/register", "", b"{not json");
    assert_eq!(status, 400);
    let big = with("pad", json!("p".repeat(MAX_BODY))).to_string();
    let (status, _) = call(addr, "POST", "/v1/register", "", big.as_bytes());
    assert_eq!(status, 413);
    assert!(peers(addr).is_empty());
}

#[test]
fn unknown_routes_and_methods() {
    let addr = start(Duration::from_secs(60));
    assert_eq!(call(addr, "GET", "/nope", "", b"").0, 404);
    assert_eq!(call(addr, "GET", "/v1/register", "", b"").0, 405);
    assert_eq!(call(addr, "POST", "/v1/peers", "", b"").0, 405);
}
