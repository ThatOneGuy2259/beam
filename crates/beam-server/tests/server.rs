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

    let (status, v) = register(addr, json!({"id": "aa11", "name": "Alice", "port": 50000}), "");
    assert_eq!(status, 200);
    assert_eq!(v, json!({"ip": "127.0.0.1", "ttl_secs": 60}));

    let list = peers(addr);
    assert_eq!(list.len(), 1);
    assert_eq!((&list[0]["id"], &list[0]["name"], &list[0]["ip"], &list[0]["port"]), (&json!("aa11"), &json!("Alice"), &json!("127.0.0.1"), &json!(50000)));
}

#[test]
fn tunnel_header_gives_the_public_address() {
    let addr = start(Duration::from_secs(60));
    let (status, v) = register(addr, json!({"id": "bb22", "name": "Bob", "port": 50001}), "CF-Connecting-IP: 203.0.113.7\r\n");
    assert_eq!(status, 200);
    assert_eq!(v["ip"], "203.0.113.7");
    assert_eq!(peers(addr)[0]["ip"], "203.0.113.7");

    // A header that isn't an address is ignored.
    let (_, v) = register(addr, json!({"id": "bb22", "name": "Bob", "port": 50001}), "CF-Connecting-IP: nonsense\r\n");
    assert_eq!(v["ip"], "127.0.0.1");
}

#[test]
fn registering_again_replaces_the_entry() {
    let addr = start(Duration::from_secs(60));
    register(addr, json!({"id": "cc33", "name": "Carol", "port": 50000}), "");
    register(addr, json!({"id": "cc33", "name": "Carol's Mac", "port": 50002}), "");
    let list = peers(addr);
    assert_eq!(list.len(), 1);
    assert_eq!((&list[0]["name"], &list[0]["port"]), (&json!("Carol's Mac"), &json!(50002)));
}

#[test]
fn registrations_expire() {
    let addr = start(Duration::from_millis(300));
    register(addr, json!({"id": "dd44", "name": "Dan", "port": 50000}), "");
    assert_eq!(peers(addr).len(), 1);
    thread::sleep(Duration::from_millis(400));
    assert!(peers(addr).is_empty());
}

#[test]
fn bad_requests_are_rejected() {
    let addr = start(Duration::from_secs(60));
    let bad = [
        json!({"id": "", "name": "x", "port": 1}),
        json!({"id": "has space", "name": "x", "port": 1}),
        json!({"id": "a".repeat(65), "name": "x", "port": 1}),
        json!({"id": "ok", "name": "  ", "port": 1}),
        json!({"id": "ok", "name": "a\nb", "port": 1}),
        json!({"id": "ok", "name": "n".repeat(65), "port": 1}),
        json!({"id": "ok", "name": "x", "port": 0}),
        json!({"id": "ok", "name": "x", "port": 70000}),
        json!({"id": "ok", "name": "x"}),
    ];
    for body in bad {
        let (status, v) = register(addr, body.clone(), "");
        assert_eq!(status, 400, "{body}");
        assert!(v["error"].is_string());
    }
    let (status, _) = call(addr, "POST", "/v1/register", "", b"{not json");
    assert_eq!(status, 400);
    let big = format!(r#"{{"id":"ok","name":"x","port":1,"pad":"{}"}}"#, "p".repeat(MAX_BODY));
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
