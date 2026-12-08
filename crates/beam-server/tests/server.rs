use beam_proto::identity::IdentityKeypair;
use beam_server::{serve, Registry, MAX_BODY, MAX_DEVICES_PER_IP};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{mpsc, Arc};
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
fn registrations_per_address_are_capped() {
    let addr = start(Duration::from_secs(60));
    let from = "CF-Connecting-IP: 203.0.113.9\r\n";
    let (first, _) = device("Device 0", 50000);
    assert_eq!(register(addr, first.clone(), from).0, 200);
    for n in 1..MAX_DEVICES_PER_IP {
        assert_eq!(register(addr, device(&format!("Device {n}"), 50000).0, from).0, 200, "device {n}");
    }
    let (status, v) = register(addr, device("One too many", 50000).0, from);
    assert_eq!(status, 429);
    assert!(v["error"].is_string());

    // A device already registered from the address can register again.
    assert_eq!(register(addr, first, from).0, 200);
    // Another address isn't affected, but a device moving from it to the full one is refused.
    let (elsewhere, _) = device("Elsewhere", 50000);
    assert_eq!(register(addr, elsewhere.clone(), "CF-Connecting-IP: 203.0.113.10\r\n").0, 200);
    assert_eq!(register(addr, elsewhere, from).0, 429);
    assert_eq!(peers(addr).len(), MAX_DEVICES_PER_IP + 1);
}

#[test]
fn a_stalled_body_does_not_block_other_requests() {
    let addr = start(Duration::from_secs(60));
    // More stalled requests than the server used to have workers. Each body is over 1,024 bytes,
    // so tiny_http leaves reading it to the route instead of buffering it first.
    let stalled: Vec<TcpStream> = (0..8)
        .map(|_| {
            let mut s = TcpStream::connect(addr).unwrap();
            write!(s, "POST /v1/register HTTP/1.1\r\nHost: t\r\nContent-Length: 2000\r\n\r\n{{").unwrap();
            s
        })
        .collect();
    thread::sleep(Duration::from_millis(200));
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || tx.send(peers(addr)).unwrap());
    assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok(), "the list wasn't served while bodies were stalled");
    drop(stalled);
}

#[test]
fn stalled_connections_are_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tiny_http::Server::from_listener_with_timeout(listener, None, Some(Duration::from_millis(300))).unwrap();
    thread::spawn(move || serve(Arc::new(server), Arc::new(Registry::new(Duration::from_secs(60)))));

    // Sends `first`, then nothing, and returns everything the server sends before it closes the connection.
    let until_closed = |first: &str| {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(first.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).expect("the server should close the connection");
        resp
    };
    // No request at all: tiny_http answers 408.
    let resp = until_closed("");
    assert!(resp.starts_with("HTTP/1.1 408"), "{resp}");
    // A body that stops: the route can't read it and answers 400.
    let resp = until_closed("POST /v1/register HTTP/1.1\r\nHost: t\r\nContent-Length: 2000\r\n\r\n{");
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
}

#[test]
fn unknown_routes_and_methods() {
    let addr = start(Duration::from_secs(60));
    assert_eq!(call(addr, "GET", "/nope", "", b"").0, 404);
    assert_eq!(call(addr, "GET", "/v1/register", "", b"").0, 405);
    assert_eq!(call(addr, "POST", "/v1/peers", "", b"").0, 405);
}

// ---------------------------------------------------------------- punching

fn start_punch(punch_ttl: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(tiny_http::Server::from_listener(listener, None).unwrap());
    thread::spawn(move || serve(server, Arc::new(Registry::with_punch_ttl(Duration::from_secs(60), punch_ttl))));
    addr
}

fn post(addr: SocketAddr, path: &str, body: Value, headers: &str) -> (u16, Value) {
    call(addr, "POST", path, headers, body.to_string().as_bytes())
}

fn get(addr: SocketAddr, path: &str) -> (u16, Value) {
    call(addr, "GET", path, "", b"")
}

/// A registered device that answers punch requests. Returns its ID.
fn punchable(addr: SocketAddr) -> String {
    let (mut body, id) = device("Punchy", 50000);
    body["punch"] = json!(true);
    assert_eq!(register(addr, body, "").0, 200);
    id
}

fn token(n: u8) -> (String, String) {
    let token = [n; 16];
    (token.iter().map(|b| format!("{b:02x}")).collect(), beam_server::punch_id(&token))
}

#[test]
fn punch_request_answer_round_trip() {
    let addr = start_punch(Duration::from_secs(30));
    let to = punchable(addr);
    let (tok, pid) = token(1);
    let (status, v) = post(addr, "/v1/punch", json!({"punch_id": pid, "to": to, "msg": "aabb"}), "");
    assert_eq!((status, v), (200, json!({"ttl_secs": 30})));

    let (status, v) = get(addr, &format!("/v1/punch/for/{to}"));
    assert_eq!(status, 200);
    let reqs = v["requests"].as_array().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!((&reqs[0]["punch_id"], &reqs[0]["msg"]), (&json!(pid), &json!("aabb")));
    assert_eq!(get(addr, &format!("/v1/punch/{pid}")), (200, json!({"answer": null})));

    // Only the token's holder can answer, and only once.
    let (wrong, _) = token(2);
    assert_eq!(post(addr, "/v1/punch/answer", json!({"token": wrong, "msg": "cc"}), "").0, 404);
    assert_eq!(post(addr, "/v1/punch/answer", json!({"token": tok, "msg": "ccdd"}), ""), (200, json!({})));
    assert_eq!(post(addr, "/v1/punch/answer", json!({"token": tok, "msg": "eeff"}), "").0, 409);
    assert_eq!(get(addr, &format!("/v1/punch/{pid}")), (200, json!({"answer": "ccdd"})));
    // An answered request leaves the mailbox.
    assert!(get(addr, &format!("/v1/punch/for/{to}")).1["requests"].as_array().unwrap().is_empty());
    // The same punch_id can't be posted twice.
    assert_eq!(post(addr, "/v1/punch", json!({"punch_id": pid, "to": to, "msg": "aa"}), "").0, 409);
}

#[test]
fn punch_needs_a_device_that_answers_them() {
    let addr = start_punch(Duration::from_secs(30));
    let (_, pid) = token(3);
    let (plain, plain_id) = device("Old version", 50000);
    register(addr, plain, "");
    for to in [plain_id, "ab".repeat(16)] {
        let (status, v) = post(addr, "/v1/punch", json!({"punch_id": pid, "to": to, "msg": "aa"}), "");
        assert_eq!(status, 404, "{v}");
    }
}

#[test]
fn punch_limits() {
    let addr = start_punch(Duration::from_secs(30));
    let to = punchable(addr);
    for n in 0..8 {
        let (_, pid) = token(n);
        // Each from its own address, through the tunnel header.
        assert_eq!(post(addr, "/v1/punch", json!({"punch_id": pid, "to": to, "msg": "aa"}), &format!("CF-Connecting-IP: 198.51.100.{n}\r\n")).0, 200);
    }
    let (_, pid) = token(8);
    assert_eq!(post(addr, "/v1/punch", json!({"punch_id": pid, "to": to, "msg": "aa"}), "").0, 429, "a 9th request to one device");

    let other: Vec<String> = (0..9).map(|_| punchable(addr)).collect();
    for (n, to) in other.iter().enumerate() {
        let (_, pid) = token(100 + n as u8);
        let want = if n < 8 { 200 } else { 429 };
        assert_eq!(post(addr, "/v1/punch", json!({"punch_id": pid, "to": to, "msg": "aa"}), "CF-Connecting-IP: 203.0.113.1\r\n").0, want, "request {n} from one address");
    }

    let bad = [
        json!({"punch_id": "AB".repeat(16), "to": to, "msg": "aa"}),
        json!({"punch_id": "ab".repeat(15), "to": to, "msg": "aa"}),
        json!({"punch_id": "ab".repeat(16), "to": to, "msg": "a"}),
        json!({"punch_id": "ab".repeat(16), "to": to, "msg": ""}),
        json!({"punch_id": "ab".repeat(16), "to": to, "msg": "zz"}),
        json!({"punch_id": "ab".repeat(16), "to": to, "msg": "aa".repeat(1025)}),
    ];
    for b in bad {
        assert_eq!(post(addr, "/v1/punch", b.clone(), "").0, 400, "{b}");
    }
    assert_eq!(get(addr, "/v1/punch/for/nothex").0, 400);
    assert_eq!(call(addr, "POST", "/v1/punch", "", &vec![b' '; MAX_BODY + 1]).0, 413);
}

#[test]
fn punch_requests_expire() {
    let addr = start_punch(Duration::from_millis(300));
    let to = punchable(addr);
    let (tok, pid) = token(9);
    assert_eq!(post(addr, "/v1/punch", json!({"punch_id": pid, "to": to, "msg": "aa"}), "").0, 200);
    thread::sleep(Duration::from_millis(400));
    assert!(get(addr, &format!("/v1/punch/for/{to}")).1["requests"].as_array().unwrap().is_empty());
    assert_eq!(get(addr, &format!("/v1/punch/{pid}")).0, 404);
    assert_eq!(post(addr, "/v1/punch/answer", json!({"token": tok, "msg": "aa"}), "").0, 404);
}

#[test]
fn nothing_is_cached() {
    let addr = start(Duration::from_secs(60));
    for path in ["/v1/peers", "/v1/punch/for/".to_string().as_str(), "/nope"] {
        let mut s = TcpStream::connect(addr).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.to_lowercase().contains("cache-control: no-store"), "{path}: {resp}");
    }
}
