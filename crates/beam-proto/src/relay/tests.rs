use super::*;
use crate::identity::tests::{alice, bob};
use crate::net::{read_incoming, Incoming, ReplayCache, CHUNK};
use std::net::TcpListener;
use std::thread::JoinHandle;

const MASTER: Key = [7u8; 16];

type Book = Arc<Mutex<HashMap<String, Peer>>>;

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!("beam-relay-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One device: an identity, a relay store and, while online, a listener that
/// serves chunk requests and accepts relay offers.
struct Node {
    id: Arc<IdentityKeypair>,
    store: Arc<Store>,
    dir: PathBuf,
    addr: Option<SocketAddr>,
    stop: Arc<AtomicBool>,
    listener: Option<JoinHandle<()>>,
    got: Option<crossbeam_channel::Receiver<io::Result<Arc<Held>>>>,
}

impl Node {
    fn new(root: &Path, n: usize) -> Node {
        let dir = root.join(format!("node{n}"));
        Node {
            id: Arc::new(IdentityKeypair::generate()),
            store: Arc::new(Store::open(&dir, &MASTER).unwrap()),
            dir,
            addr: None,
            stop: Arc::new(AtomicBool::new(false)),
            listener: None,
            got: None,
        }
    }

    fn peer_id(&self) -> String {
        self.id.peer_id()
    }

    fn start(&mut self, book: &Book) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        self.addr = Some(addr);
        book.lock().unwrap().insert(self.peer_id(), Peer { key: *self.id.public(), addrs: vec![addr] });
        let (tx, rx) = crossbeam_channel::unbounded();
        self.got = Some(rx);
        self.stop.store(false, Ordering::Relaxed);
        let (id, store, stop, book) = (self.id.clone(), self.store.clone(), self.stop.clone(), book.clone());
        self.listener = Some(thread::spawn(move || {
            let replay = Arc::new(ReplayCache::default());
            while !stop.load(Ordering::Relaxed) {
                let stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(_) => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                };
                stream.set_nonblocking(false).unwrap();
                let (id, store, replay, book, tx) = (id.clone(), store.clone(), replay.clone(), book.clone(), tx.clone());
                thread::spawn(move || {
                    let Ok(Incoming::Offer(p)) = read_incoming(&id, &replay, stream) else { return };
                    if matches!(p.offer.kind, OfferKind::Chunks { .. }) {
                        let _ = serve(&store, *p);
                    } else if p.offer.relay.is_some() {
                        let peers = |m: &str| book.lock().unwrap().get(m).cloned();
                        let _ = tx.send(accept(&id, &store, *p, &peers, &AtomicU64::new(0)));
                    }
                });
            }
        }));
    }

    /// Goes offline: stops listening. Connections already open finish.
    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.listener.take() {
            h.join().unwrap();
        }
    }

    fn received(&self) -> Arc<Held> {
        self.got.as_ref().unwrap().recv_timeout(Duration::from_secs(120)).expect("no relay offer arrived").expect("relay receive failed")
    }

    fn decrypt(&self, held: &Held) -> Vec<u8> {
        let out = self.dir.join("out.bin");
        container::decrypt(held.path(), &MASTER, &out).unwrap();
        std::fs::read(out).unwrap()
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    getrandom::fill(&mut v).unwrap();
    v
}

/// The origin (node 0) sends a random file of `size` bytes to members
/// `1..=online`, each giving its own share; `offline` more members are in
/// the room but not listening. Returns the nodes, the origin's held file and
/// the data.
struct Sent {
    root: PathBuf,
    book: Book,
    nodes: Vec<Node>,
    held: Arc<Held>,
    data: Vec<u8>,
    /// What each give from the origin returned, by member.
    outcomes: Vec<io::Result<SendOutcome>>,
}

fn send_to_room(online: usize, offline: usize, size: usize) -> Sent {
    let root = temp_dir("room");
    let book: Book = Arc::default();
    let mut nodes: Vec<Node> = (0..=online + offline).map(|n| Node::new(&root, n)).collect();
    for node in nodes.iter_mut().take(online + 1) {
        node.start(&book);
    }
    let room = Room::create("Team", nodes.iter().map(Node::peer_id).collect());
    let data = random_bytes(size);
    let src = root.join("src.bin");
    std::fs::write(&src, &data).unwrap();
    let keys: Vec<PublicKey> = nodes.iter().map(|n| *n.id.public()).collect();
    let origin = &nodes[0];
    let held = origin.store.seed(&origin.id, &src, "photo.raw", &room, &keys).unwrap();
    assert!(held.complete());

    let outcomes = thread::scope(|s| {
        let gives: Vec<_> = nodes[1..]
            .iter()
            .map(|m| {
                let (held, room, origin) = (&held, &room, &nodes[0]);
                // An offline member has no address: the give fails to connect.
                let addrs: Vec<SocketAddr> = m.addr.into_iter().collect();
                s.spawn(move || {
                    let share = share_of(room, &origin.peer_id(), &m.peer_id());
                    give(&origin.id, &origin.store, held, m.id.public(), &addrs, "Origin", 0, &share, &AtomicU64::new(0), &|| ())
                })
            })
            .collect();
        gives.into_iter().map(|h| h.join().unwrap()).collect::<Vec<_>>()
    });
    Sent { root, book, nodes, held, data, outcomes }
}

fn frame_bytes(held: &Held) -> u64 {
    std::fs::metadata(held.path()).unwrap().len() - CONTAINER_HEADER
}

#[test]
fn one_send_reaches_four_members_with_one_upload() {
    let size = 9 * CHUNK + 12_345;
    let sent = send_to_room(4, 0, size);
    for (n, o) in sent.outcomes.iter().enumerate() {
        assert!(matches!(o, Ok(SendOutcome::Delivered { .. })), "member {}: {o:?}", n + 1);
    }
    let frames = frame_bytes(&sent.held);
    for m in &sent.nodes[1..] {
        let held = m.received();
        assert!(held.complete());
        assert!(m.decrypt(&held) == sent.data, "member's file differs");
        // Stored as the same ciphertext, in arrival order.
        assert_eq!(frame_bytes(&held), frames);
    }
    let up: Vec<u64> = sent.nodes.iter().map(|n| n.store.uploaded.load(Ordering::Relaxed)).collect();
    eprintln!("frames {frames} bytes; uploaded by origin and members: {up:?}");
    // Phase 1 uploads the file once per member: 4 times. Here the origin
    // sends each chunk about once, and the members pass them on.
    assert!(up[0] <= frames + frames / 2, "origin uploaded {} bytes for a {frames}-byte file", up[0]);
    assert!(up[1..].iter().all(|&u| u > 0), "every member relays: {up:?}");
    assert_eq!(up.iter().sum::<u64>(), 4 * frames, "each member gets each chunk exactly once");
    for n in &sent.nodes {
        assert_eq!(n.store.rejected.load(Ordering::Relaxed), 0);
    }
    let _ = std::fs::remove_dir_all(&sent.root);
}

/// Members 1 to 4 get the file while member 5 is offline. The origin goes
/// offline, then member 5 comes online and member 1 passes the file on.
fn late_member(tamper: Option<usize>) {
    let size = 6 * CHUNK + 777;
    let mut sent = send_to_room(4, 1, size);
    assert!(sent.outcomes[4].is_err(), "the offline member can't be reached");
    for m in &sent.nodes[1..5] {
        let held = m.received();
        assert!(m.decrypt(&held) == sent.data);
    }
    sent.nodes[0].stop();
    sent.book.lock().unwrap().remove(&sent.nodes[0].peer_id());
    if let Some(t) = tamper {
        sent.nodes[t].store.tamper.store(true, Ordering::Relaxed);
    }
    let book = sent.book.clone();
    sent.nodes[5].start(&book);

    let giver = &sent.nodes[1];
    let late = &sent.nodes[5];
    let held = giver.store.get(&sent.held.id).unwrap();
    assert!(held.wrapped_for().contains(&late.peer_id()), "the origin wrapped the key for the offline member too");
    // The giver hands over the key and hash list and pushes nothing: the late
    // member fetches every chunk from the members.
    let out = give(&giver.id, &giver.store, &held, late.id.public(), &[late.addr.unwrap()], "Member 1", 0, &|_| false, &AtomicU64::new(0), &|| ()).unwrap();
    assert!(matches!(out, SendOutcome::Delivered { .. }));
    let got = late.received();
    assert!(late.decrypt(&got) == sent.data, "late member's file differs");
    let rejected = late.store.rejected.load(Ordering::Relaxed);
    match tamper {
        Some(t) => {
            assert!(rejected >= 1, "the tampered chunk was noticed");
            let served: Vec<u64> = sent.nodes[1..5].iter().map(|n| n.store.uploaded.load(Ordering::Relaxed)).collect();
            eprintln!("rejected {rejected}; member uploads {served:?}; member {t} tampered");
        }
        None => assert_eq!(rejected, 0),
    }
    for n in sent.nodes.iter_mut() {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&sent.root);
}

#[test]
fn late_member_gets_the_file_from_members() {
    late_member(None);
}

#[test]
fn tampered_chunk_is_rejected_and_fetched_from_another_member() {
    late_member(Some(2));
}

#[test]
fn wraps_open_only_for_their_member() {
    let (origin, member, other) = (alice(), bob(), IdentityKeypair::generate());
    let file = [9u8; 16];
    let root = [5u8; 32];
    let w = wrap(&origin, member.public(), &file, &[1u8; 16], &root).unwrap();
    assert_eq!(unwrap(&member, origin.public(), &file, &w).unwrap(), ([1u8; 16], root));
    assert!(unwrap(&other, origin.public(), &file, &w).is_err(), "another member");
    assert!(unwrap(&member, other.public(), &file, &w).is_err(), "claimed by another origin");
    assert!(unwrap(&member, origin.public(), &[8u8; 16], &w).is_err(), "another file");
    let mut bad = w;
    bad[3] ^= 1;
    assert!(unwrap(&member, origin.public(), &file, &bad).is_err(), "changed");
}

#[test]
fn the_root_covers_name_size_room_and_every_hash() {
    let hashes = [[1u8; 32], [2u8; 32]];
    let base = manifest_root(&[0; 16], &"a".repeat(32), "x.bin", 5, &hashes);
    assert_ne!(base, manifest_root(&[1; 16], &"a".repeat(32), "x.bin", 5, &hashes));
    assert_ne!(base, manifest_root(&[0; 16], &"b".repeat(32), "x.bin", 5, &hashes));
    assert_ne!(base, manifest_root(&[0; 16], &"a".repeat(32), "y.bin", 5, &hashes));
    assert_ne!(base, manifest_root(&[0; 16], &"a".repeat(32), "x.bin", 6, &hashes));
    assert_ne!(base, manifest_root(&[0; 16], &"a".repeat(32), "x.bin", 5, &[[1u8; 32], [3u8; 32]]));
    assert_ne!(base, manifest_root(&[0; 16], &"a".repeat(32), "x.bin", 5, &hashes[..1]));
}

#[test]
fn chunks_are_served_only_to_room_members() {
    let root = temp_dir("serve");
    let book: Book = Arc::default();
    let mut owner = Node::new(&root, 0);
    owner.start(&book);
    let member = IdentityKeypair::generate();
    let stranger = IdentityKeypair::generate();
    let room = Room::create("Team", vec![owner.peer_id(), member.peer_id()]);
    let src = root.join("src.bin");
    std::fs::write(&src, b"chunk data").unwrap();
    let held = owner.store.seed(&owner.id, &src, "a.txt", &room, &[*member.public()]).unwrap();
    let peer = Peer { key: *owner.id.public(), addrs: vec![owner.addr.unwrap()] };

    let mut c = Client::connect(&member, &peer, &held).unwrap();
    assert_eq!(c.have(&bitmap(1, |_| true)).unwrap(), vec![1]);
    let frame = c.get(0).unwrap().unwrap();
    assert_eq!(blake3::hash(&frame).as_bytes(), &held.hashes[0]);
    assert_eq!(c.get(1).unwrap(), None, "past the end");

    // A stranger is refused by the offer check: it isn't in the room it names.
    let err = Client::connect(&stranger, &peer, &held).err().unwrap();
    assert!(err.to_string().contains("not a member"), "{err}");
    // One that adds itself to the room's member list is refused by the holder,
    // which goes by the member list it got with the file.
    let forged = Room { members: vec![owner.peer_id(), stranger.peer_id()], ..room.clone() };
    let offer = Offer {
        from_id: stranger.peer_id(),
        from_name: String::new(),
        kind: OfferKind::Chunks { file: held.id.clone() },
        size: 0,
        port: 0,
        room: Some(forged),
        relay: None,
    };
    let err = net::reach(&stranger, &peer.key, (&peer.addrs).into(), &offer).err().unwrap();
    assert!(err.to_string().contains("doesn't have that file"), "{err}");
    // And nobody gets a file the holder doesn't have.
    let offer = Offer { kind: OfferKind::Chunks { file: "0".repeat(32) }, from_id: member.peer_id(), room: Some(room.clone()), ..offer };
    let err = net::reach(&member, &peer.key, (&peer.addrs).into(), &offer).err().unwrap();
    assert!(err.to_string().contains("doesn't have that file"), "{err}");
    owner.stop();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn store_reopens_and_keeps_whole_frames_after_a_crash() {
    let root = temp_dir("reopen");
    let origin = alice();
    let room = Room::create("Team", vec![origin.peer_id(), bob().peer_id()]);
    let data = random_bytes(2 * CHUNK + 10);
    let src = root.join("src.bin");
    std::fs::write(&src, &data).unwrap();
    let dir = root.join("store");
    let id = {
        let store = Store::open(&dir, &MASTER).unwrap();
        store.seed(&origin, &src, "f.bin", &room, &[*bob().public()]).unwrap().id.clone()
    };
    let store = Store::open(&dir, &MASTER).unwrap();
    let held = store.get(&id).unwrap();
    assert!(held.complete());
    assert_eq!(held.wrapped_for(), vec![bob().peer_id()]);
    let path = held.path().to_path_buf();
    drop((held, store));

    // Cut the last frame short, as a crash mid-write would.
    let len = std::fs::metadata(&path).unwrap().len();
    OpenOptions::new().write(true).open(&path).unwrap().set_len(len - 5).unwrap();
    let store = Store::open(&dir, &MASTER).unwrap();
    let held = store.get(&id).unwrap();
    assert_eq!(held.count(), 2);
    assert!(!held.has(2));
    let _ = std::fs::remove_dir_all(&root);
}

/// The `relay` vectors in docs/test-vectors.json (docs/PROTOCOL.md section 12.6).
#[test]
fn spec_test_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("../../../../docs/test-vectors.json")).unwrap();
    let v = &v["relay"];
    let s = |k: &str| v[k].as_str().unwrap().to_string();
    let file = unhex::<16>(&s("file_id")).unwrap();
    let key = unhex::<16>(&s("file_key")).unwrap();
    let size = v["size"].as_u64().unwrap();
    let (origin, member) = (alice(), bob());

    let frame = crypto::seal(&key, 0, s("chunk_text").as_bytes());
    assert_eq!(hex(&frame), s("frame"));
    let hash = *blake3::hash(&frame).as_bytes();
    assert_eq!(hex(&hash), s("frame_hash"));
    let root = manifest_root(&file, &s("room_id"), &s("name"), size, &[hash]);
    assert_eq!(hex(&root), s("manifest_root"));
    let shared = origin.static_dh(member.public()).unwrap();
    assert_eq!(shared, member.static_dh(origin.public()).unwrap());
    assert_eq!(hex(&shared), s("shared_secret"));
    assert_eq!(hex(&wrapping_key(&shared, &file, origin.public(), member.public())), s("wrapping_key"));
    let w = wrap(&origin, member.public(), &file, &key, &root).unwrap();
    assert_eq!(hex(&w), s("wrap"));
    assert_eq!(unwrap(&member, origin.public(), &file, &w).unwrap(), (key, root));

    // The offers serialize exactly as given and pass the receiver's checks.
    let room = Room {
        id: s("room_id"),
        name: "Design team".into(),
        members: vec![origin.peer_id(), member.peer_id()],
    };
    let offer = Offer {
        from_id: origin.peer_id(),
        from_name: "Alice".into(),
        kind: OfferKind::File { name: s("name") },
        size,
        port: 50000,
        room: Some(room.clone()),
        relay: Some(RelayRef { file: s("file_id"), origin: origin.public().to_hex() }),
    };
    assert_eq!(serde_json::to_string(&offer).unwrap(), s("offer_json"));
    assert!(net::parse_offer(s("offer_json").as_bytes(), origin.public()).is_ok());
    let request = Offer {
        from_id: member.peer_id(),
        from_name: String::new(),
        kind: OfferKind::Chunks { file: s("file_id") },
        size: 0,
        port: 0,
        room: Some(room),
        relay: None,
    };
    assert_eq!(serde_json::to_string(&request).unwrap(), s("chunk_request_json"));
    assert!(net::parse_offer(s("chunk_request_json").as_bytes(), member.public()).is_ok());
}

#[test]
fn bad_relay_offers_are_refused() {
    let (origin, member) = (alice(), bob());
    let room = Room::create("Team", vec![origin.peer_id(), member.peer_id()]);
    let offer = |kind: OfferKind, size: u64, room: Option<Room>, relay: Option<RelayRef>| {
        serde_json::to_vec(&Offer { from_id: origin.peer_id(), from_name: "A".into(), kind, size, port: 1, room, relay }).unwrap()
    };
    let file = || OfferKind::File { name: "f".into() };
    let relay = |origin: String| Some(RelayRef { file: "ab".repeat(16), origin });
    let good = relay(origin.public().to_hex());
    assert!(net::parse_offer(&offer(file(), 5, Some(room.clone()), good.clone()), origin.public()).is_ok());
    for (what, json) in [
        ("no room", offer(file(), 5, None, good.clone())),
        ("text", offer(OfferKind::Text, 5, Some(room.clone()), good.clone())),
        ("origin not a member", offer(file(), 5, Some(room.clone()), relay(IdentityKeypair::generate().public().to_hex()))),
        ("bad origin key", offer(file(), 5, Some(room.clone()), relay("zz".repeat(32)))),
        ("bad file ID", offer(file(), 5, Some(room.clone()), Some(RelayRef { file: "AB".repeat(16), origin: origin.public().to_hex() }))),
        ("chunks with a size", offer(OfferKind::Chunks { file: "ab".repeat(16) }, 1, Some(room.clone()), None)),
        ("chunks without a room", offer(OfferKind::Chunks { file: "ab".repeat(16) }, 0, None, None)),
    ] {
        assert!(net::parse_offer(&json, origin.public()).is_err(), "{what}");
    }
}

/// 1 GiB to N members over loopback, phase 1 (one transfer per member) against
/// the relay, with what each device uploads:
/// `BEAM_BENCH_MEMBERS=4 cargo test --release bench_room_1gib -- --ignored --nocapture`
#[test]
#[ignore]
fn bench_room_1gib() {
    let members: usize = std::env::var("BEAM_BENCH_MEMBERS").ok().and_then(|n| n.parse().ok()).unwrap_or(4);
    let root = temp_dir("bench");
    // Half text-like, half random, as in bench_1gb: stored frames take about 0.53 GiB.
    let src = root.join("big.bin");
    {
        let mut f = BufWriter::new(File::create(&src).unwrap());
        let text = b"The quick brown fox jumps over the lazy dog 0123456789\n".repeat((512 << 20) / 55 + 1);
        f.write_all(&text[..512 << 20]).unwrap();
        f.write_all(&random_bytes(512 << 20)).unwrap();
    }
    let book: Book = Arc::default();
    let mut nodes: Vec<Node> = (0..=members).map(|n| Node::new(&root, n)).collect();
    let origin_id = nodes[0].id.clone();

    // Phase 1: the origin makes one ordinary transfer to each member, all at once.
    let t = Instant::now();
    let frames_phase1 = thread::scope(|s| {
        let receivers: Vec<_> = nodes[1..]
            .iter()
            .map(|m| {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                let (id, dir) = (m.id.clone(), m.dir.join("phase1"));
                (addr, s.spawn(move || {
                    let (stream, _) = listener.accept().unwrap();
                    let p = net::read_offer(&id, &ReplayCache::default(), stream).unwrap();
                    match net::accept(p, &dir, &MASTER, &AtomicU64::new(0)).unwrap() {
                        net::Received::File(path) => {
                            let len = std::fs::metadata(&path).unwrap().len() - CONTAINER_HEADER;
                            std::fs::remove_file(path).unwrap();
                            len
                        }
                        _ => unreachable!(),
                    }
                }))
            })
            .collect();
        let senders: Vec<_> = nodes[1..]
            .iter()
            .zip(&receivers)
            .map(|(m, (addr, _))| {
                let (origin, src, key, addr) = (&origin_id, &src, *m.id.public(), *addr);
                s.spawn(move || net::send(origin, &key, &[addr], "Origin", 0, &net::Payload::File(src.clone()), &AtomicU64::new(0), &|| ()).unwrap())
            })
            .collect();
        for h in senders {
            h.join().unwrap();
        }
        receivers.into_iter().map(|(_, h)| h.join().unwrap()).collect::<Vec<u64>>()
    });
    let phase1 = t.elapsed().as_secs_f64();
    let frames = frames_phase1[0];

    // Relay: seed (encrypt once), then give each member its share; members fetch the rest.
    for n in nodes.iter_mut() {
        n.start(&book);
    }
    let room = Room::create("Bench", nodes.iter().map(Node::peer_id).collect());
    let keys: Vec<PublicKey> = nodes.iter().map(|n| *n.id.public()).collect();
    let t = Instant::now();
    let held = nodes[0].store.seed(&nodes[0].id, &src, "big.bin", &room, &keys).unwrap();
    let seeded = t.elapsed().as_secs_f64();
    std::fs::remove_file(&src).unwrap(); // keeps the disk the benchmark needs under 3.5 GB
    thread::scope(|s| {
        for m in &nodes[1..] {
            let (held, room, origin, addr) = (&held, &room, &nodes[0], m.addr.unwrap());
            s.spawn(move || {
                let share = share_of(room, &origin.peer_id(), &m.peer_id());
                let out = give(&origin.id, &origin.store, held, m.id.public(), &[addr], "Origin", 0, &share, &AtomicU64::new(0), &|| ()).unwrap();
                assert!(matches!(out, SendOutcome::Delivered { .. }));
            });
        }
    });
    let relay = t.elapsed().as_secs_f64();
    for m in &nodes[1..] {
        assert!(m.received().complete());
    }
    let up: Vec<u64> = nodes.iter().map(|n| n.store.uploaded.load(Ordering::Relaxed)).collect();

    // On a LAN each device's link, not the CPU, is the limit: at best a transfer
    // takes as long as the busiest device needs to upload, or a member to download.
    let gib = |b: u64| b as f64 / (1u64 << 30) as f64;
    let link = 1e9 / 8.0;
    let lan1 = (members as u64 * frames) as f64 / link;
    let lan2 = *up.iter().max().unwrap().max(&frames) as f64 / link;
    eprintln!("1 GiB (half text, half random; {:.2} GiB of frames) to {members} members", gib(frames));
    eprintln!("phase 1: {phase1:.2}s on loopback; origin uploads {:.2} GiB; at 1 Gbit/s at least {lan1:.1}s", gib(members as u64 * frames));
    eprintln!("relay:   {relay:.2}s on loopback (encrypt once {seeded:.2}s); origin uploads {:.2} GiB, members {:?} GiB; at 1 Gbit/s at least {lan2:.1}s", gib(up[0]), up[1..].iter().map(|&u| (gib(u) * 100.0).round() / 100.0).collect::<Vec<_>>());
    for n in nodes.iter_mut() {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_device_without_relay_refuses_it_before_any_prompt() {
    let root = temp_dir("norelay");
    let origin = Node::new(&root, 0);
    let plain = Arc::new(IdentityKeypair::generate());
    let room = Room::create("Team", vec![origin.peer_id(), plain.peer_id()]);
    let src = root.join("src.bin");
    std::fs::write(&src, b"data").unwrap();
    let held = origin.store.seed(&origin.id, &src, "a.txt", &room, &[*plain.public()]).unwrap();

    // What the app and the CLI do with a relay offer or a chunk request.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let id = plain.clone();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (s, _) = listener.accept().unwrap();
            let Ok(Incoming::Offer(p)) = read_incoming(&id, &ReplayCache::default(), s) else { panic!("expected an offer") };
            assert!(p.is_relay());
            net::refuse_relay(*p);
        }
    });
    let err = give(&origin.id, &origin.store, &held, plain.public(), &[addr], "O", 0, &|_| true, &AtomicU64::new(0), &|| ()).unwrap_err();
    assert!(err.to_string().contains("doesn't take relayed room files"), "{err}");
    let err = Client::connect(&origin.id, &Peer { key: *plain.public(), addrs: vec![addr] }, &held).err().unwrap();
    assert!(err.to_string().contains("doesn't take relayed room files"), "{err}");
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(&root);
}
