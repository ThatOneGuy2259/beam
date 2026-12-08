//! Room file relay: members of a group room pass a file's chunks to each other,
//! so the sender uploads the file about once instead of once per member.
//! docs/PROTOCOL.md, section 4.12, is the specification.
//!
//! - The origin (the member who sends the file) encrypts it once, under a
//!   random file key, as ordinary frames ([`crate::crypto::seal`]). It hashes
//!   every frame with BLAKE3 and commits to the list in the manifest root.
//! - For each member whose key it knows, the origin wraps the file key and the
//!   root under a key only it and that member can derive (static X25519).
//! - A giver (the origin, or any member that holds the file) makes a relay
//!   offer to a member over the usual Noise IK handshake and hands over that
//!   member's wrap, the hash list and every member's wrap. It then pushes the
//!   chunks it was asked for and is willing to send.
//! - The receiver fetches every other chunk from any member that has it, over
//!   chunk-request connections ([`serve`]). Each frame is checked against its
//!   hash before it is stored, so a relaying member can't change a chunk.
//! - A member stores the frames exactly as they arrived, in arrival order, in
//!   a `BEAMFIL1` container ([`crate::container`]), and serves them from there.

use crate::auth::{self, error_code, Ack};
use crate::container;
use crate::crypto::{self, invalid, Key, HEADER, TAG};
use crate::identity::{decode_public_key, IdentityKeypair, PublicKey};
use crate::net::{self, chunk_count, truncate_utf8, Conn, Offer, OfferKind, PendingOffer, RelayRef, Room, Routes, SendOutcome};
use aegis::aegis128l::Aegis128L;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// A BLAKE3 hash of one whole frame (header, ciphertext and tag).
pub type Hash = [u8; 32];

/// A wrapped file key: the file key and the manifest root, encrypted, then the tag.
pub const WRAP_LEN: usize = 16 + 32 + TAG;
/// Most chunks a relayed file can have, so a bitmap of them fits in one
/// transport record. About 1.9 TiB.
pub const MAX_CHUNKS: u64 = 500_000;
/// Hashes per transport record in the hash list.
pub const HASHES_PER_RECORD: usize = 2_000;
/// Chunk-request connections a device serves at once. Others get error 4.
pub const MAX_SERVING: usize = 8;
/// Most chunks a receiver asks one member for between two polls, so the load
/// spreads across members and their latest holdings are seen.
const ROUND: usize = 4;
/// How often a receiver asks members what they hold while nobody has what it needs.
const POLL: Duration = Duration::from_millis(50);
/// A chunk only the origin holds is fetched from the origin once the push is
/// over and no member has gained a chunk for this long.
const STALL: Duration = Duration::from_millis(500);
/// A receiver gives up when no member has gained a chunk for this long.
const GIVE_UP: Duration = Duration::from_secs(30);
/// A chunk connection closes after this long without a request.
const IDLE: Duration = Duration::from_secs(30);

const WRAP_CONTEXT: &str = "BEAM02 relay wrap";
const ROOT_CONTEXT: &str = "BEAM02 relay manifest";

const HAVE: u8 = 0x01;
const GET: u8 = 0x02;
const BITMAP: u8 = 0x00;

// ---------------------------------------------------------------- keys

/// The manifest root: what the origin commits to for one file.
pub fn manifest_root(file: &[u8; 16], room_id: &str, name: &str, size: u64, hashes: &[Hash]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(ROOT_CONTEXT);
    h.update(file);
    h.update(room_id.as_bytes());
    h.update(&(name.len() as u32).to_le_bytes());
    h.update(name.as_bytes());
    h.update(&size.to_le_bytes());
    for x in hashes {
        h.update(x);
    }
    *h.finalize().as_bytes()
}

/// The key that wraps a file key for one member. Only the origin and that
/// member can compute the shared secret.
fn wrapping_key(shared: &[u8; 32], file: &[u8; 16], origin: &PublicKey, member: &PublicKey) -> Key {
    let mut h = blake3::Hasher::new_derive_key(WRAP_CONTEXT);
    h.update(shared);
    h.update(file);
    h.update(origin.as_bytes());
    h.update(member.as_bytes());
    h.finalize().as_bytes()[..16].try_into().unwrap()
}

fn wrap_under(kek: &Key, file: &[u8; 16], key: &Key, root: &Hash) -> [u8; WRAP_LEN] {
    // The wrapping key is unique to one file and one member, so a fixed nonce is safe.
    let mut out = [0u8; WRAP_LEN];
    out[..16].copy_from_slice(key);
    out[16..48].copy_from_slice(root);
    let tag = Aegis128L::<TAG>::new(kek, &[0u8; 16]).encrypt_in_place(&mut out[..48], file);
    out[48..].copy_from_slice(&tag);
    out
}

/// The origin wraps `key` and `root` for `member`.
pub fn wrap(origin: &IdentityKeypair, member: &PublicKey, file: &[u8; 16], key: &Key, root: &Hash) -> io::Result<[u8; WRAP_LEN]> {
    let shared = origin.static_dh(member).map_err(|e| invalid(&format!("member key: {e}")))?;
    Ok(wrap_under(&wrapping_key(&shared, file, origin.public(), member), file, key, root))
}

/// A member opens its wrap from `origin`, getting the file key and the root.
pub fn unwrap(member: &IdentityKeypair, origin: &PublicKey, file: &[u8; 16], wrapped: &[u8; WRAP_LEN]) -> io::Result<(Key, Hash)> {
    let shared = member.static_dh(origin).map_err(|e| invalid(&format!("origin key: {e}")))?;
    let kek = wrapping_key(&shared, file, origin, member.public());
    let mut plain: [u8; 48] = wrapped[..48].try_into().unwrap();
    let tag: [u8; TAG] = wrapped[48..].try_into().unwrap();
    Aegis128L::<TAG>::new(&kek, &[0u8; 16])
        .decrypt_in_place(&mut plain, &tag, file)
        .map_err(|_| invalid("the file key is not wrapped for this device by the room member who sent the file"))?;
    Ok((plain[..16].try_into().unwrap(), plain[16..].try_into().unwrap()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------- bitmaps

fn bitmap(n: u64, f: impl Fn(u64) -> bool) -> Vec<u8> {
    let mut b = vec![0u8; 1 + n.div_ceil(8) as usize];
    b[0] = BITMAP;
    for i in (0..n).filter(|&i| f(i)) {
        b[1 + (i / 8) as usize] |= 1 << (i % 8);
    }
    b
}

fn bit(b: &[u8], i: u64) -> bool {
    b[(i / 8) as usize] & (1 << (i % 8)) != 0
}

/// Checks a bitmap record's length and that no bit past `n` is set.
fn check_bitmap(rec: &[u8], n: u64) -> io::Result<&[u8]> {
    let bits = rec.get(1..).filter(|b| rec[0] == BITMAP && b.len() as u64 == n.div_ceil(8));
    match bits {
        Some(b) if (n..b.len() as u64 * 8).all(|i| !bit(b, i)) => Ok(b),
        _ => Err(invalid("malformed chunk bitmap")),
    }
}

// ---------------------------------------------------------------- store

/// What the store keeps about a file, sealed under the master key.
#[derive(Serialize, Deserialize)]
struct Meta {
    id: String,
    name: String,
    size: u64,
    room: Room,
    origin: String,
    key: String,
    hashes: Vec<String>,
    wraps: Vec<(String, String)>,
}

/// The relayed files a device holds, complete or not, and serves to the
/// members of each file's room. One directory: `<id>.beam` is the container,
/// `<id>.meta` the sealed metadata.
pub struct Store {
    dir: PathBuf,
    master: Key,
    files: Mutex<HashMap<String, Arc<Held>>>,
    serving: AtomicUsize,
    /// Frame bytes this device has sent to others: pushes and served chunks.
    pub uploaded: AtomicU64,
    /// Frames from other members that failed their hash and were thrown away.
    pub rejected: AtomicU64,
    #[cfg(test)]
    tamper: AtomicBool,
}

/// One relayed file in a [`Store`].
pub struct Held {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub room: Room,
    /// The member who first sent the file.
    pub origin: PublicKey,
    key: Key,
    hashes: Vec<Hash>,
    wraps: Vec<(String, [u8; WRAP_LEN])>,
    path: PathBuf,
    file: File,
    slots: Mutex<Slots>,
    changed: Condvar,
}

/// Where a chunk's frame starts in the container, and its length, once held.
type Slot = Option<(u64, u32)>;

struct Slots {
    at: Vec<Slot>,
    end: u64,
    count: u64,
}

const CONTAINER_HEADER: u64 = 8 + 48 + 8;

impl Store {
    /// Opens the store in `dir`, creating it if needed, and loads every file in
    /// it. A container cut short by a crash keeps its whole, verified frames.
    pub fn open(dir: &Path, master: &Key) -> io::Result<Store> {
        std::fs::create_dir_all(dir)?;
        let store = Store {
            dir: dir.to_path_buf(),
            master: *master,
            files: Mutex::default(),
            serving: AtomicUsize::new(0),
            uploaded: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            #[cfg(test)]
            tamper: AtomicBool::new(false),
        };
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            // Left by a seed or a save that didn't finish.
            if path.extension().is_some_and(|e| e == "seeding" || e == "tmp") {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            if path.extension().is_some_and(|e| e == "meta")
                && let Ok(held) = store.load(&path)
            {
                store.files.lock().unwrap().insert(held.id.clone(), Arc::new(held));
            }
        }
        Ok(store)
    }

    pub fn get(&self, id: &str) -> Option<Arc<Held>> {
        self.files.lock().unwrap().get(id).cloned()
    }

    /// Every file held, complete or not.
    pub fn files(&self) -> Vec<Arc<Held>> {
        self.files.lock().unwrap().values().cloned().collect()
    }

    /// Removes a file and its container.
    pub fn remove(&self, id: &str) {
        if self.files.lock().unwrap().remove(id).is_some() {
            let _ = std::fs::remove_file(self.dir.join(format!("{id}.meta")));
            let _ = std::fs::remove_file(self.dir.join(format!("{id}.beam")));
        }
    }

    fn load(&self, meta_path: &Path) -> io::Result<Held> {
        let meta: Meta = serde_json::from_slice(&crypto::open_blob(&self.master, &std::fs::read(meta_path)?)?)?;
        let bad = || invalid("bad relay metadata");
        let hashes = meta.hashes.iter().map(|h| unhex::<32>(h).ok_or_else(bad)).collect::<io::Result<Vec<_>>>()?;
        let wraps = meta.wraps.iter().map(|(m, w)| Ok((m.clone(), unhex::<WRAP_LEN>(w).ok_or_else(bad)?))).collect::<io::Result<Vec<_>>>()?;
        let path = self.dir.join(format!("{}.beam", meta.id));
        let file = OpenOptions::new().read(true).write(true).open(&path)?;
        let n = hashes.len() as u64;
        // Rebuild the slots from the frames, keeping only whole frames that match their hash.
        let mut at = vec![None; n as usize];
        let (mut end, mut count) = (CONTAINER_HEADER, 0);
        let mut r = BufReader::new(&file);
        r.seek(SeekFrom::Start(end))?;
        loop {
            let mut head = [0u8; HEADER];
            if r.read_exact(&mut head).is_err() {
                break;
            }
            let Ok(h) = crypto::parse_header(&head) else { break };
            let mut frame = head.to_vec();
            frame.resize(HEADER + h.body_len, 0);
            if r.read_exact(&mut frame[HEADER..]).is_err() || h.idx >= n || at[h.idx as usize].is_some() || *blake3::hash(&frame).as_bytes() != hashes[h.idx as usize] {
                break;
            }
            at[h.idx as usize] = Some((end, frame.len() as u32));
            end += frame.len() as u64;
            count += 1;
        }
        file.set_len(end)?;
        Ok(Held {
            id: meta.id,
            name: meta.name,
            size: meta.size,
            room: meta.room,
            origin: decode_public_key(&meta.origin).map_err(|_| bad())?,
            key: unhex::<16>(&meta.key).ok_or_else(bad)?,
            hashes,
            wraps,
            path,
            file,
            slots: Mutex::new(Slots { at, end, count }),
            changed: Condvar::new(),
        })
    }

    /// Writes a new file's container header and metadata, and adds it, empty.
    #[allow(clippy::too_many_arguments)]
    fn create(&self, id: &str, name: &str, size: u64, room: &Room, origin: &PublicKey, key: &Key, hashes: Vec<Hash>, wraps: Vec<(String, [u8; WRAP_LEN])>) -> io::Result<Arc<Held>> {
        let path = self.dir.join(format!("{id}.beam"));
        let mut file = OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
        container::write_header(&mut file, &self.master, key, size)?;
        let at = vec![None; hashes.len()];
        let held = Held {
            id: id.into(),
            name: name.into(),
            size,
            room: room.clone(),
            origin: *origin,
            key: *key,
            hashes,
            wraps,
            path,
            file,
            slots: Mutex::new(Slots { at, end: CONTAINER_HEADER, count: 0 }),
            changed: Condvar::new(),
        };
        self.add(held)
    }

    /// Saves a file's metadata and adds it to the store.
    fn add(&self, held: Held) -> io::Result<Arc<Held>> {
        let meta = Meta {
            id: held.id.clone(),
            name: held.name.clone(),
            size: held.size,
            room: held.room.clone(),
            origin: held.origin.to_hex(),
            key: hex(&held.key),
            hashes: held.hashes.iter().map(|h| hex(h)).collect(),
            wraps: held.wraps.iter().map(|(m, w)| (m.clone(), hex(w))).collect(),
        };
        let meta_path = self.dir.join(format!("{}.meta", held.id));
        let tmp = meta_path.with_extension("meta.tmp");
        std::fs::write(&tmp, crypto::seal_blob(&self.master, &serde_json::to_vec(&meta)?))?;
        std::fs::rename(&tmp, &meta_path)?;
        let held = Arc::new(held);
        self.files.lock().unwrap().insert(held.id.clone(), held.clone());
        Ok(held)
    }

    /// The origin's side of a room file: encrypts `src` once under a fresh file
    /// key, stores the frames, and wraps the key for each of `members` that
    /// is in `room`. Every chunk is encrypted exactly once under this key.
    pub fn seed(&self, local: &IdentityKeypair, src: &Path, name: &str, room: &Room, members: &[PublicKey]) -> io::Result<Arc<Held>> {
        let name = truncate_utf8(name.into(), net::MAX_FILE_NAME);
        let size = std::fs::metadata(src)?.len();
        let n = chunk_count(size);
        if n > MAX_CHUNKS {
            return Err(invalid("file is too large to relay"));
        }
        let file_id = crypto::random_key();
        let id = hex(&file_id);
        let key = crypto::random_key();

        // Encrypt into a scratch container first: the hashes are needed for the metadata.
        let scratch = self.dir.join(format!("{id}.seeding"));
        let result = (|| -> io::Result<(Vec<Hash>, Vec<Slot>)> {
            let mut out = BufWriter::with_capacity(1 << 20, File::create(&scratch)?);
            container::write_header(&mut out, &self.master, &key, size)?;
            let mut src = BufReader::with_capacity(1 << 20, File::open(src)?);
            let mut hashes = Vec::with_capacity(n as usize);
            let mut at = Vec::with_capacity(n as usize);
            let mut end = CONTAINER_HEADER;
            let batch = rayon::current_num_threads().max(2) as u64;
            let mut idx = 0;
            while idx < n {
                let mut plains = Vec::new();
                while (plains.len() as u64) < batch && idx < n {
                    let mut p = vec![0u8; container::chunk_len(size, idx) as usize];
                    src.read_exact(&mut p)?;
                    plains.push((idx, p));
                    idx += 1;
                }
                let frames: Vec<(Vec<u8>, Hash)> = plains
                    .into_par_iter()
                    .map(|(i, p)| {
                        let f = crypto::seal(&key, i, &p);
                        let h = *blake3::hash(&f).as_bytes();
                        (f, h)
                    })
                    .collect();
                for (f, h) in frames {
                    out.write_all(&f)?;
                    hashes.push(h);
                    at.push(Some((end, f.len() as u32)));
                    end += f.len() as u64;
                }
            }
            out.flush()?;
            Ok((hashes, at))
        })();
        let (hashes, at) = match result {
            Ok(h) => h,
            Err(e) => {
                let _ = std::fs::remove_file(&scratch);
                return Err(e);
            }
        };
        let root = manifest_root(&file_id, &room.id, &name, size, &hashes);
        let mut wraps = Vec::new();
        for m in members {
            let mid = m.peer_id();
            if mid != local.peer_id() && room.members.contains(&mid) && !wraps.iter().any(|(w, _)| *w == mid) {
                wraps.push((mid, wrap(local, m, &file_id, &key, &root)?));
            }
        }
        let path = self.dir.join(format!("{id}.beam"));
        std::fs::rename(&scratch, &path)?;
        let file = OpenOptions::new().read(true).write(true).open(&path)?;
        let end = file.metadata()?.len();
        self.add(Held {
            id,
            name,
            size,
            room: room.clone(),
            origin: *local.public(),
            key,
            hashes,
            wraps,
            path,
            file,
            slots: Mutex::new(Slots { at, end, count: n }),
            changed: Condvar::new(),
        })
    }
}

impl Held {
    /// The container: a `BEAMFIL1` file that [`container::decrypt`] opens
    /// once [`Held::complete`] is true.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn chunks(&self) -> u64 {
        self.hashes.len() as u64
    }

    pub fn has(&self, idx: u64) -> bool {
        self.slots.lock().unwrap().at.get(idx as usize).is_some_and(Option::is_some)
    }

    pub fn count(&self) -> u64 {
        self.slots.lock().unwrap().count
    }

    pub fn complete(&self) -> bool {
        self.count() == self.chunks()
    }

    /// Members this device can pass the file on to: those it holds a wrap for.
    pub fn wrapped_for(&self) -> Vec<String> {
        self.wraps.iter().map(|(m, _)| m.clone()).collect()
    }

    fn wrap_for(&self, member: &str) -> Option<[u8; WRAP_LEN]> {
        self.wraps.iter().find(|(m, _)| m == member).map(|(_, w)| *w)
    }

    fn root(&self) -> Hash {
        manifest_root(&unhex::<16>(&self.id).unwrap(), &self.room.id, &self.name, self.size, &self.hashes)
    }

    /// Stores a frame for chunk `idx` if it matches its hash. `Ok(false)`
    /// means the chunk was already there.
    fn put(&self, idx: u64, frame: &[u8]) -> io::Result<bool> {
        if idx >= self.chunks() || *blake3::hash(frame).as_bytes() != self.hashes[idx as usize] {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk doesn't match the hash its origin committed to"));
        }
        let mut s = self.slots.lock().unwrap();
        if s.at[idx as usize].is_some() {
            return Ok(false);
        }
        self.file.write_all_at(frame, s.end)?;
        s.at[idx as usize] = Some((s.end, frame.len() as u32));
        s.end += frame.len() as u64;
        s.count += 1;
        self.changed.notify_all();
        Ok(true)
    }

    /// The stored frame for chunk `idx`, if held.
    fn frame(&self, idx: u64) -> Option<io::Result<Vec<u8>>> {
        let (off, len) = (*self.slots.lock().unwrap().at.get(idx as usize)?)?;
        let mut f = vec![0u8; len as usize];
        Some(self.file.read_exact_at(&mut f, off).map(|_| f))
    }

    fn missing(&self) -> Vec<u64> {
        let s = self.slots.lock().unwrap();
        (0..self.chunks()).filter(|&i| s.at[i as usize].is_none()).collect()
    }

    /// Waits until the file is complete or `timeout` passes.
    pub fn wait_complete(&self, timeout: Duration) -> bool {
        let s = self.slots.lock().unwrap();
        let n = self.chunks();
        let (s, _) = self.changed.wait_timeout_while(s, timeout, |s| s.count < n).unwrap();
        s.count == n
    }
}

// ---------------------------------------------------------------- giving

/// Which chunks the origin pushes to `dest`: an even share of the file. The
/// members other than the origin, in room order, take chunks in turn.
pub fn share_of(room: &Room, origin_id: &str, dest_id: &str) -> impl Fn(u64) -> bool + use<> {
    let others: Vec<&String> = room.members.iter().filter(|m| *m != origin_id).collect();
    let k = others.len().max(1) as u64;
    let j = others.iter().position(|m| *m == dest_id).map(|j| j as u64);
    move |i| j == Some(i % k)
}

/// Offers a held file to the member `dest`, hands over its wrapped key, the
/// hash list and every member's wrap, and pushes the chunks `push` picks out
/// of those `dest` lacks. Returns once `dest` has the whole file, from this
/// device and others, or has given up.
#[allow(clippy::too_many_arguments)]
pub fn give<'a>(
    local: &IdentityKeypair,
    store: &Store,
    held: &Held,
    dest: &PublicKey,
    routes: impl Into<Routes<'a>>,
    from_name: &str,
    from_port: u16,
    push: &dyn Fn(u64) -> bool,
    progress: &AtomicU64,
    on_accept: &dyn Fn(),
) -> io::Result<SendOutcome> {
    let wrapped = held.wrap_for(&dest.peer_id()).ok_or_else(|| invalid("the file key isn't wrapped for that member; only the origin can add one"))?;
    let offer = Offer {
        from_id: local.peer_id(),
        from_name: truncate_utf8(from_name.into(), net::MAX_NAME),
        kind: OfferKind::File { name: held.name.clone() },
        size: held.size,
        port: from_port,
        room: Some(held.room.clone()),
        relay: Some(RelayRef { file: held.id.clone(), origin: held.origin.to_hex() }),
    };
    let Some((mut conn, mut session, addr)) = net::reach(local, dest, routes.into(), &offer)? else {
        return Ok(SendOutcome::Declined);
    };
    on_accept();
    conn.set_nodelay()?;
    let n = held.chunks();

    session.write_record(&mut conn, &wrapped)?;
    for part in held.hashes.chunks(HASHES_PER_RECORD) {
        session.write_record(&mut conn, &part.concat())?;
    }
    let mut wraps = vec![held.wraps.len() as u8];
    for (m, w) in &held.wraps {
        wraps.extend(unhex::<16>(m).unwrap());
        wraps.extend(w);
    }
    session.write_record(&mut conn, &wraps)?;

    conn.set_read_timeout(Some(net::KEY_TIMEOUT))?;
    let want_rec = session.read_record_upto(&mut conn, 1 + n.div_ceil(8) as usize)?;
    let want = check_bitmap(&want_rec, n)?;
    let pushing = bitmap(n, |i| bit(want, i) && push(i) && held.has(i));
    session.write_record(&mut conn, &pushing)?;
    let mut out = io::BufWriter::with_capacity(1 << 20, conn.try_clone()?);
    for i in (0..n).filter(|&i| bit(&pushing[1..], i)) {
        let frame = held.frame(i).ok_or_else(|| invalid("chunk disappeared"))??;
        out.write_all(&frame)?;
        store.uploaded.fetch_add(frame.len() as u64, Ordering::Relaxed);
        progress.fetch_add(container::chunk_len(held.size, i), Ordering::Relaxed);
    }
    out.flush()?;
    drop(out);
    // The receiver answers when it has every chunk, from us and from others.
    conn.set_read_timeout(None)?;
    match auth::read_ack(&mut session, &mut conn) {
        Ok(Ack::Delivered) => Ok(SendOutcome::Delivered { addr }),
        Ok(Ack::Failed) => Err(io::Error::other("they couldn't get every chunk from the room's members")),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------- receiving

/// How to reach a room member, for fetching chunks.
#[derive(Clone, Debug)]
pub struct Peer {
    pub key: PublicKey,
    pub addrs: Vec<SocketAddr>,
}

/// Accepts a relay offer: checks the wrapped key and hash list against the
/// origin, takes the pushed chunks, fetches the rest from the room's other
/// members, and tells the giver when every chunk is in. `peers` looks a member
/// up by ID. Returns the held file, complete.
pub fn accept(local: &IdentityKeypair, store: &Store, p: PendingOffer, peers: &dyn Fn(&str) -> Option<Peer>, progress: &AtomicU64) -> io::Result<Arc<Held>> {
    let PendingOffer { stream: mut conn, ik, offer, sender, .. } = p;
    let (Some(relay), Some(room), OfferKind::File { name }) = (&offer.relay, &offer.room, &offer.kind) else {
        let _ = conn.write_all(&auth::error_reply(error_code::INVALID_OFFER, "not a relay offer"));
        return Err(invalid("not a relay offer"));
    };
    let n = chunk_count(offer.size);
    let file_id = unhex::<16>(&relay.file).expect("checked by parse_offer");
    let origin = decode_public_key(&relay.origin).expect("checked by parse_offer");
    if n > MAX_CHUNKS {
        let _ = conn.write_all(&auth::error_reply(error_code::INVALID_OFFER, "file is too large to relay"));
        return Err(invalid("file is too large to relay"));
    }
    conn.set_nodelay()?;
    let (mut session, msg2) = ik.accept()?;
    conn.write_all(&msg2)?;
    conn.set_read_timeout(Some(net::KEY_TIMEOUT))?;

    let wrapped: [u8; WRAP_LEN] = session.read_record_upto(&mut conn, WRAP_LEN)?.try_into().map_err(|_| invalid("wrapped key record has the wrong length"))?;
    let (key, root) = unwrap(local, &origin, &file_id, &wrapped)?;
    let mut hashes: Vec<Hash> = Vec::with_capacity(n as usize);
    while (hashes.len() as u64) < n {
        let left = (n as usize - hashes.len()).min(HASHES_PER_RECORD);
        let rec = session.read_record_upto(&mut conn, left * 32)?;
        if rec.len() != left * 32 {
            return Err(invalid("hash list record has the wrong length"));
        }
        hashes.extend(rec.chunks(32).map(|h| <Hash>::try_from(h).unwrap()));
    }
    if manifest_root(&file_id, &room.id, name, offer.size, &hashes) != root {
        return Err(invalid("the file's hash list, name or size isn't what its origin sent"));
    }
    let rec = session.read_record_upto(&mut conn, 1 + net::MAX_ROOM_MEMBERS * (16 + WRAP_LEN))?;
    let count = rec[0] as usize;
    if count > net::MAX_ROOM_MEMBERS || rec.len() != 1 + count * (16 + WRAP_LEN) {
        return Err(invalid("malformed list of wrapped keys"));
    }
    let wraps: Vec<(String, [u8; WRAP_LEN])> =
        rec[1..].chunks(16 + WRAP_LEN).map(|e| (hex(&e[..16]), e[16..].try_into().unwrap())).filter(|(m, _)| room.members.contains(m)).collect();

    let held = match store.get(&relay.file) {
        Some(h) if h.key == key && h.root() == root => h,
        Some(_) => return Err(invalid("a different file with this ID is already held")),
        None => store.create(&relay.file, name, offer.size, room, &origin, &key, hashes, wraps)?,
    };

    let want = bitmap(n, |i| !held.has(i));
    session.write_record(&mut conn, &want)?;
    let pushed_rec = session.read_record_upto(&mut conn, 1 + n.div_ceil(8) as usize)?;
    let pushed: Vec<u64> = {
        let b = check_bitmap(&pushed_rec, n)?;
        (0..n).filter(|&i| bit(b, i)).collect()
    };
    if pushed.iter().any(|&i| !bit(&want[1..], i)) {
        return Err(invalid("giver pushes chunks that weren't asked for"));
    }
    conn.set_read_timeout(Some(IDLE))?;

    let pushing = AtomicBool::new(true);
    let giver = sender.peer_id();
    let complete = thread::scope(|s| {
        let reader = conn.try_clone().map(|c| {
            let (held, pushing) = (&held, &pushing);
            s.spawn(move || {
                let r = read_pushed(store, held, c, &pushed, progress);
                pushing.store(false, Ordering::Relaxed);
                r
            })
        });
        if reader.is_err() {
            pushing.store(false, Ordering::Relaxed);
        }
        let done = fetch(local, store, &held, peers, &giver, &pushing, progress);
        if let Ok(h) = reader {
            let _ = h.join();
        }
        done
    });
    let ack = if complete { Ack::Delivered } else { Ack::Failed };
    let _ = auth::write_ack(&mut session, &mut conn, ack);
    if complete {
        Ok(held)
    } else {
        Err(io::Error::other(format!("got {} of {} chunks; the rest can come later from any member who has them", held.count(), n)))
    }
}

fn read_pushed(store: &Store, held: &Held, conn: Conn, pushed: &[u64], progress: &AtomicU64) -> io::Result<()> {
    let mut r = BufReader::with_capacity(1 << 20, conn);
    for &i in pushed {
        let frame = read_frame(&mut r)?;
        match held.put(i, &frame) {
            Ok(true) => {
                progress.fetch_add(container::chunk_len(held.size, i), Ordering::Relaxed);
            }
            Ok(false) => {}
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                store.rejected.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_frame(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut head = [0u8; HEADER];
    r.read_exact(&mut head)?;
    let h = crypto::parse_header(&head)?;
    let mut frame = head.to_vec();
    frame.resize(HEADER + h.body_len, 0);
    r.read_exact(&mut frame[HEADER..])?;
    Ok(frame)
}

/// One member, as a source of chunks during a fetch.
struct Source {
    id: String,
    client: Option<Client>,
    /// Don't try to connect again before this.
    retry: Instant,
    /// Served a chunk that failed its hash: never asked again in this fetch.
    bad: bool,
    /// What it held at the last poll.
    has: Vec<u8>,
    fetched: u64,
}

/// Fetches every missing chunk from the room's members until the file is
/// complete, or until nobody has gained a chunk for `GIVE_UP`. Chunks go to
/// the member that holds them and has served this device least; the origin
/// is asked only for chunks no other member has, once the push is over and
/// the others have stopped gaining chunks.
fn fetch(local: &IdentityKeypair, store: &Store, held: &Held, peers: &dyn Fn(&str) -> Option<Peer>, giver: &str, pushing: &AtomicBool, progress: &AtomicU64) -> bool {
    let me = local.peer_id();
    let origin = held.origin.peer_id();
    let mut sources: Vec<Source> = held
        .room
        .members
        .iter()
        .filter(|m| **m != me)
        .map(|m| Source { id: m.clone(), client: None, retry: Instant::now(), bad: false, has: Vec::new(), fetched: 0 })
        .collect();
    let mut last_change = Instant::now();
    let mut last_total = u64::MAX;
    loop {
        if held.complete() {
            return true;
        }
        let missing = held.missing();
        let want = bitmap(held.chunks(), |i| !held.has(i));
        // Ask every reachable member what it holds of what we lack.
        for src in sources.iter_mut().filter(|s| !s.bad) {
            if src.client.is_none() && Instant::now() >= src.retry {
                src.client = peers(&src.id).filter(|p| p.key.peer_id() == src.id).and_then(|p| Client::connect(local, &p, held).ok());
                if src.client.is_none() {
                    src.retry = Instant::now() + Duration::from_secs(1);
                }
            }
            src.has = match src.client.as_mut().map(|c| c.have(&want)) {
                Some(Ok(h)) => h,
                Some(Err(_)) => {
                    src.client = None;
                    src.retry = Instant::now() + Duration::from_secs(1);
                    Vec::new()
                }
                None => Vec::new(),
            };
        }
        let holds = |s: &Source, i: u64| !s.has.is_empty() && bit(&s.has, i);
        let total = held.count() + sources.iter().filter(|s| s.id != origin).map(|s| missing.iter().filter(|&&i| holds(s, i)).count() as u64).sum::<u64>();
        if total != last_total {
            last_total = total;
            last_change = Instant::now();
        }
        let origin_too = !pushing.load(Ordering::Relaxed) && last_change.elapsed() >= STALL;

        // Each chunk goes to the least-used member holding it, at most ROUND per member.
        let mut plan: Vec<Vec<u64>> = vec![Vec::new(); sources.len()];
        for &i in &missing {
            let pick = (0..sources.len())
                .filter(|&k| !sources[k].bad && holds(&sources[k], i) && plan[k].len() < ROUND && (sources[k].id != origin || origin_too))
                .min_by_key(|&k| (sources[k].fetched + plan[k].len() as u64, sources[k].id == giver));
            if let Some(k) = pick {
                plan[k].push(i);
            }
        }
        if plan.iter().all(Vec::is_empty) {
            if !pushing.load(Ordering::Relaxed) && last_change.elapsed() >= GIVE_UP {
                return false;
            }
            let _ = held.changed.wait_timeout(held.slots.lock().unwrap(), POLL);
            continue;
        }
        thread::scope(|s| {
            for (src, chunks) in sources.iter_mut().zip(&plan).filter(|(_, c)| !c.is_empty()) {
                s.spawn(move || {
                    for &i in chunks {
                        if held.has(i) {
                            continue;
                        }
                        let Some(client) = src.client.as_mut() else { return };
                        match client.get(i) {
                            Ok(Some(frame)) => match held.put(i, &frame) {
                                Ok(added) => {
                                    src.fetched += 1;
                                    if added {
                                        progress.fetch_add(container::chunk_len(held.size, i), Ordering::Relaxed);
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                                    store.rejected.fetch_add(1, Ordering::Relaxed);
                                    src.bad = true;
                                    src.client = None;
                                    src.has.clear();
                                    return;
                                }
                                Err(_) => return,
                            },
                            Ok(None) => {}
                            Err(_) => {
                                src.client = None;
                                src.retry = Instant::now() + Duration::from_secs(1);
                                return;
                            }
                        }
                    }
                });
            }
        });
    }
}

/// A chunk-request connection to one member.
struct Client {
    conn: Conn,
    session: auth::Session,
    n: u64,
}

impl Client {
    fn connect(local: &IdentityKeypair, peer: &Peer, held: &Held) -> io::Result<Client> {
        let offer = Offer {
            from_id: local.peer_id(),
            from_name: String::new(),
            kind: OfferKind::Chunks { file: held.id.clone() },
            size: 0,
            port: 0,
            room: Some(held.room.clone()),
            relay: None,
        };
        let (conn, session, _) = net::reach(local, &peer.key, (&peer.addrs).into(), &offer)?.ok_or_else(|| io::Error::other("declined"))?;
        conn.set_nodelay()?;
        conn.set_read_timeout(Some(IDLE))?;
        Ok(Client { conn, session, n: held.chunks() })
    }

    /// Which of the chunks in `want` (a bitmap record) the member holds.
    fn have(&mut self, want: &[u8]) -> io::Result<Vec<u8>> {
        let mut req = want.to_vec();
        req[0] = HAVE;
        self.session.write_record(&mut self.conn, &req)?;
        let rec = self.session.read_record_upto(&mut self.conn, want.len())?;
        Ok(check_bitmap(&rec, self.n)?.to_vec())
    }

    /// Chunk `idx`'s frame, or `None` if the member doesn't hold it.
    fn get(&mut self, idx: u64) -> io::Result<Option<Vec<u8>>> {
        let mut req = vec![GET];
        req.extend(idx.to_le_bytes());
        self.session.write_record(&mut self.conn, &req)?;
        match self.session.read_record_upto(&mut self.conn, 1)?[..] {
            [0x01] => read_frame(&mut self.conn).map(Some),
            [0x00] => Ok(None),
            _ => Err(invalid("unknown chunk reply")),
        }
    }
}

// ---------------------------------------------------------------- serving

/// Answers a chunk request from a room member, without asking the user: for
/// as long as the connection lasts, tells it which chunks this device holds
/// and sends the frames it asks for. Refuses with error 5 a file this device
/// doesn't hold, or a requester that isn't in the file's room.
pub fn serve(store: &Store, p: PendingOffer) -> io::Result<()> {
    let held = match (&p.offer.kind, &p.offer.room) {
        (OfferKind::Chunks { file }, Some(room)) => store.get(file).filter(|h| h.room.id == room.id && h.room.members.contains(&p.offer.from_id)),
        _ => None,
    };
    let Some(held) = held else {
        net::refuse(p, error_code::NOT_AVAILABLE, "no such file here");
        return Err(invalid("chunk request for a file this device doesn't hold for that member"));
    };
    if store.serving.fetch_add(1, Ordering::SeqCst) >= MAX_SERVING {
        store.serving.fetch_sub(1, Ordering::SeqCst);
        net::refuse(p, error_code::BUSY, "serving too many members");
        return Err(invalid("serving too many members"));
    }
    struct Release<'a>(&'a AtomicUsize);
    impl Drop for Release<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let _release = Release(&store.serving);

    let PendingOffer { stream: mut conn, ik, .. } = p;
    conn.set_nodelay()?;
    let (mut session, msg2) = ik.accept()?;
    conn.write_all(&msg2)?;
    conn.set_read_timeout(Some(IDLE))?;
    let n = held.chunks();
    loop {
        let rec = match session.read_record_upto(&mut conn, (1 + n.div_ceil(8) as usize).max(9)) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        match rec[0] {
            HAVE => {
                let mut asked = rec.clone();
                asked[0] = BITMAP;
                let asked = check_bitmap(&asked, n)?.to_vec();
                session.write_record(&mut conn, &bitmap(n, |i| bit(&asked, i) && held.has(i)))?;
            }
            GET if rec.len() == 9 => {
                let idx = u64::from_le_bytes(rec[1..9].try_into().unwrap());
                match held.frame(idx) {
                    Some(frame) => {
                        #[allow(unused_mut)]
                        let mut frame = frame?;
                        #[cfg(test)]
                        if store.tamper.load(Ordering::Relaxed) {
                            let last = frame.len() - 1;
                            frame[last] ^= 1;
                        }
                        session.write_record(&mut conn, &[0x01])?;
                        conn.write_all(&frame)?;
                        store.uploaded.fetch_add(frame.len() as u64, Ordering::Relaxed);
                    }
                    None => session.write_record(&mut conn, &[0x00])?,
                }
            }
            _ => return Err(invalid("unknown chunk request")),
        }
    }
}

#[cfg(test)]
mod tests;
