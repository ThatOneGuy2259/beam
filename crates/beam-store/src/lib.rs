//! The local profile: a stable identity plus contacts and chat history,
//! encrypted at rest with a per-profile master key.
//!
//! The master key lives in the macOS Keychain (via the `security` tool, which
//! never prompts across rebuilds). If the Keychain is unavailable it falls back
//! to a 0600 key file in the profile folder.
//!
//! One device is one profile. `--profile NAME` runs a separate profile, which is
//! how several instances can be tested on one machine. A profile is one identity
//! on the network, so only one Beam process (the app or a `beam` command) can
//! have it open at a time: [`Profile::open`] holds a lock on it.
//!
//! Shared by the desktop app and the CLI. The protocol itself lives in `beam-proto`.
//!
//! Schema 2 (BEAM02) seals the device's static identity secret inside
//! `state.bin` and pins each contact to its static public key. A pin is written
//! only after an authenticated transfer succeeds; beacons never change it.
//! Contacts from schema 1 have no key: they are kept, with their history, as
//! read-only archives labelled "Needs re-pairing".

use beam_proto::crypto::{self, Key};
use beam_proto::identity::{self, IdentityKeypair, PublicKey};
use serde::{Deserialize, Serialize};
use std::fs::{File, TryLockError};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const KEYCHAIN_SERVICE: &str = "Beam master key";
/// Current state schema. 0 (absent) is the BEAM01 layout.
pub const SCHEMA: u32 = 2;

#[derive(Serialize, Deserialize, Clone)]
pub struct Contact {
    pub id: String,
    pub name: String,
    /// Last address an authenticated transfer used (their TCP listening port).
    pub addr: Option<SocketAddr>,
    /// The pinned static key, lowercase hex. `None` for a contact archived by the
    /// schema 1 migration: its history is kept but it can't be used.
    #[serde(default)]
    pub static_pub: Option<String>,
    /// The user compared safety numbers for exactly this key.
    #[serde(default)]
    pub verified: bool,
}

impl Contact {
    /// The pinned key; `None` for an archived contact. Validated at load.
    pub fn key(&self) -> Option<PublicKey> {
        self.static_pub.as_deref().and_then(|k| identity::decode_public_key(k).ok())
    }

    pub fn archived(&self) -> bool {
        self.static_pub.is_none()
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub enum Status {
    Waiting,
    Transferring,
    Delivered,
    Declined,
    Failed(String),
}

#[derive(Serialize, Deserialize, Clone)]
pub enum Body {
    Text(String),
    /// `stored` is the encrypted container for received files; `source` the original path for sent ones.
    File { name: String, size: u64, stored: Option<PathBuf>, source: Option<PathBuf> },
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Message {
    pub id: u64,
    pub peer: String,
    pub outgoing: bool,
    pub at: u64,
    pub body: Body,
    pub status: Status,
    /// Seconds the transfer took, for showing throughput.
    #[serde(default)]
    pub secs: Option<f64>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct State {
    #[serde(default)]
    pub schema: u32,
    /// `peer_id` of our static key.
    pub my_id: String,
    /// Our static X25519 secret, lowercase hex. Only ever stored sealed.
    #[serde(default)]
    pub identity_secret: String,
    pub my_name: String,
    pub contacts: Vec<Contact>,
    pub messages: Vec<Message>,
    /// Addresses typed in by hand, for networks that block discovery broadcasts.
    #[serde(default)]
    pub manual_ips: Vec<std::net::IpAddr>,
    pub next_msg_id: u64,
    /// Refuse offers from devices that aren't pinned contacts.
    #[serde(default)]
    pub only_accept_from_contacts: bool,
}

impl State {
    pub fn contact(&self, id: &str) -> Option<&Contact> {
        self.contacts.iter().find(|c| c.id == id)
    }

    pub fn new_message(&mut self, peer: &str, outgoing: bool, body: Body, status: Status) -> u64 {
        let id = self.next_msg_id;
        self.next_msg_id += 1;
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.messages.push(Message { id, peer: peer.into(), outgoing, at, body, status, secs: None });
        id
    }

    pub fn message_mut(&mut self, id: u64) -> Option<&mut Message> {
        self.messages.iter_mut().find(|m| m.id == id)
    }

    /// The contact pinned to exactly this key, if any.
    pub fn pinned(&self, key: &PublicKey) -> Option<&Contact> {
        self.contact(&key.peer_id()).filter(|c| c.key().as_ref() == Some(key))
    }

    /// Commits trust after an authenticated transfer succeeded: pins `key` on
    /// first use, and records `addr` as the endpoint to prefer next time. The
    /// name is only set when the pin is created. Refuses if the ID belongs to a
    /// different or archived key. Returns true if anything changed.
    pub fn record_authenticated_transfer(&mut self, key: &PublicKey, name: &str, addr: Option<SocketAddr>) -> Result<bool, String> {
        let id = key.peer_id();
        match self.contacts.iter_mut().find(|c| c.id == id) {
            Some(c) if c.key().as_ref() == Some(key) => {
                let changed = addr.is_some() && c.addr != addr;
                if addr.is_some() {
                    c.addr = addr;
                }
                Ok(changed)
            }
            Some(_) => Err("this device's ID is already used by a different key".into()),
            None => {
                self.contacts.push(Contact { id, name: name.into(), addr, static_pub: Some(key.to_hex()), verified: false });
                Ok(true)
            }
        }
    }

    /// Marks `compared` as verified after the user confirmed matching safety
    /// numbers for it. `compared` is the exact key the comparison showed: if the
    /// contact's pin is no longer that key, nothing changes. A device that isn't
    /// a contact yet is pinned and verified, without an address (a beacon
    /// address is never saved).
    pub fn verify_contact(&mut self, compared: &PublicKey, name: &str) -> Result<(), String> {
        let id = compared.peer_id();
        match self.contacts.iter_mut().find(|c| c.id == id) {
            Some(c) if c.key().as_ref() == Some(compared) => {
                c.verified = true;
                Ok(())
            }
            Some(_) => Err("the key changed since you compared: compare again".into()),
            None => {
                self.contacts.push(Contact { id, name: name.into(), addr: None, static_pub: Some(compared.to_hex()), verified: true });
                Ok(())
            }
        }
    }

    /// Saves a device confirmed by six-digit pairing: its key is pinned and
    /// verified. `addr` is the transfer address the pairing connection reached,
    /// on the side that dialled it; the side that showed the code passes `None`,
    /// because it only knows the other device's outgoing port. A saved
    /// contact keeps its name.
    pub fn record_verified_pairing(&mut self, key: &PublicKey, name: &str, addr: Option<SocketAddr>) -> Result<(), String> {
        self.record_authenticated_transfer(key, name, addr)?;
        let id = key.peer_id();
        if let Some(c) = self.contacts.iter_mut().find(|c| c.id == id) {
            c.verified = true;
        }
        Ok(())
    }

    /// Whether an offer authenticated as `key` may be shown. Archived contacts
    /// have no key, so they never qualify.
    pub fn allows_incoming(&self, key: &PublicKey) -> bool {
        !self.only_accept_from_contacts || self.pinned(key).is_some()
    }

    /// Decides who and where to dial for the conversation `id`.
    ///
    /// `beacon` is the current discovery hint for that ID, if one is fresh. A
    /// pinned contact is dialled with its pinned key, at its last authenticated
    /// endpoint first; a same-key beacon address is only a fallback probe. An
    /// unpinned device is dialled with the key and address from the beacon.
    pub fn dial_plan(&self, id: &str, beacon: Option<(&PublicKey, SocketAddr, &str)>) -> Result<DialPlan, String> {
        match self.contact(id) {
            Some(c) if c.archived() => Err(format!("{} needs re-pairing: their old identity can't be authenticated", c.name)),
            Some(c) => {
                let key = c.key().ok_or("saved key is invalid")?;
                let mut addrs: Vec<SocketAddr> = c.addr.into_iter().collect();
                if let Some((bk, addr, _)) = beacon
                    && *bk == key
                    && !addrs.contains(&addr)
                {
                    addrs.push(addr);
                }
                if addrs.is_empty() {
                    return Err("They went offline.".into());
                }
                Ok(DialPlan { key, name: c.name.clone(), addrs, pinned: true })
            }
            None => match beacon {
                Some((key, addr, name)) if key.peer_id() == id => {
                    Ok(DialPlan { key: *key, name: name.into(), addrs: vec![addr], pinned: false })
                }
                _ => Err("They went offline.".into()),
            },
        }
    }
}

/// Where and to whom an outgoing transfer goes.
#[derive(Debug, Clone, PartialEq)]
pub struct DialPlan {
    pub key: PublicKey,
    /// Saved name for a pinned contact, else the beacon's.
    pub name: String,
    /// In order of preference.
    pub addrs: Vec<SocketAddr>,
    pub pinned: bool,
}

/// The profile to use: `arg` (the `--profile` value), else `BEAM_PROFILE`, else
/// "default". A name with characters other than ASCII letters, digits, '-' and
/// '_' is ignored and "default" is used.
pub fn profile_name(arg: Option<String>) -> String {
    arg.or_else(|| std::env::var("BEAM_PROFILE").ok())
        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .unwrap_or_else(|| "default".into())
}

/// `~/Library/Application Support/Beam/<name>`.
pub fn profile_dir(name: &str) -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    home.join("Library/Application Support/Beam").join(name)
}

pub struct Profile {
    pub name: String,
    pub dir: PathBuf,
    /// Where received (encrypted) files go.
    pub files_dir: PathBuf,
    pub master: Key,
    pub identity: IdentityKeypair,
    /// Held while the profile is open. The OS releases it when the process exits.
    _lock: File,
}

pub const UPGRADE_NOTICE: &str = "Beam now authenticates devices. Older versions of Beam can't connect to this one, so ask your contacts to update. \
Conversations from before the upgrade are kept read-only and marked \"Needs re-pairing\"; when a contact's updated device appears, it shows up as a new device.";

impl Profile {
    /// Opens or creates the profile and loads its state. Returns a warning if
    /// an existing state file could not be decrypted (it is set aside, not
    /// deleted), or if the profile was just upgraded to schema 2.
    ///
    /// Fails if another Beam process has the profile open.
    pub fn open(name: &str) -> io::Result<(Profile, State, Option<String>)> {
        let dir = profile_dir(name);
        std::fs::create_dir_all(&dir)?;
        // Take the lock before a key could be created, so two processes never race.
        drop(lock(name, &dir)?);
        let master = match load_key(name, &dir) {
            Some(k) => k,
            None => create_key(name, &dir)?,
        };
        Self::open_with(name, &dir, master)
    }

    /// Opens the profile in `dir` with the given master key, without touching
    /// the Keychain. Takes the lock like [`Profile::open`]. For tests and tools.
    pub fn open_with(name: &str, dir: &Path, master: Key) -> io::Result<(Profile, State, Option<String>)> {
        std::fs::create_dir_all(dir)?;
        let lock = lock(name, dir)?;

        let mut warning = None;
        let state_path = dir.join("state.bin");
        let mut state: State = match std::fs::read(&state_path) {
            Ok(blob) => match crypto::open_blob(&master, &blob).and_then(|j| Ok(serde_json::from_slice::<serde_json::Value>(&j)?)) {
                Ok(v) => {
                    // Refuse a newer schema rather than setting it aside: an older
                    // binary must never discard a newer profile.
                    let schema = v.get("schema").map_or(Some(0), |s| s.as_u64());
                    match schema {
                        Some(n) if n <= SCHEMA as u64 => {}
                        _ => return Err(malformed("saved state is from a newer version of Beam")),
                    }
                    serde_json::from_value(v).map_err(|e| malformed(&format!("saved state is malformed: {e}")))?
                }
                Err(e) => {
                    let aside = dir.join(format!("state.unreadable-{}.bin", now_secs()));
                    std::fs::rename(&state_path, &aside)?;
                    warning = Some(format!("Could not read saved history ({e}). Moved it to {}.", aside.display()));
                    State::default()
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e),
        };
        for m in &mut state.messages {
            if matches!(m.status, Status::Waiting | Status::Transferring) {
                m.status = Status::Failed("interrupted when Beam closed".into());
            }
        }

        let identity = if state.schema < SCHEMA {
            let fresh = state.my_id.is_empty();
            let identity = migrate(&mut state);
            if fresh {
                state.my_name = default_device_name(name);
            } else {
                warning = Some(match warning {
                    Some(w) => format!("{w} {UPGRADE_NOTICE}"),
                    None => UPGRADE_NOTICE.to_string(),
                });
            }
            identity
        } else {
            load_identity(&state)?
        };

        let profile = Profile { name: name.into(), dir: dir.to_path_buf(), files_dir: dir.join("files"), master, identity, _lock: lock };
        // The identity must be durable before it is advertised; a failed save here
        // fails startup.
        profile.save(&state)?;
        Ok((profile, state, warning))
    }

    /// The master key of an existing profile, for decrypting its stored files.
    /// Doesn't create anything and doesn't need the lock, so it works while the
    /// profile is open elsewhere.
    pub fn existing_master_key(name: &str) -> io::Result<Key> {
        let dir = profile_dir(name);
        if !dir.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("there is no Beam profile named \"{name}\"")));
        }
        load_key(name, &dir).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("profile \"{name}\" has no master key")))
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.bin")
    }

    /// Encrypts and atomically replaces the state file.
    pub fn save(&self, state: &State) -> io::Result<()> {
        use std::io::Write;
        let blob = crypto::seal_blob(&self.master, &serde_json::to_vec(state)?);
        let tmp = self.dir.join("state.bin.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&blob)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(tmp, self.state_path())?;
        File::open(&self.dir)?.sync_all()
    }
}

/// Upgrades schema 0/1 state in place: a new static identity and derived ID,
/// and every old contact archived. Old contact IDs and their messages' `peer`
/// references stay together; old addresses are dropped because beacons, their
/// only source, were unauthenticated. Nothing is linked by name or address.
fn migrate(state: &mut State) -> IdentityKeypair {
    let identity = IdentityKeypair::generate();
    state.my_id = identity.peer_id();
    state.identity_secret = hex(identity.secret_bytes());
    for c in &mut state.contacts {
        c.static_pub = None;
        c.addr = None;
    }
    state.schema = SCHEMA;
    identity
}

/// Rebuilds and checks the identity and pins of schema 2 state.
fn load_identity(state: &State) -> io::Result<IdentityKeypair> {
    let secret = unhex32(&state.identity_secret).ok_or_else(|| malformed("saved identity is malformed"))?;
    let identity = IdentityKeypair::from_secret_bytes(secret);
    if identity.peer_id() != state.my_id {
        return Err(malformed("saved identity does not match the saved device ID"));
    }
    for c in &state.contacts {
        if let Some(k) = &c.static_pub {
            let key = identity::decode_public_key(k).map_err(|_| malformed("a saved contact key is malformed"))?;
            if key.peer_id() != c.id {
                return Err(malformed("a saved contact key does not match its ID"));
            }
        }
    }
    Ok(identity)
}

fn malformed(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn lock(name: &str, dir: &Path) -> io::Result<File> {
    let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!("profile \"{name}\" is already open in another Beam process (the app or a beam command). Close it, or use --profile to pick another profile"),
        )),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

/// Reads the master key from the Keychain, or from the fallback key file.
fn load_key(profile: &str, dir: &Path) -> Option<Key> {
    let account = format!("profile:{profile}");
    let keychain = Command::new("security")
        .args(["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", &account, "-w"])
        .output();
    if let Ok(out) = &keychain
        && out.status.success()
        && let Some(k) = unhex(String::from_utf8_lossy(&out.stdout).trim())
    {
        return Some(k);
    }
    std::fs::read(dir.join("master.key")).ok().and_then(|bytes| bytes.try_into().ok())
}

/// Creates a master key and stores it in the Keychain, or in a 0600 key file if
/// the Keychain is unavailable.
fn create_key(profile: &str, dir: &Path) -> io::Result<Key> {
    let account = format!("profile:{profile}");
    let key_file = dir.join("master.key");
    let key = crypto::random_key();
    let stored = Command::new("security")
        .args(["add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", &account, "-w", &hex(&key)])
        .status()
        .is_ok_and(|s| s.success());
    if !stored {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&key_file)?.write_all(&key)?;
    }
    Ok(key)
}

fn default_device_name(profile: &str) -> String {
    let host = Command::new("scutil")
        .args(["--get", "ComputerName"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Mac".into());
    if profile == "default" { host } else { format!("{host} ({profile})") }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut k = [0u8; 32];
    for (i, byte) in k.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(k)
}

fn unhex(s: &str) -> Option<Key> {
    if s.len() != 32 {
        return None;
    }
    let mut k = [0u8; 16];
    for (i, byte) in k.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(k)
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use beam_proto::identity::IdentityKeypair;

    const MASTER: Key = [9u8; 16];

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("beam-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn read_state(dir: &Path) -> serde_json::Value {
        let blob = std::fs::read(dir.join("state.bin")).unwrap();
        serde_json::from_slice(&crypto::open_blob(&MASTER, &blob).unwrap()).unwrap()
    }

    fn write_state(dir: &Path, v: &serde_json::Value) {
        std::fs::write(dir.join("state.bin"), crypto::seal_blob(&MASTER, &serde_json::to_vec(v).unwrap())).unwrap();
    }

    /// A schema 1 profile as BEAM01 builds wrote it.
    fn v1_fixture(dir: &Path) -> PathBuf {
        let stored = dir.join("files").join("report.pdf.beam");
        std::fs::create_dir_all(stored.parent().unwrap()).unwrap();
        std::fs::write(&stored, b"BEAMFIL1 opaque").unwrap();
        write_state(dir, &serde_json::json!({
            "my_id": "0123456789abcdef0123456789abcdef",
            "my_name": "Old Mac",
            "contacts": [{"id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "Bob", "addr": "10.0.0.9:5000"}],
            "messages": [
                {"id": 0, "peer": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "outgoing": true, "at": 1, "body": {"Text": "hi bob"}, "status": "Delivered"},
                {"id": 1, "peer": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "outgoing": false, "at": 2,
                 "body": {"File": {"name": "report.pdf", "size": 15, "stored": stored, "source": null}}, "status": "Delivered", "secs": 0.5}
            ],
            "manual_ips": ["10.0.0.20"],
            "next_msg_id": 2
        }));
        stored
    }

    #[test]
    fn v1_profile_migrates_once_and_keeps_history() {
        let d = dir("migrate");
        let stored = v1_fixture(&d);
        let (p, state, warning) = Profile::open_with("t", &d, MASTER).unwrap();
        assert!(warning.unwrap().contains("Needs re-pairing"));
        assert_eq!(state.schema, SCHEMA);
        assert_eq!(state.my_id, p.identity.peer_id());
        assert_ne!(state.my_id, "0123456789abcdef0123456789abcdef");
        assert_eq!(state.my_name, "Old Mac");
        assert_eq!(state.manual_ips, vec!["10.0.0.20".parse::<std::net::IpAddr>().unwrap()]);
        assert_eq!(state.next_msg_id, 2);
        // The old contact is archived: same ID, history attached, no key, no address.
        let bob = state.contact("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        assert!(bob.archived());
        assert_eq!(bob.addr, None);
        assert_eq!(state.messages.len(), 2);
        assert!(state.messages.iter().all(|m| m.peer == bob.id));
        assert!(matches!(&state.messages[1].body, Body::File { stored: Some(s), .. } if *s == stored));
        assert!(stored.exists());
        // The secret is sealed in state.bin, never in plaintext on disk.
        assert!(!std::fs::read(d.join("state.bin")).unwrap().windows(16).any(|w| w == &p.identity.secret_bytes()[..16]));
        let id = (state.my_id.clone(), *p.identity.public());
        drop(p);

        for _ in 0..2 {
            let (p, state, warning) = Profile::open_with("t", &d, MASTER).unwrap();
            assert!(warning.is_none(), "migration runs once");
            assert_eq!((state.my_id.clone(), *p.identity.public()), id, "identity is stable across reopen");
            assert!(state.contact("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap().archived());
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn fresh_profile_gets_an_identity() {
        let d = dir("fresh");
        let (p, state, warning) = Profile::open_with("t", &d, MASTER).unwrap();
        assert!(warning.is_none());
        assert_eq!(state.my_id, p.identity.peer_id());
        assert_eq!(read_state(&d)["schema"], SCHEMA);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn concurrent_open_is_refused() {
        let d = dir("lock");
        let (p, _, _) = Profile::open_with("t", &d, MASTER).unwrap();
        let err = Profile::open_with("t", &d, MASTER).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ResourceBusy);
        assert!(err.to_string().contains("already open"), "{err}");
        drop(p);
        assert!(Profile::open_with("t", &d, MASTER).is_ok(), "the lock is released on drop");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn malformed_or_newer_state_fails_startup_without_moving_it() {
        let d = dir("malformed");
        drop(Profile::open_with("t", &d, MASTER).unwrap());
        let good = read_state(&d);
        type Mutation = Box<dyn Fn(&mut serde_json::Value)>;
        let cases: Vec<(&str, Mutation)> = vec![
            ("newer schema", Box::new(|v| v["schema"] = 3.into())),
            ("bad secret", Box::new(|v| v["identity_secret"] = "zz".into())),
            ("other secret", Box::new(|v| v["identity_secret"] = "11".repeat(32).into())),
            ("bad pin", Box::new(|v| v["contacts"] = serde_json::json!([{"id": "ab", "name": "x", "addr": null, "static_pub": "00".repeat(32)}]))),
        ];
        for (what, f) in cases {
            let mut v = good.clone();
            f(&mut v);
            write_state(&d, &v);
            assert!(Profile::open_with("t", &d, MASTER).is_err(), "{what}");
            assert_eq!(read_state(&d), v, "{what}: state must be left in place");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn failed_migration_save_fails_startup() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("ro");
        v1_fixture(&d);
        std::fs::write(d.join("lock"), b"").unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o500)).unwrap();
        let r = Profile::open_with("t", &d, MASTER);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(r.is_err());
        assert!(read_state(&d).get("schema").is_none(), "v1 state is untouched");
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn sock(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn pins_are_only_written_by_authenticated_transfers() {
        let mut st = State::default();
        let bob = IdentityKeypair::generate();
        let key = *bob.public();
        assert_eq!(st.record_authenticated_transfer(&key, "Bob", Some(sock("10.0.0.2:1"))), Ok(true));
        let c = st.pinned(&key).unwrap();
        assert_eq!((c.name.as_str(), c.addr), ("Bob", Some(sock("10.0.0.2:1"))));
        // A legitimate move updates the endpoint; the saved name stays.
        assert_eq!(st.record_authenticated_transfer(&key, "Renamed", Some(sock("10.0.0.3:1"))), Ok(true));
        assert_eq!(st.pinned(&key).unwrap().addr, Some(sock("10.0.0.3:1")));
        assert_eq!(st.pinned(&key).unwrap().name, "Bob");
        assert_eq!(st.record_authenticated_transfer(&key, "Bob", None), Ok(false));
        // A different key with Bob's ID (synthetic mismatch) is refused.
        st.contacts[0].static_pub = Some(IdentityKeypair::generate().public().to_hex());
        assert!(st.pinned(&key).is_none());
        assert!(st.record_authenticated_transfer(&key, "Bob", None).is_err());
        assert_eq!(st.contacts.len(), 1);
    }

    #[test]
    fn dial_plan_prefers_the_authenticated_endpoint() {
        let mut st = State::default();
        let bob = *IdentityKeypair::generate().public();
        let id = bob.peer_id();
        let saved = sock("10.0.0.2:1");
        let hint = sock("10.0.0.66:1");
        st.record_authenticated_transfer(&bob, "Bob", Some(saved)).unwrap();

        let plan = st.dial_plan(&id, Some((&bob, hint, "Bob"))).unwrap();
        assert_eq!(plan.addrs, vec![saved, hint], "saved endpoint first, same-key beacon as a probe");
        assert_eq!(plan.key, bob);
        assert!(plan.pinned);
        assert_eq!(st.dial_plan(&id, None).unwrap().addrs, vec![saved]);
        // A beacon for another key never contributes an address.
        let other = *IdentityKeypair::generate().public();
        assert_eq!(st.dial_plan(&id, Some((&other, hint, "Bob"))).unwrap().addrs, vec![saved]);

        // Unpinned: the beacon's key and address, if the ID matches the key.
        let carol = *IdentityKeypair::generate().public();
        let plan = st.dial_plan(&carol.peer_id(), Some((&carol, hint, "Carol"))).unwrap();
        assert_eq!((plan.key, plan.addrs, plan.pinned), (carol, vec![hint], false));
        assert!(st.dial_plan(&carol.peer_id(), Some((&other, hint, "Carol"))).is_err());
        assert!(st.dial_plan(&carol.peer_id(), None).is_err());

        // Archived contacts can't be dialled.
        st.contacts.push(Contact { id: "old".into(), name: "Old".into(), addr: Some(saved), static_pub: None, verified: false });
        assert!(st.dial_plan("old", Some((&carol, hint, "Old"))).unwrap_err().contains("re-pairing"));
    }

    #[test]
    fn pairing_pins_and_verifies() {
        let mut st = State::default();
        let (bob, carol) = (*IdentityKeypair::generate().public(), *IdentityKeypair::generate().public());
        // A new device, from the side that dialled: pinned, verified, with the address.
        st.record_verified_pairing(&bob, "Bob", Some(sock("10.0.0.2:1"))).unwrap();
        let b = st.pinned(&bob).unwrap();
        assert!(b.verified && b.addr == Some(sock("10.0.0.2:1")) && b.name == "Bob");
        // A TOFU contact, from the side that showed the code: verified, keeps its name and address.
        st.record_authenticated_transfer(&carol, "Carol", Some(sock("10.0.0.3:1"))).unwrap();
        st.record_verified_pairing(&carol, "Mallory", None).unwrap();
        let c = st.pinned(&carol).unwrap();
        assert!(c.verified && c.addr == Some(sock("10.0.0.3:1")) && c.name == "Carol");
        // An ID already pinned to another key (synthetic): nothing changes.
        let other = *IdentityKeypair::generate().public();
        let i = st.contacts.iter().position(|c| c.id == carol.peer_id()).unwrap();
        st.contacts[i].static_pub = Some(other.to_hex());
        st.contacts[i].verified = false;
        assert!(st.record_verified_pairing(&carol, "Carol", None).is_err());
        assert!(!st.contacts[i].verified);
        assert_eq!(st.contacts.len(), 2);
    }

    #[test]
    fn verification_is_bound_to_the_compared_key_and_persists() {
        let d = dir("verify");
        let bob = *IdentityKeypair::generate().public();
        let carol = *IdentityKeypair::generate().public();
        {
            let (p, mut st, _) = Profile::open_with("t", &d, MASTER).unwrap();
            st.record_authenticated_transfer(&bob, "Bob", Some(sock("10.0.0.2:1"))).unwrap();
            assert!(!st.pinned(&bob).unwrap().verified, "TOFU is not verification");
            st.verify_contact(&bob, "ignored").unwrap();
            // Confirming a discovered device pins and verifies it, with no address.
            st.verify_contact(&carol, "Carol").unwrap();
            p.save(&st).unwrap();
        }
        let (_p, mut st, _) = Profile::open_with("t", &d, MASTER).unwrap();
        let b = st.pinned(&bob).unwrap();
        assert!(b.verified);
        assert_eq!(b.name, "Bob");
        let c = st.pinned(&carol).unwrap();
        assert!(c.verified);
        assert_eq!((c.name.as_str(), c.addr), ("Carol", None));

        // A stale dialog: the comparison showed `bob`, but the pin under that ID
        // is now another key (synthetic). Verification is refused.
        let other = *IdentityKeypair::generate().public();
        let i = st.contacts.iter().position(|c| c.id == bob.peer_id()).unwrap();
        st.contacts[i].static_pub = Some(other.to_hex());
        st.contacts[i].verified = false;
        assert!(st.verify_contact(&bob, "Bob").is_err());
        assert!(!st.contacts[i].verified);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn contacts_only_policy() {
        let mut st = State::default();
        let (unknown, known, verified) = (*IdentityKeypair::generate().public(), *IdentityKeypair::generate().public(), *IdentityKeypair::generate().public());
        st.record_authenticated_transfer(&known, "Known", None).unwrap();
        st.verify_contact(&verified, "Verified").unwrap();
        // An archived contact whose old ID happens to be what this key derives to.
        let archived = *IdentityKeypair::generate().public();
        st.contacts.push(Contact { id: archived.peer_id(), name: "Old".into(), addr: None, static_pub: None, verified: false });

        for k in [&unknown, &known, &verified, &archived] {
            assert!(st.allows_incoming(k), "off by default");
        }
        st.only_accept_from_contacts = true;
        assert!(!st.allows_incoming(&unknown));
        assert!(!st.allows_incoming(&archived));
        assert!(st.allows_incoming(&known));
        assert!(st.allows_incoming(&verified));
    }

    #[test]
    fn profile_names() {
        assert_eq!(profile_name(Some("work-2_b".into())), "work-2_b");
        // Same rule as before the split: an unusable name falls back to "default".
        assert_eq!(profile_name(Some("../etc".into())), "default");
        assert_eq!(profile_name(Some("two words".into())), "default");
    }
}
