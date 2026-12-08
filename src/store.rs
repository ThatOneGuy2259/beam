//! The local profile: a stable identity plus contacts and chat history,
//! encrypted at rest with a per-profile master key.
//!
//! The master key lives in the macOS Keychain (via the `security` tool, which
//! never prompts across rebuilds). If the Keychain is unavailable it falls back
//! to a 0600 key file in the profile folder.
//!
//! One device is one profile. `--profile NAME` runs a separate profile, which is
//! how several instances can be tested on one machine.

use crate::crypto::{self, Key};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const KEYCHAIN_SERVICE: &str = "Beam master key";

#[derive(Serialize, Deserialize, Clone)]
pub struct Contact {
    pub id: String,
    pub name: String,
    /// Last address we reached them on (their TCP listening port).
    pub addr: Option<SocketAddr>,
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
    pub my_id: String,
    pub my_name: String,
    pub contacts: Vec<Contact>,
    pub messages: Vec<Message>,
    /// Addresses typed in by hand, for networks that block discovery broadcasts.
    #[serde(default)]
    pub manual_ips: Vec<std::net::IpAddr>,
    pub next_msg_id: u64,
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

    /// Adds the contact or refreshes its name and address. Returns true if anything changed.
    pub fn upsert_contact(&mut self, id: &str, name: &str, addr: Option<SocketAddr>) -> bool {
        match self.contacts.iter_mut().find(|c| c.id == id) {
            Some(c) => {
                let changed = c.name != name || (addr.is_some() && c.addr != addr);
                c.name = name.into();
                if addr.is_some() {
                    c.addr = addr;
                }
                changed
            }
            None => {
                self.contacts.push(Contact { id: id.into(), name: name.into(), addr });
                true
            }
        }
    }
}

pub struct Profile {
    pub name: String,
    pub dir: PathBuf,
    /// Where received (encrypted) files go.
    pub files_dir: PathBuf,
    pub master: Key,
}

impl Profile {
    /// Opens or creates the profile and loads its state. Returns a warning if
    /// an existing state file could not be decrypted (it is set aside, not deleted).
    pub fn open(name: &str) -> io::Result<(Profile, State, Option<String>)> {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let dir = home.join("Library/Application Support/Beam").join(name);
        // Received files are encrypted, so they live with the profile. Application
        // Support needs no macOS privacy permission, unlike ~/Downloads.
        let files_dir = dir.join("files");
        std::fs::create_dir_all(&dir)?;
        let master = load_or_create_key(name, &dir)?;
        let profile = Profile { name: name.into(), dir, files_dir, master };

        let mut warning = None;
        let mut state = match std::fs::read(profile.state_path()) {
            Ok(blob) => match crypto::open_blob(&profile.master, &blob).and_then(|j| Ok(serde_json::from_slice(&j)?)) {
                Ok(s) => s,
                Err(e) => {
                    let aside = profile.dir.join(format!("state.unreadable-{}.bin", now_secs()));
                    std::fs::rename(profile.state_path(), &aside)?;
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
        if state.my_id.is_empty() {
            state.my_id = hex(&crypto::random_key());
            state.my_name = default_device_name(name);
        }
        profile.save(&state)?;
        Ok((profile, state, warning))
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.bin")
    }

    /// Encrypts and atomically replaces the state file.
    pub fn save(&self, state: &State) -> io::Result<()> {
        let blob = crypto::seal_blob(&self.master, &serde_json::to_vec(state)?);
        let tmp = self.dir.join("state.bin.tmp");
        std::fs::write(&tmp, blob)?;
        std::fs::rename(tmp, self.state_path())
    }
}

fn load_or_create_key(profile: &str, dir: &Path) -> io::Result<Key> {
    let account = format!("profile:{profile}");
    let keychain = Command::new("security")
        .args(["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", &account, "-w"])
        .output();
    if let Ok(out) = &keychain {
        if out.status.success() {
            if let Some(k) = unhex(String::from_utf8_lossy(&out.stdout).trim()) {
                return Ok(k);
            }
        }
    }
    let key_file = dir.join("master.key");
    if let Ok(bytes) = std::fs::read(&key_file) {
        if let Ok(k) = bytes.try_into() {
            return Ok(k);
        }
    }

    let key = crypto::random_key();
    let stored = Command::new("security")
        .args(["add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", &account, "-w", &hex(&key)])
        .status()
        .is_ok_and(|s| s.success());
    if !stored {
        use std::os::unix::fs::OpenOptionsExt;
        use std::io::Write;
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
