//! The local profile: a stable identity plus contacts and chat history,
//! encrypted at rest with a per-profile master key.
//!
//! The master key lives in the macOS Keychain (via the `security` tool, which
//! never prompts across rebuilds). If the Keychain can't store it, it falls
//! back to a 0600 key file in the profile folder. A Keychain that can't be read
//! is an error, never a reason to make a new key.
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
//!
//! Schema 3 adds group rooms: [`State::rooms`], messages that belong to a room,
//! and a delivery status per member for room messages we send.

use beam_proto::crypto::{self, Key};
use beam_proto::identity::{self, IdentityKeypair, PublicKey};
use beam_proto::net;
use serde::{Deserialize, Serialize};
use std::fs::{File, TryLockError};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const KEYCHAIN_SERVICE: &str = "Beam master key";
/// The macOS Keychain tool. Tests pass a fake one to `Profile::open_in`.
const SECURITY: &str = "security";
/// Current state schema. 0 (absent) is the BEAM01 layout, 2 the first with a
/// static identity (BEAM02), 3 adds group rooms.
pub const SCHEMA: u32 = 3;
/// The first schema with a static identity. Older state gets a new one.
const IDENTITY_SCHEMA: u32 = 2;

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

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Status {
    Waiting,
    Transferring,
    Delivered,
    Declined,
    Failed(String),
    /// A room member who wasn't online when we sent. Not retried.
    Offline,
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
    /// A 1:1 message: the other device. A room message we received: the member
    /// who sent it. A room message we sent: our own ID.
    pub peer: String,
    /// The room this belongs to. `None` is a 1:1 message, which is what every
    /// message from before schema 3 is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    pub outgoing: bool,
    pub at: u64,
    pub body: Body,
    /// For a room message we sent, a summary of `deliveries` (see [`Message::delivered`]).
    pub status: Status,
    /// Seconds the transfer took, for showing throughput.
    #[serde(default)]
    pub secs: Option<f64>,
    /// A room message we sent: one entry per other member, in member order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deliveries: Vec<Delivery>,
}

/// Where one outgoing room message stands for one member.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Delivery {
    pub member: String,
    pub status: Status,
}

impl Message {
    /// Part of the 1:1 conversation with `peer`. Room messages never are, even
    /// when `peer` sent them.
    pub fn is_direct_with(&self, peer: &str) -> bool {
        self.room.is_none() && self.peer == peer
    }

    pub fn is_in_room(&self, room: &str) -> bool {
        self.room.as_deref() == Some(room)
    }

    /// For a room message we sent: (members who got it, members it was sent to),
    /// for "delivered to 3 of 5".
    pub fn delivered(&self) -> (usize, usize) {
        (self.deliveries.iter().filter(|d| d.status == Status::Delivered).count(), self.deliveries.len())
    }

    /// The stored container of a received file, if any.
    fn stored_file(&self) -> Option<&PathBuf> {
        match &self.body {
            Body::File { stored: Some(p), .. } => Some(p),
            _ => None,
        }
    }
}

/// One status for a room message from the statuses of its deliveries: still
/// going while any is, delivered if anyone got it, declined if everyone
/// declined, otherwise failed.
fn summarize(deliveries: &[Delivery]) -> Status {
    let any = |f: fn(&Status) -> bool| deliveries.iter().any(|d| f(&d.status));
    if deliveries.is_empty() {
        Status::Failed("no one else is in this room".into())
    } else if any(|s| *s == Status::Transferring) {
        Status::Transferring
    } else if any(|s| *s == Status::Waiting) {
        Status::Waiting
    } else if any(|s| *s == Status::Delivered) {
        Status::Delivered
    } else if deliveries.iter().all(|d| d.status == Status::Declined) {
        Status::Declined
    } else {
        Status::Failed("nobody in the room received it".into())
    }
}

/// A group room member. `name` is the last name we learned for them, empty if
/// none; a contact's saved name takes precedence when showing it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Member {
    pub id: String,
    #[serde(default)]
    pub name: String,
}

/// A group room, as this profile knows it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Room {
    pub id: String,
    pub name: String,
    /// Everyone in the room, including us.
    pub members: Vec<Member>,
    /// Accept files from members without asking. Text from members never asks.
    #[serde(default)]
    pub accept_files: bool,
}

impl Room {
    pub fn member(&self, id: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.id == id)
    }

    /// The room as an offer carries it.
    pub fn to_offer(&self) -> net::Room {
        net::Room { id: self.id.clone(), name: self.name.clone(), members: self.members.iter().map(|m| m.id.clone()).collect() }
    }
}

/// What [`State::merge_room`] did.
#[derive(Debug, PartialEq)]
pub enum RoomMerge {
    /// We weren't in the room; now we are.
    Joined,
    /// We were in it. `added` members were new to us.
    Updated { added: usize },
}

#[derive(Serialize, Deserialize, Default, Clone)]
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
    /// The discovery server the app uses to find people on other networks.
    /// None means the setting is off.
    #[serde(default)]
    pub discovery_server: Option<String>,
    /// Group rooms we are in.
    #[serde(default)]
    pub rooms: Vec<Room>,
    /// IDs of rooms we left. Their offers are declined. Phase 1 has no leave
    /// notice, so the other members keep sending until a later version adds one.
    #[serde(default)]
    pub left_rooms: Vec<String>,
}

impl State {
    pub fn contact(&self, id: &str) -> Option<&Contact> {
        self.contacts.iter().find(|c| c.id == id)
    }

    pub fn new_message(&mut self, peer: &str, outgoing: bool, body: Body, status: Status) -> u64 {
        let id = self.next_msg_id;
        self.next_msg_id += 1;
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.messages.push(Message { id, peer: peer.into(), room: None, outgoing, at, body, status, secs: None, deliveries: Vec::new() });
        id
    }

    /// Removes a contact and our 1:1 conversation with them. Their room
    /// memberships and the messages they sent in rooms stay. Returns the stored
    /// files of the removed messages, for the caller to delete.
    pub fn remove_contact(&mut self, id: &str) -> Vec<PathBuf> {
        self.contacts.retain(|c| c.id != id);
        let mut files = Vec::new();
        self.messages.retain(|m| {
            let gone = m.is_direct_with(id);
            if gone {
                files.extend(m.stored_file().cloned());
            }
            !gone
        });
        files
    }

    pub fn room(&self, id: &str) -> Option<&Room> {
        self.rooms.iter().find(|r| r.id == id)
    }

    pub fn room_mut(&mut self, id: &str) -> Option<&mut Room> {
        self.rooms.iter_mut().find(|r| r.id == id)
    }

    /// The name to show for device `id`: ours, a contact's saved name, else the
    /// last name a room taught us. `None` if we know no name for it.
    pub fn name_of(&self, id: &str) -> Option<String> {
        if id == self.my_id {
            return Some(self.my_name.clone());
        }
        if let Some(c) = self.contact(id) {
            return Some(c.name.clone());
        }
        self.rooms.iter().flat_map(|r| &r.members).find(|m| m.id == id && !m.name.is_empty()).map(|m| m.name.clone())
    }

    pub fn has_left(&self, room: &str) -> bool {
        self.left_rooms.iter().any(|r| r == room)
    }

    /// Creates a room with us and `others` in it. Returns its ID.
    pub fn create_room(&mut self, name: &str, others: Vec<Member>) -> Result<String, String> {
        let mut members = vec![Member { id: self.my_id.clone(), name: self.my_name.clone() }];
        for m in others {
            if !members.iter().any(|x| x.id == m.id) {
                members.push(m);
            }
        }
        let offer = net::Room::create(name, members.iter().map(|m| m.id.clone()).collect());
        offer.check(&self.my_id)?;
        let room = Room { id: offer.id.clone(), name: offer.name, members, accept_files: false };
        self.rooms.push(room);
        Ok(offer.id)
    }

    /// Takes in the room of an incoming offer from `sender`. A room we are in
    /// gets the union of both member lists, up to the protocol's member limit;
    /// a room we don't know is joined, so ask the user before calling this for
    /// one. A room we left is refused. Names come from our contacts, and the
    /// sender's from the offer.
    pub fn merge_room(&mut self, offered: &net::Room, sender_id: &str, sender_name: &str) -> Result<RoomMerge, String> {
        offered.check(sender_id)?;
        if self.has_left(&offered.id) {
            return Err("you left this room".into());
        }
        let name_of = |st: &State, id: &str| st.contact(id).map(|c| c.name.clone()).unwrap_or_default();
        let joined = self.room(&offered.id).is_none();
        if joined {
            let me = Member { id: self.my_id.clone(), name: self.my_name.clone() };
            self.rooms.push(Room { id: offered.id.clone(), name: offered.name.clone(), members: vec![me], accept_files: false });
        }
        let mut wanted: Vec<Member> = Vec::new();
        for id in &offered.members {
            let name = if id == sender_id { sender_name.to_string() } else { name_of(self, id) };
            wanted.push(Member { id: id.clone(), name });
        }
        let room = self.rooms.iter_mut().find(|r| r.id == offered.id).expect("present");
        let mut added = 0;
        for m in wanted {
            let full = room.members.len() >= net::MAX_ROOM_MEMBERS;
            match room.members.iter_mut().find(|x| x.id == m.id) {
                Some(x) if m.id == sender_id => x.name = m.name,
                Some(_) => {}
                None if !full => {
                    room.members.push(m);
                    added += 1;
                }
                None => {}
            }
        }
        Ok(if joined { RoomMerge::Joined } else { RoomMerge::Updated { added } })
    }

    /// Takes `member` out of our copy of the room. Local only in phase 1: they
    /// don't learn about it, and a later offer listing them adds them back.
    pub fn remove_room_member(&mut self, room: &str, member: &str) -> Result<(), String> {
        if member == self.my_id {
            return Err("to take yourself out of a room, leave it".into());
        }
        let r = self.rooms.iter_mut().find(|r| r.id == room).ok_or("no such room")?;
        let before = r.members.len();
        r.members.retain(|m| m.id != member);
        if r.members.len() == before { Err("not a member of this room".into()) } else { Ok(()) }
    }

    /// Leaves a room: deletes it and its history here, and declines its offers
    /// from now on. Returns the stored files of the deleted messages, for the
    /// caller to delete.
    pub fn leave_room(&mut self, room: &str) -> Vec<PathBuf> {
        self.rooms.retain(|r| r.id != room);
        if !self.has_left(room) {
            self.left_rooms.push(room.to_string());
        }
        let mut files = Vec::new();
        self.messages.retain(|m| {
            let gone = m.is_in_room(room);
            if gone {
                files.extend(m.stored_file().cloned());
            }
            !gone
        });
        files
    }

    /// Records a room message `sender` sent us.
    pub fn new_room_message_in(&mut self, room: &str, sender: &str, body: Body, status: Status) -> u64 {
        let id = self.new_message(sender, false, body, status);
        self.messages.last_mut().expect("just pushed").room = Some(room.into());
        id
    }

    /// Records a room message we send, with a delivery for every other member,
    /// all waiting.
    pub fn new_room_message_out(&mut self, room: &str, body: Body) -> Result<u64, String> {
        let members: Vec<String> = self.room(room).ok_or("no such room")?.members.iter().map(|m| m.id.clone()).filter(|m| *m != self.my_id).collect();
        let deliveries: Vec<Delivery> = members.into_iter().map(|member| Delivery { member, status: Status::Waiting }).collect();
        let me = self.my_id.clone();
        let id = self.new_message(&me, true, body, summarize(&deliveries));
        let m = self.messages.last_mut().expect("just pushed");
        m.room = Some(room.into());
        m.deliveries = deliveries;
        Ok(id)
    }

    /// Sets how a room message we sent stands for one member, and updates the
    /// message's overall status.
    pub fn set_delivery(&mut self, msg: u64, member: &str, status: Status) -> Result<(), String> {
        let m = self.message_mut(msg).ok_or("no such message")?;
        let d = m.deliveries.iter_mut().find(|d| d.member == member).ok_or("not a recipient of this message")?;
        d.status = status;
        m.status = summarize(&m.deliveries);
        Ok(())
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
        Self::open_in(name, &profile_dir(name), SECURITY)
    }

    /// [`Profile::open`] with the profile folder and the `security` tool given.
    fn open_in(name: &str, dir: &Path, security: &str) -> io::Result<(Profile, State, Option<String>)> {
        std::fs::create_dir_all(dir)?;
        // Take the lock before a key could be created, so two processes never race.
        drop(lock(name, dir)?);
        let master = match load_key(name, dir, security)? {
            Some(k) => k,
            None => create_key(name, dir, security)?,
        };
        Self::open_with(name, dir, master)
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
        let interrupted = || Status::Failed("interrupted when Beam closed".into());
        for m in &mut state.messages {
            for d in &mut m.deliveries {
                if matches!(d.status, Status::Waiting | Status::Transferring) {
                    d.status = interrupted();
                }
            }
            if !m.deliveries.is_empty() {
                m.status = summarize(&m.deliveries);
            } else if matches!(m.status, Status::Waiting | Status::Transferring) {
                m.status = interrupted();
            }
        }

        // Only pre-BEAM02 state gets a new identity. Schema 2 to 3 adds rooms,
        // which need nothing beyond their defaults.
        let identity = if state.schema < IDENTITY_SCHEMA {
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
        state.schema = SCHEMA;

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
        load_key(name, &dir, SECURITY)?.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("profile \"{name}\" has no master key")))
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

/// Upgrades pre-BEAM02 (schema 0/1) state in place: a new static identity and derived ID,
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
    // A process started by another thread holds a copy of every open file until
    // it execs, so a lock this process just released can still look taken for a
    // moment. Give that a short while to pass before calling the profile busy.
    let give_up = std::time::Instant::now() + std::time::Duration::from_millis(250);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if std::time::Instant::now() < give_up => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    format!("profile \"{name}\" is already open in another Beam process (the app or a beam command). Close it, or use --profile to pick another profile"),
                ));
            }
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// Finds the master key in the Keychain and in the fallback key file. If both
/// hold a key, the one that decrypts `state.bin` wins, so a profile whose key
/// is in `master.key` still opens while the Keychain has another key. `None`
/// means there is no key, so one may be created.
///
/// Fails if the Keychain can't be searched (it is locked, say) and the key file
/// doesn't decrypt the state: a new key would then set the state aside.
fn load_key(profile: &str, dir: &Path, security: &str) -> io::Result<Option<Key>> {
    let account = format!("profile:{profile}");
    let keychain = match Command::new(security).args(["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", &account, "-w"]).output() {
        Ok(out) if out.status.success() => unhex(String::from_utf8_lossy(&out.stdout).trim()).map(Some).ok_or_else(|| io::Error::other("the master key in the Keychain is malformed")),
        // 44: the Keychain has no such item.
        Ok(out) if out.status.code() == Some(44) => Ok(None),
        Ok(out) => Err(io::Error::other(format!(
            "could not read the master key from the Keychain ({}): {}. If the Keychain is locked, unlock it and try again",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
        // No `security` tool (Linux): the key file is the only place for the key.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    };
    let file: Option<Key> = std::fs::read(dir.join("master.key")).ok().and_then(|bytes| bytes.try_into().ok());
    let opens_state = |k: &Key| std::fs::read(dir.join("state.bin")).map_or(true, |blob| crypto::open_blob(k, &blob).is_ok());
    match keychain {
        Ok(Some(k)) => Ok(Some(file.filter(|f| !opens_state(&k) && opens_state(f)).unwrap_or(k))),
        Ok(None) => Ok(file),
        Err(e) => file.filter(opens_state).map(Some).ok_or(e),
    }
}

/// Creates a master key and stores it in the Keychain, or in a 0600 key file if
/// the Keychain is unavailable. The key goes to `security` on stdin, never on
/// its command line, where any local process could read it.
fn create_key(profile: &str, dir: &Path, security: &str) -> io::Result<Key> {
    use std::io::Write;
    let key_file = dir.join("master.key");
    let key = crypto::random_key();
    // `security -i` splits each line into words. Double quotes keep spaces in a
    // word, and a backslash escapes the next character.
    let quote = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    let command = format!("add-generic-password -U -s {} -a {} -w {}\n", quote(KEYCHAIN_SERVICE), quote(&format!("profile:{profile}")), hex(&key));
    let stored = Command::new(security)
        .arg("-i")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .and_then(|mut child| {
            // Closing stdin ends the session. The exit status is the last command's.
            child.stdin.take().expect("stdin is piped").write_all(command.as_bytes())?;
            child.wait()
        })
        .is_ok_and(|s| s.success());
    if !stored {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&key_file)?.write_all(&key)?;
    }
    Ok(key)
}

/// The computer's name: the macOS ComputerName, else the hostname (Linux).
fn default_device_name(profile: &str) -> String {
    let run = |cmd: &str, args: &[&str]| {
        Command::new(cmd)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let host = run("scutil", &["--get", "ComputerName"]).or_else(|| run("hostname", &[])).unwrap_or_else(|| "Beam device".into());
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
            ("newer schema", Box::new(|v| v["schema"] = (SCHEMA + 1).into())),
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

    fn device() -> String {
        IdentityKeypair::generate().peer_id()
    }

    fn text(t: &str) -> Body {
        Body::Text(t.into())
    }

    /// A fresh profile in `d`, with `others` pinned as contacts.
    fn profile_with(d: &Path, others: &[(&str, &str)]) -> (Profile, State) {
        let (p, mut st, _) = Profile::open_with("t", d, MASTER).unwrap();
        for (id, name) in others {
            st.contacts.push(Contact { id: id.to_string(), name: name.to_string(), addr: None, static_pub: None, verified: false });
        }
        (p, st)
    }

    #[test]
    fn rooms_and_room_history_persist() {
        let d = dir("rooms");
        let (bob, carol) = (device(), device());
        let (p, mut st) = profile_with(&d, &[(&bob, "Bob")]);
        let room = st.create_room("Design team", vec![Member { id: bob.clone(), name: "Bob".into() }, Member { id: carol.clone(), name: String::new() }]).unwrap();
        assert_eq!(st.room(&room).unwrap().members[0].id, st.my_id, "we are a member of our own room");
        assert!(st.room(&room).unwrap().to_offer().check(&st.my_id).is_ok());

        // Outgoing: one delivery per other member, and a summary status.
        let out = st.new_room_message_out(&room, text("hello room")).unwrap();
        let m = st.messages.iter().find(|m| m.id == out).unwrap();
        assert_eq!((m.peer.as_str(), m.outgoing, m.status.clone()), (st.my_id.as_str(), true, Status::Waiting));
        assert_eq!(m.deliveries.iter().map(|d| d.member.clone()).collect::<Vec<_>>(), [bob.clone(), carol.clone()]);
        st.set_delivery(out, &bob, Status::Transferring).unwrap();
        st.set_delivery(out, &carol, Status::Offline).unwrap();
        assert_eq!(st.messages.iter().find(|m| m.id == out).unwrap().status, Status::Transferring);
        st.set_delivery(out, &bob, Status::Delivered).unwrap();
        let m = st.messages.iter().find(|m| m.id == out).unwrap();
        assert_eq!((m.status.clone(), m.delivered()), (Status::Delivered, (1, 2)), "delivered to 1 of 2");
        assert!(st.set_delivery(out, "someone-else", Status::Delivered).is_err());

        // Incoming: filed under the room, with who sent it.
        let inc = st.new_room_message_in(&room, &bob, text("hi from bob"), Status::Delivered);
        let one_to_one = st.new_message(&bob, false, text("just us"), Status::Delivered);
        let m = st.messages.iter().find(|m| m.id == inc).unwrap();
        assert!(m.is_in_room(&room) && m.peer == bob && !m.is_direct_with(&bob), "room messages stay out of the 1:1 conversation");
        assert!(st.messages.iter().find(|m| m.id == one_to_one).unwrap().is_direct_with(&bob));
        p.save(&st).unwrap();
        drop(p);

        let (_p, st, _) = Profile::open_with("t", &d, MASTER).unwrap();
        let r = st.room(&room).unwrap();
        assert_eq!((r.name.as_str(), r.members.len()), ("Design team", 3));
        assert_eq!(st.messages.iter().filter(|m| m.is_in_room(&room)).count(), 2);
        assert_eq!(st.messages.iter().find(|m| m.id == out).unwrap().delivered(), (1, 2));
        // 1:1 messages don't carry the room fields at all.
        let saved = read_state(&d);
        let plain = saved["messages"].as_array().unwrap().iter().find(|m| m["id"] == one_to_one).unwrap();
        assert!(plain.get("room").is_none() && plain.get("deliveries").is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn delivery_summary() {
        let st = |v: &[Status]| summarize(&v.iter().enumerate().map(|(i, s)| Delivery { member: i.to_string(), status: s.clone() }).collect::<Vec<_>>());
        use Status::*;
        assert_eq!(st(&[Delivered, Offline, Failed("x".into())]), Delivered, "anyone got it");
        assert_eq!(st(&[Delivered, Waiting]), Waiting, "still going");
        assert_eq!(st(&[Waiting, Transferring]), Transferring);
        assert_eq!(st(&[Declined, Declined]), Declined);
        assert!(matches!(st(&[Declined, Offline]), Failed(_)), "nobody got it");
        assert!(matches!(st(&[]), Failed(_)), "nobody to send to");
    }

    #[test]
    fn merging_member_lists() {
        let (alice, bob, carol, dave) = (device(), device(), device(), device());
        let mut st = State { my_id: device(), my_name: "Me".into(), ..Default::default() };
        st.contacts.push(Contact { id: carol.clone(), name: "Carol".into(), addr: None, static_pub: None, verified: false });
        let offer = |members: Vec<String>| net::Room { id: "ab".repeat(16), name: "Trip".into(), members };

        // A room we don't know is joined; we are added even if the sender's list missed us.
        let first = offer(vec![alice.clone(), bob.clone()]);
        assert_eq!(st.merge_room(&first, &alice, "Alice"), Ok(RoomMerge::Joined));
        let r = st.room(&first.id).unwrap();
        assert_eq!(r.members.iter().map(|m| m.id.clone()).collect::<Vec<_>>(), [st.my_id.clone(), alice.clone(), bob.clone()]);
        assert_eq!(r.member(&alice).unwrap().name, "Alice", "the sender's name comes from the offer");
        assert_eq!(r.member(&bob).unwrap().name, "", "unknown until we learn it");

        // Union: Bob's later list has Carol and Dave, and lacks Alice; Alice stays.
        let later = offer(vec![bob.clone(), carol.clone(), dave.clone()]);
        assert_eq!(st.merge_room(&later, &bob, "Bobby"), Ok(RoomMerge::Updated { added: 2 }));
        let r = st.room(&first.id).unwrap();
        assert_eq!(r.members.len(), 5);
        assert!(r.member(&alice).is_some());
        assert_eq!(r.member(&bob).unwrap().name, "Bobby");
        assert_eq!(r.member(&carol).unwrap().name, "Carol", "from our contacts");
        assert_eq!(r.name, "Trip");
        assert!(!r.accept_files, "files ask until the user says otherwise");
        assert_eq!(st.name_of(&bob).as_deref(), Some("Bobby"), "learned from a room");
        assert_eq!(st.name_of(&carol).as_deref(), Some("Carol"));
        assert_eq!(st.name_of(&st.my_id.clone()).as_deref(), Some("Me"));
        assert_eq!(st.name_of(&dave), None);
        assert_eq!(st.merge_room(&later, &bob, "Bobby"), Ok(RoomMerge::Updated { added: 0 }));

        // The union stops at the protocol's limit, so our own offers stay valid.
        let crowd: Vec<String> = (0..net::MAX_ROOM_MEMBERS).map(|_| device()).collect();
        let mut big = crowd.clone();
        big[0] = bob.clone();
        st.merge_room(&offer(big), &bob, "Bob").unwrap();
        let r = st.room(&first.id).unwrap();
        assert_eq!(r.members.len(), net::MAX_ROOM_MEMBERS);
        assert!(r.to_offer().check(&st.my_id).is_ok());

        // An invalid room is refused and changes nothing.
        assert!(st.merge_room(&offer(vec![bob.clone()]), &alice, "Alice").is_err(), "sender not a member");
        assert_eq!(st.rooms.len(), 1);
    }

    #[test]
    fn leaving_a_room() {
        let d = dir("leave");
        let bob = device();
        let (p, mut st) = profile_with(&d, &[(&bob, "Bob")]);
        let room = st.create_room("Book club", vec![Member { id: bob.clone(), name: "Bob".into() }]).unwrap();
        let file = d.join("files").join("notes.txt.beam");
        let body = Body::File { name: "notes.txt".into(), size: 3, stored: Some(file.clone()), source: None };
        st.new_room_message_in(&room, &bob, body, Status::Delivered);
        st.new_room_message_out(&room, text("bye")).unwrap();
        st.new_message(&bob, true, text("still friends"), Status::Delivered);

        assert!(st.remove_room_member(&room, &st.my_id.clone()).is_err(), "leave instead");
        st.remove_room_member(&room, &bob).unwrap();
        assert_eq!(st.room(&room).unwrap().members.len(), 1);

        assert_eq!(st.leave_room(&room), vec![file], "the caller deletes stored files");
        assert!(st.room(&room).is_none() && st.has_left(&room));
        assert_eq!(st.messages.len(), 1, "only the 1:1 message is left");
        // Its offers are refused from now on, and that survives a restart.
        let again = net::Room { id: room.clone(), name: "Book club".into(), members: vec![bob.clone(), st.my_id.clone()] };
        assert!(st.merge_room(&again, &bob, "Bob").unwrap_err().contains("left"));
        p.save(&st).unwrap();
        drop(p);
        let (_p, st, _) = Profile::open_with("t", &d, MASTER).unwrap();
        assert!(st.has_left(&room));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn removing_a_contact_keeps_their_rooms() {
        let mut st = State { my_id: device(), my_name: "Me".into(), ..Default::default() };
        let bob = device();
        st.contacts.push(Contact { id: bob.clone(), name: "Bob".into(), addr: None, static_pub: None, verified: false });
        let room = st.create_room("Team", vec![Member { id: bob.clone(), name: "Bob".into() }]).unwrap();
        let direct = PathBuf::from("/tmp/direct.beam");
        st.new_message(&bob, false, Body::File { name: "d".into(), size: 1, stored: Some(direct.clone()), source: None }, Status::Delivered);
        st.new_room_message_in(&room, &bob, text("in the room"), Status::Delivered);

        assert_eq!(st.remove_contact(&bob), vec![direct]);
        assert!(st.contact(&bob).is_none());
        assert_eq!(st.messages.len(), 1);
        assert!(st.messages[0].is_in_room(&room) && st.messages[0].peer == bob);
        assert!(st.room(&room).unwrap().member(&bob).is_some());
    }

    #[test]
    fn interrupted_room_deliveries_fail_at_startup() {
        let d = dir("interrupted");
        let bob = device();
        let (p, mut st) = profile_with(&d, &[(&bob, "Bob")]);
        let room = st.create_room("R", vec![Member { id: bob.clone(), name: "Bob".into() }]).unwrap();
        let out = st.new_room_message_out(&room, text("x")).unwrap();
        st.set_delivery(out, &bob, Status::Transferring).unwrap();
        p.save(&st).unwrap();
        drop(p);
        let (_p, st, _) = Profile::open_with("t", &d, MASTER).unwrap();
        let m = st.messages.iter().find(|m| m.id == out).unwrap();
        assert!(matches!(&m.deliveries[0].status, Status::Failed(e) if e.contains("interrupted")));
        assert!(matches!(m.status, Status::Failed(_)));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn schema_2_profile_loads_without_losing_anything() {
        let d = dir("schema2");
        let bob = *IdentityKeypair::generate().public();
        let (identity, my_id) = {
            let (p, mut st, _) = Profile::open_with("t", &d, MASTER).unwrap();
            st.record_authenticated_transfer(&bob, "Bob", Some(sock("10.0.0.2:1"))).unwrap();
            st.verify_contact(&bob, "Bob").unwrap();
            st.new_message(&bob.peer_id(), true, text("hello"), Status::Delivered);
            st.only_accept_from_contacts = true;
            p.save(&st).unwrap();
            (*p.identity.public(), st.my_id.clone())
        };
        // Rewrite it exactly as schema 2 had it: no room fields anywhere.
        let mut v = read_state(&d);
        v["schema"] = 2.into();
        let obj = v.as_object_mut().unwrap();
        obj.remove("rooms");
        obj.remove("left_rooms");
        write_state(&d, &v);

        let (p, st, warning) = Profile::open_with("t", &d, MASTER).unwrap();
        assert!(warning.is_none(), "no upgrade notice: the identity is unchanged");
        assert_eq!((*p.identity.public(), st.my_id.clone()), (identity, my_id), "schema 2 to 3 keeps the identity");
        assert!(st.pinned(&bob).unwrap().verified);
        assert!(st.only_accept_from_contacts);
        assert_eq!(st.messages.len(), 1);
        assert!(st.messages[0].is_direct_with(&bob.peer_id()));
        assert!(st.rooms.is_empty() && st.left_rooms.is_empty());
        assert_eq!(read_state(&d)["schema"], SCHEMA, "saved as the current schema");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn profile_names() {
        assert_eq!(profile_name(Some("work-2_b".into())), "work-2_b");
        // Same rule as before the split: an unusable name falls back to "default".
        assert_eq!(profile_name(Some("../etc".into())), "default");
        assert_eq!(profile_name(Some("two words".into())), "default");
    }

    /// A new profile is named after the computer. Linux has no `scutil`, so
    /// there the name is the hostname.
    #[test]
    fn device_name_is_the_computer_name() {
        let name = default_device_name("p");
        assert!(name.ends_with(" (p)") && name != "Beam device (p)", "{name}");
        if cfg!(target_os = "linux") {
            let host = Command::new("hostname").output().unwrap().stdout;
            assert_eq!(name, format!("{} (p)", String::from_utf8(host).unwrap().trim()));
        }
    }

    /// Writes a fake `security` into `bin`. It logs its arguments to `bin/argv`
    /// and, with `-i`, its stdin to `bin/stdin`. `on_find` is the shell code for
    /// every other call, which is a `find-generic-password`.
    fn fake_security(bin: &Path, on_find: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let b = bin.display();
        let path = bin.join("security");
        std::fs::write(&path, format!("#!/bin/sh\necho \"$*\" >> '{b}/argv'\nif [ \"$1\" = -i ]; then cat >> '{b}/stdin'; exit 0; fi\n{on_find}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn files_in(d: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    #[test]
    fn keychain_error_leaves_the_profile_alone() {
        let (d, bin) = (dir("locked"), dir("locked-bin"));
        let my_id = Profile::open_with("t", &d, MASTER).unwrap().1.my_id;
        let state = std::fs::read(d.join("state.bin")).unwrap();
        let locked = fake_security(&bin, "echo 'security: User interaction is not allowed.' >&2; exit 36");

        let err = Profile::open_in("t", &d, &locked).err().unwrap();
        assert!(err.to_string().contains("User interaction is not allowed"), "{err}");
        assert_eq!(files_in(&d), ["lock", "state.bin"], "no key is created and the state isn't moved aside");
        assert_eq!(std::fs::read(d.join("state.bin")).unwrap(), state);
        assert!(!std::fs::read_to_string(bin.join("argv")).unwrap().contains("-i"), "nothing is added to the Keychain");

        // A key file that doesn't decrypt the state doesn't help either.
        std::fs::write(d.join("master.key"), [1u8; 16]).unwrap();
        assert!(Profile::open_in("t", &d, &locked).is_err());
        assert_eq!(files_in(&d), ["lock", "master.key", "state.bin"]);
        assert_eq!(std::fs::read(d.join("state.bin")).unwrap(), state);
        assert_eq!(std::fs::read(d.join("master.key")).unwrap(), [1u8; 16]);

        // One that does is used.
        std::fs::write(d.join("master.key"), MASTER).unwrap();
        let (_p, s, warning) = Profile::open_in("t", &d, &locked).unwrap();
        assert!(warning.is_none());
        assert_eq!(s.my_id, my_id);
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&bin).unwrap();
    }

    #[test]
    fn key_file_is_used_when_the_keychain_key_does_not_decrypt() {
        let (d, bin) = (dir("keyfile"), dir("keyfile-bin"));
        let my_id = Profile::open_with("t", &d, MASTER).unwrap().1.my_id;
        std::fs::write(d.join("master.key"), MASTER).unwrap();
        let other = fake_security(&bin, &format!("echo {}", hex(&[7u8; 16])));
        let (p, s, warning) = Profile::open_in("t", &d, &other).unwrap();
        assert!(warning.is_none(), "{warning:?}");
        assert_eq!((p.master, s.my_id), (MASTER, my_id));
        assert_eq!(files_in(&d), ["lock", "master.key", "state.bin"]);
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&bin).unwrap();
    }

    #[test]
    fn new_key_reaches_the_keychain_on_stdin_only() {
        let (d, bin) = (dir("newkey"), dir("newkey-bin"));
        // A one-item Keychain: `find` returns the key the last `-i` session added.
        let keychain = fake_security(&bin, &format!("[ -f '{0}/stdin' ] || exit 44; sed -n 's/.* -w \\([0-9a-f]*\\)$/\\1/p' '{0}/stdin'", bin.display()));
        let (p, s, _) = Profile::open_in("t", &d, &keychain).unwrap();
        let key = hex(&p.master);
        let argv = std::fs::read_to_string(bin.join("argv")).unwrap();
        assert!(!argv.contains(&key), "the key is never in argv: {argv}");
        assert_eq!(
            std::fs::read_to_string(bin.join("stdin")).unwrap(),
            format!("add-generic-password -U -s \"Beam master key\" -a \"profile:t\" -w {key}\n")
        );
        assert!(!d.join("master.key").exists());
        drop(p);

        // The profile opens again with the key from the Keychain.
        let (p, again, warning) = Profile::open_in("t", &d, &keychain).unwrap();
        assert!(warning.is_none(), "{warning:?}");
        assert_eq!((hex(&p.master), again.my_id), (key, s.my_id));
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&bin).unwrap();
    }
}
