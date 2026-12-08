use beam_proto::auth::error_code;
use beam_proto::container;
use beam_proto::discovery::{self, Me, Peer, Peers, PEER_TIMEOUT};
use beam_proto::discovery_server::{self, Server};
use beam_proto::port_mapping::PortMapper;
use beam_proto::identity::PublicKey;
use beam_proto::net::{self, Conn, Offer, OfferKind, Payload, Received, ReplayCache, Routes, SendOutcome};
use beam_proto::pairing::{self, PairingError, PairingSession, PairingSlot};
use beam_proto::punch;
use beam_store::{now_secs, Body, Member, Message, Profile, State, Status};
use eframe::egui::{self, Align, Color32, Layout, RichText};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const GREEN: Color32 = Color32::from_rgb(80, 190, 100);
const GRAY: Color32 = Color32::from_rgb(120, 120, 120);
const RED: Color32 = Color32::from_rgb(220, 80, 80);
const AMBER: Color32 = Color32::from_rgb(210, 150, 60);

/// Most offers waiting for a decision at once; more get "busy".
const MAX_PROMPTS: usize = 16;
/// Most incoming connections being handled at once; more are dropped.
const MAX_CONNECTIONS: usize = 64;

/// An authenticated offer waiting for the user to accept or decline.
struct Incoming {
    id: u64,
    sender: PublicKey,
    offer: Offer,
    /// The sender's key is pinned to a saved contact.
    known: bool,
    reply: mpsc::Sender<Decision>,
}

enum Decision {
    Accept,
    Decline,
    /// Contacts-only was switched on while the request waited.
    Blocked,
}

const BLOCKED_REASON: &str = "this device only accepts known contacts";

/// What happens to an authenticated offer before anyone is asked.
enum Admitted {
    /// Ask the user.
    Prompt,
    /// A room member's offer this room accepts without asking.
    Auto,
    /// From a room we left.
    Decline,
    Refuse(u16),
    /// Close the connection without a reply.
    Drop,
}

/// A transfer's byte counter, and when bytes started moving.
type Progress = (Arc<AtomicU64>, Instant);

struct Shared {
    state: State,
    incoming: VecDeque<Incoming>,
    /// Live byte counters for transfers in progress, by message id, with the time bytes started moving.
    progress: HashMap<u64, (Arc<AtomicU64>, Instant)>,
    /// Incoming transfers from devices that aren't pinned yet. Shown, never
    /// saved: they move into history only once the payload arrives intact.
    transient: Vec<Message>,
    notice: Option<String>,
    /// What the discovery server last said, while "Find people over the internet" is on.
    server_status: Option<String>,
    /// `state` changed since it was last saved.
    unsaved: bool,
}

/// Everything background threads need. Cheap to clone.
#[derive(Clone)]
struct Core {
    profile: Arc<Profile>,
    shared: Arc<Mutex<Shared>>,
    me: Arc<Me>,
    peers: Peers,
    egui: egui::Context,
    /// Wakes the thread that saves `state`.
    save_soon: mpsc::Sender<()>,
    /// Held for the whole of a save, so saves never overlap and the newest snapshot is written last.
    saving: Arc<Mutex<()>>,
    thumbs: Arc<Thumbs>,
    replay: Arc<ReplayCache>,
    connections: Arc<AtomicUsize>,
    /// The pairing code this device is showing, if any. Memory only.
    pairing: Arc<PairingSlot>,
    /// The discovery server's latest list, by ID. A device heard on the LAN keeps its LAN entry.
    from_server: Peers,
    /// The punch requests this device has answered.
    answering: Arc<punch::Answering>,
    /// The router's forward, while "Find people over the internet" is on.
    port_mapper: Arc<Mutex<Option<Arc<PortMapper>>>>,
}

#[derive(Clone)]
enum Thumb {
    Loading,
    Ready(egui::TextureHandle),
    /// Not decodable (e.g. HEIC) or too large; shown as a plain file.
    Failed,
}

const PREVIEW: egui::Vec2 = egui::vec2(260.0, 180.0);
const PREVIEW_MAX_BYTES: u64 = 100 << 20;
/// Most image previews kept as textures. The least recently drawn go first.
const MAX_THUMBS: usize = 64;
/// Threads decoding image previews.
const PREVIEW_WORKERS: usize = 2;
/// A preview not drawn for this long by the time a worker gets to it isn't decoded.
const PREVIEW_STALE: Duration = Duration::from_secs(1);
/// How long a change waits for more changes before the state is saved.
const SAVE_DELAY: Duration = Duration::from_millis(300);

/// Image previews by message id, and the queue of previews to decode.
#[derive(Default)]
struct Thumbs {
    cache: Mutex<ThumbCache>,
    queued: std::sync::Condvar,
}

#[derive(Default)]
struct ThumbCache {
    /// Each preview, with when it was last drawn.
    entries: HashMap<u64, (Thumb, Instant)>,
    /// Previews to decode: message id, stored file, original file. The newest is last.
    queue: Vec<(u64, Option<PathBuf>, Option<PathBuf>)>,
}

impl Core {
    /// Mutates shared state, then repaints. A thread saves the change shortly after.
    fn update<R>(&self, f: impl FnOnce(&mut Shared) -> R) -> R {
        let mut s = self.shared.lock().unwrap();
        let r = f(&mut s);
        s.unsaved = true;
        drop(s);
        let _ = self.save_soon.send(());
        self.egui.request_repaint();
        r
    }

    /// Saves the state (encrypted) if it changed since the last save. Only the
    /// copy is taken under the shared lock.
    fn save_now(&self) {
        let _saving = self.saving.lock().unwrap();
        let snapshot = {
            let mut s = self.shared.lock().unwrap();
            if !std::mem::take(&mut s.unsaved) {
                return;
            }
            s.state.clone()
        };
        if let Err(e) = self.profile.save(&snapshot) {
            let mut s = self.shared.lock().unwrap();
            // Tried again on the next change, and on exit.
            s.unsaved = true;
            s.notice = Some(format!("Could not save history: {e}. Recent messages and new contacts will be lost when Beam closes."));
            drop(s);
            self.egui.request_repaint();
        }
    }

    fn notice(&self, msg: String) {
        self.shared.lock().unwrap().notice = Some(msg);
        self.egui.request_repaint();
    }

    /// The device's current hint: its LAN beacon, else its discovery server entry.
    fn online(&self, id: &str) -> Option<Peer> {
        let fresh = |peers: &Peers| peers.lock().unwrap().get(id).filter(|p| p.last_seen.elapsed() < PEER_TIMEOUT).cloned();
        fresh(&self.peers).or_else(|| fresh(&self.from_server))
    }

    /// The discovery server to punch through to `id`, when it is on the server's list:
    /// the route for when its addresses don't answer.
    fn punch_server(&self, id: &str) -> Option<String> {
        let url = self.shared.lock().unwrap().state.discovery_server.clone()?;
        self.from_server.lock().unwrap().contains_key(id).then_some(url)
    }

    /// Whether `id` is known only from the discovery server, not from the LAN.
    fn via_server(&self, id: &str) -> bool {
        let on_lan = self.peers.lock().unwrap().get(id).is_some_and(|p| p.last_seen.elapsed() < PEER_TIMEOUT);
        !on_lan && self.online(id).is_some()
    }

    /// Every device online now, as (id, peer), from the LAN and then the discovery server.
    fn online_peers(&self) -> Vec<(String, Peer)> {
        let mut list: Vec<(String, Peer)> = Vec::new();
        for peers in [&self.peers, &self.from_server] {
            for (id, p) in peers.lock().unwrap().iter() {
                if p.last_seen.elapsed() < PEER_TIMEOUT && !list.iter().any(|(seen, _)| seen == id) {
                    list.push((id.clone(), p.clone()));
                }
            }
        }
        list
    }
}

/// A short, stable tag for a key, to tell apart devices with the same name.
fn key_tag(key: &PublicKey) -> String {
    key.peer_id()[..8].to_string()
}

fn same_name(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

const COLLISION_WARNING: &str =
    "Same name as a saved contact but a different key. This could be their device with a changed key, or a different device.";

/// The open conversation: one device, or a group room.
#[derive(PartialEq, Clone, Debug)]
enum Chat {
    Peer(String),
    Room(String),
}

/// The "New room" dialog while it is open.
#[derive(Default)]
struct NewRoom {
    name: String,
    /// IDs of the people ticked so far.
    picked: Vec<String>,
}

#[derive(PartialEq, Clone, Copy)]
enum Filter {
    All,
    Messages,
    Files,
}

enum Action {
    Select(String),
    SelectRoom(String),
    /// Open the "New room" dialog.
    AskNewRoom,
    /// Create a room with this name and these members (besides us).
    CreateRoom(String, Vec<Member>),
    AskLeave(String),
    LeaveRoom(String),
    /// Accept files from this room's members without asking.
    SetRoomFiles(String, bool),
    AskRemove(String),
    SetContactsOnly(bool),
    /// Show a fresh pairing code (replacing any current one).
    ShowPairingCode,
    CancelPairingCode,
    /// Open the "enter the code" dialog for this device.
    AskPair(String),
    /// Pair with this device using the typed code.
    Pair(String, String),
    Remove(String),
    SendText(String),
    SendFiles(Vec<PathBuf>),
    Open(u64),
    SaveCopy(u64),
    Reveal(PathBuf),
    OpenPath(PathBuf),
    OpenFolder,
    AddIp,
    /// Turn the discovery server on (with its address) or off.
    SetServer(Option<String>),
    /// Request id and the decision, so a stale click can't answer a different request.
    Decide(u64, bool),
}

/// One line in the People list.
struct Row {
    id: String,
    name: String,
    online: bool,
    /// Online only through the discovery server.
    via_server: bool,
    saved: bool,
    verified: bool,
    archived: bool,
    /// Short key tag, shown when the name collides with a saved contact.
    tag: Option<String>,
    warning: bool,
}

pub struct BeamApp {
    core: Core,
    name_edit: String,
    selected: Option<Chat>,
    filter: Filter,
    draft: String,
    ip_edit: String,
    confirm_remove: Option<String>,
    /// The verify dialog is showing this device's code.
    showing_code: bool,
    /// The verify dialog: device ID, name and the code typed so far.
    pair_entry: Option<(String, String, String)>,
    /// The discovery server address being edited.
    server_edit: String,
    new_room: Option<NewRoom>,
    /// The room a "Leave room?" dialog is asking about.
    confirm_leave: Option<String>,
    /// Each bubble's height, by message id, from when it was last drawn at `rows_width`.
    row_heights: HashMap<u64, f32>,
    rows_width: f32,
}

impl BeamApp {
    pub fn new(cc: &eframe::CreationContext<'_>, profile: Profile, state: State, warning: Option<String>) -> Self {
        let listener = TcpListener::bind("0.0.0.0:0").expect("cannot open a TCP port");
        let me = Arc::new(Me {
            id: state.my_id.clone(),
            key: *profile.identity.public(),
            name: Mutex::new(state.my_name.clone()),
            port: listener.local_addr().unwrap().port(),
        });
        let name_edit = state.my_name.clone();
        let (save_soon, wake_saver) = mpsc::channel();
        let core = Core {
            profile: Arc::new(profile),
            shared: Arc::new(Mutex::new(Shared {
                state,
                incoming: VecDeque::new(),
                progress: HashMap::new(),
                transient: Vec::new(),
                notice: warning,
                server_status: None,
                unsaved: false,
            })),
            me,
            peers: Arc::default(),
            egui: cc.egui_ctx.clone(),
            save_soon,
            saving: Arc::default(),
            thumbs: Arc::default(),
            replay: Arc::default(),
            connections: Arc::default(),
            pairing: Arc::default(),
            from_server: Arc::default(),
            answering: Arc::default(),
            port_mapper: Arc::default(),
        };

        let c = core.clone();
        thread::spawn(move || {
            // Waits for changes to stop for a moment, then saves them all at once.
            while wake_saver.recv().is_ok() {
                thread::sleep(SAVE_DELAY);
                while wake_saver.try_recv().is_ok() {}
                c.save_now();
            }
        });
        for _ in 0..PREVIEW_WORKERS {
            let c = core.clone();
            thread::spawn(move || decode_previews(c));
        }

        let c = core.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let c = c.clone();
                thread::spawn(move || handle_incoming(c, stream));
            }
        });

        let (targets, egui) = (core.clone(), core.egui.clone());
        let started = discovery::start(
            core.me.clone(),
            core.peers.clone(),
            move || {
                let s = targets.shared.lock().unwrap();
                let mut ips: Vec<IpAddr> = s.state.contacts.iter().filter_map(|c| c.addr.map(|a| a.ip())).collect();
                ips.extend(&s.state.manual_ips);
                ips
            },
            // Beacons are hints: they never change saved contacts.
            move || egui.request_repaint(),
        );
        if let Err(e) = started {
            core.notice(format!("Discovery unavailable: {e}"));
        }
        let c = core.clone();
        thread::spawn(move || follow_server(c));

        let server_edit = core.shared.lock().unwrap().state.discovery_server.clone().unwrap_or_else(|| discovery_server::DEFAULT.into());
        BeamApp {
            core,
            name_edit,
            selected: None,
            filter: Filter::All,
            draft: String::new(),
            ip_edit: String::new(),
            confirm_remove: None,
            server_edit,
            showing_code: false,
            pair_entry: None,
            new_room: None,
            confirm_leave: None,
            row_heights: HashMap::new(),
            rows_width: 0.0,
        }
    }

    /// The address discovery currently has for `id`, for tests in other crates.
    #[doc(hidden)]
    pub fn peer_addr(&self, id: &str) -> Option<SocketAddr> {
        self.core.online(id).map(|p| p.addr)
    }

    /// Shows this device's pairing code and returns it, for tests in other crates.
    #[doc(hidden)]
    pub fn show_pairing_code(&mut self) -> String {
        self.apply(Action::ShowPairingCode);
        self.core.pairing.lock().unwrap().as_ref().map(|p| p.code().to_string()).unwrap_or_default()
    }

    /// Types `code` into "Verify" for `id` and clicks Pair, for tests in other crates.
    #[doc(hidden)]
    pub fn pair_with_code(&mut self, id: &str, code: &str) {
        self.apply(Action::Pair(id.into(), code.into()));
    }

    /// Creates a room the way the "New room" dialog does, and opens it. Returns
    /// its ID, for tests in other crates.
    #[doc(hidden)]
    pub fn create_room(&mut self, name: &str, members: Vec<Member>) -> Result<String, String> {
        self.apply(Action::CreateRoom(name.into(), members));
        match &self.selected {
            Some(Chat::Room(id)) => Ok(id.clone()),
            _ => Err(self.notice().unwrap_or_else(|| "the room wasn't created".into())),
        }
    }

    /// The app's current notice line, for tests in other crates.
    #[doc(hidden)]
    pub fn notice(&self) -> Option<String> {
        self.core.shared.lock().unwrap().notice.clone()
    }

    /// Reads the app's saved state, for tests in other crates.
    #[doc(hidden)]
    pub fn core_state<R>(&self, f: impl FnOnce(&State) -> R) -> R {
        f(&self.core.shared.lock().unwrap().state)
    }

    fn people_panel(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.heading("People");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("New room…").on_hover_text("Start a group conversation").clicked() {
                    actions.push(Action::AskNewRoom);
                }
            });
        });
        ui.add_space(4.0);
        let rooms: Vec<(String, String, usize)> =
            self.core.shared.lock().unwrap().state.rooms.iter().map(|r| (r.id.clone(), r.name.clone(), r.members.len())).collect();

        // Saved contacts (pinned or archived), plus anyone online who isn't one yet.
        let mut rows: Vec<Row> = {
            let s = self.core.shared.lock().unwrap();
            let mut rows: Vec<Row> = s
                .state
                .contacts
                .iter()
                .map(|c| Row {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    online: !c.archived() && self.core.online(&c.id).is_some_and(|p| c.key() == Some(p.key)),
                    via_server: self.core.via_server(&c.id),
                    saved: true,
                    verified: c.verified,
                    archived: c.archived(),
                    tag: None,
                    warning: false,
                })
                .collect();
            for (id, p) in self.core.online_peers() {
                if s.state.contact(&id).is_none() {
                    // A different key using a saved contact's name gets its own, marked row.
                    let collides = s.state.contacts.iter().any(|c| same_name(&c.name, &p.name));
                    rows.push(Row {
                        via_server: self.core.via_server(&id),
                        id,
                        name: p.name.clone(),
                        online: true,
                        saved: false,
                        verified: false,
                        archived: false,
                        tag: collides.then(|| key_tag(&p.key)),
                        warning: collides,
                    });
                }
            }
            rows
        };
        rows.sort_by(|a, b| b.online.cmp(&a.online).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));

        if rows.is_empty() && rooms.is_empty() {
            ui.weak("Looking for devices running Beam…");
            ui.add(egui::Spinner::new());
        }
        egui::ScrollArea::vertical().auto_shrink([false, true]).max_height(ui.available_height() - 120.0).show(ui, |ui| {
            for (id, name, members) in rooms {
                let selected = self.selected == Some(Chat::Room(id.clone()));
                let label = format!("      {name}\n      room · {members} members");
                let button = egui::Button::selectable(selected, label).right_text("").min_size(egui::vec2(ui.available_width(), 40.0));
                let resp = ui.add(button);
                let r = resp.rect;
                ui.painter().circle_stroke(egui::pos2(r.left() + 14.0, r.center().y), 5.0, egui::Stroke::new(1.5, Color32::from_rgb(170, 200, 240)));
                if resp.clicked() {
                    actions.push(Action::SelectRoom(id));
                }
            }
            for Row { id, name, online, via_server, saved, verified, archived, tag, warning } in rows {
                let selected = self.selected == Some(Chat::Peer(id.clone()));
                ui.horizontal(|ui| {
                    let status = if archived {
                        "needs re-pairing"
                    } else if online && via_server {
                        "online over the internet"
                    } else if online {
                        "online"
                    } else {
                        "offline"
                    };
                    let name = match &tag {
                        Some(t) => format!("{name} · {t}"),
                        None => name,
                    };
                    let trust = if !saved {
                        " · new device"
                    } else if verified {
                        " · verified"
                    } else {
                        ""
                    };
                    let label = format!("      {name}\n      {status}{trust}");
                    let width = ui.available_width() - if saved { 72.0 } else { 0.0 };
                    // The empty right_text grows to fill the row, which left-aligns the label.
                    let button = egui::Button::selectable(selected, label).right_text("").min_size(egui::vec2(width, 40.0));
                    let resp = ui.add(button);
                    let r = resp.rect;
                    ui.painter().circle_filled(egui::pos2(r.left() + 14.0, r.center().y), 5.0, if online { GREEN } else { GRAY });
                    if resp.clicked() {
                        actions.push(Action::Select(id.clone()));
                    }
                    if saved && ui.small_button("Remove").on_hover_text("Remove this person and your history with them").clicked() {
                        actions.push(Action::AskRemove(id.clone()));
                    }
                });
                if warning {
                    ui.label(RichText::new(COLLISION_WARNING).small().color(AMBER));
                }
            }
        });

        ui.separator();
        ui.label("Not showing up? Add by IP:");
        ui.horizontal(|ui| {
            let r = ui.add(egui::TextEdit::singleline(&mut self.ip_edit).hint_text("10.0.0.5").desired_width(ui.available_width() - 50.0));
            if ui.button("Add").clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                actions.push(Action::AddIp);
            }
        });

        ui.add_space(4.0);
        let (enabled, status) = {
            let s = self.core.shared.lock().unwrap();
            (s.state.discovery_server.is_some(), s.server_status.clone())
        };
        let mut on = enabled;
        if ui
            .checkbox(&mut on, "Find people over the internet")
            .on_hover_text("Lists this device on a discovery server, where anyone can read its name, key and public IP address. Files and messages never go through the server.")
            .changed()
        {
            actions.push(Action::SetServer(on.then(|| self.server_edit.trim().to_string())));
        }
        if enabled {
            let label = ui.label("Server address:");
            let r = ui.add(egui::TextEdit::singleline(&mut self.server_edit).desired_width(ui.available_width())).labelled_by(label.id);
            if r.lost_focus() && !self.server_edit.trim().is_empty() {
                actions.push(Action::SetServer(Some(self.server_edit.trim().to_string())));
            }
            if let Some(status) = status {
                ui.label(RichText::new(status).small());
            }
        }
    }

    fn conversation(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        match self.selected.clone() {
            None => {
                ui.centered_and_justified(|ui| ui.weak("Pick someone on the right to start a conversation."));
            }
            Some(Chat::Peer(id)) => self.peer_conversation(ui, id, actions),
            Some(Chat::Room(id)) => self.room_conversation(ui, id, actions),
        }
    }

    /// The All / Messages / Files filters, with a conversation's controls on the
    /// right. They share this row, not the name's, so a long name can't run under them.
    fn filter_row(&mut self, ui: &mut egui::Ui, controls: impl FnOnce(&mut egui::Ui)) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.filter, Filter::All, "All");
            ui.selectable_value(&mut self.filter, Filter::Messages, "Messages");
            ui.selectable_value(&mut self.filter, Filter::Files, "Files");
            ui.with_layout(Layout::right_to_left(Align::Center), controls);
        });
    }

    fn composer(&mut self, ui: &mut egui::Ui, enabled: bool, hint: &str, actions: &mut Vec<Action>) {
        ui.add_enabled_ui(enabled, |ui| {
            let edit = ui.add(egui::TextEdit::multiline(&mut self.draft).hint_text(hint).desired_rows(2).desired_width(f32::INFINITY));
            let hotkey = edit.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter) && i.modifiers.command);
            ui.horizontal(|ui| {
                if (ui.button("Send").clicked() || hotkey) && !self.draft.trim().is_empty() {
                    actions.push(Action::SendText(std::mem::take(&mut self.draft).trim_end().to_string()));
                }
                if ui.button("Send file…").clicked()
                    && let Some(paths) = rfd::FileDialog::new().pick_files() {
                        actions.push(Action::SendFiles(paths));
                    }
                ui.weak("or drop files onto the window");
            });
        });
    }

    /// The messages that `belongs` picks, under the current filter. Only the
    /// bubbles in view are laid out; the rest take the space they last took (or
    /// a guess). They are copied out first, so the shared lock isn't held while laying out.
    fn history(&mut self, ui: &mut egui::Ui, belongs: impl Fn(&Message) -> bool, actions: &mut Vec<Action>) {
        let BeamApp { core, filter, row_heights, rows_width, .. } = self;
        egui::ScrollArea::vertical().auto_shrink(false).stick_to_bottom(true).show(ui, |ui| {
            ui.add_space(6.0);
            let max_w = (ui.available_width() * 0.7).max(240.0);
            if max_w != *rows_width {
                row_heights.clear();
                *rows_width = max_w;
            }
            // Some way beyond the edges, so a bubble scrolling in is already measured.
            let wanted = ui.clip_rect().expand2(egui::vec2(0.0, 300.0)).y_range();
            let (mut above, mut below) = (0.0, 0.0);
            let mut shown: Vec<(Message, Option<Progress>)> = Vec::new();
            let mut names = HashMap::new();
            let mut any = false;
            {
                let s = core.shared.lock().unwrap();
                let mut y = ui.cursor().top();
                let msgs = s.state.messages.iter().chain(s.transient.iter()).filter(|m| belongs(m));
                for m in msgs.filter(|m| matches!((*filter, &m.body), (Filter::All, _) | (Filter::Messages, Body::Text(_)) | (Filter::Files, Body::File { .. }))) {
                    any = true;
                    let h = row_heights.get(&m.id).copied().unwrap_or_else(|| guess_height(m, max_w));
                    if y + h < wanted.min {
                        above += h;
                    } else if y > wanted.max {
                        below += h;
                    } else {
                        if m.room.is_some() && !m.outgoing {
                            names.entry(m.peer.clone()).or_insert_with(|| display_name(core, &s.state, &m.peer));
                        }
                        for d in &m.deliveries {
                            names.entry(d.member.clone()).or_insert_with(|| display_name(core, &s.state, &d.member));
                        }
                        shown.push((m.clone(), s.progress.get(&m.id).cloned()));
                    }
                    y += h;
                }
            }
            if !any {
                ui.weak(match filter {
                    Filter::Files => "No files yet.",
                    _ => "No messages yet. Everything you send is compressed and encrypted.",
                });
            }
            // Space allocated after a widget gets item spacing added; the heights already include it.
            let skip = |ui: &mut egui::Ui, h: f32| {
                if h > 0.0 {
                    ui.allocate_space(egui::vec2(0.0, h - ui.spacing().item_spacing.y));
                }
            };
            skip(ui, above);
            for (m, progress) in shown {
                let top = ui.cursor().top();
                ui.push_id(m.id, |ui| {
                    let layout = if m.outgoing { Layout::right_to_left(Align::TOP) } else { Layout::left_to_right(Align::TOP) };
                    ui.with_layout(layout, |ui| {
                        let fill = if m.outgoing { Color32::from_rgb(30, 80, 140) } else { Color32::from_gray(50) };
                        egui::Frame::new().fill(fill).corner_radius(10.0).inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| {
                            ui.set_max_width(max_w);
                            ui.with_layout(Layout::top_down(Align::LEFT), |ui| bubble(ui, core, &names, &m, progress.as_ref(), actions));
                        });
                    });
                });
                ui.add_space(4.0);
                row_heights.insert(m.id, ui.cursor().top() - top);
            }
            skip(ui, below);
        });
    }

    fn room_conversation(&mut self, ui: &mut egui::Ui, room_id: String, actions: &mut Vec<Action>) {
        let (room, names) = {
            let s = self.core.shared.lock().unwrap();
            let Some(room) = s.state.room(&room_id).cloned() else {
                drop(s);
                self.selected = None;
                return;
            };
            let names: Vec<String> = room.members.iter().map(|m| display_name(&self.core, &s.state, &m.id)).collect();
            (room, names)
        };
        let others = room.members.len().saturating_sub(1);
        egui::Panel::top("conv_header").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading(&room.name);
                ui.weak(format!("{} members", room.members.len())).on_hover_text(names.join("\n"));
            });
            self.filter_row(ui, |ui| {
                if ui.button("Leave room").clicked() {
                    actions.push(Action::AskLeave(room.id.clone()));
                }
                let mut files = room.accept_files;
                if ui
                    .checkbox(&mut files, "Accept files without asking")
                    .on_hover_text("Files from this room's members are received without a prompt. Messages never ask.")
                    .changed()
                {
                    actions.push(Action::SetRoomFiles(room.id.clone(), files));
                }
            });
            ui.add_space(2.0);
        });
        egui::Panel::bottom("composer").show(ui, |ui| {
            ui.add_space(6.0);
            let hint = if others == 0 { "Nobody else is in this room." } else { "Message the room (Cmd+Enter to send)" };
            self.composer(ui, others > 0, hint, actions);
            ui.add_space(6.0);
        });
        self.history(ui, |m| m.is_in_room(&room_id), actions);
    }

    fn peer_conversation(&mut self, ui: &mut egui::Ui, peer_id: String, actions: &mut Vec<Action>) {
        let contact = self.core.shared.lock().unwrap().state.contact(&peer_id).cloned();
        let archived = contact.as_ref().is_some_and(|c| c.archived());
        // Online only counts when the beacon's key matches the pin (always, as the ID derives from it).
        let online = self.core.online(&peer_id).filter(|p| !archived && contact.as_ref().is_none_or(|c| c.key() == Some(p.key)));
        let name = contact.as_ref().map(|c| c.name.clone()).or_else(|| online.as_ref().map(|p| p.name.clone())).unwrap_or_else(|| "Unknown".into());

        egui::Panel::top("conv_header").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading(&name);
                let (c, t) = if online.is_some() { (GREEN, "online") } else { (GRAY, "offline") };
                let (dot, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 5.0, c);
                ui.colored_label(c, t);
                match &contact {
                    Some(c) if c.archived() => {
                        ui.colored_label(AMBER, "Needs re-pairing");
                    }
                    Some(c) if c.verified => {
                        ui.colored_label(GREEN, "Verified");
                    }
                    Some(_) => {
                        ui.colored_label(GRAY, "Known (TOFU)");
                    }
                    None => {
                        if let Some(p) = &online {
                            ui.colored_label(AMBER, format!("New device · {}", key_tag(&p.key)));
                        }
                    }
                }
            });
            self.filter_row(ui, |ui| {
                if ui.button("Show received files in Finder").clicked() {
                    actions.push(Action::OpenFolder);
                }
                if !archived && online.is_some() && ui.button("Verify").on_hover_text("Verify this device by typing the code it shows").clicked() {
                    actions.push(Action::AskPair(peer_id.clone()));
                }
            });
            ui.add_space(2.0);
        });

        egui::Panel::bottom("composer").show(ui, |ui| {
            ui.add_space(6.0);
            if archived {
                ui.label(
                    RichText::new(
                        "This conversation is from before Beam authenticated devices, so it is read-only. \
                         When their updated Beam is running, it appears in People as a new device.",
                    )
                    .color(AMBER),
                );
            }
            let hint = if online.is_some() { "Message (Cmd+Enter to send)" } else { "Offline. You can message them when they're back." };
            self.composer(ui, online.is_some() && !archived, hint, actions);
            ui.add_space(6.0);
        });

        self.history(ui, |m| m.is_direct_with(&peer_id), actions);
    }

    fn approval_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let s = self.core.shared.lock().unwrap();
        let Some(req) = s.incoming.front() else { return };
        let what = match &req.offer.kind {
            OfferKind::Text => "a message".to_string(),
            OfferKind::File { name } => format!("\"{name}\" ({})", human_bytes(req.offer.size)),
            OfferKind::Chunks { .. } => "a chunk request".to_string(),
        };
        let pinned = s.state.pinned(&req.sender).filter(|_| req.known);
        // A pinned contact keeps its saved name; the offer's name is self-asserted.
        let name = pinned.map(|c| c.name.clone()).unwrap_or_else(|| req.offer.from_name.clone());
        let renamed = pinned.is_some_and(|c| !same_name(&c.name, &req.offer.from_name));
        let collides = pinned.is_none() && s.state.contacts.iter().any(|c| same_name(&c.name, &req.offer.from_name));
        let id = req.id;
        // For a room: its name, and whether we are in it yet.
        let room = req.offer.room.as_ref().map(|r| (r.name.clone(), r.members.len(), s.state.room(&r.id).is_some()));
        egui::Modal::new(egui::Id::unique("incoming")).show(ctx, |ui| {
            ui.set_width(380.0);
            match &room {
                Some((room, members, false)) => {
                    ui.heading("Group room");
                    ui.label(format!("{name} added you to {room}."));
                    ui.label(format!("They want to send you {what} in it. The room has {members} members."));
                }
                Some((room, _, true)) => {
                    ui.heading("Incoming");
                    ui.label(format!("{name} wants to send you {what} in {room}."));
                }
                None => {
                    ui.heading("Incoming");
                    ui.label(format!("{name} wants to send you {what}."));
                }
            }
            if let Some(c) = pinned {
                if c.verified {
                    ui.colored_label(GREEN, "Verified contact");
                } else {
                    ui.colored_label(GREEN, "Known (TOFU) contact");
                }
                if renamed {
                    ui.weak(format!("It now calls itself \"{}\".", req.offer.from_name));
                }
            } else {
                ui.colored_label(AMBER, format!("New device · {}", key_tag(&req.sender)));
                ui.weak("You haven't received from this device before.");
                if collides {
                    ui.colored_label(AMBER, COLLISION_WARNING);
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Decline").clicked() {
                    actions.push(Action::Decide(id, false));
                }
                let accept = if matches!(room, Some((_, _, false))) { "Join and accept" } else { "Accept" };
                if ui.button(accept).clicked() {
                    actions.push(Action::Decide(id, true));
                }
            });
        });
    }

    /// Verifying a device by pairing: type the code it shows, or show this
    /// device's code for it to type. Either way round verifies both.
    fn verify_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some((id, name, typed)) = self.pair_entry.as_mut() else { return };
        let shown = self.core.pairing.lock().unwrap().as_ref().map(|p| (p.display_code(), p.expires(), p.attempts_left()));
        // Our code is gone after being shown: used up by a successful pairing, which leaves a notice.
        if self.showing_code && shown.is_none() {
            self.showing_code = false;
            self.pair_entry = None;
            return;
        }
        let mut close = false;
        let r = egui::Modal::new(egui::Id::unique("verify")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(format!("Verify {name}"));
            ui.label("One device shows a code and the other types it. Either way round, both devices end up verified.");
            ui.add_space(10.0);
            ui.strong("Type their code");
            ui.label(format!("On {name}, open this device's conversation, click \"Verify\", then \"Show your code\"."));
            ui.horizontal(|ui| {
                let field = ui.add(egui::TextEdit::singleline(typed).hint_text("123 456").font(egui::TextStyle::Monospace).desired_width(160.0));
                let valid = pairing::normalize_code(typed).is_some();
                let go = ui.add_enabled(valid, egui::Button::new("Pair")).clicked()
                    || (valid && field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                if go {
                    actions.push(Action::Pair(id.clone(), typed.clone()));
                }
            });
            ui.add_space(10.0);
            ui.separator();
            ui.strong("Or show your code");
            match &shown {
                None => {
                    if ui.button("Show your code").clicked() {
                        actions.push(Action::ShowPairingCode);
                    }
                }
                Some((code, expires, left)) => {
                    let secs = expires.saturating_duration_since(Instant::now()).as_secs();
                    if secs == 0 || *left == 0 {
                        ui.label(if *left == 0 { "This code has been tried too many times." } else { "This code expired." });
                    } else {
                        ui.label(format!("Type this on {name}:"));
                        ui.label(RichText::new(code).monospace().size(32.0).strong());
                        ui.weak(format!("Expires in {secs} s · {left} attempt(s) left."));
                    }
                    if ui.button("New code").clicked() {
                        actions.push(Action::ShowPairingCode);
                    }
                }
            }
            ui.add_space(10.0);
            if ui.button("Cancel").clicked() {
                close = true;
            }
        });
        if close || r.should_close() {
            self.pair_entry = None;
            if shown.is_some() {
                actions.push(Action::CancelPairingCode);
            }
        }
    }

    fn remove_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(id) = self.confirm_remove.clone() else { return };
        let (name, files) = {
            let s = self.core.shared.lock().unwrap();
            let name = s.state.contact(&id).map(|c| c.name.clone()).unwrap_or_default();
            let files = s.state.messages.iter().filter(|m| m.is_direct_with(&id) && matches!(&m.body, Body::File { stored: Some(_), .. })).count();
            (name, files)
        };
        let r = egui::Modal::new(egui::Id::unique("remove")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading(format!("Remove {name}?"));
            ui.label(format!("This deletes your chat history with {name} and the {files} file(s) they sent you."));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    self.confirm_remove = None;
                }
                if ui.button(RichText::new("Remove and delete history").color(RED)).clicked() {
                    actions.push(Action::Remove(id.clone()));
                }
            });
        });
        if r.should_close() {
            self.confirm_remove = None;
        }
    }

    fn new_room_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(draft) = &mut self.new_room else { return };
        // Anyone you could message: saved contacts that aren't archived, and devices online now.
        let people: Vec<(String, String)> = {
            let s = self.core.shared.lock().unwrap();
            let mut people: Vec<(String, String)> = s.state.contacts.iter().filter(|c| !c.archived()).map(|c| (c.id.clone(), c.name.clone())).collect();
            for (id, p) in self.core.online_peers() {
                if s.state.contact(&id).is_none() {
                    people.push((id, p.name));
                }
            }
            people.sort_by_key(|(_, n)| n.to_lowercase());
            people
        };
        let mut close = false;
        let r = egui::Modal::new(egui::Id::unique("new_room")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading("New room");
            let label = ui.label("Room name:");
            ui.add(egui::TextEdit::singleline(&mut draft.name).desired_width(f32::INFINITY)).labelled_by(label.id);
            ui.add_space(6.0);
            ui.label("Members:");
            if people.is_empty() {
                ui.weak("Nobody to add yet. People appear here once they're online or saved as contacts.");
            }
            egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                for (id, name) in &people {
                    let mut on = draft.picked.contains(id);
                    if ui.checkbox(&mut on, name).changed() {
                        draft.picked.retain(|p| p != id);
                        if on {
                            draft.picked.push(id.clone());
                        }
                    }
                }
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    close = true;
                }
                let ready = !draft.name.trim().is_empty() && !draft.picked.is_empty();
                if ui.add_enabled(ready, egui::Button::new("Create room")).clicked() {
                    let members = people.iter().filter(|(id, _)| draft.picked.contains(id)).map(|(id, name)| Member { id: id.clone(), name: name.clone() }).collect();
                    actions.push(Action::CreateRoom(draft.name.trim().to_string(), members));
                }
            });
        });
        if close || r.should_close() {
            self.new_room = None;
        }
    }

    fn leave_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(id) = self.confirm_leave.clone() else { return };
        let name = self.core.shared.lock().unwrap().state.room(&id).map(|r| r.name.clone()).unwrap_or_default();
        let r = egui::Modal::new(egui::Id::unique("leave")).show(ctx, |ui| {
            ui.set_width(380.0);
            ui.heading(format!("Leave {name}?"));
            ui.label("This deletes the room and its history on this device, including files received in it. Anything sent to it from now on is declined.");
            ui.weak("The other members aren't told yet: they keep the room and may still try to send to you.");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    self.confirm_leave = None;
                }
                if ui.button(RichText::new("Leave and delete history").color(RED)).clicked() {
                    actions.push(Action::LeaveRoom(id.clone()));
                }
            });
        });
        if r.should_close() {
            self.confirm_leave = None;
        }
    }

    fn apply(&mut self, action: Action) {
        let core = self.core.clone();
        match action {
            Action::Select(id) => self.selected = Some(Chat::Peer(id)),
            Action::SelectRoom(id) => self.selected = Some(Chat::Room(id)),
            Action::AskNewRoom => self.new_room = Some(NewRoom::default()),
            Action::CreateRoom(name, members) => match core.update(|s| s.state.create_room(&name, members)) {
                Ok(id) => {
                    self.new_room = None;
                    self.selected = Some(Chat::Room(id));
                }
                Err(e) => core.notice(format!("Could not create the room: {e}")),
            },
            Action::AskLeave(id) => self.confirm_leave = Some(id),
            Action::LeaveRoom(id) => {
                self.confirm_leave = None;
                if self.selected == Some(Chat::Room(id.clone())) {
                    self.selected = None;
                }
                let files = core.update(|s| s.state.leave_room(&id));
                for f in files {
                    let _ = std::fs::remove_file(f);
                }
            }
            Action::SetRoomFiles(id, on) => core.update(|s| {
                if let Some(r) = s.state.room_mut(&id) {
                    r.accept_files = on;
                }
            }),
            Action::AskRemove(id) => self.confirm_remove = Some(id),
            Action::ShowPairingCode => {
                *core.pairing.lock().unwrap() = Some(PairingSession::new());
                self.showing_code = true;
            }
            Action::CancelPairingCode => {
                *core.pairing.lock().unwrap() = None;
                self.showing_code = false;
            }
            Action::AskPair(id) => {
                let saved = core.shared.lock().unwrap().state.contact(&id).map(|c| c.name.clone());
                match saved.or_else(|| core.online(&id).map(|p| p.name)) {
                    Some(name) => self.pair_entry = Some((id, name, String::new())),
                    None => core.notice("That device is offline.".into()),
                }
            }
            Action::Pair(id, code) => {
                self.pair_entry = None;
                // Typing their code: our own isn't needed any more.
                *core.pairing.lock().unwrap() = None;
                self.showing_code = false;
                let beacon = core.online(&id);
                let plan = core.shared.lock().unwrap().state.dial_plan(&id, beacon.as_ref().map(|p| (&p.key, p.addr, p.name.as_str())));
                let plan = match plan {
                    Ok(p) => p,
                    Err(e) => return core.notice(e),
                };
                core.notice(format!("Pairing with {}…", plan.name));
                let server_url = core.punch_server(&id);
                thread::spawn(move || {
                    let my_name = core.me.name.lock().unwrap().clone();
                    let punch = || {
                        let server = Server::new(server_url.as_deref().expect("on the server"));
                        punch::connect(&core.profile.identity, &plan.key, &server, &punch::Config::default())
                    };
                    let routes = Routes { addrs: &plan.addrs, punch: server_url.is_some().then_some(&punch as net::Punch) };
                    match pairing::pair_with_any(&core.profile.identity, routes, &code, &my_name) {
                        Ok((p, addr)) => {
                            // The code proves who answered; the address only had to reach it.
                            // A punched path has no address worth keeping.
                            let r = core.update(|s| s.state.record_verified_pairing(&p.key, &p.name, addr));
                            let shown = core.shared.lock().unwrap().state.pinned(&p.key).map_or(p.name.clone(), |c| c.name.clone());
                            match r {
                                Ok(()) if p.key == plan.key => core.notice(format!("Paired with {shown}: verified.")),
                                Ok(()) => core.notice(format!("Paired with {shown}, which isn't the device you picked: it is saved as its own verified contact.")),
                                Err(e) => core.notice(format!("Paired with {shown}, but couldn't save it: {e}")),
                            }
                        }
                        Err(e) => core.notice(format!("Pairing with {} failed: {e}", plan.name)),
                    }
                });
            }
            Action::SetContactsOnly(on) => {
                let blocked = core.update(|s| {
                    s.state.only_accept_from_contacts = on;
                    // Requests already waiting are held to the new policy too.
                    let (keep, drop): (VecDeque<Incoming>, VecDeque<Incoming>) =
                        std::mem::take(&mut s.incoming).into_iter().partition(|r| s.state.allows_incoming(&r.sender));
                    s.incoming = keep;
                    drop
                });
                for r in blocked {
                    let _ = r.reply.send(Decision::Blocked);
                }
            }
            Action::Remove(id) => {
                self.confirm_remove = None;
                if self.selected == Some(Chat::Peer(id.clone())) {
                    self.selected = None;
                }
                // Their 1:1 conversation goes; rooms they are in, and what they sent there, stay.
                let files = core.update(|s| s.state.remove_contact(&id));
                for f in files {
                    let _ = std::fs::remove_file(f);
                }
            }
            Action::SendText(text) => self.start_send(Payload::Text(text)),
            Action::SendFiles(paths) => {
                for p in paths.into_iter().filter(|p| p.is_file()) {
                    self.start_send(Payload::File(p));
                }
            }
            Action::Open(msg) => {
                let Some((stored, name)) = stored_file(&core, msg) else { return };
                // Opening needs plaintext on disk; it goes to a private temp folder.
                let out_dir = std::env::temp_dir().join("beam-open").join(msg.to_string());
                thread::spawn(move || {
                    let out = out_dir.join(&name);
                    let r = std::fs::create_dir_all(&out_dir)
                        .and_then(|_| container::decrypt(&stored, &core.profile.master, &out))
                        .and_then(|_| std::process::Command::new("open").arg(&out).status().map(|_| ()));
                    if let Err(e) = r {
                        core.notice(format!("Could not open {name}: {e}"));
                    }
                });
            }
            Action::SaveCopy(msg) => {
                let Some((stored, name)) = stored_file(&core, msg) else { return };
                let Some(out) = rfd::FileDialog::new().set_file_name(&name).save_file() else { return };
                thread::spawn(move || match container::decrypt(&stored, &core.profile.master, &out) {
                    Ok(()) => core.notice(format!("Saved a decrypted copy to {}", out.display())),
                    Err(e) => core.notice(format!("Could not save {name}: {e}")),
                });
            }
            Action::OpenPath(path) => {
                let _ = std::process::Command::new("open").arg(path).spawn();
            }
            Action::Reveal(path) => {
                let _ = std::process::Command::new("open").arg("-R").arg(path).spawn();
            }
            Action::OpenFolder => {
                let dir = core.profile.files_dir.clone();
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::process::Command::new("open").arg(dir).spawn();
            }
            Action::AddIp => match self.ip_edit.trim().parse::<IpAddr>() {
                Ok(ip) => {
                    core.update(|s| {
                        if !s.state.manual_ips.contains(&ip) {
                            s.state.manual_ips.push(ip);
                        }
                        s.notice = Some(format!("Added {ip}. It appears here once Beam is running there."));
                    });
                    self.ip_edit.clear();
                }
                Err(_) => core.notice(format!("\"{}\" is not an IP address.", self.ip_edit.trim())),
            },
            Action::SetServer(url) => {
                if core.shared.lock().unwrap().state.discovery_server != url {
                    core.update(|s| s.state.discovery_server = url);
                }
            }
            Action::Decide(id, accept) => {
                let mut s = core.shared.lock().unwrap();
                // An expired or already-answered request is gone: the click does nothing.
                if let Some(pos) = s.incoming.iter().position(|r| r.id == id) {
                    let req = s.incoming.remove(pos).unwrap();
                    let _ = req.reply.send(if accept { Decision::Accept } else { Decision::Decline });
                }
            }
        }
    }

    fn start_send(&mut self, payload: Payload) {
        let peer_id = match self.selected.clone() {
            None => return,
            Some(Chat::Room(room)) => return self.start_room_send(room, payload),
            Some(Chat::Peer(id)) => id,
        };
        let core = self.core.clone();
        // Snapshot who and where: the pinned key and last good endpoint, or the
        // candidate key and address from the beacon for a device not pinned yet.
        let beacon = core.online(&peer_id);
        let via_server = core.via_server(&peer_id);
        let server_url = core.punch_server(&peer_id);
        let plan = core.shared.lock().unwrap().state.dial_plan(&peer_id, beacon.as_ref().map(|p| (&p.key, p.addr, p.name.as_str())));
        let plan = match plan {
            Ok(p) => p,
            Err(e) => return core.notice(e),
        };
        let body = outgoing_body(&payload);
        let progress = Arc::new(AtomicU64::new(0));
        let msg = core.update(|s| {
            let id = s.state.new_message(&peer_id, true, body, Status::Waiting);
            s.progress.insert(id, (progress.clone(), Instant::now()));
            id
        });

        thread::spawn(move || {
            let name = core.me.name.lock().unwrap().clone();
            let on_accept = || {
                core.update(|s| {
                    if let Some(m) = s.state.message_mut(msg) {
                        m.status = Status::Transferring;
                    }
                    if let Some((_, started)) = s.progress.get_mut(&msg) {
                        *started = Instant::now();
                    }
                })
            };
            let punch = || {
                let server = Server::new(server_url.as_deref().expect("on the server"));
                punch::connect(&core.profile.identity, &plan.key, &server, &punch::Config::default())
            };
            let routes = Routes { addrs: &plan.addrs, punch: server_url.is_some().then_some(&punch as net::Punch) };
            let result = net::send(&core.profile.identity, &plan.key, routes, &name, core.me.port, &payload, &progress, &on_accept);
            core.update(|s| {
                let secs = s.progress.remove(&msg).map(|(_, t)| t.elapsed().as_secs_f64());
                // Trust is committed only on the receiver's authenticated acknowledgement.
                if let Ok(SendOutcome::Delivered { addr }) = &result
                    && let Err(e) = s.state.record_authenticated_transfer(&plan.key, &plan.name, *addr)
                {
                    s.notice = Some(format!("Delivered, but could not save {} as a contact: {e}", plan.name));
                }
                if let Some(m) = s.state.message_mut(msg) {
                    let never_accepted = m.status == Status::Waiting;
                    m.status = match result {
                        Ok(SendOutcome::Delivered { .. }) => Status::Delivered,
                        Ok(SendOutcome::Declined) => Status::Declined,
                        Err(e) if via_server && never_accepted => {
                            Status::Failed(format!("{e}. {} is online but can't be reached from this network. Nothing was sent.", plan.name))
                        }
                        Err(e) => Status::Failed(e.to_string()),
                    };
                    m.secs = secs;
                }
            });
        });
    }
}

impl BeamApp {
    /// Offers `payload` to every other member of the room, each as its own
    /// transfer carrying the room. Members not online now are marked offline and
    /// not retried.
    fn start_room_send(&mut self, room_id: String, payload: Payload) {
        let core = self.core.clone();
        let body = outgoing_body(&payload);
        let made = core.update(|s| {
            let msg = s.state.new_room_message_out(&room_id, body)?;
            Ok::<_, String>((msg, s.state.room(&room_id).cloned().ok_or("no such room")?))
        });
        let (msg, room) = match made {
            Ok(m) => m,
            Err(e) => return core.notice(format!("Could not send: {e}")),
        };
        let offer = room.to_offer();
        let payload = Arc::new(payload);
        for member in room.members.into_iter().filter(|m| m.id != core.me.id) {
            let beacon = core.online(&member.id);
            let plan = {
                let s = core.shared.lock().unwrap();
                let archived = s.state.contact(&member.id).is_some_and(|c| c.archived());
                s.state.dial_plan(&member.id, beacon.as_ref().map(|p| (&p.key, p.addr, p.name.as_str()))).map_err(|e| (e, archived))
            };
            let plan = match plan {
                Ok(p) => p,
                Err((e, archived)) => {
                    let status = if beacon.is_none() && !archived { Status::Offline } else { Status::Failed(e) };
                    core.update(|s| s.state.set_delivery(msg, &member.id, status).ok());
                    continue;
                }
            };
            let (core, offer, payload) = (core.clone(), offer.clone(), payload.clone());
            let seen_online = beacon.is_some();
            // As for a 1:1 send: a member on the server's list can be reached through a punched path.
            let server_url = core.punch_server(&member.id);
            thread::spawn(move || {
                let name = core.me.name.lock().unwrap().clone();
                let accepted = AtomicBool::new(false);
                let on_accept = || {
                    accepted.store(true, Ordering::Relaxed);
                    core.update(|s| s.state.set_delivery(msg, &member.id, Status::Transferring).ok());
                };
                let progress = AtomicU64::new(0);
                let punch = || {
                    let server = Server::new(server_url.as_deref().expect("on the server"));
                    punch::connect(&core.profile.identity, &plan.key, &server, &punch::Config::default())
                };
                let routes = Routes { addrs: &plan.addrs, punch: server_url.is_some().then_some(&punch as net::Punch) };
                let result = net::send_room(&core.profile.identity, &plan.key, routes, &name, core.me.port, &offer, &payload, &progress, &on_accept);
                core.update(|s| {
                    if let Ok(SendOutcome::Delivered { addr }) = &result
                        && let Err(e) = s.state.record_authenticated_transfer(&plan.key, &plan.name, *addr)
                    {
                        s.notice = Some(format!("Delivered, but could not save {} as a contact: {e}", plan.name));
                    }
                    let status = match result {
                        Ok(SendOutcome::Delivered { .. }) => Status::Delivered,
                        Ok(SendOutcome::Declined) => Status::Declined,
                        // Only a saved address to try, and it didn't answer: they're offline.
                        Err(_) if !seen_online && !accepted.load(Ordering::Relaxed) => Status::Offline,
                        Err(e) => Status::Failed(e.to_string()),
                    };
                    let _ = s.state.set_delivery(msg, &member.id, status);
                });
            });
        }
    }
}

fn outgoing_body(payload: &Payload) -> Body {
    match payload {
        Payload::Text(t) => Body::Text(t.clone()),
        Payload::File(p) => Body::File {
            name: p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            size: std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
            stored: None,
            source: Some(p.clone()),
        },
    }
}

/// A device's name for showing: see [`State::name_of`], else the name it is
/// online under now, else a short ID.
fn display_name(core: &Core, state: &State, id: &str) -> String {
    state
        .name_of(id)
        .or_else(|| core.online(id).map(|p| p.name))
        .unwrap_or_else(|| format!("Unknown device · {}", &id[..id.len().min(8)]))
}

/// How one member stands for a room message we sent.
fn delivery_text(status: &Status) -> String {
    match status {
        Status::Waiting => "waiting for them to accept".into(),
        Status::Transferring => "transferring…".into(),
        Status::Delivered => "delivered".into(),
        Status::Declined => "declined (unconfirmed)".into(),
        Status::Failed(e) => format!("failed: {e}"),
        Status::Offline => "missed: offline".into(),
    }
}

impl eframe::App for BeamApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let mut actions = Vec::new();

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(4.0);
            // Wraps onto more lines when the window is narrow, so nothing is cut off.
            ui.horizontal_wrapped(|ui| {
                ui.heading("Beam");
                ui.separator();
                let label = ui.label("Your name:");
                if ui.add(egui::TextEdit::singleline(&mut self.name_edit).desired_width(160.0)).labelled_by(label.id).lost_focus() {
                    let name = self.name_edit.trim().to_string();
                    if !name.is_empty() && name != *self.core.me.name.lock().unwrap() {
                        *self.core.me.name.lock().unwrap() = name.clone();
                        self.core.update(|s| s.state.my_name = name);
                    }
                }
                ui.separator();
                ui.weak(format!("profile \"{}\" · port {} · history and files encrypted at rest", self.core.profile.name, self.core.me.port));
                ui.separator();
                let mut only = self.core.shared.lock().unwrap().state.only_accept_from_contacts;
                if ui
                    .checkbox(&mut only, "Only accept from contacts")
                    .on_hover_text("Refuse requests from devices you haven't exchanged anything with or verified")
                    .changed()
                {
                    actions.push(Action::SetContactsOnly(only));
                }
            });
            let notice = self.core.shared.lock().unwrap().notice.clone();
            if let Some(n) = notice {
                ui.horizontal_wrapped(|ui| {
                    ui.add(egui::Label::new(RichText::new(n).color(AMBER)).wrap());
                    if ui.small_button("Dismiss").clicked() {
                        self.core.shared.lock().unwrap().notice = None;
                    }
                });
            }
            ui.add_space(2.0);
        });
        egui::Panel::right("people").resizable(true).default_size(250.0).show(ui, |ui| self.people_panel(ui, &mut actions));
        egui::CentralPanel::default().show(ui, |ui| self.conversation(ui, &mut actions));

        if self.selected.is_some() {
            let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
            if !dropped.is_empty() {
                actions.push(Action::SendFiles(dropped));
            }
        }
        self.approval_dialog(&ctx, &mut actions);
        self.remove_dialog(&ctx, &mut actions);
        self.verify_dialog(&ctx, &mut actions);
        self.new_room_dialog(&ctx, &mut actions);
        self.leave_dialog(&ctx, &mut actions);

        for a in actions {
            self.apply(a);
        }

        let busy = !self.core.shared.lock().unwrap().progress.is_empty();
        ctx.request_repaint_after(if busy { Duration::from_millis(50) } else { Duration::from_secs(1) });
    }

    /// Saves a change still waiting for the save thread (waiting for a save
    /// in progress, then writing anything newer), and removes the router's
    /// forward: quitting ends the process without running destructors, so the
    /// router would otherwise keep it until the lease runs out.
    fn on_exit(&mut self) {
        self.core.save_now();
        if let Some(m) = self.core.port_mapper.lock().unwrap().as_ref() {
            m.stop();
        }
    }
}

/// A first guess at a bubble's height, used until it has been drawn.
fn guess_height(m: &Message, max_w: f32) -> f32 {
    let lines = match &m.body {
        // About 8 points a character at the bubble's text size.
        Body::Text(t) => (t.len() as f32 * 8.0 / max_w).ceil().max(1.0),
        Body::File { name, .. } if is_image(name) => 10.0,
        Body::File { .. } => 3.0,
    };
    lines * 20.0 + 40.0
}

/// `names` has a display name for the sender of a room message and for each delivery's member.
fn bubble(ui: &mut egui::Ui, core: &Core, names: &HashMap<String, String>, m: &Message, progress: Option<&(Arc<AtomicU64>, Instant)>, actions: &mut Vec<Action>) {
    let text_color = if m.outgoing { Color32::WHITE } else { ui.visuals().strong_text_color() };
    let name = |id: &String| names.get(id).cloned().unwrap_or_default();
    if m.room.is_some() && !m.outgoing {
        ui.label(RichText::new(name(&m.peer)).small().strong().color(Color32::from_rgb(170, 200, 240)));
    }
    let size = match &m.body {
        Body::File { size, .. } => *size,
        Body::Text(t) => t.len() as u64,
    };
    match &m.body {
        Body::Text(t) => {
            ui.add(egui::Label::new(RichText::new(t).size(15.0).color(text_color)).selectable(true).wrap());
        }
        Body::File { name, stored, source, .. } => {
            let previewed = image_preview(ui, core, m, actions);
            ui.label(RichText::new(format!("File: {name}")).size(15.0).strong().color(text_color));
            ui.label(RichText::new(human_bytes(size)).color(text_color));
            if let (Some((bytes, started)), Status::Transferring) = (progress, &m.status) {
                let done = bytes.load(Ordering::Relaxed);
                let frac = if size == 0 { 1.0 } else { done as f32 / size as f32 };
                let rate = done as f64 / started.elapsed().as_secs_f64().max(1e-3);
                ui.add(egui::ProgressBar::new(frac).desired_width(220.0).text(format!("{}/s", human_bytes(rate as u64))));
            }
            ui.horizontal(|ui| {
                if let (Some(_), Status::Delivered) = (stored, &m.status) {
                    if !previewed && ui.button("Open").clicked() {
                        actions.push(Action::Open(m.id));
                    }
                    if ui.button("Save decrypted copy…").clicked() {
                        actions.push(Action::SaveCopy(m.id));
                    }
                }
                if let Some(src) = source
                    && ui.small_button("Show original").clicked() {
                        actions.push(Action::Reveal(src.clone()));
                    }
            });
        }
    }
    let (status, color) = match &m.status {
        Status::Waiting => ("Waiting for them to accept…".to_string(), AMBER),
        Status::Transferring => ("Transferring…".to_string(), AMBER),
        Status::Delivered => {
            let speed = match (m.secs, &m.body) {
                (Some(s), Body::File { .. }) if s > 0.0 => format!(" · {s:.2}s, {}/s", human_bytes((size as f64 / s) as u64)),
                _ => String::new(),
            };
            let verb = if m.outgoing { "Delivered" } else { "Received" };
            (format!("{verb}{speed}"), if m.outgoing { Color32::from_rgb(170, 200, 240) } else { GRAY })
        }
        // The decline reply is unauthenticated: anyone on the network could forge it.
        Status::Declined => ("Declined (unconfirmed)".into(), AMBER),
        Status::Failed(e) => (format!("Failed: {e}"), RED),
        Status::Offline => ("Missed: offline".into(), GRAY),
    };
    if m.deliveries.is_empty() {
        ui.label(RichText::new(format!("{} · {status}", age(m.at))).small().color(color));
        return;
    }
    // A room message we sent: how many got it, and who.
    let (got, of) = m.delivered();
    let (summary, color) = match &m.status {
        Status::Waiting | Status::Transferring => (format!("Sending · delivered to {got} of {of}"), AMBER),
        Status::Delivered => (format!("Delivered to {got} of {of}"), Color32::from_rgb(170, 200, 240)),
        Status::Declined => ("Declined by everyone (unconfirmed)".into(), AMBER),
        _ => (format!("Delivered to 0 of {of}"), RED),
    };
    ui.label(RichText::new(format!("{} · {summary}", age(m.at))).small().color(color));
    egui::CollapsingHeader::new(RichText::new("Who got it").small().color(text_color)).id_salt(("who", m.id)).show(ui, |ui| {
        for d in &m.deliveries {
            ui.label(RichText::new(format!("{}: {}", name(&d.member), delivery_text(&d.status))).small().color(text_color));
        }
    });
}

/// Largest media file a verified contact sends without a prompt.
const AUTO_MEDIA_MAX: u64 = 500 << 20;

/// Whether a direct offer from a verified contact arrives without a prompt:
/// text, and images, video or audio up to [`AUTO_MEDIA_MAX`]. Other files ask.
fn skips_prompt(offer: &Offer) -> bool {
    match &offer.kind {
        OfferKind::Text => true,
        OfferKind::File { name } => is_media(name) && offer.size <= AUTO_MEDIA_MAX,
        OfferKind::Chunks { .. } => false,
    }
}

fn is_media(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    is_image(name) || matches!(ext.as_str(), "mp4" | "mov" | "m4v" | "webm" | "mkv" | "mp3" | "m4a" | "wav" | "aac" | "ogg" | "flac")
}

fn is_image(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff")
}

/// Shows a fixed-size preview for image files; clicking it opens the full image.
/// Returns true if a preview is (or will be) shown. Decoding runs on the preview
/// workers, newest request first; received images are decrypted in memory, never
/// written out in plaintext.
fn image_preview(ui: &mut egui::Ui, core: &Core, m: &Message, actions: &mut Vec<Action>) -> bool {
    let Body::File { name, size, stored, source } = &m.body else { return false };
    if !is_image(name) || *size > PREVIEW_MAX_BYTES {
        return false;
    }
    let open = match (stored, source, &m.status) {
        (Some(_), _, Status::Delivered) => Action::Open(m.id),
        (None, Some(src), _) if src.exists() => Action::OpenPath(src.clone()),
        _ => return false,
    };

    let thumb = {
        let mut cache = core.thumbs.cache.lock().unwrap();
        let ThumbCache { entries, queue } = &mut *cache;
        let entry = entries.entry(m.id).or_insert_with(|| {
            queue.push((m.id, stored.clone(), source.clone()));
            core.thumbs.queued.notify_one();
            (Thumb::Loading, Instant::now())
        });
        entry.1 = Instant::now();
        let thumb = entry.0.clone();
        if entries.len() > MAX_THUMBS
            && let Some(oldest) = entries.iter().min_by_key(|(_, (_, used))| *used).map(|(id, _)| *id)
        {
            entries.remove(&oldest);
        }
        thumb
    };
    if matches!(thumb, Thumb::Failed) {
        return false;
    }
    let (rect, resp) = ui.allocate_exact_size(PREVIEW, egui::Sense::click());
    ui.painter().rect_filled(rect, 6.0, Color32::from_gray(20));
    match thumb {
        Thumb::Ready(tex) => {
            let fitted = egui::Rect::from_center_size(rect.center(), fit(tex.resolution_vec2(), PREVIEW));
            egui::Image::new(&tex).corner_radius(6.0).paint_at(ui, fitted);
        }
        _ => {
            egui::Spinner::new().paint_at(ui, egui::Rect::from_center_size(rect.center(), egui::vec2(24.0, 24.0)));
        }
    }
    if resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Open full size").clicked() {
        actions.push(open);
    }
    true
}

/// A preview worker: decodes queued previews, newest first, skipping any
/// that are no longer drawn.
fn decode_previews(core: Core) {
    loop {
        let (id, stored, source) = {
            let mut cache = core.thumbs.cache.lock().unwrap();
            loop {
                let Some(job) = cache.queue.pop() else {
                    cache = core.thumbs.queued.wait(cache).unwrap();
                    continue;
                };
                match cache.entries.get(&job.0) {
                    Some((Thumb::Loading, used)) if used.elapsed() < PREVIEW_STALE => break job,
                    // Scrolled past: forgotten, so it is queued again if drawn again.
                    Some((Thumb::Loading, _)) => {
                        cache.entries.remove(&job.0);
                    }
                    // Already decoded, or evicted.
                    _ => {}
                }
            }
        };
        let bytes = match (stored, source) {
            (Some(p), _) => container::decrypt_to_vec(&p, &core.profile.master).ok(),
            (None, Some(p)) => std::fs::read(p).ok(),
            _ => None,
        };
        let thumb = bytes.and_then(|b| image::load_from_memory(&b).ok()).map(|img| {
            // Twice the display size so it stays sharp on Retina screens.
            let rgba = img.thumbnail(PREVIEW.x as u32 * 2, PREVIEW.y as u32 * 2).to_rgba8();
            let color = egui::ColorImage::from_rgba_unmultiplied([rgba.width() as usize, rgba.height() as usize], rgba.as_raw());
            Thumb::Ready(core.egui.load_texture(format!("thumb-{id}"), color, egui::TextureOptions::LINEAR))
        });
        // Evicted while decoding: the texture is dropped here.
        if let Some(entry) = core.thumbs.cache.lock().unwrap().entries.get_mut(&id) {
            entry.0 = thumb.unwrap_or(Thumb::Failed);
        }
        core.egui.request_repaint();
    }
}

/// Largest size with the image's aspect ratio that fits in `bounds`.
fn fit(img: egui::Vec2, bounds: egui::Vec2) -> egui::Vec2 {
    let scale = (bounds.x / img.x).min(bounds.y / img.y);
    img * scale
}

fn stored_file(core: &Core, msg: u64) -> Option<(PathBuf, String)> {
    let s = core.shared.lock().unwrap();
    match &s.state.messages.iter().find(|m| m.id == msg)?.body {
        Body::File { stored: Some(p), name, .. } => Some((p.clone(), net::safe_name(name))),
        _ => None,
    }
}

/// Counts a connection while it is being handled.
struct ConnectionSlot(Arc<AtomicUsize>);

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn handle_pairing(core: &Core, req: net::PairingRequest) {
    let my_name = core.me.name.lock().unwrap().clone();
    match req.accept(&core.profile.identity, &core.pairing, &my_name) {
        Ok(p) => {
            // This side only saw the other device's outgoing port, so no address is saved.
            let r = core.update(|s| s.state.record_verified_pairing(&p.key, &p.name, None));
            let shown = core.shared.lock().unwrap().state.pinned(&p.key).map_or(p.name.clone(), |c| c.name.clone());
            match r {
                Ok(()) => core.notice(format!("Paired with {shown}: verified.")),
                Err(e) => core.notice(format!("Paired with {shown}, but couldn't save it: {e}")),
            }
        }
        Err(PairingError::WrongCode) => {
            let left = core.pairing.lock().unwrap().as_ref().map_or(0, |p| p.attempts_left());
            core.notice(if left == 0 {
                "A wrong pairing code was entered, and the code has no attempts left. Show a new one to try again.".into()
            } else {
                format!("A wrong pairing code was entered ({left} attempt(s) left).")
            });
        }
        Err(_) => {}
    }
}

fn handle_incoming(core: Core, stream: impl Into<Conn>) {
    if core.connections.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
        core.connections.fetch_sub(1, Ordering::Relaxed);
        return;
    }
    let _slot = ConnectionSlot(core.connections.clone());
    let pending = match net::read_incoming(&core.profile.identity, &core.replay, stream) {
        Ok(net::Incoming::Offer(p)) => *p,
        // Pairing is answered only while this device shows a code, whatever the contacts-only setting.
        Ok(net::Incoming::Pairing(req)) => return handle_pairing(&core, req),
        Err(_) => return,
    };
    // This app doesn't relay room files yet: refuse before anything is shown.
    if pending.is_relay() {
        return net::refuse_relay(pending);
    }
    let sender = pending.sender;
    let offer = pending.offer.clone();

    // Policy runs before anything is queued, shown or saved.
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let req_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel();
    let admitted = {
        let mut s = core.shared.lock().unwrap();
        let known = s.state.pinned(&sender).is_some();
        // The ID derives from the key, so a saved contact with this ID and another
        // key means a hash collision or corrupted state: never prompt for it.
        let conflict = !known && s.state.contact(&sender.peer_id()).is_some();
        // In a room we are in, a member's text needs no prompt, and nor do their
        // files if the room says so. Membership is by our own copy of the room.
        let auto = offer.room.as_ref().and_then(|r| s.state.room(&r.id)).is_some_and(|room| {
            room.member(&sender.peer_id()).is_some() && (matches!(offer.kind, OfferKind::Text) || room.accept_files)
        }) || (offer.room.is_none() && s.state.pinned(&sender).is_some_and(|c| c.verified) && skips_prompt(&offer));
        if conflict {
            Admitted::Drop
        } else if !s.state.allows_incoming(&sender) {
            Admitted::Refuse(error_code::UNKNOWN_PEER_BLOCKED)
        } else if offer.room.as_ref().is_some_and(|r| s.state.has_left(&r.id)) {
            Admitted::Decline
        } else if auto {
            Admitted::Auto
        } else if s.incoming.len() >= MAX_PROMPTS {
            Admitted::Refuse(error_code::BUSY)
        } else {
            s.incoming.push_back(Incoming { id: req_id, sender, offer: offer.clone(), known, reply: tx });
            Admitted::Prompt
        }
    };
    match admitted {
        Admitted::Prompt => {
            core.egui.request_repaint();
            // A request nobody answers within two minutes counts as declined.
            let decision = rx.recv_timeout(net::DECISION_WINDOW).unwrap_or(Decision::Decline);
            core.shared.lock().unwrap().incoming.retain(|r| r.id != req_id);
            core.egui.request_repaint();
            // The policy may have changed between the click and now.
            let allowed = core.shared.lock().unwrap().state.allows_incoming(&sender);
            match decision {
                Decision::Accept if allowed => {}
                Decision::Accept | Decision::Blocked => return net::refuse(pending, error_code::UNKNOWN_PEER_BLOCKED, BLOCKED_REASON),
                Decision::Decline => return net::decline(pending),
            }
        }
        Admitted::Auto => {}
        Admitted::Decline => return net::decline(pending),
        Admitted::Refuse(code) if code == error_code::UNKNOWN_PEER_BLOCKED => return net::refuse(pending, code, BLOCKED_REASON),
        Admitted::Refuse(code) => return net::refuse(pending, code, "too many requests waiting"),
        Admitted::Drop => return,
    }
    // Accepting a room's offer joins it, or adds the sender's members to it.
    // This fails only if the room was left while the prompt waited.
    if let Some(r) = &offer.room
        && core.update(|s| s.state.merge_room(r, &sender.peer_id(), &offer.from_name)).is_err()
    {
        return net::decline(pending);
    }
    let room_id = offer.room.as_ref().map(|r| r.id.clone());

    // A punched path's address is the sender's NAT, not a place to reach it later.
    let reply_addr = pending.peer_addr().filter(|_| offer.port != 0 && !pending.is_punched()).map(|a| SocketAddr::new(a.ip(), offer.port));
    if let Some(addr) = reply_addr {
        // Their authenticated connection proves they're online, even if their beacons don't reach us.
        discovery::remember(&core.peers, sender.peer_id(), Peer { name: offer.from_name.clone(), key: sender, addr, last_seen: Instant::now() });
    }
    let body = match &offer.kind {
        OfferKind::Text => Body::Text(String::new()),
        OfferKind::File { name } => Body::File { name: name.clone(), size: offer.size, stored: None, source: None },
        OfferKind::Chunks { .. } => unreachable!("refused on arrival"),
    };
    let progress = Arc::new(AtomicU64::new(0));
    // A pinned contact's transfer goes straight into history. A new device's stays
    // transient until the payload is verified, so failures leave no trace in the profile.
    static NEXT_TRANSIENT: AtomicU64 = AtomicU64::new(u64::MAX);
    let (msg, transient) = core.update(|s| {
        if s.state.pinned(&sender).is_some() {
            let id = match &room_id {
                Some(room) => s.state.new_room_message_in(room, &sender.peer_id(), body, Status::Transferring),
                None => s.state.new_message(&sender.peer_id(), false, body, Status::Transferring),
            };
            s.progress.insert(id, (progress.clone(), Instant::now()));
            (id, false)
        } else {
            let id = NEXT_TRANSIENT.fetch_sub(1, Ordering::Relaxed);
            let at = now_secs();
            s.transient.push(Message {
                id,
                peer: sender.peer_id(),
                room: room_id.clone(),
                outgoing: false,
                at,
                body,
                status: Status::Transferring,
                secs: None,
                deliveries: Vec::new(),
            });
            s.progress.insert(id, (progress.clone(), Instant::now()));
            (id, true)
        }
    });

    let started = Instant::now();
    let result = net::accept(pending, &core.profile.files_dir, &core.profile.master, &progress);
    let secs = started.elapsed().as_secs_f64();
    core.update(|s| {
        s.progress.remove(&msg);
        let msg = if transient {
            let pos = s.transient.iter().position(|m| m.id == msg);
            let Some(m) = pos.map(|p| s.transient.remove(p)) else { return };
            if let Err(e) = &result {
                s.notice = Some(format!("Receiving from {} failed: {e}", offer.from_name));
                return;
            }
            match &m.room {
                Some(room) => s.state.new_room_message_in(room, &m.peer, m.body, Status::Transferring),
                None => s.state.new_message(&m.peer, false, m.body, Status::Transferring),
            }
        } else {
            msg
        };
        // The key handoff authenticated and the payload verified: commit trust.
        if result.is_ok()
            && let Err(e) = s.state.record_authenticated_transfer(&sender, &offer.from_name, reply_addr)
        {
            s.notice = Some(format!("Received, but could not save {} as a contact: {e}", offer.from_name));
        }
        let Some(m) = s.state.message_mut(msg) else { return };
        m.secs = Some(secs);
        match result {
            Ok(Received::Text(text)) => {
                m.body = Body::Text(text);
                m.status = Status::Delivered;
            }
            Ok(Received::File(path)) => {
                if let Body::File { stored, .. } = &mut m.body {
                    *stored = Some(path);
                }
                m.status = Status::Delivered;
            }
            Err(e) => m.status = Status::Failed(e.to_string()),
        }
    });
}

/// While "Find people over the internet" is on: asks the router to forward our
/// port, keeps this device registered with the discovery server, and refreshes
/// `from_server` from its list.
fn follow_server(core: Core) {
    let mut server: Option<Server> = None;
    let mut registered: Option<(Instant, u16)> = None;
    loop {
        let url = core.shared.lock().unwrap().state.discovery_server.clone();
        let status = match url {
            None => {
                server = None;
                // Removed from the router when dropped, which is when the setting is switched off.
                *core.port_mapper.lock().unwrap() = None;
                core.from_server.lock().unwrap().clear();
                None
            }
            Some(url) => {
                if server.as_ref().is_none_or(|s| s.url != url.trim_end_matches('/')) {
                    server = Some(Server::new(&url));
                    registered = None;
                    core.from_server.lock().unwrap().clear();
                }
                let mapper = core.port_mapper.lock().unwrap().get_or_insert_with(|| Arc::new(PortMapper::start(core.me.port))).clone();
                let port = discovery_server::advertised_port(core.me.port, &mapper);
                let s = server.as_ref().unwrap();
                let mut status = None;
                if registered.is_none_or(|(at, p)| p != port || at.elapsed() >= discovery_server::REREGISTER_EVERY) {
                    status = Some(match s.register(&core.me, port) {
                        Ok(ip) => {
                            registered = Some((Instant::now(), port));
                            discovery_server::reachability(ip, core.me.port, mapper.current(), mapper.last_error())
                        }
                        Err(e) => format!("Can't register: {e}"),
                    });
                }
                match s.peers() {
                    Ok(list) => *core.from_server.lock().unwrap() = discovery_server::decode(list, &core.me.id),
                    Err(e) => status = Some(format!("Can't get the list: {e}")),
                }
                answer_punches(&core, s);
                status
            }
        };
        {
            let mut shared = core.shared.lock().unwrap();
            // Keep the last message between registrations; clear it when switched off.
            if status.is_some() || shared.state.discovery_server.is_none() {
                shared.server_status = status;
            }
        }
        core.egui.request_repaint();
        thread::sleep(discovery_server::REFRESH_EVERY);
    }
}

/// Answers the punch requests in this device's mailbox, each on its own thread.
/// An opened path is handled like a TCP connection.
fn answer_punches(core: &Core, server: &Server) {
    for req in server.mailbox(&core.me.id).unwrap_or_default() {
        if !core.answering.is_new(&req) {
            continue;
        }
        let (core, url) = (core.clone(), server.url.clone());
        thread::spawn(move || {
            // While a code is shown, a stranger may be about to type it, so
            // contacts-only doesn't stop the path opening. An offer over it is
            // still held to contacts-only.
            let allowed = |k: &PublicKey| core.pairing.lock().unwrap().is_some() || core.shared.lock().unwrap().state.allows_incoming(k);
            let server = Server::new(&url);
            if let Ok((_, conn)) = punch::answer(&core.profile.identity, &req, &server, &punch::Config::default(), &core.answering, &allowed) {
                handle_incoming(core, conn);
            }
        });
    }
}

fn age(at: u64) -> String {
    let d = now_secs().saturating_sub(at);
    match d {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", d / 60),
        3600..86400 => format!("{} h ago", d / 3600),
        _ => format!("{} d ago", d / 86400),
    }
}

fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS[u]) }
}

/// Drives two real app instances headlessly through discovery, approval and
/// transfer. Uses the real network stack on this machine (UDP 47999 + TCP).
#[cfg(test)]
mod ui_tests {
    use super::*;
    use egui::accesskit::Role;
    use egui_kittest::kittest::Queryable;
    use egui_kittest::Harness;

    fn instance(tag: &str, root: &std::path::Path) -> Harness<'static, BeamApp> {
        // A real profile: its own identity, master key and storage.
        let (profile, mut state, _) = Profile::open_with(tag, &root.join(tag), [tag.len() as u8; 16]).unwrap();
        state.my_name = format!("KT {tag} {}", std::process::id());
        Harness::builder().with_size((1000.0, 700.0)).build_eframe(|cc| BeamApp::new(cc, profile, state, None))
    }

    /// Steps both apps until `done` holds, or panics after 20 s.
    fn wait(a: &mut Harness<BeamApp>, b: &mut Harness<BeamApp>, what: &str, done: impl Fn(&Harness<BeamApp>, &Harness<BeamApp>) -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !done(a, b) {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            a.step();
            b.step();
            thread::sleep(Duration::from_millis(30));
        }
    }

    /// The UI tests share UDP port 47999 and see each other's beacons, so they
    /// run one at a time.
    static NETWORK: Mutex<()> = Mutex::new(());

    #[test]
    fn two_apps_chat_and_send_a_file() {
        let _net = NETWORK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("beam-ui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (mut a, mut b) = (instance("alpha", &root), instance("beta", &root));
        let b_name = format!("KT beta {}", std::process::id());
        let a_name = format!("KT alpha {}", std::process::id());

        // Discovery: beta appears in alpha's people list.
        wait(&mut a, &mut b, "discovery", |a, _| a.query_by_label_contains(&b_name).is_some());
        a.get_by_label_contains(&b_name).click();
        a.step();
        a.step();

        // Type and send a message.
        let composer = a.get_by_role(Role::MultilineTextInput);
        composer.focus();
        composer.type_text("hello beta");
        a.step();
        a.get_by_label("Send").click();
        a.step();

        // Beta must approve before anything arrives.
        wait(&mut a, &mut b, "approval prompt", |_, b| b.query_by_label("Accept").is_some());
        assert!(b.query_by_label_contains("hello beta").is_none());
        assert!(b.query_by_label_contains("New device ·").is_some(), "first contact is a new device");
        assert!(b.query_by_label("Known (TOFU) contact").is_none());
        // Nothing about alpha is saved on beta before the transfer completes.
        assert!(b.state().core.shared.lock().unwrap().state.contacts.is_empty());
        b.get_by_label("Accept").click();
        wait(&mut a, &mut b, "delivery", |a, _| a.query_by_label_contains("Delivered").is_some());

        // Both sides pinned the other's authenticated key, with the endpoint that worked.
        let key_of = |h: &Harness<BeamApp>| *h.state().core.profile.identity.public();
        let (a_key, b_key) = (key_of(&a), key_of(&b));
        wait(&mut a, &mut b, "pins", |a, b| {
            a.state().core.shared.lock().unwrap().state.pinned(&b_key).is_some()
                && b.state().core.shared.lock().unwrap().state.pinned(&a_key).is_some()
        });
        let b_addr = a.state().core.shared.lock().unwrap().state.pinned(&b_key).unwrap().addr;
        assert_eq!(b_addr.map(|a| a.port()), Some(b.state().core.me.port));

        // Beta now has alpha as a saved contact with the message in its chat.
        b.get_by_label_contains(&a_name).click();
        wait(&mut a, &mut b, "message on beta", |_, b| b.query_by_label_contains("hello beta").is_some());

        assert!(b.query_by_label_contains("offline").is_none(), "alpha should show as online on beta");

        // Send a file (same action the file picker and drag-and-drop produce).
        let src = root.join("report.txt");
        let data = b"quarterly numbers, very compressible ".repeat(200_000);
        std::fs::write(&src, &data).unwrap();
        a.state_mut().apply(Action::SendFiles(vec![src]));
        wait(&mut a, &mut b, "file approval", |_, b| b.query_by_label("Accept").is_some());
        assert!(b.query_by_label("Known (TOFU) contact").is_some(), "second contact is known");
        assert!(b.query_by_label_contains("New device ·").is_none());
        b.get_by_label("Accept").click();
        wait(&mut a, &mut b, "file received", |_, b| b.query_by_label("Open").is_some());

        // Verify by pairing: beta shows a code and alpha types it. The pairing
        // test drives this through the dialogs.
        b.state_mut().apply(Action::ShowPairingCode);
        let code = b.state().core.pairing.lock().unwrap().as_ref().unwrap().code().to_string();
        let b_id = b.state().core.me.id.clone();
        a.state_mut().apply(Action::Pair(b_id, code));
        let verified = |h: &Harness<BeamApp>, key: &PublicKey| h.state().core.shared.lock().unwrap().state.pinned(key).is_some_and(|c| c.verified);
        wait(&mut a, &mut b, "both sides verified", |a, b| verified(a, &b_key) && verified(b, &a_key) && a.query_by_label("Verified").is_some());
        assert!(b.state().core.shared.lock().unwrap().state.pinned(&a_key).unwrap().verified);
        assert!(b.state().core.profile.dir.join("state.bin").exists());

        // A file that isn't media still asks, even from a verified contact.
        let notes = root.join("notes.txt");
        std::fs::write(&notes, b"not media").unwrap();
        a.state_mut().apply(Action::SendFiles(vec![notes]));
        wait(&mut a, &mut b, "file approval from a verified contact", |_, b| b.query_by_label("Accept").is_some());
        assert!(b.query_by_label("Verified contact").is_some());
        assert!(b.query_by_label("Known (TOFU) contact").is_none());
        b.get_by_label("Accept").click();
        wait(&mut a, &mut b, "prompt closed", |_, b| b.query_by_label("Accept").is_none());

        // An image from a verified contact arrives without a prompt and gets a
        // preview on both sides (beta decrypts it in memory).
        let png = root.join("photo.png");
        image::RgbaImage::from_fn(640, 360, |x, y| image::Rgba([(x % 256) as u8, (y % 256) as u8, 128, 255])).save(&png).unwrap();
        a.state_mut().apply(Action::SendFiles(vec![png]));
        let ready = |h: &Harness<BeamApp>| {
            let core = &h.state().core;
            let id = core.shared.lock().unwrap().state.messages.iter().rev().find(|m| matches!(&m.body, Body::File { name, .. } if name == "photo.png") && m.status == Status::Delivered).map(|m| m.id);
            id.is_some_and(|id| matches!(core.thumbs.cache.lock().unwrap().entries.get(&id), Some((Thumb::Ready(_), _))))
        };
        wait(&mut a, &mut b, "image previews", |a, b| ready(a) && ready(b));
        assert!(b.query_by_label("Accept").is_none(), "no prompt for a verified contact's image");

        // Contacts-only on beta. A stranger already waiting is refused when it's
        // switched on; a new stranger is refused before any prompt; alpha still gets through.
        let b_local: SocketAddr = format!("127.0.0.1:{}", b.state().core.me.port).parse().unwrap();
        let stranger_send = move || {
            let stranger = beam_proto::identity::IdentityKeypair::generate();
            net::send(&stranger, &b_key, &[b_local], "Stranger", 0, &Payload::Text("hi".into()), &AtomicU64::new(0), &|| ())
        };
        let waiting = thread::spawn(stranger_send);
        wait(&mut a, &mut b, "stranger's prompt", |_, b| b.query_by_label("Accept").is_some());
        // The modal blocks the checkbox behind it, so send the action it produces.
        b.state_mut().apply(Action::SetContactsOnly(true));
        wait(&mut a, &mut b, "prompt withdrawn", |_, b| b.query_by_label("Accept").is_none());
        let err = waiting.join().unwrap().unwrap_err().to_string();
        assert!(err.contains("only accepts known contacts"), "{err}");
        assert!(b.state().core.shared.lock().unwrap().state.only_accept_from_contacts);
        let err = stranger_send().unwrap_err().to_string();
        assert!(err.contains("only accepts known contacts"), "{err}");
        b.step();
        assert!(b.query_by_label("Accept").is_none(), "no prompt for a blocked stranger");

        // A verified contact's text needs no prompt.
        a.state_mut().apply(Action::SendText("still allowed".into()));
        wait(&mut a, &mut b, "contact delivery", |_, b| b.query_by_label_contains("still allowed").is_some());
        // With no prompt open, the real checkbox turns the policy off again.
        b.get_by_label("Only accept from contacts").click();
        wait(&mut a, &mut b, "policy off", |_, b| !b.state().core.shared.lock().unwrap().state.only_accept_from_contacts);

        // Files filter hides the text message but keeps the file.
        b.get_by_label("Files").click();
        b.step();
        b.step();
        assert!(b.query_by_label_contains("hello beta").is_none());
        assert!(b.query_by_label_contains("File: report.txt").is_some());

        // Stored file and history are encrypted at rest, and decrypt correctly.
        let stored = root.join("beta/files/report.txt.beam");
        assert!(!std::fs::read(&stored).unwrap().windows(17).any(|w| w == b"quarterly numbers"));
        let master = b.state().core.profile.master;
        let out = root.join("restored.txt");
        container::decrypt(&stored, &master, &out).unwrap();
        assert!(std::fs::read(&out).unwrap() == data);
        let state_blob = std::fs::read(root.join("beta/state.bin")).unwrap();
        assert!(!state_blob.windows(10).any(|w| w == b"hello beta"));
        let state = beam_proto::crypto::open_blob(&master, &state_blob).unwrap();
        assert!(String::from_utf8_lossy(&state).contains("hello beta"));

        // Spoof and collision regression, on alpha. A different key using beta's
        // name gets its own warned row; a copied beta beacon with a wrong address
        // can't redirect sends or change what's saved.
        let fake = beam_proto::identity::IdentityKeypair::generate();
        let spoof = |key, addr: &str| Peer { name: b_name.clone(), key, addr: addr.parse().unwrap(), last_seen: Instant::now() };
        let b_id = b_key.peer_id();
        {
            let core = &a.state().core;
            core.peers.lock().unwrap().insert(fake.peer_id(), spoof(*fake.public(), "127.0.0.1:9"));
            core.peers.lock().unwrap().insert(b_id.clone(), spoof(b_key, "127.0.0.1:9"));
        }
        a.step();
        a.step();
        assert!(a.query_by_label_contains(&format!("{b_name} · {}", key_tag(fake.public()))).is_some());
        assert!(a.query_by_label_contains("different key").is_some());
        {
            let core = &a.state().core;
            let s = core.shared.lock().unwrap();
            assert_eq!(s.state.contacts.len(), 1, "beacons never create contacts");
            assert_eq!(s.state.pinned(&b_key).unwrap().addr, b_addr, "beacons never move a pin");
            let beacon = core.online(&b_id).unwrap();
            let plan = s.state.dial_plan(&b_id, Some((&beacon.key, beacon.addr, &beacon.name))).unwrap();
            assert_eq!(plan.addrs[0], b_addr.unwrap(), "the authenticated endpoint is dialled first");
            assert_eq!(plan.key, b_key);
        }
        a.state().core.peers.lock().unwrap().remove(&fake.peer_id());

        // Removing alpha on beta deletes the history and the received file.
        b.get_by_label("Remove").click();
        wait(&mut a, &mut b, "remove dialog", |_, b| b.query_by_label_contains("delete history").is_some());
        b.get_by_label_contains("delete history").click();
        b.step();
        b.step();
        assert!(b.state().core.shared.lock().unwrap().state.messages.is_empty());
        assert!(!stored.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    /// At the smallest window size, with the long upgrade notice showing, the
    /// top bar wraps instead of pushing controls off the edge.
    #[test]
    fn top_bar_fits_a_narrow_window() {
        let root = std::env::temp_dir().join(format!("beam-ui-narrow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (profile, state, _) = Profile::open_with("narrow", &root.join("narrow"), [7; 16]).unwrap();
        let width = 680.0;
        let mut app = Harness::builder()
            .with_size((width, 420.0))
            .build_eframe(|cc| BeamApp::new(cc, profile, state, Some(beam_store::UPGRADE_NOTICE.to_string())));
        app.step();
        app.step();
        for label in ["Only accept from contacts", "Dismiss"] {
            let r = app.get_by_label(label).rect();
            assert!(r.max.x <= width, "{label} ends at x = {}, past the window's {width}", r.max.x);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    type Apps = [Harness<'static, BeamApp>; 3];

    /// Steps all three apps until `done` holds, or panics after 30 s.
    fn wait3(h: &mut Apps, what: &str, done: impl Fn(&Apps) -> bool) {
        let end = Instant::now() + Duration::from_secs(30);
        while !done(h) {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            for app in h.iter_mut() {
                app.step();
            }
            thread::sleep(Duration::from_millis(30));
        }
    }

    /// Steps all three apps for a few frames, so a dialog that just appeared
    /// (or just closed) has finished fading and takes input.
    fn settle(h: &mut Apps) {
        for _ in 0..10 {
            for app in h.iter_mut() {
                app.step();
            }
        }
    }

    fn state_of<R>(h: &Harness<BeamApp>, f: impl FnOnce(&State) -> R) -> R {
        f(&h.state().core.shared.lock().unwrap().state)
    }

    #[test]
    fn three_apps_share_a_room() {
        let _net = NETWORK.lock().unwrap_or_else(|e| e.into_inner());
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("beam-ui-room-{pid}"));
        let _ = std::fs::remove_dir_all(&root);
        let mut h: Apps = [instance("room-a", &root), instance("room-b", &root), instance("room-c", &root)];
        let [a_name, b_name, c_name] = ["room-a", "room-b", "room-c"].map(|t| format!("KT {t} {pid}"));
        let a_id = h[0].state().core.me.id.clone();

        // Alpha creates the room through the dialog, picking both others.
        wait3(&mut h, "discovery", |h| h[0].query_by_label_contains(&b_name).is_some() && h[0].query_by_label_contains(&c_name).is_some());
        h[0].get_by_label("New room…").click();
        wait3(&mut h, "the new room dialog", |h| h[0].query_by_label("Room name:").is_some());
        settle(&mut h);
        let field = h[0].get_by_label("Room name:");
        field.focus();
        field.type_text("Design team");
        h[0].step();
        h[0].get_by_role_and_label(Role::CheckBox, &b_name).click();
        h[0].step();
        h[0].get_by_role_and_label(Role::CheckBox, &c_name).click();
        h[0].step();
        h[0].get_by_label("Create room").click();
        wait3(&mut h, "the room, with the dialog gone", |h| {
            h[0].query_by_label_contains("room · 3 members").is_some() && h[0].query_by_label("Room name:").is_none()
        });
        let room = state_of(&h[0], |s| s.rooms[0].clone());
        assert_eq!((room.name.as_str(), room.members.len()), ("Design team", 3));

        // A message to the room: both others are asked to join.
        // Until the dialog has faded out it still takes the keyboard.
        settle(&mut h);
        h[0].get_by_role(Role::MultilineTextInput).focus();
        h[0].step();
        h[0].get_by_role(Role::MultilineTextInput).type_text("hello room");
        h[0].step();
        assert_eq!(h[0].state().draft, "hello room");
        h[0].get_by_label("Send").click();
        h[0].step();
        wait3(&mut h, "join prompts", |h| h[1..].iter().all(|x| x.query_by_label("Join and accept").is_some()));
        settle(&mut h);
        for x in &h[1..] {
            assert!(x.query_by_label_contains(&format!("{a_name} added you to Design team")).is_some());
            assert!(x.query_by_label_contains("hello room").is_none(), "nothing arrives before joining");
        }
        for x in &h[1..] {
            x.get_by_label("Join and accept").click();
        }
        wait3(&mut h, "delivered to both", |h| h[0].query_by_label_contains("Delivered to 2 of 2").is_some());

        // A file still asks, now as a member of the room.
        let src = root.join("brief.txt");
        std::fs::write(&src, b"room brief ".repeat(5000)).unwrap();
        h[0].state_mut().apply(Action::SendFiles(vec![src]));
        wait3(&mut h, "file prompts", |h| h[1..].iter().all(|x| x.query_by_label("Accept").is_some()));
        settle(&mut h);
        for x in &h[1..] {
            assert!(x.query_by_label_contains("in Design team").is_some());
            x.get_by_label("Accept").click();
        }
        wait3(&mut h, "file delivered to both", |h| h[0].query_all_by_label_contains("Delivered to 2 of 2").count() == 2);

        // Each receiver sees both in the room, under the sender's name, and none in a 1:1 chat.
        for i in 1..3 {
            h[i].get_by_label_contains("room · 3 members").click();
            wait3(&mut h, "room view", |h| h[i].query_by_label_contains("hello room").is_some() && h[i].query_by_label_contains("File: brief.txt").is_some());
            assert_eq!(h[i].query_all_by_label(&a_name).count(), 2, "each bubble names its sender");
            state_of(&h[i], |s| {
                let mine: Vec<&Message> = s.messages.iter().filter(|m| m.is_in_room(&room.id)).collect();
                assert_eq!(mine.len(), 2);
                assert!(mine.iter().all(|m| m.peer == a_id && m.status == Status::Delivered));
                assert!(!s.messages.iter().any(|m| m.is_direct_with(&a_id)));
                assert_eq!(s.room(&room.id).unwrap().members.len(), 3);
            });
        }
        // The Files filter works in a room as in a 1:1 conversation.
        h[1].get_by_label("Files").click();
        h[1].step();
        h[1].step();
        assert!(h[1].query_by_label_contains("hello room").is_none());
        assert!(h[1].query_by_label_contains("File: brief.txt").is_some());

        // Beta leaves. Its copy and the stored file go, and later offers are declined.
        h[1].get_by_label("Leave room").click();
        wait3(&mut h, "leave dialog", |h| h[1].query_by_label("Leave and delete history").is_some());
        settle(&mut h);
        h[1].get_by_label("Leave and delete history").click();
        h[1].step();
        state_of(&h[1], |s| {
            assert!(s.room(&room.id).is_none() && s.has_left(&room.id));
            assert!(s.messages.is_empty());
        });
        assert!(std::fs::read_dir(root.join("room-b/files")).unwrap().next().is_none(), "the received file is deleted");

        // Alpha's room also gets a member who has never been online: missed, not failed.
        let ghost = beam_proto::identity::IdentityKeypair::generate().peer_id();
        h[0].state().core.shared.lock().unwrap().state.room_mut(&room.id).unwrap().members.push(Member { id: ghost.clone(), name: "Ghost".into() });
        h[0].state_mut().apply(Action::SendText("after beta left".into()));
        // Gamma is a member, so text needs no prompt; beta declines without asking.
        wait3(&mut h, "results", |h| {
            state_of(&h[0], |s| s.messages.last().unwrap().status != Status::Waiting && s.messages.last().unwrap().status != Status::Transferring)
                && h[2].query_by_label_contains("after beta left").is_some()
        });
        assert!(h[1].query_by_label("Accept").is_none() && h[2].query_by_label("Accept").is_none(), "nobody was asked");
        let b_id = h[1].state().core.me.id.clone();
        let c_id = h[2].state().core.me.id.clone();
        state_of(&h[0], |s| {
            let m = s.messages.last().unwrap();
            let of = |id: &str| m.deliveries.iter().find(|d| d.member == id).unwrap().status.clone();
            assert_eq!((of(&b_id), of(&c_id), of(&ghost)), (Status::Declined, Status::Delivered, Status::Offline));
            assert_eq!((m.status.clone(), m.delivered()), (Status::Delivered, (1, 3)));
        });
        wait3(&mut h, "summary", |h| h[0].query_by_label_contains("Delivered to 1 of 3").is_some());
        h[0].get_all_by_label("Who got it").last().unwrap().click();
        wait3(&mut h, "who got it", |h| h[0].query_by_label("Ghost: missed: offline").is_some());
        assert!(h[0].query_by_label(&format!("{b_name}: declined (unconfirmed)")).is_some());
        assert!(h[0].query_by_label(&format!("{c_name}: delivered")).is_some());

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Six-digit pairing through the UI: beta shows a code, alpha types it.
    /// A wrong code costs an attempt; the right one verifies both sides, even
    /// with contacts-only on, and the next transfer is from a verified contact.
    #[test]
    fn pairing_with_a_code_verifies_both_devices() {
        let _net = NETWORK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("beam-ui-pair-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (mut a, mut b) = (instance("pa", &root), instance("pb", &root));
        let (a_name, b_name) = (format!("KT pa {}", std::process::id()), format!("KT pb {}", std::process::id()));
        let key_of = |h: &Harness<BeamApp>| *h.state().core.profile.identity.public();
        let (a_key, b_key) = (key_of(&a), key_of(&b));
        let notice = |h: &Harness<BeamApp>| h.state().core.shared.lock().unwrap().notice.clone().unwrap_or_default();

        b.state_mut().apply(Action::SetContactsOnly(true));
        wait(&mut a, &mut b, "discovery", |a, b| a.query_by_label_contains(&b_name).is_some() && b.query_by_label_contains(&a_name).is_some());

        // Beta opens alpha, clicks Verify and shows its code. Apps from earlier
        // tests are still beaconing, and a new peer in the list can move a
        // button between finding it and the click landing, so these clicks
        // repeat until the state changes. They stop on the state, not the
        // dialog, because a dialog appears a frame later and another click
        // would hit its backdrop and close it.
        let a_chat = Chat::Peer(a.state().core.me.id.clone());
        wait(&mut a, &mut b, "beta to open alpha", |_, b| {
            b.state().selected.as_ref() == Some(&a_chat) || {
                b.get_by_label_contains(&a_name).click();
                false
            }
        });
        wait(&mut a, &mut b, "beta's verify dialog", |_, b| {
            b.state().pair_entry.is_some() || {
                if let Some(n) = b.query_by_label("Verify") {
                    n.click();
                }
                false
            }
        });
        wait(&mut a, &mut b, "beta's code", |_, b| {
            b.state().showing_code || {
                if let Some(n) = b.query_by_label("Show your code") {
                    n.click();
                }
                false
            }
        });
        let code = b.state().core.pairing.lock().unwrap().as_ref().unwrap().code().to_string();
        let shown = format!("{} {}", &code[..3], &code[3..]);
        wait(&mut a, &mut b, "the code on screen", |_, b| b.query_by_label(&shown).is_some());

        // Alpha picks beta and types a wrong code first.
        let b_chat = Chat::Peer(b.state().core.me.id.clone());
        wait(&mut a, &mut b, "alpha to open beta", |a, _| {
            a.state().selected.as_ref() == Some(&b_chat) || {
                a.get_by_label_contains(&b_name).click();
                false
            }
        });
        wait(&mut a, &mut b, "the verify button", |a, _| a.query_by_label("Verify").is_some());
        let wrong = if code == "000000" { "111111" } else { "000000" };
        for typed in [wrong, code.as_str()] {
            // A closing dialog fades out and blocks clicks until it's gone.
            wait(&mut a, &mut b, "the old dialog to close", |a, _| a.query_by_label("Pair").is_none());
            a.get_by_label("Verify").click();
            // Wait on the state: a closing dialog fades out and stays findable for a few frames.
            wait(&mut a, &mut b, "the verify dialog", |a, _| a.state().pair_entry.is_some() && a.query_by_label("Pair").is_some());
            a.state_mut().pair_entry.as_mut().unwrap().2 = typed.into();
            a.step();
            a.get_by_label("Pair").click();
            if typed == wrong {
                wait(&mut a, &mut b, "the wrong code to fail", |a, b| notice(a).contains("didn't match") && notice(b).contains("wrong pairing code"));
                assert_eq!(b.state().core.pairing.lock().unwrap().as_ref().unwrap().attempts_left(), pairing::MAX_ATTEMPTS - 1);
                assert!(a.state().core.shared.lock().unwrap().state.contacts.is_empty(), "a failed pairing saves nothing");
                assert!(b.state().core.shared.lock().unwrap().state.contacts.is_empty());
            }
        }
        wait(&mut a, &mut b, "both sides to pair", |a, b| notice(a).contains("verified") && notice(b).contains("verified"));

        // Both pinned and verified; the code is gone and its dialog closed.
        let (on_a, on_b) = {
            let sa = a.state().core.shared.lock().unwrap().state.pinned(&b_key).cloned().unwrap();
            let sb = b.state().core.shared.lock().unwrap().state.pinned(&a_key).cloned().unwrap();
            (sa, sb)
        };
        assert!(on_a.verified && on_b.verified);
        assert_eq!(on_a.addr.map(|x| x.port()), Some(b.state().core.me.port), "the dialling side saves the address it reached");
        assert_eq!(on_b.addr, None, "the showing side only saw an outgoing port");
        assert!(b.state().core.pairing.lock().unwrap().is_none());
        wait(&mut a, &mut b, "the code dialog to close and alpha to show Verified", |a, b| {
            b.state().pair_entry.is_none() && a.query_by_label("Verified").is_some()
        });

        // An ordinary transfer afterwards: contacts-only lets the verified contact through.
        // The entry dialog's field had focus; moving it takes a frame.
        a.get_by_role(Role::MultilineTextInput).click();
        a.step();
        a.step();
        a.get_by_role(Role::MultilineTextInput).type_text("paired hello");
        a.step();
        assert_eq!(a.state().draft, "paired hello");
        a.get_by_label("Send").click();
        wait(&mut a, &mut b, "delivery without a prompt", |a, _| a.query_by_label_contains("Delivered").is_some());
        assert!(b.query_by_label("Accept").is_none());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verified_contacts_skip_the_prompt_only_for_text_and_media() {
        let offer = |kind: OfferKind, size: u64| Offer { from_id: String::new(), from_name: String::new(), kind, size, port: 0, room: None, relay: None };
        let file = |name: &str, size| offer(OfferKind::File { name: name.into() }, size);
        assert!(skips_prompt(&offer(OfferKind::Text, 10)));
        for name in ["a.PNG", "b.jpg", "c.mp4", "d.mov", "e.mp3", "f.m4a", "g.flac"] {
            assert!(skips_prompt(&file(name, AUTO_MEDIA_MAX)), "{name}");
        }
        assert!(!skips_prompt(&file("big.mp4", AUTO_MEDIA_MAX + 1)));
        for name in ["notes.txt", "app.dmg", "photo", "script.sh"] {
            assert!(!skips_prompt(&file(name, 10)), "{name}");
        }
    }

    /// One HTTP request to a local discovery server. Returns the response body.
    fn http(server: SocketAddr, method: &str, path: &str, body: &str) -> String {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(server).unwrap();
        write!(s, "{method} {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp.split_once("\r\n\r\n").unwrap().1.to_string()
    }

    #[test]
    fn finds_people_through_the_discovery_server() {
        let _net = NETWORK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: no other test reads or writes this variable. It keeps the app from
        // asking the real router to open a port.
        unsafe { std::env::set_var("BEAM_NO_PORT_MAPPING", "1") };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let http_server = Arc::new(tiny_http::Server::from_listener(listener, None).unwrap());
        thread::spawn(move || beam_server::serve(http_server, Arc::new(beam_server::Registry::new(Duration::from_secs(60)))));

        // A device only the server knows about: no LAN beacon.
        let far = beam_proto::identity::IdentityKeypair::generate();
        let far_name = format!("KT far {}", std::process::id());
        let body = serde_json::json!({"id": far.peer_id(), "static_pub": far.public().to_hex(), "name": far_name, "port": 9});
        assert!(http(server, "POST", "/v1/register", &body.to_string()).contains("ttl_secs"));

        let root = std::env::temp_dir().join(format!("beam-ui-server-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (profile, mut state, _) = Profile::open_with("gamma", &root.join("gamma"), [9; 16]).unwrap();
        state.my_name = format!("KT gamma {}", std::process::id());
        state.discovery_server = Some(format!("http://{server}"));
        let (my_id, my_key) = (state.my_id.clone(), profile.identity.public().to_hex());
        let mut app = Harness::builder().with_size((1000.0, 700.0)).build_eframe(|cc| BeamApp::new(cc, profile, state, None));

        let step_until = |app: &mut Harness<BeamApp>, what: &str, done: &dyn Fn(&Harness<BeamApp>) -> bool| {
            let end = Instant::now() + Duration::from_secs(15);
            while !done(app) {
                assert!(Instant::now() < end, "timed out waiting for {what}");
                app.step();
                thread::sleep(Duration::from_millis(50));
            }
        };
        // The app registers itself, with its key.
        step_until(&mut app, "registration", &|_| {
            let list = http(server, "GET", "/v1/peers", "");
            list.contains(&my_id) && list.contains(&my_key)
        });
        step_until(&mut app, "the status line", &|app| app.query_by_label_contains("Listed as 127.0.0.1").is_some());
        // The far device shows up, marked as found over the internet.
        step_until(&mut app, "the far device", &|app| app.query_by_label_contains("online over the internet").is_some());
        assert!(app.query_by_label_contains(&far_name).is_some());
        assert!(app.state().core.via_server(&far.peer_id()));

        // Switching it off drops the list and saves the setting.
        app.get_by_label("Find people over the internet").click();
        step_until(&mut app, "the far device to go", &|app| app.query_by_label_contains(&far_name).is_none());
        assert!(app.state().core.shared.lock().unwrap().state.discovery_server.is_none());

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Quitting removes the router's forward, though the thread holding it never ends.
    #[test]
    fn quitting_removes_the_port_forward() {
        let _net = NETWORK.lock().unwrap_or_else(|e| e.into_inner());
        let (gateway, router) = beam_proto::port_mapping::fake_gateway([198, 51, 100, 4], 0);
        // SAFETY: only these tests touch this variable, under NETWORK. It points the
        // app's port mapping at the fake router, never the real one.
        unsafe { std::env::set_var("BEAM_NATPMP_GATEWAY", gateway.to_string()) };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let http_server = Arc::new(tiny_http::Server::from_listener(listener, None).unwrap());
        thread::spawn(move || beam_server::serve(http_server, Arc::new(beam_server::Registry::new(Duration::from_secs(60)))));

        let root = std::env::temp_dir().join(format!("beam-ui-quit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (profile, mut state, _) = Profile::open_with("delta", &root.join("delta"), [10; 16]).unwrap();
        state.my_name = format!("KT delta {}", std::process::id());
        state.discovery_server = Some(format!("http://{server}"));
        let mut app = Harness::builder().with_size((1000.0, 700.0)).build_eframe(|cc| BeamApp::new(cc, profile, state, None));

        let end = Instant::now() + Duration::from_secs(15);
        while app.state().core.port_mapper.lock().unwrap().as_ref().and_then(|m| m.current()).is_none() {
            assert!(Instant::now() < end, "the router never forwarded the port");
            app.step();
            thread::sleep(Duration::from_millis(50));
        }
        eframe::App::on_exit(app.state_mut());
        unsafe { std::env::remove_var("BEAM_NATPMP_GATEWAY") };

        let seen = router.join().unwrap();
        assert_eq!(&seen.last().unwrap()[8..12], &[0; 4], "quitting removes the forward");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A profile with 3,000 messages, 300 of them images, scrolled from the
    /// bottom to the top. Frames stay short, the shared lock is never held for
    /// long, previews and textures stay bounded, and a change doesn't wait for
    /// its save, which still reaches disk, on exit too.
    #[test]
    fn a_long_history_scrolls_without_stalling() {
        let root = std::env::temp_dir().join(format!("beam-ui-long-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (profile, mut state, _) = Profile::open_with("long", &root.join("long"), [11; 16]).unwrap();
        let png = root.join("photo.png");
        image::RgbaImage::from_fn(1024, 768, |x, y| image::Rgba([(x % 256) as u8, (y % 256) as u8, 128, 255])).save(&png).unwrap();
        let size = std::fs::metadata(&png).unwrap().len();
        let peer = beam_proto::identity::IdentityKeypair::generate().peer_id();
        for i in 0..3000 {
            let body = if i % 10 == 0 {
                Body::File { name: format!("photo-{i}.png"), size, stored: None, source: Some(png.clone()) }
            } else {
                Body::Text(format!("message {i}. {}", "lorem ipsum ".repeat(i % 40)))
            };
            state.new_message(&peer, i % 3 == 0, body, Status::Delivered);
        }
        let mut app = Harness::builder().with_size((1000.0, 700.0)).build_eframe(|cc| BeamApp::new(cc, profile, state, None));
        app.step();
        let textures_before = app.ctx.tex_manager().read().num_allocated();

        // A change returns without waiting for the save. Exiting saves it straight away.
        let saved = |h: &Harness<BeamApp>| {
            let blob = std::fs::read(root.join("long/state.bin")).unwrap();
            let json = beam_proto::crypto::open_blob(&h.state().core.profile.master, &blob).unwrap();
            serde_json::from_slice::<serde_json::Value>(&json).unwrap()["my_name"].as_str().unwrap().to_string()
        };
        let t = Instant::now();
        app.state().core.update(|s| s.state.my_name = "renamed".into());
        let update_took = t.elapsed();
        eframe::App::on_exit(app.state_mut());
        assert_eq!(saved(&app), "renamed");
        // Without an exit, the save thread writes it shortly after.
        app.state().core.update(|s| s.state.my_name = "renamed again".into());
        let end = Instant::now() + Duration::from_secs(10);
        while saved(&app) != "renamed again" {
            assert!(Instant::now() < end, "timed out waiting for the save");
            thread::sleep(Duration::from_millis(20));
        }

        // A thread that takes the shared lock as transfers do, timing each wait.
        let shared = app.state().core.shared.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let worst_wait = {
            let stop = stop.clone();
            thread::spawn(move || {
                let mut worst = Duration::ZERO;
                while !stop.load(Ordering::Relaxed) {
                    let t = Instant::now();
                    drop(shared.lock().unwrap());
                    worst = worst.max(t.elapsed());
                    thread::sleep(Duration::from_millis(2));
                }
                worst
            })
        };

        app.state_mut().selected = Some(Chat::Peer(peer));
        app.hover_at(egui::pos2(350.0, 400.0));
        let t = Instant::now();
        while app.query_by_label_contains("message 2999.").is_none() {
            assert!(t.elapsed() < Duration::from_secs(10), "timed out opening the conversation");
            app.step();
        }
        let open_took = t.elapsed();
        // Scroll to the top, 600 points a frame.
        let (mut frames, mut most_thumbs, mut most_textures) = (Vec::new(), 0, 0);
        while app.query_by_label_contains("message 1.").is_none() {
            assert!(frames.len() < 3000, "never reached the top");
            app.event(egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, 600.0),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
                modifiers: egui::Modifiers::NONE,
            });
            let t = Instant::now();
            app.step();
            frames.push(t.elapsed());
            most_thumbs = most_thumbs.max(app.state().core.thumbs.cache.lock().unwrap().entries.len());
            most_textures = most_textures.max(app.ctx.tex_manager().read().num_allocated());
        }
        // The previews at the top still load.
        let first_image = app.state().core.shared.lock().unwrap().state.messages[0].id;
        let end = Instant::now() + Duration::from_secs(10);
        while !matches!(app.state().core.thumbs.cache.lock().unwrap().entries.get(&first_image), Some((Thumb::Ready(_), _))) {
            assert!(Instant::now() < end, "timed out waiting for the first preview");
            app.step();
            thread::sleep(Duration::from_millis(10));
        }
        stop.store(true, Ordering::Relaxed);
        let worst_wait = worst_wait.join().unwrap();

        let scrolled = frames.len();
        frames.sort();
        let (median, p95, slowest) = (frames[scrolled / 2], frames[scrolled * 95 / 100], frames[scrolled - 1]);
        eprintln!(
            "long history: update {update_took:?}, open {open_took:?}, {scrolled} frames to the top, median {median:?}, p95 {p95:?}, \
             slowest {slowest:?}, longest lock wait {worst_wait:?}, previews at most {most_thumbs}, textures at most {most_textures} ({textures_before} before)"
        );
        assert!(update_took < Duration::from_millis(20), "a change waited {update_took:?}");
        assert!(p95 < Duration::from_millis(50) && slowest < Duration::from_millis(500), "p95 {p95:?}, slowest {slowest:?}");
        assert!(worst_wait < Duration::from_millis(100), "the shared lock was held for {worst_wait:?}");
        assert!(most_thumbs <= MAX_THUMBS, "{most_thumbs} previews kept");
        assert!(most_textures <= textures_before + MAX_THUMBS + PREVIEW_WORKERS, "{most_textures} textures");

        let _ = std::fs::remove_dir_all(&root);
    }
}
