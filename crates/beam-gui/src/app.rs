use beam_proto::container;
use beam_proto::discovery::{self, Me, Peer, Peers, PEER_TIMEOUT};
use beam_proto::net::{self, Offer, OfferKind, Payload, Received, SendOutcome};
use beam_store::{now_secs, Body, Message, Profile, State, Status};
use eframe::egui::{self, Align, Color32, Layout, RichText};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const GREEN: Color32 = Color32::from_rgb(80, 190, 100);
const GRAY: Color32 = Color32::from_rgb(120, 120, 120);
const RED: Color32 = Color32::from_rgb(220, 80, 80);
const AMBER: Color32 = Color32::from_rgb(210, 150, 60);

/// An offer waiting for the user to accept or decline.
struct Incoming {
    id: u64,
    offer: Offer,
    reply: mpsc::Sender<bool>,
}

struct Shared {
    state: State,
    incoming: VecDeque<Incoming>,
    /// Live byte counters for transfers in progress, by message id, with the time bytes started moving.
    progress: HashMap<u64, (Arc<AtomicU64>, Instant)>,
    notice: Option<String>,
}

/// Everything background threads need. Cheap to clone.
#[derive(Clone)]
struct Core {
    profile: Arc<Profile>,
    shared: Arc<Mutex<Shared>>,
    me: Arc<Me>,
    peers: Peers,
    egui: egui::Context,
    /// Image previews by message id.
    thumbs: Arc<Mutex<HashMap<u64, Thumb>>>,
}

enum Thumb {
    Loading,
    Ready(egui::TextureHandle),
    /// Not decodable (e.g. HEIC) or too large; shown as a plain file.
    Failed,
}

const PREVIEW: egui::Vec2 = egui::vec2(260.0, 180.0);
const PREVIEW_MAX_BYTES: u64 = 100 << 20;

impl Core {
    /// Mutates shared state, then saves it (encrypted) and repaints.
    fn update<R>(&self, f: impl FnOnce(&mut Shared) -> R) -> R {
        let mut s = self.shared.lock().unwrap();
        let r = f(&mut s);
        if let Err(e) = self.profile.save(&s.state) {
            s.notice = Some(format!("Could not save history: {e}"));
        }
        drop(s);
        self.egui.request_repaint();
        r
    }

    fn notice(&self, msg: String) {
        self.shared.lock().unwrap().notice = Some(msg);
        self.egui.request_repaint();
    }

    fn online(&self, id: &str) -> Option<Peer> {
        self.peers.lock().unwrap().get(id).filter(|p| p.last_seen.elapsed() < PEER_TIMEOUT).cloned()
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Filter {
    All,
    Messages,
    Files,
}

enum Action {
    Select(String),
    AskRemove(String),
    Remove(String),
    SendText(String),
    SendFiles(Vec<PathBuf>),
    Open(u64),
    SaveCopy(u64),
    Reveal(PathBuf),
    OpenPath(PathBuf),
    OpenFolder,
    AddIp,
    Decide(bool),
}

pub struct BeamApp {
    core: Core,
    name_edit: String,
    selected: Option<String>,
    filter: Filter,
    draft: String,
    ip_edit: String,
    confirm_remove: Option<String>,
}

impl BeamApp {
    pub fn new(cc: &eframe::CreationContext<'_>, profile: Profile, state: State, warning: Option<String>) -> Self {
        let listener = TcpListener::bind("0.0.0.0:0").expect("cannot open a TCP port");
        let me = Arc::new(Me {
            id: state.my_id.clone(),
            name: Mutex::new(state.my_name.clone()),
            port: listener.local_addr().unwrap().port(),
        });
        let name_edit = state.my_name.clone();
        let core = Core {
            profile: Arc::new(profile),
            shared: Arc::new(Mutex::new(Shared { state, incoming: VecDeque::new(), progress: HashMap::new(), notice: warning })),
            me,
            peers: Arc::default(),
            egui: cc.egui_ctx.clone(),
            thumbs: Arc::default(),
        };

        let c = core.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let c = c.clone();
                thread::spawn(move || handle_incoming(c, stream));
            }
        });

        let (targets, seen) = (core.clone(), core.clone());
        let started = discovery::start(
            core.me.clone(),
            core.peers.clone(),
            move || {
                let s = targets.shared.lock().unwrap();
                let mut ips: Vec<IpAddr> = s.state.contacts.iter().filter_map(|c| c.addr.map(|a| a.ip())).collect();
                ips.extend(&s.state.manual_ips);
                ips
            },
            move |id, peer| {
                // Keep saved contacts' names and addresses current.
                let known = seen.shared.lock().unwrap().state.contact(id).map(|c| (c.name.clone(), c.addr));
                if let Some((name, addr)) = known {
                    if name != peer.name || addr != Some(peer.addr) {
                        seen.update(|s| s.state.upsert_contact(id, &peer.name, Some(peer.addr)));
                    }
                }
                if !seen.peers.lock().unwrap().contains_key(id) {
                    seen.egui.request_repaint();
                }
            },
        );
        if let Err(e) = started {
            core.notice(format!("Discovery unavailable: {e}"));
        }

        BeamApp { core, name_edit, selected: None, filter: Filter::All, draft: String::new(), ip_edit: String::new(), confirm_remove: None }
    }

    fn people_panel(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.add_space(6.0);
        ui.heading("People");
        ui.add_space(4.0);

        // Saved contacts, plus anyone online who isn't a contact yet: (id, name, online, saved).
        let mut rows: Vec<(String, String, bool, bool)> = {
            let s = self.core.shared.lock().unwrap();
            let mut rows: Vec<_> =
                s.state.contacts.iter().map(|c| (c.id.clone(), c.name.clone(), self.core.online(&c.id).is_some(), true)).collect();
            for (id, p) in self.core.peers.lock().unwrap().iter() {
                if p.last_seen.elapsed() < PEER_TIMEOUT && s.state.contact(id).is_none() {
                    rows.push((id.clone(), p.name.clone(), true, false));
                }
            }
            rows
        };
        rows.sort_by(|a, b| b.2.cmp(&a.2).then(a.1.to_lowercase().cmp(&b.1.to_lowercase())));

        if rows.is_empty() {
            ui.weak("Looking for devices running Beam…");
            ui.add(egui::Spinner::new());
        }
        egui::ScrollArea::vertical().auto_shrink([false, true]).max_height(ui.available_height() - 90.0).show(ui, |ui| {
            for (id, name, online, saved) in rows {
                let selected = self.selected.as_deref() == Some(&id);
                ui.horizontal(|ui| {
                    let status = if online { "online" } else { "offline" };
                    let label = format!("      {name}\n      {status}{}", if saved { "" } else { " · new" });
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
    }

    fn conversation(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let Some(peer_id) = self.selected.clone() else {
            ui.centered_and_justified(|ui| ui.weak("Pick someone on the right to start a conversation."));
            return;
        };
        let online = self.core.online(&peer_id);
        let saved_name = self.core.shared.lock().unwrap().state.contact(&peer_id).map(|c| c.name.clone());
        let name = saved_name.or_else(|| online.as_ref().map(|p| p.name.clone())).unwrap_or_else(|| "Unknown".into());

        egui::Panel::top("conv_header").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading(&name);
                let (c, t) = if online.is_some() { (GREEN, "online") } else { (GRAY, "offline") };
                let (dot, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 5.0, c);
                ui.colored_label(c, t);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Show received files in Finder").clicked() {
                        actions.push(Action::OpenFolder);
                    }
                });
            });
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.filter, Filter::All, "All");
                ui.selectable_value(&mut self.filter, Filter::Messages, "Messages");
                ui.selectable_value(&mut self.filter, Filter::Files, "Files");
            });
            ui.add_space(2.0);
        });

        egui::Panel::bottom("composer").show(ui, |ui| {
            ui.add_space(6.0);
            ui.add_enabled_ui(online.is_some(), |ui| {
                let hint = if online.is_some() { "Message (Cmd+Enter to send)" } else { "Offline. You can message them when they're back." };
                let edit = ui.add(egui::TextEdit::multiline(&mut self.draft).hint_text(hint).desired_rows(2).desired_width(f32::INFINITY));
                let hotkey = edit.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter) && i.modifiers.command);
                ui.horizontal(|ui| {
                    if (ui.button("Send").clicked() || hotkey) && !self.draft.trim().is_empty() {
                        actions.push(Action::SendText(std::mem::take(&mut self.draft).trim_end().to_string()));
                    }
                    if ui.button("Send file…").clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_files() {
                            actions.push(Action::SendFiles(paths));
                        }
                    }
                    ui.weak("or drop files onto the window");
                });
            });
            ui.add_space(6.0);
        });

        let s = self.core.shared.lock().unwrap();
        let msgs: Vec<&Message> = s
            .state
            .messages
            .iter()
            .filter(|m| m.peer == peer_id)
            .filter(|m| match (self.filter, &m.body) {
                (Filter::All, _) => true,
                (Filter::Messages, Body::Text(_)) => true,
                (Filter::Files, Body::File { .. }) => true,
                _ => false,
            })
            .collect();
        egui::ScrollArea::vertical().auto_shrink(false).stick_to_bottom(true).show(ui, |ui| {
            ui.add_space(6.0);
            if msgs.is_empty() {
                ui.weak(match self.filter {
                    Filter::Files => "No files yet.",
                    _ => "No messages yet. Everything you send is compressed and encrypted.",
                });
            }
            let max_w = (ui.available_width() * 0.7).max(240.0);
            for m in msgs {
                let layout = if m.outgoing { Layout::right_to_left(Align::TOP) } else { Layout::left_to_right(Align::TOP) };
                ui.with_layout(layout, |ui| {
                    let fill = if m.outgoing { Color32::from_rgb(30, 80, 140) } else { Color32::from_gray(50) };
                    egui::Frame::new().fill(fill).corner_radius(10.0).inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| {
                        ui.set_max_width(max_w);
                        ui.with_layout(Layout::top_down(Align::LEFT), |ui| bubble(ui, &self.core, m, s.progress.get(&m.id), actions));
                    });
                });
                ui.add_space(4.0);
            }
        });
    }

    fn approval_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let s = self.core.shared.lock().unwrap();
        let Some(req) = s.incoming.front() else { return };
        let what = match &req.offer.kind {
            OfferKind::Text => "a message".to_string(),
            OfferKind::File { name } => format!("\"{name}\" ({})", human_bytes(req.offer.size)),
        };
        let known = s.state.contact(&req.offer.from_id).is_some();
        egui::Modal::new(egui::Id::unique("incoming")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading("Incoming");
            ui.label(format!("{} wants to send you {what}.", req.offer.from_name));
            if !known {
                ui.weak("You haven't talked to this device before.");
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Decline").clicked() {
                    actions.push(Action::Decide(false));
                }
                if ui.button("Accept").clicked() {
                    actions.push(Action::Decide(true));
                }
            });
        });
    }

    fn remove_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(id) = self.confirm_remove.clone() else { return };
        let (name, files) = {
            let s = self.core.shared.lock().unwrap();
            let name = s.state.contact(&id).map(|c| c.name.clone()).unwrap_or_default();
            let files = s.state.messages.iter().filter(|m| m.peer == id && matches!(&m.body, Body::File { stored: Some(_), .. })).count();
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

    fn apply(&mut self, action: Action) {
        let core = self.core.clone();
        match action {
            Action::Select(id) => self.selected = Some(id),
            Action::AskRemove(id) => self.confirm_remove = Some(id),
            Action::Remove(id) => {
                self.confirm_remove = None;
                if self.selected.as_deref() == Some(&id) {
                    self.selected = None;
                }
                let files = core.update(|s| {
                    s.state.contacts.retain(|c| c.id != id);
                    let mut files = Vec::new();
                    s.state.messages.retain(|m| {
                        if m.peer != id {
                            return true;
                        }
                        if let Body::File { stored: Some(p), .. } = &m.body {
                            files.push(p.clone());
                        }
                        false
                    });
                    files
                });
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
            Action::Decide(accept) => {
                if let Some(req) = core.shared.lock().unwrap().incoming.pop_front() {
                    let _ = req.reply.send(accept);
                }
            }
        }
    }

    fn start_send(&mut self, payload: Payload) {
        let Some(peer_id) = self.selected.clone() else { return };
        let core = self.core.clone();
        let Some(peer) = core.online(&peer_id) else {
            core.notice("They went offline.".into());
            return;
        };
        let body = match &payload {
            Payload::Text(t) => Body::Text(t.clone()),
            Payload::File(p) => Body::File {
                name: p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                size: std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
                stored: None,
                source: Some(p.clone()),
            },
        };
        let progress = Arc::new(AtomicU64::new(0));
        let msg = core.update(|s| {
            s.state.upsert_contact(&peer_id, &peer.name, Some(peer.addr));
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
            let envelope = net::Envelope { from_id: &core.me.id, from_name: &name, from_port: core.me.port, room: None };
            let result = net::send(peer.addr, &envelope, &payload, &progress, &on_accept);
            core.update(|s| {
                let secs = s.progress.remove(&msg).map(|(_, t)| t.elapsed().as_secs_f64());
                if let Some(m) = s.state.message_mut(msg) {
                    m.status = match result {
                        Ok(SendOutcome::Delivered) => Status::Delivered,
                        Ok(SendOutcome::Declined) => Status::Declined,
                        Err(e) => Status::Failed(e.to_string()),
                    };
                    m.secs = secs;
                }
            });
        });
    }
}

impl eframe::App for BeamApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let mut actions = Vec::new();

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("Beam");
                ui.separator();
                ui.label("Your name:");
                if ui.text_edit_singleline(&mut self.name_edit).lost_focus() {
                    let name = self.name_edit.trim().to_string();
                    if !name.is_empty() && name != *self.core.me.name.lock().unwrap() {
                        *self.core.me.name.lock().unwrap() = name.clone();
                        self.core.update(|s| s.state.my_name = name);
                    }
                }
                ui.separator();
                ui.weak(format!("profile \"{}\" · port {} · history and files encrypted at rest", self.core.profile.name, self.core.me.port));
            });
            let notice = self.core.shared.lock().unwrap().notice.clone();
            if let Some(n) = notice {
                ui.horizontal(|ui| {
                    ui.colored_label(AMBER, n);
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

        for a in actions {
            self.apply(a);
        }

        let busy = !self.core.shared.lock().unwrap().progress.is_empty();
        ctx.request_repaint_after(if busy { Duration::from_millis(50) } else { Duration::from_secs(1) });
    }
}

fn bubble(ui: &mut egui::Ui, core: &Core, m: &Message, progress: Option<&(Arc<AtomicU64>, Instant)>, actions: &mut Vec<Action>) {
    let text_color = if m.outgoing { Color32::WHITE } else { ui.visuals().strong_text_color() };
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
                if let Some(src) = source {
                    if ui.small_button("Show original").clicked() {
                        actions.push(Action::Reveal(src.clone()));
                    }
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
        Status::Declined => ("Declined".into(), AMBER),
        Status::Failed(e) => (format!("Failed: {e}"), RED),
    };
    ui.label(RichText::new(format!("{} · {status}", age(m.at))).small().color(color));
}

fn is_image(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff")
}

/// Shows a fixed-size preview for image files; clicking it opens the full image.
/// Returns true if a preview is (or will be) shown. Decoding runs in the background;
/// received images are decrypted in memory, never written out in plaintext.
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

    let mut thumbs = core.thumbs.lock().unwrap();
    if !thumbs.contains_key(&m.id) {
        thumbs.insert(m.id, Thumb::Loading);
        let (core, id, stored, source) = (core.clone(), m.id, stored.clone(), source.clone());
        thread::spawn(move || {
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
            core.thumbs.lock().unwrap().insert(id, thumb.unwrap_or(Thumb::Failed));
            core.egui.request_repaint();
        });
    }

    let thumb = &thumbs[&m.id];
    if matches!(thumb, Thumb::Failed) {
        return false;
    }
    let (rect, resp) = ui.allocate_exact_size(PREVIEW, egui::Sense::click());
    ui.painter().rect_filled(rect, 6.0, Color32::from_gray(20));
    match thumb {
        Thumb::Ready(tex) => {
            let fitted = egui::Rect::from_center_size(rect.center(), fit(tex.resolution_vec2(), PREVIEW));
            egui::Image::new(tex).corner_radius(6.0).paint_at(ui, fitted);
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

fn handle_incoming(core: Core, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let Ok(offer) = net::read_offer(&mut stream) else { return };
    let _ = stream.set_read_timeout(None);

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let req_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel();
    core.shared.lock().unwrap().incoming.push_back(Incoming { id: req_id, offer: offer.clone(), reply: tx });
    core.egui.request_repaint();
    // A request nobody answers within two minutes counts as declined.
    if !rx.recv_timeout(Duration::from_secs(120)).unwrap_or(false) {
        core.shared.lock().unwrap().incoming.retain(|r| r.id != req_id);
        core.egui.request_repaint();
        net::decline(stream);
        return;
    }

    let reply_addr = stream.peer_addr().ok().filter(|_| offer.port != 0).map(|a| SocketAddr::new(a.ip(), offer.port));
    if let Some(addr) = reply_addr {
        // Their connection proves they're online, even if their beacons don't reach us.
        let peer = Peer { name: offer.from_name.clone(), addr, last_seen: Instant::now() };
        core.peers.lock().unwrap().insert(offer.from_id.clone(), peer);
    }
    let body = match &offer.kind {
        OfferKind::Text => Body::Text(String::new()),
        OfferKind::File { name } => Body::File { name: name.clone(), size: offer.size, stored: None, source: None },
    };
    let progress = Arc::new(AtomicU64::new(0));
    let msg = core.update(|s| {
        s.state.upsert_contact(&offer.from_id, &offer.from_name, reply_addr);
        let id = s.state.new_message(&offer.from_id, false, body, Status::Transferring);
        s.progress.insert(id, (progress.clone(), Instant::now()));
        id
    });

    let started = Instant::now();
    let result = net::accept(stream, &offer, &core.profile.files_dir, &core.profile.master, &progress);
    let secs = started.elapsed().as_secs_f64();
    core.update(|s| {
        s.progress.remove(&msg);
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
        let dir = root.join(tag);
        std::fs::create_dir_all(&dir).unwrap();
        let profile = Profile::with_key(tag, dir, [tag.len() as u8; 16]);
        let state = State {
            my_id: format!("kt-{tag}-{}", std::process::id()),
            my_name: format!("KT {tag} {}", std::process::id()),
            ..Default::default()
        };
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

    #[test]
    fn two_apps_chat_and_send_a_file() {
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
        b.get_by_label("Accept").click();
        wait(&mut a, &mut b, "delivery", |a, _| a.query_by_label_contains("Delivered").is_some());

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
        b.get_by_label("Accept").click();
        wait(&mut a, &mut b, "file received", |_, b| b.query_by_label("Open").is_some());

        // An image gets a preview on both sides (beta decrypts it in memory).
        let png = root.join("photo.png");
        image::RgbaImage::from_fn(640, 360, |x, y| image::Rgba([(x % 256) as u8, (y % 256) as u8, 128, 255])).save(&png).unwrap();
        a.state_mut().apply(Action::SendFiles(vec![png]));
        wait(&mut a, &mut b, "image approval", |_, b| b.query_by_label("Accept").is_some());
        b.get_by_label("Accept").click();
        let ready = |h: &Harness<BeamApp>| {
            let core = &h.state().core;
            let id = core.shared.lock().unwrap().state.messages.iter().rev().find(|m| matches!(&m.body, Body::File { name, .. } if name == "photo.png") && m.status == Status::Delivered).map(|m| m.id);
            id.is_some_and(|id| matches!(core.thumbs.lock().unwrap().get(&id), Some(Thumb::Ready(_))))
        };
        wait(&mut a, &mut b, "image previews", |a, b| ready(a) && ready(b));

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
}
