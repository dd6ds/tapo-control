//! Grafische Oberfläche (egui/eframe) – angelehnt an die Tapo-App:
//! Kameraliste mit automatischer Suche, Livebild, Schwenk-/Neige-Steuerung,
//! Presets und Schalter.

use crate::config::{Config, SavedCamera};
use crate::discovery::{self, Discovered};
use crate::i18n::{self, t, tf};
use crate::stream::{LiveStream, StreamState};
use crate::tapo::{self, Camera, DeviceInfo, Direction, NightVision};
use eframe::egui;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::Duration;

pub fn run(cfg: Config) -> anyhow::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([760.0, 480.0])
            .with_title("Tapo Control")
            .with_icon(std::sync::Arc::new(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).unwrap_or_default(),
            )),
        ..Default::default()
    };
    eframe::run_native("Tapo Control", options, Box::new(|cc| Ok(Box::new(App::new(cc, cfg)))))
        .map_err(|e| anyhow::anyhow!("{e}"))
}

// ---------------------------------------------------------------------------
// Hintergrund-Aufgaben
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct CamState {
    privacy: Option<bool>,
    led: Option<bool>,
    motion: Option<bool>,
    motion_sens: Option<String>,
    person: Option<bool>,
    track: Option<bool>,
    flip: Option<bool>,
    nv: Option<NightVision>,
    alarm: Option<bool>,
    presets: Vec<(String, String)>,
    sd: Option<String>,
}

enum Job {
    Refresh,
    Move(Direction, i32),
    Calibrate,
    Goto(String),
    SavePreset(String),
    DeletePreset(String),
    Privacy(bool),
    Led(bool),
    Motion(bool, Option<String>),
    Person(bool),
    Track(bool),
    Flip(bool),
    Nv(NightVision),
    Light(bool),
    Alarm(bool),
    Siren(bool),
    Volume(u8),
    Reboot,
}

enum Msg {
    Discovered(Vec<Discovered>),
    Connected { gen: u64, info: DeviceInfo, protocol: String, state: CamState },
    ConnectFailed { gen: u64, error: String },
    State { gen: u64, state: CamState },
    Done { gen: u64, text: String },
    Error { gen: u64, text: String },
}

fn read_state(cam: &mut Camera) -> CamState {
    let (motion, motion_sens) = match cam.motion_detection() {
        Ok((m, s)) => (Some(m), s),
        Err(_) => (None, None),
    };
    CamState {
        privacy: cam.privacy().ok(),
        led: cam.led().ok(),
        motion,
        motion_sens,
        person: cam.person_detection().ok(),
        track: cam.auto_track().ok(),
        flip: cam.flip().ok(),
        nv: cam.night_vision().ok(),
        alarm: cam
            .alarm()
            .ok()
            .and_then(|a| a.get("enabled").and_then(|e| e.as_str()).map(|s| s == "on")),
        presets: cam.presets().unwrap_or_default(),
        sd: cam.sd_card().ok().map(|v| sd_summary(&v)),
    }
}

fn sd_summary(v: &serde_json::Value) -> String {
    let first = v.as_array().and_then(|a| a.first()).cloned().unwrap_or(v.clone());
    let d = first.get("disk_name").map(|_| first.clone()).unwrap_or_else(|| {
        first.as_object().and_then(|o| o.values().next().cloned()).unwrap_or_default()
    });
    let s = |k: &str| d.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let status = s("status");
    if status.is_empty() {
        return "–".into();
    }
    let (total, free) = (s("total_space"), s("free_space"));
    if total.is_empty() {
        status
    } else {
        format!("{status} – {free} / {total}")
    }
}

fn worker(gen: u64, host: String, password: String, jobs: Receiver<Job>, tx: Sender<Msg>, ctx: egui::Context) {
    let send = |m: Msg| {
        let _ = tx.send(m);
        ctx.request_repaint();
    };
    let mut cam = match Camera::connect(&host, &password).and_then(|mut c| {
        let info = c.device_info()?;
        Ok((c, info))
    }) {
        Ok((mut c, info)) => {
            let state = read_state(&mut c);
            send(Msg::Connected { gen, info, protocol: c.protocol_name().to_string(), state });
            c
        }
        Err(e) => {
            send(Msg::ConnectFailed { gen, error: format!("{e:#}") });
            return;
        }
    };
    while let Ok(job) = jobs.recv() {
        let mut refresh = true;
        let res: anyhow::Result<String> = match job {
            Job::Refresh => Ok(String::new()),
            Job::Move(d, s) => {
                refresh = false;
                cam.move_dir(d, s).map(|_| String::new())
            }
            Job::Calibrate => cam.calibrate().map(|_| t("status.calibrating")),
            Job::Goto(id) => {
                refresh = false;
                cam.goto_preset(&id).map(|_| t("status.ok"))
            }
            Job::SavePreset(n) => cam.save_preset(&n).map(|_| tf("status.preset_saved", &[("name", &n)])),
            Job::DeletePreset(id) => cam.delete_preset(&id).map(|_| t("status.ok")),
            Job::Privacy(b) => cam.set_privacy(b).map(|_| t("status.ok")),
            Job::Led(b) => cam.set_led(b).map(|_| t("status.ok")),
            Job::Motion(b, s) => cam.set_motion_detection(b, s.as_deref()).map(|_| t("status.ok")),
            Job::Person(b) => cam.set_person_detection(b).map(|_| t("status.ok")),
            Job::Track(b) => cam.set_auto_track(b).map(|_| t("status.ok")),
            Job::Flip(b) => cam.set_flip(b).map(|_| t("status.ok")),
            Job::Nv(n) => cam.set_night_vision(n).map(|_| t("status.ok")),
            Job::Light(b) => {
                refresh = false;
                cam.set_whitelight(b).map(|_| t("status.ok"))
            }
            Job::Alarm(b) => cam.set_alarm(b, true, true).map(|_| t("status.ok")),
            Job::Siren(b) => {
                refresh = false;
                cam.manual_alarm(b).map(|_| t("status.ok"))
            }
            Job::Volume(v) => {
                refresh = false;
                cam.set_speaker_volume(v).map(|_| t("status.ok"))
            }
            Job::Reboot => {
                refresh = false;
                cam.reboot().map(|_| t("status.rebooting"))
            }
        };
        match res {
            Ok(text) if !text.is_empty() => send(Msg::Done { gen, text }),
            Ok(_) => {}
            Err(e) => {
                send(Msg::Error { gen, text: format!("{e:#}") });
                refresh = true;
            }
        }
        if refresh {
            let state = read_state(&mut cam);
            send(Msg::State { gen, state });
        }
    }
}

// ---------------------------------------------------------------------------
// Zustand der Oberfläche
// ---------------------------------------------------------------------------

struct ConnectDialog {
    cam: SavedCamera,
    save: bool,
    save_password: bool,
    manual: bool,
}

struct Session {
    gen: u64,
    saved: SavedCamera,
    jobs: Option<Sender<Job>>,
    connected: bool,
    info: Option<DeviceInfo>,
    protocol: String,
    state: CamState,
    stream: Option<LiveStream>,
    texture: Option<egui::TextureHandle>,
    last_seq: u64,
    new_preset: String,
    confirm_reboot: bool,
    volume: u8,
    motion_sens: String,
}

impl Session {
    fn send(&self, j: Job) {
        if let Some(tx) = &self.jobs {
            let _ = tx.send(j);
        }
    }
}

struct App {
    cfg: Config,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    discovered: Vec<Discovered>,
    searching: bool,
    dialog: Option<ConnectDialog>,
    session: Option<Session>,
    gen: u64,
    status: String,
    error: Option<String>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, cfg: Config) -> Self {
        let (tx, rx) = channel();
        let mut app = Self {
            cfg,
            tx,
            rx,
            discovered: vec![],
            searching: false,
            dialog: None,
            session: None,
            gen: 0,
            status: String::new(),
            error: None,
        };
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        app.start_discovery(&cc.egui_ctx);
        app
    }

    fn start_discovery(&mut self, ctx: &egui::Context) {
        if self.searching {
            return;
        }
        self.searching = true;
        self.status = t("discover.searching");
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let found = discovery::discover(Duration::from_secs(3), true);
            let _ = tx.send(Msg::Discovered(found));
            ctx.request_repaint();
        });
    }

    fn open_connect(&mut self, d: Option<&Discovered>) {
        let mut cam = SavedCamera::default();
        if let Some(d) = d {
            if let Some(s) = self.cfg.cameras.iter().find(|c| c.host == d.ip || (!d.mac.is_empty() && c.mac == d.mac)) {
                cam = s.clone();
                cam.host = d.ip.clone();
            } else {
                cam.host = d.ip.clone();
                cam.name = if d.name.is_empty() { d.model.clone() } else { d.name.clone() };
                cam.model = d.model.clone();
                cam.mac = d.mac.clone();
            }
        }
        let has_pw = !cam.password.is_empty();
        self.dialog = Some(ConnectDialog { cam, save: true, save_password: has_pw || true, manual: d.is_none() });
    }

    fn connect(&mut self, ctx: &egui::Context, cam: SavedCamera) {
        if let Some(s) = &self.session {
            if let Some(st) = &s.stream {
                st.stop();
            }
        }
        self.gen += 1;
        let gen = self.gen;
        let (jtx, jrx) = channel();
        let (host, pw, tx, c) = (cam.host.clone(), cam.password.clone(), self.tx.clone(), ctx.clone());
        std::thread::spawn(move || worker(gen, host, pw, jrx, tx, c));
        self.status = tf("status.connecting", &[("host", &cam.host)]);
        self.error = None;
        self.session = Some(Session {
            gen,
            saved: cam,
            jobs: Some(jtx),
            connected: false,
            info: None,
            protocol: String::new(),
            state: CamState::default(),
            stream: None,
            texture: None,
            last_seq: 0,
            new_preset: String::new(),
            confirm_reboot: false,
            volume: 50,
            motion_sens: "normal".into(),
        });
    }

    fn handle_messages(&mut self, ctx: &egui::Context) {
        while let Ok(m) = self.rx.try_recv() {
            let cur = self.session.as_ref().map(|s| s.gen).unwrap_or(0);
            match m {
                Msg::Discovered(d) => {
                    self.searching = false;
                    self.status = tf("discover.found", &[("n", &d.len().to_string())]);
                    self.discovered = d;
                }
                Msg::Connected { gen, info, protocol, state } if gen == cur => {
                    let s = self.session.as_mut().unwrap();
                    s.connected = true;
                    if s.saved.model.is_empty() {
                        s.saved.model = info.model.clone();
                    }
                    if s.saved.mac.is_empty() {
                        s.saved.mac = info.mac.clone();
                    }
                    if s.saved.name.is_empty() {
                        s.saved.name = info.alias.clone();
                    }
                    if let Some(ms) = &state.motion_sens {
                        s.motion_sens = match ms.as_str() {
                            "20" | "low" => "low".into(),
                            "80" | "high" => "high".into(),
                            _ => "normal".into(),
                        };
                    }
                    s.state = state;
                    s.protocol = protocol;
                    if let Some(c) = self.cfg.cameras.iter_mut().find(|c| c.host == s.saved.host) {
                        let mut changed = false;
                        let old_model = c.model.clone();
                        if !info.model.is_empty() && c.model != info.model {
                            c.model = info.model.clone();
                            changed = true;
                        }
                        if !info.mac.is_empty() && c.mac != info.mac {
                            c.mac = info.mac.clone();
                            changed = true;
                        }
                        if !info.alias.is_empty() && (c.name.is_empty() || c.name == old_model) {
                            c.name = info.alias.clone();
                            changed = true;
                        }
                        if changed {
                            let _ = self.cfg.save();
                        }
                    }
                    self.status = tf("status.connected", &[("name", &info.alias), ("model", &info.model)]);
                    s.info = Some(info);
                    // Livebild automatisch starten, wenn Kamerakonto bekannt
                    if !s.saved.rtsp_user.is_empty() {
                        Self::start_stream(s, self.cfg.live_hd, ctx);
                    }
                }
                Msg::ConnectFailed { gen, error } if gen == cur => {
                    self.error = Some(tf("err.connect", &[("err", &error)]));
                    self.status.clear();
                    if let Some(s) = self.session.take() {
                        let mut cam = s.saved;
                        cam.password.clear();
                        self.dialog = Some(ConnectDialog { cam, save: true, save_password: true, manual: false });
                    }
                }
                Msg::State { gen, state } if gen == cur => {
                    if let Some(s) = self.session.as_mut() {
                        s.state = state;
                    }
                }
                Msg::Done { gen, text } if gen == cur => {
                    self.status = text;
                    self.error = None;
                }
                Msg::Error { gen, text } if gen == cur => self.error = Some(text),
                _ => {}
            }
        }
    }

    fn start_stream(s: &mut Session, hd: bool, ctx: &egui::Context) {
        if let Some(old) = s.stream.take() {
            old.stop();
        }
        let url = tapo::rtsp_url(&s.saved.host, "", "", hd);
        let c = ctx.clone();
        s.stream = Some(LiveStream::start(url, s.saved.rtsp_user.clone(), s.saved.rtsp_password.clone(), move || {
            c.request_repaint()
        }));
        s.texture = None;
        s.last_seq = 0;
    }

    // ---- Panels ----------------------------------------------------------

    fn top_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("📷 Tapo Control");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let cur = i18n::language();
                    let cur_name = i18n::LOCALES.iter().find(|l| l.0 == cur).map(|l| l.1).unwrap_or("?");
                    egui::ComboBox::from_id_salt("lang").selected_text(format!("🌐 {cur_name}")).show_ui(ui, |ui| {
                        for (code, name, _) in i18n::LOCALES {
                            if ui.selectable_label(cur == *code, *name).clicked() {
                                i18n::set_language(code);
                                self.cfg.language = Some(code.to_string());
                                let _ = self.cfg.save();
                            }
                        }
                    });
                });
            });
        });
    }

    fn status_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if self.searching {
                    ui.spinner();
                }
                if let Some(e) = &self.error {
                    ui.colored_label(egui::Color32::from_rgb(255, 110, 100), format!("⚠ {e}"));
                    if ui.small_button("✖").clicked() {
                        self.error = None;
                    }
                } else {
                    ui.label(&self.status);
                }
            });
        });
    }

    fn side_panel(&mut self, ctx: &egui::Context) {
        let mut connect_to: Option<Discovered> = None;
        let mut connect_saved: Option<SavedCamera> = None;
        let mut remove: Option<usize> = None;
        egui::SidePanel::left("cams").resizable(true).default_width(300.0).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(t("side.found"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add_enabled(!self.searching, egui::Button::new(format!("🔍 {}", t("side.search")))).clicked() {
                        self.start_discovery(ctx);
                    }
                });
            });
            if self.searching {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(t("discover.searching"));
                });
            } else if self.discovered.is_empty() {
                ui.label(egui::RichText::new(t("discover.none")).weak());
            }
            egui::ScrollArea::vertical().id_salt("found").max_height(300.0).show(ui, |ui| {
                for d in &self.discovered {
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.strong(d.label());
                                let mut sub = d.ip.clone();
                                if !d.mac.is_empty() {
                                    sub = format!("{sub}  {}", d.mac);
                                }
                                ui.label(egui::RichText::new(sub).small().weak());
                                if d.untested() {
                                    ui.label(egui::RichText::new(t("discover.untested")).small().color(egui::Color32::YELLOW));
                                }
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button(t("side.connect")).clicked() {
                                    connect_to = Some(d.clone());
                                }
                            });
                        });
                    });
                }
            });
            ui.separator();
            ui.heading(t("side.saved"));
            for (i, c) in self.cfg.cameras.iter().enumerate() {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.strong(if c.name.is_empty() { &c.host } else { &c.name });
                            ui.label(egui::RichText::new(format!("{}  {}", c.host, c.model)).small().weak());
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("🗑").on_hover_text(t("side.remove")).clicked() {
                                remove = Some(i);
                            }
                            if ui.button(t("side.connect")).clicked() {
                                connect_saved = Some(c.clone());
                            }
                        });
                    });
                });
            }
            ui.add_space(6.0);
            if ui.button(format!("➕ {}", t("side.manual"))).clicked() {
                self.open_connect(None);
            }
        });
        if let Some(d) = connect_to {
            let known = self.cfg.cameras.iter().find(|c| (c.host == d.ip || (!d.mac.is_empty() && c.mac == d.mac)) && !c.password.is_empty()).cloned();
            match known {
                Some(mut c) => {
                    c.host = d.ip.clone();
                    self.connect(ctx, c)
                }
                None => self.open_connect(Some(&d)),
            }
        }
        if let Some(c) = connect_saved {
            if c.password.is_empty() {
                self.dialog = Some(ConnectDialog { cam: c, save: true, save_password: false, manual: false });
            } else {
                self.connect(ctx, c);
            }
        }
        if let Some(i) = remove {
            self.cfg.cameras.remove(i);
            let _ = self.cfg.save();
        }
    }

    fn dialog_window(&mut self, ctx: &egui::Context) {
        let Some(dlg) = self.dialog.as_mut() else { return };
        let mut open = true;
        let mut go = false;
        egui::Window::new(t("dlg.title"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .open(&mut open)
            .show(ctx, |ui| {
                egui::Grid::new("dlg").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                    ui.label(t("dlg.host"));
                    ui.add_enabled(dlg.manual, egui::TextEdit::singleline(&mut dlg.cam.host).hint_text("192.168.1.50"));
                    ui.end_row();
                    ui.label(t("dlg.name"));
                    ui.text_edit_singleline(&mut dlg.cam.name);
                    ui.end_row();
                    ui.label(t("dlg.password"));
                    let r = ui.add(egui::TextEdit::singleline(&mut dlg.cam.password).password(true));
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        go = true;
                    }
                    ui.end_row();
                });
                ui.add(egui::Label::new(egui::RichText::new(t("dlg.password_hint")).small().weak()).wrap());
                ui.add_space(6.0);
                egui::CollapsingHeader::new(t("dlg.rtsp_title")).default_open(dlg.cam.rtsp_user.is_empty()).show(ui, |ui| {
                    egui::Grid::new("dlg2").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                        ui.label(t("dlg.rtsp_user"));
                        ui.text_edit_singleline(&mut dlg.cam.rtsp_user);
                        ui.end_row();
                        ui.label(t("dlg.rtsp_password"));
                        ui.add(egui::TextEdit::singleline(&mut dlg.cam.rtsp_password).password(true));
                        ui.end_row();
                    });
                    ui.label(egui::RichText::new(t("dlg.rtsp_hint")).small().weak());
                });
                ui.add_space(6.0);
                ui.checkbox(&mut dlg.save, t("dlg.save"));
                ui.add_enabled(dlg.save, egui::Checkbox::new(&mut dlg.save_password, t("dlg.save_password")));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let ok = !dlg.cam.host.trim().is_empty() && !dlg.cam.password.is_empty();
                    if ui.add_enabled(ok, egui::Button::new(t("side.connect"))).clicked() {
                        go = true;
                    }
                });
            });
        if go && !dlg.cam.host.trim().is_empty() && !dlg.cam.password.is_empty() {
            let dlg = self.dialog.take().unwrap();
            let mut cam = dlg.cam;
            cam.host = cam.host.trim().to_string();
            if dlg.save {
                let mut stored = cam.clone();
                if !dlg.save_password {
                    stored.password.clear();
                    stored.rtsp_password.clear();
                }
                self.cfg.upsert(stored);
                if let Err(e) = self.cfg.save() {
                    self.error = Some(e.to_string());
                }
            }
            self.connect(ctx, cam);
        } else if !open {
            self.dialog = None;
        }
    }

    fn central(&mut self, ctx: &egui::Context) {
        let hd = self.cfg.live_hd;
        let mut step = self.cfg.ptz_step;
        let mut new_hd = hd;
        let mut disconnect = false;
        egui::CentralPanel::default().show(ctx, |ui| {
            let Some(s) = self.session.as_mut() else {
                ui.centered_and_justified(|ui| {
                    ui.label(egui::RichText::new(t("main.choose")).size(18.0).weak());
                });
                return;
            };
            if !s.connected {
                ui.centered_and_justified(|ui| {
                    ui.horizontal_centered(|ui| {
                        ui.spinner();
                        ui.label(tf("status.connecting", &[("host", &s.saved.host)]));
                    });
                });
                return;
            }
            // Kopfzeile
            ui.horizontal(|ui| {
                let info = s.info.clone().unwrap_or_default();
                ui.heading(if info.alias.is_empty() { &s.saved.host } else { &info.alias });
                ui.label(egui::RichText::new(format!("{} · {} · FW {}", info.model, s.saved.host, info.firmware)).weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(t("main.disconnect")).clicked() {
                        disconnect = true;
                    }
                    if ui.button("⟳").on_hover_text(t("main.refresh")).clicked() {
                        s.send(Job::Refresh);
                    }
                });
            });
            ui.separator();

            egui::SidePanel::right("controls").resizable(false).exact_width(330.0).show_inside(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    Self::controls(ui, s, &mut step);
                });
            });
            egui::CentralPanel::default().show_inside(ui, |ui| {
                Self::live_view(ui, s, hd, &mut new_hd);
                // Pfeiltasten steuern die Kamera, wenn kein Textfeld aktiv ist
                if !ctx.wants_keyboard_input() {
                    let keys = [
                        (egui::Key::ArrowUp, Direction::Up),
                        (egui::Key::ArrowDown, Direction::Down),
                        (egui::Key::ArrowLeft, Direction::Left),
                        (egui::Key::ArrowRight, Direction::Right),
                    ];
                    for (k, d) in keys {
                        if ctx.input(|i| i.key_pressed(k)) {
                            s.send(Job::Move(d, step));
                        }
                    }
                }
            });
        });
        if disconnect {
            if let Some(s) = self.session.take() {
                if let Some(st) = s.stream {
                    st.stop();
                }
            }
            self.status = t("status.disconnected");
        }
        if step != self.cfg.ptz_step || new_hd != hd {
            self.cfg.ptz_step = step;
            self.cfg.live_hd = new_hd;
            let _ = self.cfg.save();
            if new_hd != hd {
                if let Some(s) = self.session.as_mut() {
                    if s.stream.is_some() {
                        Self::start_stream(s, new_hd, ctx);
                    }
                }
            }
        }
    }

    fn live_view(ui: &mut egui::Ui, s: &mut Session, hd: bool, new_hd: &mut bool) {
        ui.horizontal(|ui| {
            ui.strong(t("live.title"));
            let running = s.stream.as_ref().map(|st| matches!(st.state(), StreamState::Connecting | StreamState::Playing { .. })).unwrap_or(false);
            if running {
                if ui.button(format!("⏹ {}", t("live.stop"))).clicked() {
                    if let Some(st) = s.stream.take() {
                        st.stop();
                    }
                    s.texture = None;
                }
            } else if ui
                .add_enabled(!s.saved.rtsp_user.is_empty(), egui::Button::new(format!("▶ {}", t("live.start"))))
                .on_disabled_hover_text(t("live.need_account"))
                .clicked()
            {
                Self::start_stream(s, hd, ui.ctx());
            }
            ui.selectable_value(new_hd, false, t("live.sd"));
            ui.selectable_value(new_hd, true, t("live.hd"));
            ui.separator();
            let url = tapo::rtsp_url(&s.saved.host, &s.saved.rtsp_user, &s.saved.rtsp_password, hd);
            if ui.button(format!("📋 {}", t("live.copy_url"))).clicked() {
                ui.ctx().copy_text(url.clone());
            }
            if ui.button(format!("↗ {}", t("live.external"))).on_hover_text(t("live.external_hint")).clicked() {
                open_external(&url);
            }
        });

        // Neues Bild in die Textur übernehmen
        if let Some(st) = &s.stream {
            let fr = st.frame.lock().unwrap();
            if let Some(f) = fr.as_ref() {
                if f.seq != s.last_seq {
                    let img = egui::ColorImage::from_rgba_unmultiplied([f.width, f.height], &f.rgba);
                    match &mut s.texture {
                        Some(tex) => tex.set(img, egui::TextureOptions::LINEAR),
                        None => s.texture = Some(ui.ctx().load_texture("live", img, egui::TextureOptions::LINEAR)),
                    }
                    s.last_seq = f.seq;
                }
            }
        }

        let avail = ui.available_size();
        let (rect, _) = ui.allocate_exact_size(avail, egui::Sense::hover());
        ui.painter().rect_filled(rect, 6.0, egui::Color32::from_gray(18));
        if s.state.privacy == Some(true) {
            ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, format!("🔒 {}", t("live.privacy")), egui::FontId::proportional(20.0), egui::Color32::GRAY);
            return;
        }
        if let Some(tex) = &s.texture {
            let size = tex.size_vec2();
            let scale = (rect.width() / size.x).min(rect.height() / size.y);
            let draw = egui::Rect::from_center_size(rect.center(), size * scale);
            ui.painter().image(tex.id(), draw, egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)), egui::Color32::WHITE);
            if let Some(StreamState::Playing { codec, width, height }) = s.stream.as_ref().map(|s| s.state()) {
                ui.painter().text(rect.left_bottom() + egui::vec2(8.0, -8.0), egui::Align2::LEFT_BOTTOM, format!("{codec} {width}×{height}"), egui::FontId::monospace(11.0), egui::Color32::from_white_alpha(160));
            }
        } else {
            let text = match s.stream.as_ref().map(|s| s.state()) {
                None => {
                    if s.saved.rtsp_user.is_empty() {
                        t("live.need_account")
                    } else {
                        t("live.stopped")
                    }
                }
                Some(StreamState::Connecting) => t("live.connecting"),
                Some(StreamState::Playing { .. }) => t("live.connecting"),
                Some(StreamState::Unsupported(c)) => tf("live.unsupported", &[("codec", &c)]),
                Some(StreamState::Error(e)) => tf("live.error", &[("err", &e)]),
                Some(StreamState::Stopped) => t("live.stopped"),
            };
            ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, text, egui::FontId::proportional(16.0), egui::Color32::GRAY);
        }
    }

    fn controls(ui: &mut egui::Ui, s: &mut Session, step: &mut i32) {
        // --- PTZ
        ui.strong(t("ptz.title"));
        ui.add_space(4.0);
        let btn = |ui: &mut egui::Ui, txt: &str| ui.add_sized([56.0, 40.0], egui::Button::new(egui::RichText::new(txt).size(20.0)));
        egui::Grid::new("ptz").spacing([4.0, 4.0]).show(ui, |ui| {
            ui.label("");
            if btn(ui, "⬆").clicked() {
                s.send(Job::Move(Direction::Up, *step));
            }
            ui.label("");
            ui.end_row();
            if btn(ui, "⬅").clicked() {
                s.send(Job::Move(Direction::Left, *step));
            }
            ui.label("");
            if btn(ui, "➡").clicked() {
                s.send(Job::Move(Direction::Right, *step));
            }
            ui.end_row();
            ui.label("");
            if btn(ui, "⬇").clicked() {
                s.send(Job::Move(Direction::Down, *step));
            }
            ui.label("");
            ui.end_row();
        });
        ui.add(egui::Slider::new(step, 2..=60).text(t("ptz.step")));
        ui.label(egui::RichText::new(t("ptz.keys_hint")).small().weak());
        if ui.button(t("ptz.calibrate")).clicked() {
            s.send(Job::Calibrate);
        }

        ui.separator();
        ui.strong(t("presets.title"));
        if s.state.presets.is_empty() {
            ui.label(egui::RichText::new(t("presets.none")).weak());
        }
        let mut del = None;
        for (id, name) in &s.state.presets {
            ui.horizontal(|ui| {
                if ui.button(format!("📍 {name}")).on_hover_text(t("presets.goto")).clicked() {
                    s.send(Job::Goto(id.clone()));
                }
                if ui.small_button("🗑").on_hover_text(t("presets.delete")).clicked() {
                    del = Some(id.clone());
                }
            });
        }
        if let Some(id) = del {
            s.send(Job::DeletePreset(id));
        }
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut s.new_preset).hint_text(t("presets.name")).desired_width(170.0));
            if ui.add_enabled(!s.new_preset.trim().is_empty(), egui::Button::new(t("presets.save"))).clicked() {
                s.send(Job::SavePreset(s.new_preset.trim().to_string()));
                s.new_preset.clear();
            }
        });

        ui.separator();
        ui.strong(t("ctl.title"));
        let toggle = |ui: &mut egui::Ui, val: &mut Option<bool>, label: &str| -> Option<bool> {
            match val {
                Some(v) => {
                    let mut b = *v;
                    if ui.checkbox(&mut b, t(label)).changed() {
                        *val = Some(b);
                        return Some(b);
                    }
                    None
                }
                None => {
                    ui.add_enabled(false, egui::Checkbox::new(&mut false, t(label)))
                        .on_disabled_hover_text(t("ctl.unsupported"));
                    None
                }
            }
        };
        if let Some(b) = toggle(ui, &mut s.state.privacy, "ctl.privacy") {
            s.send(Job::Privacy(b));
        }
        if let Some(b) = toggle(ui, &mut s.state.motion, "ctl.motion") {
            s.send(Job::Motion(b, Some(s.motion_sens.clone())));
        }
        if s.state.motion == Some(true) {
            ui.horizontal(|ui| {
                ui.add_space(22.0);
                ui.label(t("ctl.sensitivity"));
                for (k, l) in [("low", "sens.low"), ("normal", "sens.normal"), ("high", "sens.high")] {
                    if ui.selectable_label(s.motion_sens == k, t(l)).clicked() && s.motion_sens != k {
                        s.motion_sens = k.into();
                        s.send(Job::Motion(true, Some(k.into())));
                    }
                }
            });
        }
        if let Some(b) = toggle(ui, &mut s.state.person, "ctl.person") {
            s.send(Job::Person(b));
        }
        if let Some(b) = toggle(ui, &mut s.state.track, "ctl.autotrack") {
            s.send(Job::Track(b));
        }
        if let Some(b) = toggle(ui, &mut s.state.alarm, "ctl.alarm") {
            s.send(Job::Alarm(b));
        }
        if let Some(b) = toggle(ui, &mut s.state.led, "ctl.led") {
            s.send(Job::Led(b));
        }
        if let Some(b) = toggle(ui, &mut s.state.flip, "ctl.flip") {
            s.send(Job::Flip(b));
        }
        ui.horizontal(|ui| {
            ui.label(t("ctl.nightvision"));
            for nv in [NightVision::Auto, NightVision::On, NightVision::Off] {
                let sel = s.state.nv == Some(nv);
                if ui.add_enabled(s.state.nv.is_some(), egui::Button::selectable(sel, t(&format!("nv.{}", nv.as_str())))).clicked() && !sel {
                    s.state.nv = Some(nv);
                    s.send(Job::Nv(nv));
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label(t("ctl.spotlight"));
            if ui.small_button(t("common.on")).clicked() {
                s.send(Job::Light(true));
            }
            if ui.small_button(t("common.off")).clicked() {
                s.send(Job::Light(false));
            }
        });
        ui.horizontal(|ui| {
            ui.label(t("ctl.siren"));
            if ui.button(format!("🚨 {}", t("ctl.siren_start"))).clicked() {
                s.send(Job::Siren(true));
            }
            if ui.button(t("ctl.siren_stop")).clicked() {
                s.send(Job::Siren(false));
            }
        });
        ui.horizontal(|ui| {
            let r = ui.add(egui::Slider::new(&mut s.volume, 0..=100).text(t("ctl.volume")));
            if r.drag_stopped() || (r.changed() && !r.dragged()) {
                s.send(Job::Volume(s.volume));
            }
        });

        ui.separator();
        ui.strong(t("info.title"));
        egui::Grid::new("info").num_columns(2).show(ui, |ui| {
            if let Some(i) = &s.info {
                for (k, v) in [
                    ("info.model", i.model.as_str()),
                    ("info.firmware", i.firmware.as_str()),
                    ("info.hardware", i.hardware.as_str()),
                    ("info.mac", i.mac.as_str()),
                ] {
                    ui.label(t(k));
                    ui.label(v);
                    ui.end_row();
                }
            }
            ui.label(t("info.protocol"));
            ui.label(&s.protocol);
            ui.end_row();
            ui.label(t("info.sdcard"));
            ui.label(s.state.sd.clone().unwrap_or_else(|| "–".into()));
            ui.end_row();
        });
        ui.add_space(6.0);
        if s.confirm_reboot {
            ui.horizontal(|ui| {
                ui.label(t("sys.reboot_confirm"));
                if ui.button(t("common.yes")).clicked() {
                    s.send(Job::Reboot);
                    s.confirm_reboot = false;
                }
                if ui.button(t("common.no")).clicked() {
                    s.confirm_reboot = false;
                }
            });
        } else if ui.button(format!("⏻ {}", t("sys.reboot"))).clicked() {
            s.confirm_reboot = true;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_messages(ctx);
        self.top_bar(ctx);
        self.status_bar(ctx);
        self.side_panel(ctx);
        self.central(ctx);
        self.dialog_window(ctx);
    }
}

/// RTSP-URL im Standardprogramm (z. B. VLC) öffnen.
fn open_external(url: &str) {
    #[cfg(target_os = "windows")]
    let r = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(url).spawn().or_else(|_| std::process::Command::new("vlc").arg(url).spawn());
    if let Err(e) = r {
        log::warn!("Externer Player konnte nicht gestartet werden: {e}");
    }
}
