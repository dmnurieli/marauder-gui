//! rf-egui — native eframe/egui desktop app for the Flipper ESP32-S2 Marauder
//! board and the CSI body-radar firmware. All RF logic lives in `rf-core`; this
//! crate is purely the UI (so a future SwiftUI app can reuse the same core).
//!
//! SAFETY: every transmit/attack control is gated behind a single
//! "I am authorized to transmit here" checkbox that is OFF by default, and a
//! per-command confirm step. The app never transmits on its own.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod console;
mod experiments;
mod health;
mod radar;
mod recon;

use rf_core::{
    CommandState, CoreEvent, CsiFrame, HealthSnapshot, LineKind, MotionDetector, OuiDb,
    SerialConnection,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
.with_inner_size([1240.0, 820.0])
.with_min_inner_size([900.0, 600.0])
.with_title("marauder_ctl — native"),
..Default::default()
    };
    eframe::run_native(
        "marauder_ctl — native",
        native_options,
        Box::new(|cc| Ok(Box::new(MarauderApp::new(cc)))),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Recon,
    Experiments,
    Radar,
    Console,
}

/// One access point we've heard, keyed by BSSID.
pub struct ApRow {
 /// Host-assigned row order (arrival order), used as a fallback index.
    pub idx: usize,
 /// The `#` the firmware itself printed for this AP, when it prints one.
 /// `select -a` speaks firmware indices, so this is the one that counts.
    pub fw_idx: Option<usize>,
    pub rssi: i32,
    pub channel: u32,
    pub bssid: String,
    pub essid: String,
    pub dtype: String,
    pub seen: String,
}

/// One client device, keyed by MAC.
pub struct DevRow {
    pub mac: String,
    pub dtype: String,
    pub peer: Option<String>,
    pub seen: String,
}

/// A line in the filtered live stream.
pub struct LogLine {
    pub kind: LineKind,
    pub text: String,
}

/// Which line categories are shown in the live stream.
pub struct Filters {
    pub ap: bool,
    pub probe: bool,
    pub beacon: bool,
    pub sta: bool,
    pub crash: bool,
    pub sys: bool,
    pub other: bool,
}

impl Default for Filters {
    fn default() -> Self {
        Filters {
            ap: true,
            probe: true,
            beacon: true,
            sta: true,
            crash: true,
            sys: true,
            other: true,
        }
    }
}

pub struct MarauderApp {
 // --- connection ---
    db: Arc<OuiDb>,    ports: Vec<String>,
    selected_port: Option<String>,
    baud_str: String,
    conn: Option<SerialConnection>,
    connected: bool,
    status: String,

 // --- reliability / health ---
 /// Live snapshot of connection health, refreshed from rf-core each frame.
    pub health: HealthSnapshot,
 /// User-tunable stall-watchdog timeout (seconds), pushed to rf-core on edit.
    pub stall_timeout_ui: f32,
 /// Whether the expandable command-queue detail is shown.
    pub show_queue_detail: bool,

 // --- navigation ---
    tab: Tab,
    start: Instant,

 // --- recon state ---
    pub aps: BTreeMap<String, ApRow>,
    pub devices: BTreeMap<String, DevRow>,
    next_ap_idx: usize,
    pub log: std::collections::VecDeque<LogLine>,
    pub filters: Filters,
    pub autoscroll: bool,
    pub target_field: String,
    pub custom_cmd: String,
    pub crash_banner: Option<String>,

 // --- SAFETY: transmit gate ---
 /// OFF by default. Attack buttons stay greyed until this is ticked.
    pub authorized: bool,
 /// (command, human label) awaiting the confirm modal. None = no pending.
    pub pending_attack: Option<(String, String)>,

 // --- console ---
    pub console_lines: std::collections::VecDeque<String>,
    pub console_input: String,

 // --- experiments (run log + presets) ---
    pub exp: rf_core::ExperimentLog,
    pub exp_dir: std::path::PathBuf,
 /// Preset index awaiting the transmit confirm window.
    pub pending_experiment: Option<usize>,
 /// Row selected in the run log for result editing.
    pub exp_selected: Option<usize>,

 // --- offline crack pipeline ---
    pub tools: rf_core::Tools,
    pub captures: Vec<std::path::PathBuf>,
    pub crack_file: String,
    pub crack_wordlist: String,
    pub crack_mode: rf_core::CrackMode,
    pub crack_job: Option<rf_core::CrackJob>,
 /// Frozen verdict + wall-clock seconds once a job ends.
    pub crack_result: Option<(rf_core::CrackOutcome, f64)>,
    pub crack_status: String,

 // --- dev: render verification (MARAUDER_SHOOT=<path.ppm>) ---
    shoot_path: Option<std::path::PathBuf>,
    shoot_frames: u32,
    shoot_done: bool,

 // --- CSI radar ---
    pub motion: MotionDetector,
    pub simulate: bool,
    sim_start: Instant,
    sim_t: f64,
    sim_seq: i64,
    pub sweep: f32,
}

impl MarauderApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());

        let db = Arc::new(load_oui_db());
        let ports = rf_core::list_serial_ports();
        let selected_port = ports.first().cloned();

 // Experiment log + crack toolchain live beside the capture sessions.
 // MARAUDER_CAPTURES lets a demo/verification run keep its own log.
        let exp_dir = std::env::var_os("MARAUDER_CAPTURES")
.map(std::path::PathBuf::from)
.unwrap_or_else(|| std::path::PathBuf::from("captures"));
        let tools = rf_core::detect_tools();
        let captures = rf_core::scan_captures(&exp_dir);
 // Preselect the newest capture — it is almost always the one just made.
        let crack_file = captures
.first()
.map(|p| p.to_string_lossy().to_string())
.unwrap_or_default();
        let crack_wordlist = rf_core::find_wordlist()
.map(|p| p.to_string_lossy().to_string())
.unwrap_or_default();
        let exp = rf_core::ExperimentLog::open(&exp_dir);
 // Land on the newest run so the result editor is never an empty shell.
        let exp_selected = if exp.runs.is_empty() {
            None
        } else {
            Some(exp.runs.len() - 1)
        };
        let tab = match std::env::var("MARAUDER_TAB").unwrap_or_default().as_str() {
            "experiments" | "exp" => Tab::Experiments,
            "radar" => Tab::Radar,
            "console" => Tab::Console,
            _ => Tab::Recon,
        };
 // Dev hook: open the transmit-confirm window so the safety path can be
 // checked (and screenshotted) without a connected board.
        let demo = std::env::var("MARAUDER_DEMO").as_deref() == Ok("confirm");

        MarauderApp {
            db,
            ports,
            selected_port,
            baud_str: "115200".to_string(),
            conn: None,
            connected: false,
            status: "disconnected".to_string(),
            health: HealthSnapshot::default(),
            stall_timeout_ui: rf_core::DEFAULT_STALL_TIMEOUT_SECS as f32,
            show_queue_detail: false,
            tab,
            start: Instant::now(),            aps: if demo { demo_aps() } else { BTreeMap::new() },
            devices: BTreeMap::new(),
            next_ap_idx: 0,
            log: std::collections::VecDeque::new(),
            filters: Filters::default(),
            autoscroll: true,
            target_field: if demo { "7".into() } else { String::new() },
            custom_cmd: String::new(),
            crash_banner: None,
            authorized: demo,
            pending_attack: None,
            console_lines: std::collections::VecDeque::new(),
            console_input: String::new(),
            exp,
            exp_dir,
            pending_experiment: if demo {
                rf_core::PRESETS
.iter()
.position(|p| p.tier == rf_core::Tier::Transmit)
            } else {
                None
            },
            exp_selected,
            tools,
            captures,
            crack_file,
            crack_wordlist,
            crack_mode: rf_core::CrackMode::Auto,
            crack_job: None,
            crack_result: None,
            crack_status: String::new(),
            shoot_path: std::env::var_os("MARAUDER_SHOOT").map(std::path::PathBuf::from),
            shoot_frames: 0,
            shoot_done: false,
            motion: MotionDetector::default(),
            simulate: false,
            sim_start: Instant::now(),
            sim_t: 0.0,
            sim_seq: 0,
            sweep: 0.0,
        }
    }

    fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

 /// App-wall elapsed seconds (monotonic).
    pub(crate) fn app_elapsed(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

 /// Current simulated time (seconds) for the motion timebase.
    pub(crate) fn sim_time(&self) -> f64 {
        self.sim_t
    }

 /// The connected port path, or a placeholder.
    pub(crate) fn conn_port(&self) -> String {
        self.conn
.as_ref()
.map(|c| c.port().to_string())
.unwrap_or_else(|| "—".into())
    }

 /// Queue a command to the board (no-op if not connected).
    pub fn send(&self, cmd: &str) {
        if let Some(conn) = &self.conn {
            conn.send_command(cmd.to_string());
        }
    }

    fn connect(&mut self) {
        let Some(port) = self.selected_port.clone() else {
            self.status = "no port selected".into();
            return;
        };
        let baud: u32 = self.baud_str.trim().parse().unwrap_or(115200);
        let conn = SerialConnection::connect(&port, baud, self.db.clone());
 // Carry the user's current watchdog setting into the fresh connection.
        conn.set_stall_timeout(self.stall_timeout_ui as f64);
        self.conn = Some(conn);
        self.connected = true;
        self.status = format!("opening {}…", port);
    }

    fn disconnect(&mut self) {
        if let Some(mut c) = self.conn.take() {
            c.stop();
        }
        self.connected = false;
        self.status = "disconnected".into();
    }

    fn refresh_ports(&mut self) {
        self.ports = rf_core::list_serial_ports();
        if self.selected_port.is_none() {
            self.selected_port = self.ports.first().cloned();
        } else if let Some(sel) = &self.selected_port {
            if !self.ports.contains(sel) {
                self.selected_port = self.ports.first().cloned();
            }
        }
    }

 // ---- offline crack ----

 /// Poll the running crack job; freeze the verdict + wall-clock when it ends.
    fn poll_crack(&mut self) {
        let Some(job) = self.crack_job.as_mut() else {
            return;
        };
        if !job.poll() {
            return;
        }
        let outcome = job.outcome.clone();
        let elapsed = job.elapsed();
        let msg = format!("[crack] {} after {:.1}s", outcome.label(), elapsed);
        self.crack_result = Some((outcome, elapsed));
        self.push_console(&msg);
    }

 // ---- event handling ----

    fn drain_events(&mut self) {
        let mut events = Vec::new();
        if let Some(conn) = &self.conn {
            while let Ok(ev) = conn.try_recv() {
                events.push(ev);
            }
        }
        for ev in events {
            self.handle_event(ev);
        }
 // Refresh the live health snapshot once per frame.
        if let Some(conn) = &self.conn {
            self.health = conn.health();
 // Keep the top-bar dot in sync with rf-core's view of the link.
            self.connected = self.health.connected || self.conn.is_some();
        }
    }

    fn handle_event(&mut self, ev: CoreEvent) {        match ev {
            CoreEvent::Status(s) => {
                self.status = s.clone();
                self.push_console(&format!("[gui] {}", s));
                self.push_log(LogLine {
                    kind: LineKind::Line,
                    text: format!("[gui] {}", s),
                });
            }
            CoreEvent::Raw(p) => {
                self.push_console(&p.raw);
                self.ingest_parsed(&p);
            }
            CoreEvent::Csi(frame) => {
                self.push_console(&format!(
                    "CSI_DATA seq={} rssi={:?} ch={:?} amps={}",
                    frame.seq,
                    frame.rssi,
                    frame.channel,
                    frame.amp.len()
                ));
                if !self.simulate {
                    let now = self.now();
                    self.motion.push(&frame, now);
                }
            }
            CoreEvent::Command(tc) => {
 // Surface per-command ack/failure to the user. The health
 // panel shows live state; here we drop a readable line into the
 // stream + console so transitions are visible in the log too.
                let msg = format!(
                    "[cmd #{} {}] {}  (attempts {})",
                    tc.id,
                    tc.state.as_str(),
                    tc.text,
                    tc.attempts
                );
                self.push_console(&msg);
                self.push_log(LogLine {
                    kind: match tc.state {
                        CommandState::Confirmed => LineKind::Boot,
                        CommandState::Failed | CommandState::TimedOut => LineKind::Crash,
                        _ => LineKind::Line,
                    },
                    text: msg,
                });
 // Auto-close an experiment whose command the board has already
 // finished with (list/info/settings are idle on confirmation).
                if tc.state == CommandState::Confirmed && rf_core::is_instant(&tc.text) {
                    if let Some(i) = self.exp.active() {
                        if self.exp.runs[i].command == tc.text {
                            let note = format!("confirmed by board: {}", tc.text);
                            self.exp.finish(i, rf_core::RunStatus::Done, &note);
                        }
                    }
                }
            }
        }
    }

    fn ingest_parsed(&mut self, p: &rf_core::ParsedLine) {
        use rf_core::LineKind as K;
        match p.kind {
            K::Ap => {
                if let Some(bssid) = &p.bssid {
                    let essid = p.essid.clone().unwrap_or_default();
                    let dtype = p.dtype.clone().unwrap_or_default();
                    let rssi = p.rssi.unwrap_or(0);
                    let channel = p.channel.unwrap_or(0);
                    let seen = p.ts.clone();
                    let next_idx = self.next_ap_idx;
                    let entry = self.aps.entry(bssid.clone());
                    match entry {
                        std::collections::btree_map::Entry::Occupied(mut o) => {
                            let r = o.get_mut();
                            r.rssi = rssi;
                            r.channel = channel;
                            if !essid.is_empty() {
                                r.essid = essid;
                            }
                            r.dtype = dtype;
                            r.seen = seen;
                        }
                        std::collections::btree_map::Entry::Vacant(v) => {
                            v.insert(ApRow {
                                idx: next_idx,
                                fw_idx: p.idx,
                                rssi,
                                channel,
                                bssid: bssid.clone(),
                                essid,
                                dtype,
                                seen,
                            });
                            self.next_ap_idx += 1;
                        }
                    }
                }
            }
            K::Station => {
                if let Some(mac) = &p.bssid {
                    let dev = DevRow {
                        mac: mac.clone(),
                        dtype: p.dtype.clone().unwrap_or_default(),
                        peer: p.peer.clone(),
                        seen: p.ts.clone(),
                    };
                    self.devices.insert(mac.clone(), dev);
                }
            }
            K::Crash => {
                self.crash_banner = Some(p.raw.clone());
            }
            _ => {}
        }

 // Append plain-English dtype to the stream text when present.
        let text = match &p.dtype {
            Some(d) if !d.is_empty() => format!("{}    « {} »", p.raw, d),
            _ => p.raw.clone(),
        };
        self.push_log(LogLine {
            kind: p.kind,
            text,
        });
    }

    fn push_log(&mut self, line: LogLine) {
        self.log.push_back(line);
        while self.log.len() > 4000 {
            self.log.pop_front();
        }
    }

    fn push_console(&mut self, s: &str) {
        self.console_lines.push_back(s.to_string());
        while self.console_lines.len() > 4000 {
            self.console_lines.pop_front();
        }
    }

 /// Resolve a peer BSSID to its network name, if we've seen that AP.
    pub fn ap_name_for(&self, bssid: &str) -> String {
        self.aps
.get(bssid)
.map(|a| {
                if a.essid.is_empty() {
                    a.bssid.clone()
                } else {
                    a.essid.clone()
                }
            })
.unwrap_or_else(|| bssid.to_string())
    }

 // ---- CSI simulation ----

    fn pump_simulation(&mut self) {
        if !self.simulate {
            return;
        }
        let target = self.sim_start.elapsed().as_secs_f64();
        let mut guard = 0;
        while self.sim_t < target && guard < 60 {
            self.sim_t += 1.0 / 50.0;
            let frame: CsiFrame = rf_core::synthetic_csi_frame(self.sim_seq, self.sim_t, 8.0);
            self.sim_seq += 1;
            self.motion.push(&frame, self.sim_t);
            guard += 1;
        }
    }

    pub fn set_simulate(&mut self, on: bool) {
        if on == self.simulate {
            return;
        }
        self.simulate = on;
        self.motion.reset();
        self.sim_start = Instant::now();
        self.sim_t = 0.0;
        self.sim_seq = 0;
    }

 // ---- top bar ----

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (dot, label) = if self.connected {
                (egui::Color32::from_rgb(40, 220, 90), "online")
            } else {
                (egui::Color32::from_rgb(200, 60, 60), "offline")
            };
            ui.colored_label(dot, "●");
            ui.label(label);
            ui.separator();
            ui.label("Port:");
            egui::ComboBox::from_id_salt("port_combo")
.selected_text(
                    self.selected_port
.clone()
.unwrap_or_else(|| "— none —".into()),
                )
.show_ui(ui, |ui| {
                    for p in &self.ports {
                        ui.selectable_value(&mut self.selected_port, Some(p.clone()), p);
                    }
                    if self.ports.is_empty() {
                        ui.label("(no /dev/cu.usbmodem* found)");
                    }
                });
            if ui.button("↻ Refresh").clicked() {
                self.refresh_ports();
            }
            ui.label("Baud:");
            ui.add(egui::TextEdit::singleline(&mut self.baud_str).desired_width(70.0));

            if self.connected {
                if ui.button("Disconnect").clicked() {
                    self.disconnect();
                }
            } else if ui.button("Connect").clicked() {
                self.connect();
            }

            ui.separator();
            ui.label(egui::RichText::new(&self.status).weak());
        });

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Recon, "Recon / Sniff");
            ui.selectable_value(&mut self.tab, Tab::Experiments, "Experiments");
            ui.selectable_value(&mut self.tab, Tab::Radar, "CSI Radar");
            ui.selectable_value(&mut self.tab, Tab::Console, "Serial Console");
        });

 // Always-visible reliability/health strip.
        ui.add_space(2.0);
        ui.separator();
        self.health_bar(ui);
    }

 /// The transmit-confirmation modal (shown when an attack is pending).
    fn confirm_modal(&mut self, ctx: &egui::Context) {
        let Some((cmd, label)) = self.pending_attack.clone() else {
            return;
        };
        egui::Window::new("⚠ Confirm transmit")
.collapsible(false)
.resizable(false)
.anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
.show(ctx, |ui| {
                ui.label(
                    egui::RichText::new(format!("About to TRANSMIT: {}", label))
.strong()
.color(egui::Color32::from_rgb(255, 120, 90)),
                );
                ui.label(format!("Command: {}", cmd));
                if !self.target_field.trim().is_empty() {
                    ui.label(format!("Selected target index(es): {}", self.target_field.trim()));
                }
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "Only against networks you own or are authorized to test.",
                    )
.weak(),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
.button(
                            egui::RichText::new("Send")
.color(egui::Color32::from_rgb(255, 90, 70)),
                        )
.clicked()
                    {
                        self.send(&cmd);
                        self.push_console(&format!("[gui] TX → {}", cmd));
                        self.pending_attack = None;
                    }
                    if ui.button("Cancel").clicked() {
                        self.pending_attack = None;
                    }
                });
            });
    }
}

impl eframe::App for MarauderApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.pump_simulation();
        self.poll_crack();

        egui::TopBottomPanel::top("topbar").show(ctx, |ui| {
            self.top_bar(ui);
        });

        match self.tab {
            Tab::Recon => self.ui_recon(ctx),
            Tab::Experiments => self.ui_experiments(ctx),
            Tab::Radar => self.ui_radar(ctx),
            Tab::Console => self.ui_console(ctx),
        }

        self.confirm_modal(ctx);
        self.maybe_screenshot(ctx);

 // Keep the UI live for streaming data + the radar sweep.
        ctx.request_repaint_after(std::time::Duration::from_millis(60));
    }
}

/// Write the captured frame as a binary PPM (`sips -s format png` converts it).
fn write_ppm(path: &std::path::Path, img: &egui::ColorImage) -> std::io::Result<()> {
    let [w, h] = img.size;
    let mut out: Vec<u8> = Vec::with_capacity(w * h * 3 + 32);
    out.extend_from_slice(format!("P6\n{} {}\n255\n", w, h).as_bytes());
    for px in &img.pixels {
        out.extend_from_slice(&[px.r(), px.g(), px.b()]);
    }
    std::fs::write(path, out)
}

impl MarauderApp {
 /// Dev-only: MARAUDER_SHOOT=<file.ppm> grabs one frame after layout settles,
 /// then closes the window. Lets a headless check see what actually rendered.
    fn maybe_screenshot(&mut self, ctx: &egui::Context) {
        if self.shoot_done || self.shoot_path.is_none() {
            return;
        }
        self.shoot_frames += 1;
        if self.shoot_frames == 12 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
        }
        let image = ctx.input(|i| {
            i.events.iter().rev().find_map(|e| match e {
                egui::Event::Screenshot { image,.. } => Some(image.clone()),
                _ => None,
            })
        });
        if let (Some(img), Some(path)) = (image, self.shoot_path.clone()) {
            if write_ppm(&path, &img).is_ok() {
                self.shoot_done = true;
                self.push_console(&format!("[gui] screenshot → {}", path.display()));
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }
}

/// Sample rows so the safety path (target index -> BSSID) can be exercised and
/// screenshotted with no board attached. Only used with MARAUDER_DEMO=confirm.
fn demo_aps() -> BTreeMap<String, ApRow> {
    let rows: [(usize, i32, u32, &str, &str, &str); 3] = [
        (7, -71, 6, "84:70:D7:E1:4A:A4", "CafeWifi", "Access point · eero"),
        (11, -74, 6, "84:70:D7:EC:D9:E7", "CafeWifi 31 14", "Access point · eero"),
        (23, -89, 10, "10:5A:95:8A:D9:D0", "", "Hidden access point · TPLink · private MAC"),
    ];
    rows.iter()
.enumerate()
.map(|(n, (fw, rssi, ch, bssid, essid, dtype))| {
            (
                bssid.to_string(),
                ApRow {
                    idx: n,
                    fw_idx: Some(*fw),
                    rssi: *rssi,
                    channel: *ch,
                    bssid: bssid.to_string(),
                    essid: essid.to_string(),
                    dtype: dtype.to_string(),
                    seen: "demo".to_string(),
                },
            )
        })
.collect()
}

/// Try a few likely locations for the Wireshark `manuf.txt`. Runs fine without.
fn load_oui_db() -> OuiDb {
    let mut candidates: Vec<std::path::PathBuf> = vec![
        std::path::PathBuf::from("manuf.txt"),
        std::path::PathBuf::from("../manuf.txt"),
        std::path::PathBuf::from("../../manuf.txt"),
    ];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("manuf.txt"));
        }
    }
    for c in candidates {
        if c.exists() {
            let db = OuiDb::load(&c.to_string_lossy());
            if !db.is_empty() {
                return db;
            }
        }
    }
    OuiDb::empty()
}

/// Color for a line category in the live stream.
pub fn kind_color(kind: LineKind) -> egui::Color32 {
    match kind {
        LineKind::Ap => egui::Color32::from_rgb(120, 200, 255),
        LineKind::Station => egui::Color32::from_rgb(160, 230, 160),
        LineKind::Probe => egui::Color32::from_rgb(220, 200, 120),
        LineKind::Beacon => egui::Color32::from_rgb(200, 160, 230),
        LineKind::Crash => egui::Color32::from_rgb(255, 90, 80),
        LineKind::Boot => egui::Color32::from_rgb(140, 220, 220),
        LineKind::Sysinfo => egui::Color32::from_rgb(170, 170, 170),
        LineKind::Line => egui::Color32::from_rgb(200, 200, 200),
    }
}

/// Map a line kind to its stream-filter category key.
pub fn filter_allows(filters: &Filters, kind: LineKind) -> bool {
    match kind {
        LineKind::Ap => filters.ap,
        LineKind::Probe => filters.probe,
        LineKind::Beacon => filters.beacon,
        LineKind::Station => filters.sta,
        LineKind::Crash => filters.crash,
        LineKind::Boot | LineKind::Sysinfo => filters.sys,
        LineKind::Line => filters.other,
    }
}
