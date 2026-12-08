//! Serial port discovery + a background read/write thread with auto-reconnect,
//! a command ACK/retry queue, a stall watchdog with esptool-style
//! auto-recovery, and hardened read/write/line-buffering.
//!
//! Uses `std::sync::mpsc` channels (rf-core does not depend on crossbeam).
//! The UI drains [`CoreEvent`]s non-blockingly each frame via
//! [`SerialConnection::try_recv`], and reads a live [`HealthSnapshot`] each frame
//! via [`SerialConnection::health`].
//!
//! ## Reliability model (why a single background thread owns everything)
//! The one worker thread owns the port, so it is the only place that can both
//! *write* a command and *watch the inbound stream* for the board's echo/response
//! that confirms the command landed. That makes the ACK, retry, and stall
//! watchdog a natural fit here — no separate protocol, we reuse the same byte
//! stream the UI already consumes.

use crate::classify::{classify, ParsedLine};
use crate::csi::{parse_csi_line, CsiFrame};
use crate::oui::OuiDb;
use std::collections::VecDeque;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Public event + command types
// ---------------------------------------------------------------------------

/// Events pushed from the serial thread to the UI.
pub enum CoreEvent {
 /// A status/diagnostic message (connect, disconnect, open failure, recovery).
    Status(String),
 /// A classified Marauder console line.
    Raw(ParsedLine),
 /// A parsed CSI frame (when the CSI firmware is streaming `CSI_DATA`).
    Csi(CsiFrame),
 /// A tracked command changed state (Queued→Sent→Confirmed/Failed/TimedOut).
 /// The UI can surface per-command ack/failure from this.
    Command(TrackedCommand),
}

/// Lifecycle of a single outbound command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandState {
 /// Accepted into the queue, not yet written.
    Queued,
 /// Written to the port at least once; awaiting confirmation.
    Sent,
 /// Inbound evidence (echo / known ack) observed within the window.
    Confirmed,
 /// Write path or connection error prevented delivery.
    Failed,
 /// No confirmation after the maximum number of attempts.
    TimedOut,
}

impl CommandState {
    pub fn as_str(self) -> &'static str {
        match self {
            CommandState::Queued => "Queued",
            CommandState::Sent => "Sent",
            CommandState::Confirmed => "Confirmed",
            CommandState::Failed => "Failed",
            CommandState::TimedOut => "TimedOut",
        }
    }
}

/// A command with its full per-command tracking. `sent_at`/`confirmed_at`
/// are [`Instant`]s so the UI can render live ages with `.elapsed()`.
#[derive(Clone, Debug)]
pub struct TrackedCommand {
    pub id: u64,
    pub text: String,
    pub state: CommandState,
    pub attempts: u32,
    pub sent_at: Option<Instant>,
    pub confirmed_at: Option<Instant>,
}

// ---------------------------------------------------------------------------
// Shared health/config state (bidirectional: UI writes config, worker writes health)
// ---------------------------------------------------------------------------

/// Internal state shared between the worker thread and the UI handle. One mutex
/// covers both the UI-tunable config and the worker-written health counters; at
/// ~10 Hz the contention is negligible and it keeps the snapshot atomic.
struct Shared {
 // --- config (UI writes, worker reads) ---
    stall_timeout_secs: f64,
    max_attempts: u32,
    max_consecutive_resets: u32,

 // --- health (worker writes, UI reads) ---
    connected: bool,
    last_byte_at: Option<Instant>,
    reconnects: u64,
    auto_resets: u64,
    recoveries: u64,
    consecutive_failed_resets: u32,
    manual_intervention: bool,
    queue_depth: usize,
    active_operation: Option<String>,
    recent_commands: VecDeque<TrackedCommand>,
}

impl Shared {
    fn new() -> Self {
        Shared {
            stall_timeout_secs: DEFAULT_STALL_TIMEOUT_SECS,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            max_consecutive_resets: DEFAULT_MAX_CONSECUTIVE_RESETS,
            connected: false,
            last_byte_at: None,
            reconnects: 0,
            auto_resets: 0,
            recoveries: 0,
            consecutive_failed_resets: 0,
            manual_intervention: false,
            queue_depth: 0,
            active_operation: None,
            recent_commands: VecDeque::new(),
        }
    }

    fn snapshot(&self) -> HealthSnapshot {
        HealthSnapshot {
            connected: self.connected,
            last_byte_at: self.last_byte_at,
            reconnects: self.reconnects,
            auto_resets: self.auto_resets,
            recoveries: self.recoveries,
            consecutive_failed_resets: self.consecutive_failed_resets,
            max_consecutive_resets: self.max_consecutive_resets,
            manual_intervention: self.manual_intervention,
            queue_depth: self.queue_depth,
            active_operation: self.active_operation.clone(),
            stall_timeout_secs: self.stall_timeout_secs,
            max_attempts: self.max_attempts,
            recent_commands: self.recent_commands.iter().cloned().collect(),
        }
    }
}

/// A point-in-time copy of connection health for the UI to render each frame
///. Cheap to clone (the command ring is capped).
#[derive(Clone)]
pub struct HealthSnapshot {
    pub connected: bool,
    pub last_byte_at: Option<Instant>,
    pub reconnects: u64,
    pub auto_resets: u64,
    pub recoveries: u64,
    pub consecutive_failed_resets: u32,
    pub max_consecutive_resets: u32,
    pub manual_intervention: bool,
    pub queue_depth: usize,
    pub active_operation: Option<String>,
    pub stall_timeout_secs: f64,
    pub max_attempts: u32,
 /// Recent commands, oldest first; the last entry is the most recent.
    pub recent_commands: Vec<TrackedCommand>,
}

impl HealthSnapshot {
 /// Seconds since the last inbound byte, or `None` if nothing received yet.
    pub fn last_byte_age(&self) -> Option<f64> {
        self.last_byte_at.map(|t| t.elapsed().as_secs_f64())
    }

 /// The most-recently tracked command, if any.
    pub fn latest_command(&self) -> Option<&TrackedCommand> {
        self.recent_commands.last()
    }
}

impl Default for HealthSnapshot {
    fn default() -> Self {
        HealthSnapshot {
            connected: false,
            last_byte_at: None,
            reconnects: 0,
            auto_resets: 0,
            recoveries: 0,
            consecutive_failed_resets: 0,
            max_consecutive_resets: DEFAULT_MAX_CONSECUTIVE_RESETS,
            manual_intervention: false,
            queue_depth: 0,
            active_operation: None,
            stall_timeout_secs: DEFAULT_STALL_TIMEOUT_SECS,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            recent_commands: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Tunables / constants
// ---------------------------------------------------------------------------

/// Default no-inbound-bytes window (seconds) that declares a stall during an
/// active operation. ESP32-S2 wedges are expected; keep this generous.
pub const DEFAULT_STALL_TIMEOUT_SECS: f64 = 6.0;
/// Default maximum send attempts before a command is marked `TimedOut`.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default cap on consecutive auto-resets before we stop and ask for a manual
/// reset/replug — never loop forever.
pub const DEFAULT_MAX_CONSECUTIVE_RESETS: u32 = 3;
/// Base confirmation window; doubles each retry (400ms, 800ms, 1600ms).
const ACK_BASE_MS: u64 = 400;
/// How long to wait for a boot banner after a reset pulse before concluding the
/// pulse was a no-op (the native-USB-CDC caveat, ).
const BOOT_BANNER_TIMEOUT: Duration = Duration::from_millis(3000);
/// Per read/write I/O timeout — nothing blocks indefinitely.
const IO_TIMEOUT: Duration = Duration::from_millis(100);
/// Cap on the retained recent-command ring.
const RECENT_CAP: usize = 60;

// ---------------------------------------------------------------------------
// Port discovery
// ---------------------------------------------------------------------------

/// Glob `/dev/cu.usbmodem*` and `/dev/tty.usbmodem*`, returning existing device
/// paths (deduped + sorted). Handles the port-rename-across-replug gotcha.
pub fn list_serial_ports() -> Vec<String> {
    let mut found = Vec::new();
    for dir in ["/dev"] {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let name = e.file_name();
                let name = name.to_string_lossy();
                if (name.starts_with("cu.usbmodem") || name.starts_with("tty.usbmodem"))
                    && !name.contains("blackmagic")
                {
                    found.push(format!("{}/{}", dir, name));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

// ---------------------------------------------------------------------------
// SerialConnection (UI handle)
// ---------------------------------------------------------------------------

/// A live serial connection. Dropping it (or calling [`SerialConnection::stop`])
/// signals the background thread to exit.
pub struct SerialConnection {
    rx: Receiver<CoreEvent>,
    cmd_tx: Sender<String>,
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<Shared>>,
    handle: Option<JoinHandle<()>>,
    port: String,
}

impl SerialConnection {
 /// Open `path` at `baud` and spawn the background worker. Returns
 /// immediately; connection progress arrives as [`CoreEvent::Status`].
    pub fn connect(path: &str, baud: u32, db: Arc<OuiDb>) -> Self {
        let (ev_tx, ev_rx) = mpsc::channel::<CoreEvent>();
        let (cmd_tx, cmd_rx) = mpsc::channel::<String>();
        let stop = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Mutex::new(Shared::new()));

        let stop_thread = stop.clone();
        let shared_thread = shared.clone();
        let path_owned = path.to_string();
        let path_for_thread = path_owned.clone();

        let handle = std::thread::spawn(move || {
            serial_worker(
                path_for_thread,
                baud,
                db,
                ev_tx,
                cmd_rx,
                stop_thread,
                shared_thread,
            );
        });

        SerialConnection {
            rx: ev_rx,
            cmd_tx,
            stop,
            shared,
            handle: Some(handle),
            port: path_owned,
        }
    }

 /// The port path this connection targets.
    pub fn port(&self) -> &str {
        &self.port
    }

 /// Non-blocking event receive for the UI loop.
    pub fn try_recv(&self) -> Result<CoreEvent, TryRecvError> {
        self.rx.try_recv()
    }

 /// Queue a command to be written to the port (`\r\n` is appended). The
 /// command enters the ACK/retry queue; it is never silently dropped.
    pub fn send_command(&self, cmd: String) {
        let _ = self.cmd_tx.send(cmd);
    }

 /// Live health snapshot for the UI. Cheap; clones a capped ring.
    pub fn health(&self) -> HealthSnapshot {
        self.shared.lock().map(|s| s.snapshot()).unwrap_or_default()
    }

 /// Let the UI tune the stall-watchdog timeout at runtime. Clamped to a
 /// sane floor so the watchdog can't fire continuously.
    pub fn set_stall_timeout(&self, secs: f64) {
        if let Ok(mut s) = self.shared.lock() {
            s.stall_timeout_secs = secs.max(1.0);
        }
    }

 /// Tune the max send attempts before a command is marked `TimedOut`.
    pub fn set_max_attempts(&self, n: u32) {
        if let Ok(mut s) = self.shared.lock() {
            s.max_attempts = n.max(1);
        }
    }

 /// Tune the cap on consecutive auto-resets before manual intervention.
    pub fn set_max_consecutive_resets(&self, n: u32) {
        if let Ok(mut s) = self.shared.lock() {
            s.max_consecutive_resets = n.max(1);
        }
    }

 /// Signal the worker to stop and join it.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for SerialConnection {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
 // Don't join in drop to avoid blocking the UI thread on a stuck read;
 // the worker checks `stop` each loop and exits within ~100ms.
    }
}

// ---------------------------------------------------------------------------
// esptool-style hardware reset
// ---------------------------------------------------------------------------

/// Drive the classic ESP auto-reset over the serial control lines to reboot the
/// board into **RUN** mode (not download mode).
///
/// On a CP210x/CH340 UART-bridge board the lines are wired as:
/// RTS → EN (chip reset), DTR → GPIO0 (boot strap).
/// esptool's reset-into-run sequence keeps GPIO0 **high** (DTR deasserted) the
/// whole time while pulsing EN low→high:
/// 1. DTR=false → GPIO0 high (run, NOT download)
/// 2. RTS=true → EN low → chip held in reset
/// 3. wait ~100ms
/// 4. RTS=false → EN high → chip boots into the application
///
/// Note the polarity: `write_request_to_send(true)` asserts RTS, which on the
/// bridge circuit pulls EN low (the transistor inverts it).
///
/// **HONEST CAVEAT (ESP32-S2 Flipper Dev Board):** this board enumerates as the
/// S2's *native USB-CDC*, not through a CP210x/CH340 bridge, so DTR/RTS may not
/// be connected to EN/GPIO0 at all — this pulse can be a complete no-op there.
/// We still issue it (it is correct for bridge boards and the incoming S3
/// variants), but the caller MUST verify a boot banner actually appears and, if
/// not, tell the user a manual RESET/replug is needed rather than pretend the
/// reset worked.
pub fn pulse_reset(port: &mut dyn serialport::SerialPort) -> serialport::Result<()> {
 // 1. GPIO0 high → run mode (never download mode).
    port.write_data_terminal_ready(false)?;
 // 2. EN low → hold chip in reset.
    port.write_request_to_send(true)?;
    std::thread::sleep(Duration::from_millis(100));
 // 3. EN high → release; chip boots the application.
    port.write_request_to_send(false)?;
 // Keep GPIO0 high after release as well.
    let _ = port.write_data_terminal_ready(false);
    std::thread::sleep(Duration::from_millis(50));
    Ok(())
}

// ---------------------------------------------------------------------------
// Confirmation + classification helpers (documented in one place, )
// ---------------------------------------------------------------------------

/// The single confirmation heuristic. A command is treated as *landed* if
/// an inbound line gives any of these pieces of evidence within the window:
/// 1. **Echo** — the line contains the command text the board echoed back.
/// 2. **Verb prefix** — the line starts with the command's first word (its
/// verb), i.e. the board began responding to it.
/// 3. **Known ack keyword** — a word Marauder prints when it starts/finishes
/// an action ("starting", "scanning", "selected", "stopped", …).
/// Kept deliberately generous: a false *confirm* only means we stop retrying a
/// command that most likely did land, whereas the watchdog still catches a
/// subsequently wedged operation.
fn command_confirmed(cmd: &str, line: &str) -> bool {
    let cmd_l = cmd.trim().to_lowercase();
    if cmd_l.is_empty() {
        return true;
    }
    let line_l = line.trim().to_lowercase();
    if line_l.is_empty() {
        return false;
    }
 // 1. Echo of the typed command.
    if line_l.contains(&cmd_l) {
        return true;
    }
 // 2. Response line starts with the command verb.
    if let Some(verb) = cmd_l.split_whitespace().next() {
        if !verb.is_empty() && line_l.starts_with(verb) {
            return true;
        }
    }
 // 3. Recognizable Marauder acknowledgements.
    const ACKS: &[&str] = &[
        "starting",
        "running",
        "scanning",
        "sniff",
        "selected",
        "attack",
        "beacon",
        "deauth",
        "rick",
        "evil portal",
        "portal",
        "cleared",
        "stopped",
        "stopping",
        "found",
    ];
    ACKS.iter().any(|k| line_l.contains(k))
}

/// Detect a boot/reset banner. Covers the ESP-ROM
/// first-stage chatter, the Marauder splash, and firmware/version lines.
fn looks_like_boot(line: &str) -> bool {
    let l = line.to_lowercase();
    l.contains("esp32 marauder")
        || l.contains("rst:")
        || l.starts_with("ets ")
        || l.contains("esp-rom")
        || l.contains("boot:")
        || l.contains("firmware:")
        || l.contains("version:")
        || l.contains("cpu start")
        || l.contains("flipper")
        || l.contains("[wdt]")
}

/// Verbs whose commands keep the board busy producing output and can wedge —
/// these arm the stall watchdog. One-shot commands (`list`, `info`,
/// `select`, …) deliberately do NOT, so a quiet prompt after them is not a stall.
fn is_operation(cmd: &str) -> bool {
    let verb = cmd.trim().split_whitespace().next().unwrap_or("").to_lowercase();
    matches!(
        verb.as_str(),
        "recon"
            | "scanall"
            | "sniffbeacon"
            | "sniffprobe"
            | "sniffpmkid"
            | "sniffdeauth"
            | "attack"
            | "evilportal"
    )
}

/// `stopscan` ends any active operation and disarms the watchdog.
fn clears_operation(cmd: &str) -> bool {
    let verb = cmd.trim().split_whitespace().next().unwrap_or("").to_lowercase();
    matches!(verb.as_str(), "stopscan" | "stop")
}

/// Confirmation window for a given attempt number (1-based): exponential
/// backoff 400ms, 800ms, 1600ms, ….
fn backoff_window(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(8);
    Duration::from_millis(ACK_BASE_MS << shift)
}

/// Append the line terminator the board expects (`\r\n`), unless already present.
fn make_payload(cmd: &str) -> Vec<u8> {
    let mut c = cmd.to_string();
    if !c.ends_with('\n') {
        c.push_str("\r\n");
    }
    c.into_bytes()
}

fn is_timeout_err(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

/// Write a payload with the port's (bounded) timeout so a stuck write cannot
/// wedge the thread. Returns `Ok(false)` on a timeout (caller may retry),
/// `Ok(true)` on success, `Err` on a real I/O error (caller reconnects).
fn write_payload(port: &mut dyn serialport::SerialPort, bytes: &[u8]) -> std::io::Result<bool> {
    match port.write_all(bytes) {
        Ok(()) => {
 // Flush is best-effort; a flush timeout is not fatal.
            match port.flush() {
                Ok(()) => Ok(true),
                Err(ref e) if is_timeout_err(e) => Ok(true),
                Err(e) => Err(e),
            }
        }
        Err(ref e) if is_timeout_err(e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Robust line splitter. Splits on `\n`, lone `\r`, and `\r\n` (counted
/// once), and preserves an incomplete trailing line — including a trailing lone
/// `\r` that might be the first half of a `\r\n` split across two reads. Returns
/// trimmed, non-empty lines; the unconsumed remainder stays in `buf`.
fn split_lines(buf: &mut Vec<u8>) -> Vec<String> {
    let mut out = Vec::new();
    let mut line_start = 0usize; // start of the current (possibly incomplete) line
    let mut i = 0usize;
    let n = buf.len();

    while i < n {
        match buf[i] {
            b'\n' => {
                push_line(&buf[line_start..i], &mut out);
                i += 1;
                line_start = i;
            }
            b'\r' => {
                if i + 1 < n {
                    push_line(&buf[line_start..i], &mut out);
 // Consume a following \n as part of the same CRLF break.
                    i += if buf[i + 1] == b'\n' { 2 } else { 1 };
                    line_start = i;
                } else {
 // Trailing lone \r: could be the first half of \r\n in the
 // next read. Defer it — leave it in the buffer.
                    break;
                }
            }
            _ => i += 1,
        }
    }

 // Drop everything we turned into complete lines; keep the remainder.
    if line_start > 0 {
        buf.drain(0..line_start);
    }
    out
}

fn push_line(bytes: &[u8], out: &mut Vec<String>) {
    let s = String::from_utf8_lossy(bytes);
    let s = s.trim_matches(['\r', '\n']).trim();
    if !s.is_empty() {
        out.push(s.to_string());
    }
}

/// Turn one complete line into a [`CoreEvent`] (CSI frame or classified line).
fn process_line(line: &str, db: &OuiDb, ev_tx: &Sender<CoreEvent>) {
    if line.starts_with("CSI_DATA") {
        if let Some(frame) = parse_csi_line(line) {
            let _ = ev_tx.send(CoreEvent::Csi(frame));
            return;
        }
    }
    let _ = ev_tx.send(CoreEvent::Raw(classify(line, db)));
}

/// Upsert a tracked command into the shared ring and notify the UI.
fn record_cmd(shared: &Mutex<Shared>, ev_tx: &Sender<CoreEvent>, cmd: &TrackedCommand) {
    if let Ok(mut s) = shared.lock() {
        if let Some(existing) = s.recent_commands.iter_mut().find(|c| c.id == cmd.id) {
            *existing = cmd.clone();
        } else {
            s.recent_commands.push_back(cmd.clone());
            while s.recent_commands.len() > RECENT_CAP {
                s.recent_commands.pop_front();
            }
        }
    }
    let _ = ev_tx.send(CoreEvent::Command(cmd.clone()));
}

// ---------------------------------------------------------------------------
// The worker
// ---------------------------------------------------------------------------

/// A command currently written and awaiting confirmation (head-of-line, ).
struct InFlight {
    cmd: TrackedCommand,
    deadline: Instant,
}

/// All worker-owned, non-shared state. Health counters live here and are mirrored
/// into `Shared` each loop so the UI reads a consistent snapshot.
struct WorkerState {
    pending: VecDeque<TrackedCommand>,
    inflight: Option<InFlight>,
    next_id: u64,
    line_buf: Vec<u8>,
    read_buf: [u8; 2048],

 // mirrored health
    last_byte: Option<Instant>,
    active_op: Option<String>,
    reconnects: u64,
    auto_resets: u64,
    recoveries: u64,
    consecutive_failed_resets: u32,
    manual_intervention: bool,
}

impl WorkerState {
    fn new() -> Self {
        WorkerState {
            pending: VecDeque::new(),
            inflight: None,
            next_id: 1,
            line_buf: Vec::with_capacity(4096),
            read_buf: [0u8; 2048],
            last_byte: None,
            active_op: None,
            reconnects: 0,
            auto_resets: 0,
            recoveries: 0,
            consecutive_failed_resets: 0,
            manual_intervention: false,
        }
    }

    fn queue_depth(&self) -> usize {
        self.pending.len() + usize::from(self.inflight.is_some())
    }

 /// Mirror the worker's health into the shared snapshot (read config too).
 /// Returns `(stall_timeout, max_attempts, max_consecutive_resets)`.
    fn sync(&self, shared: &Mutex<Shared>, connected: bool) -> (f64, u32, u32) {
        let depth = self.queue_depth();
        if let Ok(mut s) = shared.lock() {
            s.connected = connected;
            s.last_byte_at = self.last_byte;
            s.active_operation = self.active_op.clone();
            s.queue_depth = depth;
            s.reconnects = self.reconnects;
            s.auto_resets = self.auto_resets;
            s.recoveries = self.recoveries;
            s.consecutive_failed_resets = self.consecutive_failed_resets;
            s.manual_intervention = self.manual_intervention;
            (s.stall_timeout_secs, s.max_attempts, s.max_consecutive_resets)
        } else {
            (
                DEFAULT_STALL_TIMEOUT_SECS,
                DEFAULT_MAX_ATTEMPTS,
                DEFAULT_MAX_CONSECUTIVE_RESETS,
            )
        }
    }
}

fn serial_worker(
    path: String,
    baud: u32,
    db: Arc<OuiDb>,
    ev_tx: Sender<CoreEvent>,
    cmd_rx: Receiver<String>,
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<Shared>>,
) {
    let mut st = WorkerState::new();
    let mut had_connection = false;

    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }

 // Even while the port is down, keep accepting commands into the queue so
 // nothing is dropped; they flush once we (re)connect.
        intake_commands(&mut st, &cmd_rx, &shared, &ev_tx);
        let _ = st.sync(&shared, false);

        match serialport::new(&path, baud).timeout(IO_TIMEOUT).open() {
            Ok(port) => {
                if had_connection {
                    st.reconnects += 1;
                    let _ = ev_tx.send(CoreEvent::Status(format!("reconnected to {}", path)));
                } else {
                    let _ = ev_tx.send(CoreEvent::Status(format!("connected to {}", path)));
                }
                had_connection = true;

 // Fresh session: re-arm cleanly. A reconnect clears the
 // stall/manual-intervention state and the stale last-byte clock.
                st.line_buf.clear();
                st.last_byte = None;
                st.consecutive_failed_resets = 0;
                st.manual_intervention = false;
 // A command that was in flight when the link dropped goes back to
 // the front of the queue so it is retried, never lost.
                requeue_inflight(&mut st, &shared, &ev_tx);

                run_session(
                    &mut st, port, baud, &path, &db, &ev_tx, &cmd_rx, &stop, &shared,
                );

                if stop.load(Ordering::SeqCst) {
                    return;
                }
            }
            Err(e) => {
                let _ = ev_tx.send(CoreEvent::Status(format!(
                    "serial open failed: {} (retrying)",
                    e
                )));
            }
        }

 // Connection is down; reflect that and back off ~1.5s (wake early to stop).
        let _ = st.sync(&shared, false);
        for _ in 0..15 {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            intake_commands(&mut st, &cmd_rx, &shared, &ev_tx);
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Drain the command channel into the pending queue, assigning monotonic ids and
/// recording each as `Queued`. Never drops a command — even while the port
/// is down, commands queue and surface in the health ring immediately.
fn intake_commands(
    st: &mut WorkerState,
    cmd_rx: &Receiver<String>,
    shared: &Mutex<Shared>,
    ev_tx: &Sender<CoreEvent>,
) {
    loop {
        match cmd_rx.try_recv() {
            Ok(text) => {
                let cmd = TrackedCommand {
                    id: st.next_id,
                    text,
                    state: CommandState::Queued,
                    attempts: 0,
                    sent_at: None,
                    confirmed_at: None,
                };
                st.next_id += 1;
                record_cmd(shared, ev_tx, &cmd);
                st.pending.push_back(cmd);
            }
            Err(TryRecvError::Empty) => break,
 // UI handle dropped: stop pulling, the worker will exit via `stop`.
            Err(TryRecvError::Disconnected) => break,
        }
    }
}

/// Push a dropped in-flight command back to the front of the queue.
fn requeue_inflight(st: &mut WorkerState, shared: &Mutex<Shared>, ev_tx: &Sender<CoreEvent>) {
    if let Some(ifl) = st.inflight.take() {
        let mut cmd = ifl.cmd;
        cmd.state = CommandState::Queued;
        cmd.attempts = 0;
        cmd.sent_at = None;
        cmd.confirmed_at = None;
        record_cmd(shared, ev_tx, &cmd);
        st.pending.push_front(cmd);
    }
}

/// One connected session: intake → start → read/confirm → retry → watchdog.
/// Returns when the link should be torn down (error) or `stop` is set.
fn run_session(
    st: &mut WorkerState,
    mut port: Box<dyn serialport::SerialPort>,
    baud: u32,
    path: &str,
    db: &OuiDb,
    ev_tx: &Sender<CoreEvent>,
    cmd_rx: &Receiver<String>,
    stop: &AtomicBool,
    shared: &Mutex<Shared>,
) {
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }

 // Pull any newly queued commands, then mirror health + read live config.
        intake_commands(st, cmd_rx, shared, ev_tx);
        let (stall_timeout, max_attempts, max_resets) = st.sync(shared, true);

 // 1. Start the next command if nothing is in flight (head-of-line, ).
        if st.inflight.is_none() {
            if let Some(mut cmd) = st.pending.pop_front() {
                match write_payload(port.as_mut(), &make_payload(&cmd.text)) {
                    Ok(true) => {
                        let now = Instant::now();
                        cmd.state = CommandState::Sent;
                        cmd.attempts = 1;
                        cmd.sent_at = Some(now);
 // Operation tracking drives the watchdog.
                        if clears_operation(&cmd.text) {
                            st.active_op = None;
                        } else if is_operation(&cmd.text) {
                            st.active_op = Some(cmd.text.clone());
 // Start the stall clock fresh from issue time so a
 // scan that produces nothing at all still trips it.
                            st.last_byte = Some(now);
                        }
 // A fresh user command is a reason to try again after we
 // had given up: re-arm the recovery path.
                        st.manual_intervention = false;
                        st.consecutive_failed_resets = 0;
                        let deadline = now + backoff_window(cmd.attempts);
                        record_cmd(shared, ev_tx, &cmd);
                        st.inflight = Some(InFlight { cmd, deadline });
                    }
                    Ok(false) => {
 // Write timed out; leave it queued and try next loop.
                        st.pending.push_front(cmd);
                    }
                    Err(_) => {
                        let _ = ev_tx.send(CoreEvent::Status(
                            "write failed, reconnecting…".into(),
                        ));
                        st.pending.push_front(cmd);
                        return;
                    }
                }
            }
        }

 // 2. Read a chunk (bounded ~100ms). Feed the UI and watch for the ack.
        let mut confirmed = false;
        match port.read(&mut st.read_buf) {
            Ok(0) => {}
            Ok(n) => {
                let now = Instant::now();
                st.last_byte = Some(now);
                let chunk: Vec<u8> = st.read_buf[..n].to_vec();
                st.line_buf.extend_from_slice(&chunk);
                for line in split_lines(&mut st.line_buf) {
                    if !confirmed {
                        if let Some(ifl) = &st.inflight {
                            if ifl.cmd.state == CommandState::Sent
                                && command_confirmed(&ifl.cmd.text, &line)
                            {
                                confirmed = true;
                            }
                        }
                    }
                    process_line(&line, db, ev_tx);
                }
            }
            Err(ref e) if is_timeout_err(e) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                let _ = ev_tx.send(CoreEvent::Status(
                    "serial disconnected, reconnecting…".into(),
                ));
                return;
            }
        }

 // 3. Resolve confirmation.
        if confirmed {
            if let Some(mut ifl) = st.inflight.take() {
                ifl.cmd.state = CommandState::Confirmed;
                ifl.cmd.confirmed_at = Some(Instant::now());
                record_cmd(shared, ev_tx, &ifl.cmd);
            }
        }

 // 4. Retry / give-up on the confirmation deadline.
        handle_ack_timeout(st, &mut port, ev_tx, shared, max_attempts);

 // 5. Stall watchdog + recovery.
        if st.active_op.is_some() && !st.manual_intervention {
            let stalled = st
.last_byte
.map(|t| t.elapsed().as_secs_f64() > stall_timeout)
.unwrap_or(false);
            if stalled {
 // `attempt_recovery` takes ownership of the port so it can, as a
 // last resort, close it and re-open after a 1200-baud touch. It
 // hands back the (possibly new) port, or `None` when the device
 // is gone and we should fall back to the reconnect loop.
                match attempt_recovery(
                    st, port, baud, path, db, ev_tx, shared, stop, max_resets,
                ) {
                    Some(p) => port = p,
                    None => return,
                }
                if stop.load(Ordering::SeqCst) {
                    return;
                }
            }
        }
    }
}

/// Resend or fail the in-flight command when its confirmation window elapses.
fn handle_ack_timeout(
    st: &mut WorkerState,
    port: &mut Box<dyn serialport::SerialPort>,
    ev_tx: &Sender<CoreEvent>,
    shared: &Mutex<Shared>,
    max_attempts: u32,
) {
    enum Act {
        None,
        GiveUp,
        Reconnect,
    }
    let mut act = Act::None;
    let mut resent: Option<TrackedCommand> = None;

    if let Some(ifl) = st.inflight.as_mut() {
        if ifl.cmd.state == CommandState::Sent && Instant::now() >= ifl.deadline {
            if ifl.cmd.attempts < max_attempts {
                match write_payload(port.as_mut(), &make_payload(&ifl.cmd.text)) {
                    Ok(true) => {
                        let now = Instant::now();
                        ifl.cmd.attempts += 1;
                        ifl.cmd.sent_at = Some(now);
                        ifl.deadline = now + backoff_window(ifl.cmd.attempts);
                        resent = Some(ifl.cmd.clone());
                    }
 // Write timed out: nudge the deadline and retry shortly.
                    Ok(false) => ifl.deadline = Instant::now() + Duration::from_millis(200),
                    Err(_) => act = Act::Reconnect,
                }
            } else {
                act = Act::GiveUp;
            }
        }
    }

    if let Some(snap) = resent {
        let _ = ev_tx.send(CoreEvent::Status(format!(
            "no ack for '{}' — re-sending (attempt {}/{})",
            snap.text, snap.attempts, max_attempts
        )));
        record_cmd(shared, ev_tx, &snap);
    }

    match act {
        Act::GiveUp => {
            if let Some(mut ifl) = st.inflight.take() {
                ifl.cmd.state = CommandState::TimedOut;
                let _ = ev_tx.send(CoreEvent::Status(format!(
                    "command FAILED (no ack after {} attempts): {}",
                    ifl.cmd.attempts, ifl.cmd.text
                )));
                record_cmd(shared, ev_tx, &ifl.cmd);
            }
        }
        Act::Reconnect => {
            let _ = ev_tx.send(CoreEvent::Status("write failed on retry, reconnecting…".into()));
 // The caller's read will also fail; requeue happens on reconnect.
        }
        Act::None => {}
    }
}

// ---------------------------------------------------------------------------
// Host recovery helpers (native USB-CDC recovery) — all best-effort, all honestly labeled
// ---------------------------------------------------------------------------
//
// The durable fix for a wedged ESP32-S2 Flipper Dev Board is a firmware TWDT
// (see the marauder-build-notes repo for the firmware TWDT patch); everything here is a *best-effort host-side backup*
// and says so in its status strings. The S2 enumerates as native USB-CDC
// (TinyUSB), so the classic DTR/RTS -> EN/GPIO0 `pulse_reset` is a physical
// no-op on it — we still try it for bridge boards and the incoming S3 variants,
// but we do not pretend it worked.

/// Soft reboot over the Marauder CLI: write `reboot\r\n` (the CLI maps `reboot`
/// to `ESP.restart()`). Only does anything if the CLI is still processing input;
/// best-effort, so write errors are returned for the caller to ignore.
fn soft_reboot_command(port: &mut dyn serialport::SerialPort) -> std::io::Result<()> {
    port.write_all(b"reboot\r\n")?;
    let _ = port.flush();
    Ok(())
}

/// Read from `port` for up to `timeout`, feeding every line to the UI, and
/// return `true` as soon as a line looks like a boot/reset banner (native USB-CDC recovery). Shared
/// by all three recovery stages so each watches for the board re-announcing
/// itself the same way.
fn wait_for_boot(
    st: &mut WorkerState,
    port: &mut dyn serialport::SerialPort,
    db: &OuiDb,
    ev_tx: &Sender<CoreEvent>,
    stop: &AtomicBool,
    timeout: Duration,
) -> bool {
    let wait_start = Instant::now();
    while wait_start.elapsed() < timeout {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        match port.read(&mut st.read_buf) {
            Ok(0) => {}
            Ok(n) => {
                st.last_byte = Some(Instant::now());
                let chunk: Vec<u8> = st.read_buf[..n].to_vec();
                st.line_buf.extend_from_slice(&chunk);
                let mut booted = false;
                for line in split_lines(&mut st.line_buf) {
                    if looks_like_boot(&line) {
                        booted = true;
                    }
                    process_line(&line, db, ev_tx);
                }
                if booted {
                    return true;
                }
            }
            Err(ref e) if is_timeout_err(e) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    false
}

/// Count a successful recovery and re-queue the in-flight command and/or the
/// active operation so the stalled work resumes. The in-flight command (if any) goes first; the active op is added
/// only if it differs, so we never double-issue the same thing.
fn mark_recovered(
    st: &mut WorkerState,
    shared: &Mutex<Shared>,
    ev_tx: &Sender<CoreEvent>,
    via: &str,
) {
    st.recoveries += 1;
    st.consecutive_failed_resets = 0;
    st.manual_intervention = false;
    let _ = ev_tx.send(CoreEvent::Status(format!(
        "best-effort: RECOVERED via {} (recovery #{}) — re-issuing active command",
        via, st.recoveries
    )));

    let mut to_requeue: Vec<String> = Vec::new();
    if let Some(ifl) = st.inflight.take() {
        to_requeue.push(ifl.cmd.text);
    }
    if let Some(op) = st.active_op.clone() {
        if !to_requeue.iter().any(|t| t.eq_ignore_ascii_case(&op)) {
            to_requeue.push(op);
        }
    }
 // Enqueue at the front, preserving order (first element issued first).
    for text in to_requeue.into_iter().rev() {
        let cmd = TrackedCommand {
            id: st.next_id,
            text,
            state: CommandState::Queued,
            attempts: 0,
            sent_at: None,
            confirmed_at: None,
        };
        st.next_id += 1;
        record_cmd(shared, ev_tx, &cmd);
        st.pending.push_front(cmd);
    }
    st.last_byte = Some(Instant::now());
}

/// Record that a full recovery pass produced no boot banner (recovery step 5). After
/// `max_resets` failures in a row, latch `manual_intervention` with an honest
/// message; otherwise give the board another stall window and let the watchdog
/// try again.
fn note_failed_recovery(st: &mut WorkerState, ev_tx: &Sender<CoreEvent>, max_resets: u32) {
    st.consecutive_failed_resets += 1;
    if st.consecutive_failed_resets >= max_resets {
        st.manual_intervention = true;
        let _ = ev_tx.send(CoreEvent::Status(
            "NO recovery — native USB-CDC DTR/RTS is a no-op; 1200-touch/soft-reboot \
             did not revive the board. MANUAL RESET/REPLUG NEEDED. Queue preserved. \
             Firmware TWDT (see marauder-build-notes) is the durable fix."
.into(),
        ));
    } else {
        let _ = ev_tx.send(CoreEvent::Status(format!(
            "best-effort: recovery pass produced no boot banner ({}/{}) — retrying watchdog",
            st.consecutive_failed_resets, max_resets
        )));
 // Give the board another stall window before trying again.
        st.last_byte = Some(Instant::now());
    }
}

/// Find an executable named `bin` on `PATH`, returning its full path.
fn find_on_path(bin: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

/// Resolve an `esptool` invocation for the given `port`, as `(program, args)`.
/// Preference order: `esptool.py` on PATH, `esptool` on PATH, the project venv's
/// `esptool.py` script (cwd-relative then absolute under `$HOME`), finally the
/// venv's `python -m esptool`. Returns `None` if nothing is findable.
fn resolve_esptool(port: &str) -> Option<(String, Vec<String>)> {
    let with_chip_args = |prog: String, mut args: Vec<String>| {
        args.extend(
            [
                "--chip",
                "esp32s2",
                "-p",
                port,
                "--after",
                "hard_reset",
                "chip_id",
            ]
.into_iter()
.map(String::from),
        );
        (prog, args)
    };

    if let Some(p) = find_on_path("esptool.py") {
        return Some(with_chip_args(p, vec![]));
    }
    if let Some(p) = find_on_path("esptool") {
        return Some(with_chip_args(p, vec![]));
    }

 // Optional local venv candidates for the esptool.py script (repo-relative).
    let script_cands = [
        PathBuf::from(".venv/bin/esptool.py"),
        PathBuf::from("../.venv/bin/esptool.py"),
    ];
    for c in &script_cands {
        if c.is_file() {
            return Some(with_chip_args(c.to_string_lossy().into_owned(), vec![]));
        }
    }

 // Fall back to a local venv's python running the esptool module.
    let py_cands = [
        PathBuf::from(".venv/bin/python"),
        PathBuf::from("../.venv/bin/python"),
    ];
    for py in &py_cands {
        if py.is_file() {
            return Some(with_chip_args(
                py.to_string_lossy().into_owned(),
                vec!["-m".into(), "esptool".into()],
            ));
        }
    }
    None
}

/// Best-effort esptool bounce (recovery step 4): run a **non-flashing** `chip_id`
/// read with `--after hard_reset` to leave ROM download mode and hard-reset the
/// board back into the application. Captures output into a status string and
/// ignores a non-zero exit. If esptool is missing, note that a manual RESET tap
/// may be needed. Never flashes; `chip_id` only reads.
fn try_esptool_bounce(port: &str, ev_tx: &Sender<CoreEvent>) {
    match resolve_esptool(port) {
        Some((prog, args)) => {
            let _ = ev_tx.send(CoreEvent::Status(format!(
                "best-effort: esptool hard_reset bounce: {} {}",
                prog,
                args.join(" ")
            )));
            match std::process::Command::new(&prog).args(&args).output() {
                Ok(out) => {
                    let mut blob = String::from_utf8_lossy(&out.stdout).into_owned();
                    blob.push_str(&String::from_utf8_lossy(&out.stderr));
                    let chars: Vec<char> = blob.trim().chars().collect();
                    let tail: String = chars
.iter()
.copied()
.rev()
.take(240)
.collect::<Vec<char>>()
.into_iter()
.rev()
.collect();
                    let _ = ev_tx.send(CoreEvent::Status(format!(
                        "best-effort: esptool exit {} — {}",
                        out.status, tail
                    )));
                }
                Err(e) => {
                    let _ = ev_tx.send(CoreEvent::Status(format!(
                        "best-effort: esptool failed to launch: {}",
                        e
                    )));
                }
            }
        }
        None => {
            let _ = ev_tx.send(CoreEvent::Status(
                "best-effort: esptool not found — tap RESET if board stayed in download mode"
.into(),
            ));
        }
    }
}

/// Poll `list_serial_ports` for up to `timeout`, watching the native-CDC port
/// cycle through disappear/reappear on reboot (recovery step 3). Returns the path to
/// re-open: the original if it comes back, else a freshly-appeared
/// `cu.usbmodem*`, else (on timeout) whatever still exists, preferring `orig`.
fn wait_for_port_cycle(
    orig: &str,
    timeout: Duration,
    stop: &AtomicBool,
    ev_tx: &Sender<CoreEvent>,
) -> String {
    let start = Instant::now();
    let mut vanished = false;
    while start.elapsed() < timeout {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let ports = list_serial_ports();
        let present = ports.iter().any(|p| p == orig);
        if !present && !vanished {
            vanished = true;
            let _ = ev_tx.send(CoreEvent::Status(format!(
                "best-effort: {} vanished (reboot into download/app underway)",
                orig
            )));
        }
        if vanished {
            if present {
                let _ = ev_tx.send(CoreEvent::Status(format!(
                    "best-effort: {} re-appeared",
                    orig
                )));
                return orig.to_string();
            }
            if let Some(p) = ports.into_iter().find(|p| p.contains("usbmodem")) {
                let _ = ev_tx.send(CoreEvent::Status(format!(
                    "best-effort: port re-appeared as {}",
                    p
                )));
                return p;
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let ports = list_serial_ports();
    if ports.iter().any(|p| p == orig) {
        orig.to_string()
    } else {
        ports
.into_iter()
.find(|p| p.contains("usbmodem"))
.unwrap_or_else(|| orig.to_string())
    }
}

/// Native-USB-CDC recovery (recovery step 3): the caller has already closed the live
/// handle. Open `path` at **1200** baud briefly (triggering Arduino USBCDC's
/// `_onLineCoding` -> `usb_persist_restart(RESTART_BOOTLOADER)`, i.e. ROM
/// download mode *if the USB stack is still alive*), then wait for the port to
/// cycle, optionally bounce out of download mode with esptool, and finally
/// re-open at `reopen_baud`, handing the fresh port back to the caller.
///
/// All best-effort: every status string is prefixed `best-effort:`. Returns the
/// re-opened port, or `Err` with a reason when it cannot be re-opened (the
/// caller then falls back to the normal reconnect loop).
fn touch_1200_baud(
    path: &str,
    reopen_baud: u32,
    stop: &AtomicBool,
    ev_tx: &Sender<CoreEvent>,
) -> Result<Box<dyn serialport::SerialPort>, String> {
 // 1. Open at 1200 baud, hold briefly, close. This is the line-coding touch.
    match serialport::new(path, 1200)
.timeout(Duration::from_millis(200))
.open()
    {
        Ok(p) => {
            let _ = ev_tx.send(CoreEvent::Status(format!(
                "best-effort: opened {} at 1200 baud (USBCDC line-coding touch)",
                path
            )));
            std::thread::sleep(Duration::from_millis(300));
            drop(p);
        }
        Err(e) => {
            let _ = ev_tx.send(CoreEvent::Status(format!(
                "best-effort: could not open {} at 1200 baud: {} (board may already be gone)",
                path, e
            )));
        }
    }

 // 2. Wait up to ~5s for the native CDC port to vanish and/or re-appear.
    let resolved = wait_for_port_cycle(path, Duration::from_secs(5), stop, ev_tx);

 // 3. Optional non-flashing esptool bounce to leave download mode.
    try_esptool_bounce(&resolved, ev_tx);

 // 4. Re-open at the app baud and hand the port back.
    match serialport::new(&resolved, reopen_baud)
.timeout(IO_TIMEOUT)
.open()
    {
        Ok(p) => {
            let _ = ev_tx.send(CoreEvent::Status(format!(
                "best-effort: re-opened {} at {} baud after 1200-touch",
                resolved, reopen_baud
            )));
            Ok(p)
        }
        Err(e) => Err(format!("{} (tried {})", e, resolved)),
    }
}

/// Attempt host-side recovery after a stall (stall recovery). Takes ownership of the
/// port so the last stage can close and re-open it; hands back the (possibly
/// new) port, or `None` when the device is gone and the caller should fall back
/// to the reconnect loop.
///
/// Order (each honestly `best-effort:`-labeled):
/// 1. Soft `reboot\r\n` over the CLI (only helps if the CLI still processes).
/// 2. DTR/RTS [`pulse_reset`] (a no-op on native USB-CDC, correct for bridges).
/// 3. 1200-baud line-coding touch + optional esptool hard-reset bounce.
/// 4. If nothing revived the board: count a failed recovery and, at the cap,
/// latch `manual_intervention` with an honest message.
#[allow(clippy::too_many_arguments)]
fn attempt_recovery(
    st: &mut WorkerState,
    mut port: Box<dyn serialport::SerialPort>,
    baud: u32,
    path: &str,
    db: &OuiDb,
    ev_tx: &Sender<CoreEvent>,
    shared: &Mutex<Shared>,
    stop: &AtomicBool,
    max_resets: u32,
) -> Option<Box<dyn serialport::SerialPort>> {
    st.auto_resets += 1;
    let stall = shared
.lock()
.map(|s| s.stall_timeout_secs)
.unwrap_or(DEFAULT_STALL_TIMEOUT_SECS);
    let _ = ev_tx.send(CoreEvent::Status(format!(
        "STALL: no data for >{:.0}s during '{}' — attempting recovery (auto-reset #{})",
        stall,
        st.active_op.clone().unwrap_or_default(),
        st.auto_resets
    )));

 // --- Stage 1: soft reboot while the CLI may still be processing ---
    let _ = ev_tx.send(CoreEvent::Status(
        "best-effort: soft 'reboot' command (only helps if the CLI is still alive)".into(),
    ));
    let _ = soft_reboot_command(port.as_mut());
    if wait_for_boot(st, port.as_mut(), db, ev_tx, stop, Duration::from_millis(1500)) {
        mark_recovered(st, shared, ev_tx, "soft reboot");
        return Some(port);
    }
    if stop.load(Ordering::SeqCst) {
        return Some(port);
    }

 // --- Stage 2: classic DTR/RTS pulse (bridge boards / S3) ---
    let _ = ev_tx.send(CoreEvent::Status(
        "best-effort: DTR/RTS pulse_reset (no-op on native USB-CDC, correct for bridge boards)"
.into(),
    ));
    if let Err(e) = pulse_reset(port.as_mut()) {
        let _ = ev_tx.send(CoreEvent::Status(format!(
            "best-effort: reset pulse error: {} (DTR/RTS likely unsupported on native USB-CDC)",
            e
        )));
    }
    if wait_for_boot(st, port.as_mut(), db, ev_tx, stop, BOOT_BANNER_TIMEOUT) {
        mark_recovered(st, shared, ev_tx, "DTR/RTS pulse");
        return Some(port);
    }
    if stop.load(Ordering::SeqCst) {
        return Some(port);
    }

 // --- Stage 3: 1200-baud line-coding touch (native USB-CDC) ---
    let _ = ev_tx.send(CoreEvent::Status(
        "best-effort: 1200-baud touch to trigger USBCDC bootloader entry".into(),
    ));
 // Close the live handle before re-opening the same device.
    drop(port);
    match touch_1200_baud(path, baud, stop, ev_tx) {
        Ok(mut newport) => {
            if wait_for_boot(st, newport.as_mut(), db, ev_tx, stop, BOOT_BANNER_TIMEOUT) {
                mark_recovered(st, shared, ev_tx, "1200-baud touch");
            } else {
                note_failed_recovery(st, ev_tx, max_resets);
            }
            Some(newport)
        }
        Err(e) => {
            let _ = ev_tx.send(CoreEvent::Status(format!(
                "best-effort: 1200-touch could not re-open port: {} — reconnecting",
                e
            )));
            note_failed_recovery(st, ev_tx, max_resets);
            None
        }
    }
}

