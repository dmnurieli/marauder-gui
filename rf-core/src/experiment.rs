//! Experiment log — one durable row per offensive run.
//!
//! The point of this module is that a run is a RECORD, not a mood: presets,
//! the exact command that was sent, the target AP (index + BSSID + SSID), when
//! it started, when it stopped, how long it ran, and the operator's measured
//! result. Records are appended to `captures/experiments.jsonl` — last record
//! per `id` wins on reload — so a board reboot, a crash, or a closed window
//! never loses the log.
//!
//! Tier 0 knowledge lives in the preset text: every preset names the question
//! it answers and the number it should produce, so the log is self-documenting
//! when it is read back a week later.

use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const LOG_FILE: &str = "experiments.jsonl";

/// Lifecycle of one run.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Done,
    Failed,
    Aborted,
}

impl RunStatus {
    pub fn label(self) -> &'static str {
        match self {
            RunStatus::Running => "running",
            RunStatus::Done => "done",
            RunStatus::Failed => "failed",
            RunStatus::Aborted => "aborted",
        }
    }

 /// True once the run has a fixed end time.
    pub fn is_closed(self) -> bool {
        !matches!(self, RunStatus::Running)
    }
}

/// Whether a preset transmits radio frames (and therefore obeys the
/// authorization gate) or is receive-only.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tier {
    Passive,
    Transmit,
}

/// One experiment definition: what to send, and what it is supposed to measure.
#[derive(Clone, Copy)]
pub struct Preset {
    pub name: &'static str,
    pub command: &'static str,
    pub tier: Tier,
 /// The question this run answers.
    pub hypothesis: &'static str,
 /// The number/artefact to write into the run's `result` field.
    pub measure: &'static str,
}

const PASSIVE: Tier = Tier::Passive;
const TRANSMIT: Tier = Tier::Transmit;

/// The built-in ladder, cheapest first. Passive presets are receive-only and
/// safe anywhere; transmit presets are per-network and must be authorized.
pub const PRESETS: &[Preset] = &[
    Preset {
        name: "Client inventory",
        command: "scanall",
        tier: PASSIVE,
        hypothesis: "Which client MACs belong to which AP — and which of them are mine?",
        measure: "Count of clients per own BSSID; every own device MAC listed.",
    },
    Preset {
        name: "Probe PNL audit",
        command: "sniffprobe",
        tier: PASSIVE,
        hypothesis: "Which of my devices leak remembered network names in the clear?",
        measure: "Unique SSIDs leaked per device; MAC randomised (yes/no) per device.",
    },
    Preset {
        name: "Hidden-SSID reveal",
        command: "sniffbeacon",
        tier: PASSIVE,
        hypothesis: "What are the hidden BSSIDs in range actually called?",
        measure: "Hidden BSSID -> ESSID revealed (from assoc/probe-response frames).",
    },
    Preset {
        name: "Deauth baseline (control)",
        command: "sniffdeauth",
        tier: PASSIVE,
        hypothesis: "How much deauth traffic do neighbours already generate here?",
        measure: "Deauth frames/min by BSSID — the control number for every later run.",
    },
    Preset {
        name: "PMKID harvest",
        command: "sniffpmkid",
        tier: PASSIVE,
        hypothesis: "Does my AP leak crackable PMKID material to a passive listener?",
        measure: "PMKID captured (yes/no) + capture file path.",
    },
    Preset {
        name: "Wardrive sweep",
        command: "wardrive",
        tier: PASSIVE,
        hypothesis: "How does RSSI track physical position around my own building?",
        measure: "BSSID -> RSSI track; max RSSI and where it occurred.",
    },
    Preset {
        name: "Deauth -> capture (trigger)",
        command: "attack -t deauth",
        tier: TRANSMIT,
        hypothesis: "Does one short burst force a rejoin I can capture a handshake from?",
        measure: "Burst length (s) that produced a handshake; rejoin latency (s).",
    },
    Preset {
        name: "Rejoin-time benchmark",
        command: "attack -t deauth",
        tier: TRANSMIT,
        hypothesis: "How disruptive is a deauth burst to my own IoT?",
        measure: "Max downtime per device class (ping loss window, seconds).",
    },
    Preset {
        name: "Evil-twin auto-join",
        command: "evilportal -c start",
        tier: TRANSMIT,
        hypothesis: "Will my devices auto-join a same-named open AP with no prompt?",
        measure: "Devices that associated unprompted; time to associate (s).",
    },
    Preset {
        name: "2.4GHz congestion test",
        command: "attack -t beacon",
        tier: TRANSMIT,
        hypothesis: "How much collateral damage does beacon spam do to my own 2.4GHz gear?",
        measure: "Packet loss / dropout count on Zigbee/Thread/BLE during a 60 s burst.",
    },
    Preset {
        name: "Probe-flood churn",
        command: "attack -t probe",
        tier: TRANSMIT,
        hypothesis: "Does a probe flood churn my AP's client table?",
        measure: "Client-table entries before/after; association churn count.",
    },
    Preset {
        name: "Rickroll (demo only)",
        command: "attack -t rickroll",
        tier: TRANSMIT,
        hypothesis: "Demo / jam: does the area's SSID list fill with gag names?",
        measure: "Fake SSIDs seen by a second radio (unverified without one).",
    },
];

/// Instant commands: the board confirms them and is immediately idle again, so
/// a run of one of these can auto-close on Confirmed rather than on STOP.
pub fn is_instant(cmd: &str) -> bool {
    let c = cmd.trim();
    c == "list -a" || c == "list -s" || c == "info" || c == "stopscan" || c.starts_with("settings")
}

/// One recorded run.
#[derive(Clone, Serialize, Deserialize)]
pub struct ExperimentRun {
    pub id: u32,
    pub preset: String,
    pub command: String,
 /// AP index(es) the operator typed, e.g. `0,2`.
    pub target_idx: String,
    pub target_bssid: String,
    pub target_ssid: String,
    pub status: RunStatus,
 /// The measured result — the reason the run exists.
    pub result: String,
 /// RFC3339 local timestamp strings (portable across reloads).
    pub started_at: String,
    pub ended_at: Option<String>,
    pub duration_secs: Option<f64>,
 /// Live clock, not persisted.
    #[serde(skip)]
    pub started: Option<Instant>,
}

impl ExperimentRun {
 /// Live seconds for a running row, fixed seconds for a closed one.
    pub fn elapsed(&self) -> f64 {
        if let Some(d) = self.duration_secs {
            return d;
        }
        self.started
.map(|s| s.elapsed().as_secs_f64())
.unwrap_or(0.0)
    }

    pub fn target_label(&self) -> String {
        let ssid = if self.target_ssid.is_empty() {
            "—"
        } else {
            self.target_ssid.as_str()
        };
        if self.target_bssid.is_empty() {
            ssid.to_string()
        } else {
            format!("{} [{}]", ssid, self.target_bssid)
        }
    }
}

/// The on-disk run log.
pub struct ExperimentLog {
    pub path: PathBuf,
    pub runs: Vec<ExperimentRun>,
    next_id: u32,
}

impl ExperimentLog {
 /// Open (or create) the log in `dir`. A missing directory is not fatal —
 /// the log simply stays in memory and every write is best-effort.
    pub fn open(dir: &Path) -> Self {
        let path = dir.join(LOG_FILE);
        let mut log = ExperimentLog {
            path,
            runs: Vec::new(),
            next_id: 1,
        };
        log.reload();
        log
    }

 /// Re-read the JSONL file. Later records for the same id override earlier
 /// ones, so an interrupted "running" record upgrades to its final state.
    pub fn reload(&mut self) {
        let Ok(text) = std::fs::read_to_string(&self.path) else {
            return;
        };
        let mut merged: Vec<ExperimentRun> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(run) = serde_json::from_str::<ExperimentRun>(line) else {
                continue;
            };
            match merged.iter_mut().find(|r| r.id == run.id) {
                Some(slot) => *slot = run,
                None => merged.push(run),
            }
        }
        merged.sort_by_key(|r| r.id);
        self.next_id = merged.iter().map(|r| r.id).max().unwrap_or(0) + 1;
        self.runs = merged;
    }

    fn stamp() -> String {
        chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
    }

    fn append(&self, run: &ExperimentRun) {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let Ok(mut f) = OpenOptions::new()
.create(true)
.append(true)
.open(&self.path)
        else {
            return;
        };
        if let Ok(line) = serde_json::to_string(run) {
            let _ = writeln!(f, "{}", line);
        }
    }

 /// Record the start of a new run and return its index in `runs`.
    pub fn start(
        &mut self,
        preset: &str,
        command: &str,
        target_idx: &str,
        target_bssid: &str,
        target_ssid: &str,
    ) -> usize {
        let run = ExperimentRun {
            id: self.next_id,
            preset: preset.to_string(),
            command: command.to_string(),
            target_idx: target_idx.to_string(),
            target_bssid: target_bssid.to_string(),
            target_ssid: target_ssid.to_string(),
            status: RunStatus::Running,
            result: String::new(),
            started_at: Self::stamp(),
            ended_at: None,
            duration_secs: None,
            started: Some(Instant::now()),
        };
        self.next_id += 1;
        self.append(&run);
        self.runs.push(run);
        self.runs.len() - 1
    }

 /// Close a run: freeze its duration, set status + result, persist.
    pub fn finish(&mut self, idx: usize, status: RunStatus, result: &str) {
        if idx >= self.runs.len() {
            return;
        }
        let run = &mut self.runs[idx];
        if run.status.is_closed() {
            return;
        }
        run.duration_secs = Some(run.elapsed());
        run.status = status;
        if !result.is_empty() {
            run.result = result.to_string();
        }
        run.ended_at = Some(Self::stamp());
        let snapshot = run.clone();
        self.append(&snapshot);
    }

 /// Persist an edited result without changing the run's status.
    pub fn save(&mut self, idx: usize) {
        if let Some(run) = self.runs.get(idx).cloned() {
            self.append(&run);
        }
    }

 /// Index of the newest still-running row, if any.
    pub fn active(&self) -> Option<usize> {
        self.runs.iter().rposition(|r| !r.status.is_closed())
    }

 /// Tallies for the header strip.
    pub fn counts(&self) -> (usize, usize, usize) {
        let done = self
.runs
.iter()
.filter(|r| r.status == RunStatus::Done)
.count();
        let failed = self
.runs
.iter()
.filter(|r| matches!(r.status, RunStatus::Failed | RunStatus::Aborted))
.count();
        (self.runs.len(), done, failed)
    }

 /// Markdown receipt ledger — the thing you paste into a write-up.
    pub fn to_markdown(&self) -> String {
        let mut s = String::from("# Experiment log\n\n");
        s.push_str(&format!(
            "Generated {} — {} runs.\n\n",
            Self::stamp(),
            self.runs.len()
        ));
        s.push_str("| # | status | preset | command | target | dur (s) | result |\n");
        s.push_str("|---|---|---|---|---|---|---|\n");
        for r in &self.runs {
            let result = if r.result.trim().is_empty() {
                "—".to_string()
            } else {
                r.result.replace('|', "\\|").replace('\n', " ")
            };
            s.push_str(&format!(
                "| {} | {} | {} | `{}` | {} | {} | {} |\n",
                r.id,
                r.status.label(),
                r.preset,
                r.command,
                r.target_label().replace('|', "\\|"),
                r.duration_secs
.map(|d| format!("{:.1}", d))
.unwrap_or_else(|| "—".into()),
                result
            ));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "marauder-exp-test-{}-{}-{:?}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
.duration_since(std::time::UNIX_EPOCH)
.unwrap()
.as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn a_run_survives_a_reload_with_its_duration_and_result() {
        let dir = temp_dir("roundtrip");
        let mut log = ExperimentLog::open(&dir);
        let i = log.start("Probe PNL audit", "sniffprobe", "", "AA:BB:CC:DD:EE:FF", "home");
        std::thread::sleep(std::time::Duration::from_millis(20));
        log.finish(i, RunStatus::Done, "3 devices leaked 7 SSIDs");
        assert_eq!(log.runs[i].id, 1);

        let reopened = ExperimentLog::open(&dir);
        assert_eq!(reopened.runs.len(), 1);
        let r = &reopened.runs[0];
        assert_eq!(r.preset, "Probe PNL audit");
        assert_eq!(r.status, RunStatus::Done);
        assert_eq!(r.result, "3 devices leaked 7 SSIDs");
        assert_eq!(r.target_bssid, "AA:BB:CC:DD:EE:FF");
        assert!(r.duration_secs.unwrap() >= 0.02);
        assert!(r.ended_at.is_some());
    }

    #[test]
    fn later_records_win_and_ids_keep_counting() {
        let dir = temp_dir("append");
        let mut log = ExperimentLog::open(&dir);
        let i = log.start("Wardrive sweep", "wardrive", "2", "11:22:33:44:55:66", "net");
        log.save(i); // appends a "running" copy with no changes
        log.finish(i, RunStatus::Aborted, "operator stopped");
        let mut log2 = ExperimentLog::open(&dir);
        assert_eq!(log2.runs.len(), 1, "same id must merge, not duplicate");
        assert_eq!(log2.runs[0].status, RunStatus::Aborted);
        let next = log2.start("Rickroll", "attack -t rickroll", "", "", "");
        assert_eq!(log2.runs[next].id, 2);
    }

    #[test]
    fn finishing_twice_does_not_restart_the_clock() {
        let dir = temp_dir("double");
        let mut log = ExperimentLog::open(&dir);
        let i = log.start("PMKID harvest", "sniffpmkid", "", "", "");
        log.finish(i, RunStatus::Done, "first");
        let d = log.runs[i].duration_secs;
        std::thread::sleep(std::time::Duration::from_millis(15));
        log.finish(i, RunStatus::Failed, "second");
        assert_eq!(log.runs[i].status, RunStatus::Done);
        assert_eq!(log.runs[i].result, "first");
        assert_eq!(log.runs[i].duration_secs, d);
    }

    #[test]
    fn active_points_at_the_newest_open_run() {
        let dir = temp_dir("active");
        let mut log = ExperimentLog::open(&dir);
        let a = log.start("A", "scanall", "", "", "");
        log.finish(a, RunStatus::Done, "");
        assert_eq!(log.active(), None);
        let b = log.start("B", "sniffbeacon", "", "", "");
        assert_eq!(log.active(), Some(b));
    }

    #[test]
    fn markdown_ledger_is_pipe_safe() {
        let dir = temp_dir("md");
        let mut log = ExperimentLog::open(&dir);
        let i = log.start("Client inventory", "scanall", "0,2", "AA:BB", "a|b");
        log.finish(i, RunStatus::Done, "line one\nline two");
        let md = log.to_markdown();
        assert!(md.contains("| 1 | done | Client inventory |"), "{}", md);
        assert!(md.contains("a\\|b"), "{}", md);
        assert!(md.contains("line one line two"), "{}", md);
    }

    #[test]
    fn only_idle_commands_are_instant() {
        assert!(is_instant("list -a"));
        assert!(is_instant("info"));
        assert!(is_instant("  settings -r  "));
        assert!(!is_instant("scanall"));
        assert!(!is_instant("sniffpmkid"));
        assert!(!is_instant("attack -t deauth"));
    }
}
