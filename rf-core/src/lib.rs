//! rf-core — UI-agnostic core for the Marauder / CSI RF tooling.
//!
//! Houses serial discovery + connection, Marauder console line classification
//! (ported from the web crate's `classify()`), and CSI_DATA parsing + motion
//! detection (ported from `csi-radar/host/radar.py`). Keep all logic here so
//! both the egui app and a future SwiftUI app can share it.

pub mod classify;
pub mod crack;
pub mod csi;
pub mod experiment;
pub mod oui;
pub mod serial;

// Re-export the common surface for convenience.
pub use classify::{classify, device_kind, is_group_mac, is_randomized, LineKind, ParsedLine};
pub use crack::{detect_tools, find_wordlist, plan, scan_captures, CrackJob, CrackMode, CrackOutcome, Tools};
pub use csi::{
    motion_profile, parse_csi_line, synthetic_csi_frame, CsiFrame, MotionDetector,
};
pub use experiment::{is_instant, ExperimentLog, ExperimentRun, Preset, RunStatus, Tier, PRESETS};
pub use oui::OuiDb;
pub use serial::{
    list_serial_ports, pulse_reset, CommandState, CoreEvent, HealthSnapshot, SerialConnection,
    TrackedCommand, DEFAULT_MAX_ATTEMPTS, DEFAULT_MAX_CONSECUTIVE_RESETS, DEFAULT_STALL_TIMEOUT_SECS,
};
