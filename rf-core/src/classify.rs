//! Marauder console line classification, ported from the web crate's
//! `src/main.rs` `classify()` plus `device_kind()`, `is_randomized()`,
//! `is_group_mac()`. Produces a UI-agnostic [`ParsedLine`] instead of JSON.

use crate::oui::OuiDb;
use chrono::Local;
use regex::Regex;
use std::sync::OnceLock;

/// The category a line falls into. Mirrors the web UI's `kind` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Ap,
    Station,
    Probe,
    Beacon,
    Crash,
    Boot,
    Sysinfo,
    Line,
}

impl LineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LineKind::Ap => "ap",
            LineKind::Station => "station",
            LineKind::Probe => "probe",
            LineKind::Beacon => "beacon",
            LineKind::Crash => "crash",
            LineKind::Boot => "boot",
            LineKind::Sysinfo => "sysinfo",
            LineKind::Line => "line",
        }
    }
}

/// A single parsed console line with optional enriched fields.
#[derive(Clone, Debug)]
pub struct ParsedLine {
    pub kind: LineKind,
    pub raw: String,
    pub ts: String,
 /// The `#` the firmware printed for this AP, when the line carries one.
 /// `select -a` speaks firmware indices, so this is the index that counts.
    pub idx: Option<usize>,
    pub rssi: Option<i32>,
    pub channel: Option<u32>,
 /// For AP lines this is the BSSID; for station lines it is the device MAC.
    pub bssid: Option<String>,
    pub essid: Option<String>,
    pub vendor: Option<String>,
 /// Plain-English device description.
    pub dtype: Option<String>,
 /// For station lines, the AP the device is talking to.
    pub peer: Option<String>,
 /// True when the device MAC is a group (multicast/broadcast) address.
    pub grp: Option<bool>,
}

impl ParsedLine {
    fn bare(kind: LineKind, raw: &str, ts: String) -> Self {
        ParsedLine {
            kind,
            raw: raw.to_string(),
            ts,
            idx: None,
            rssi: None,
            channel: None,
            bssid: None,
            essid: None,
            vendor: None,
            dtype: None,
            peer: None,
            grp: None,
        }
    }
}

fn mac_hex(mac: &str) -> String {
    mac.chars()
.filter(|c| c.is_ascii_hexdigit())
.collect::<String>()
.to_uppercase()
}

/// Locally-administered (randomized/private) MAC: bit 0x02 of first octet.
pub fn is_randomized(mac: &str) -> bool {
    let hex = mac_hex(mac);
    if hex.len() < 2 {
        return false;
    }
    u8::from_str_radix(&hex[0..2], 16)
.map(|b| b & 0x02 != 0)
.unwrap_or(false)
}

/// Multicast/broadcast (group) MAC: bit 0x01 of first octet.
pub fn is_group_mac(mac: &str) -> bool {
    let hex = mac_hex(mac);
    if hex.len() < 2 {
        return false;
    }
    u8::from_str_radix(&hex[0..2], 16)
.map(|b| b & 0x01 != 0)
.unwrap_or(false)
}

/// Guess a device kind from the network name and vendor. Deterministic hints.
pub fn device_kind(essid: &str, vendor: Option<&str>) -> Option<&'static str> {
    let e = essid.to_lowercase();
    let v = vendor.unwrap_or("").to_lowercase();
    let any = |s: &str, pats: &[&str]| pats.iter().any(|p| s.contains(p));
    if any(&e, &["envy", "officejet", "deskjet", "laserjet", "printer"])
        || any(&e, &["canon", "epson", "brother"])
        || (e.starts_with("direct-") && e.contains("hp"))
    {
        return Some("Printer");
    }
    if any(
        &e,
        &[
            "refrigerator",
            "fridge",
            "oven",
            "dishwasher",
            "washer",
            "dryer",
            "microwave",
        ],
    ) || e.contains("lg_")
        || any(&e, &["thermostat", "nest", "ecobee"])
    {
        return Some("Appliance / IoT");
    }
    if any(
        &e,
        &[
            "roku", "firetv", "fire tv", "chromecast", "bravia", "vizio", "webos", "appletv",
            "apple tv",
        ],
    ) || e.contains(" tv")
        || e.ends_with("tv")
    {
        return Some("TV / streaming");
    }
    if any(&e, &["ring", "wyze", "arlo", "camera", "nestcam"]) {
        return Some("Camera");
    }
    if any(
        &e,
        &[
            "echo",
            "alexa",
            "sonos",
            "homepod",
            "googlehome",
            "google home",
            "nestaudio",
        ],
    ) {
        return Some("Smart speaker");
    }
    if any(
        &v,
        &["hewlett", "hp inc", "canon", "epson", "brother", "lexmark", "zebra"],
    ) {
        return Some("Printer");
    }
    None
}

fn re_ap() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
 // Optional leading firmware index (what `select -a` wants), then the
 // RSSI/Ch/BSSID/ESSID body that `recon wifi` and `scanall` print.
        Regex::new(
            r"^(?:(\d+)\s+)?(-?\d+)\s+Ch:\s*(\d+)\s+([0-9a-fA-F:]{17})\s+ESSID:\s*(.*)$",
        )
.unwrap()
    })
}

fn re_rel() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\d+:\s*(sta|ap):\s*([0-9a-fA-F:]{17})\s*->\s*(sta|ap):\s*([0-9a-fA-F:]{17})",
        )
.unwrap()
    })
}

/// Classify one console line into a [`ParsedLine`], enriching AP / station
/// lines with vendor + plain-English device descriptions.
pub fn classify(line: &str, db: &OuiDb) -> ParsedLine {
    let l = line.trim();
    let ts = Local::now().format("%H:%M:%S%.3f").to_string();

 // Recon AP line: "-59 Ch: 6 aa:bb:cc:dd:ee:ff ESSID: Demo-NETGEAR"
 // or index-prefixed: "7 -59 Ch: 6 aa:bb:cc:dd:ee:ff ESSID: Demo-NETGEAR"
    if let Some(c) = re_ap().captures(l) {
        let idx: Option<usize> = c.get(1).and_then(|m| m.as_str().parse().ok());
        let rssi: i32 = c[2].parse().unwrap_or(0);
        let channel: u32 = c[3].parse().unwrap_or(0);
        let bssid = c[4].to_string();
        let rest = c[5].trim().to_string();
        let vendor = db.lookup(&bssid);
        let name_clean = rest.trim();
        let hidden = name_clean.is_empty()
            || name_clean.to_lowercase().starts_with(&bssid.to_lowercase());
        let mut parts: Vec<String> = Vec::new();
        parts.push(if hidden {
            "Hidden access point".into()
        } else {
            "Access point".into()
        });
        if let Some(k) = device_kind(&rest, vendor.as_deref()) {
            parts.push(k.to_string());
        }
        if let Some(v) = &vendor {
            parts.push(v.clone());
        }
        if is_randomized(&bssid) {
            parts.push("private MAC".into());
        }
        let dtype = parts.join(" · ");
        let mut p = ParsedLine::bare(LineKind::Ap, l, ts);
        p.idx = idx;
        p.rssi = Some(rssi);
        p.channel = Some(channel);
        p.bssid = Some(bssid);
        p.essid = Some(rest);
        p.vendor = vendor;
        p.dtype = Some(dtype);
        return p;
    }

 // Station relationship: "1: sta: AA:.. -> ap: BB:.." (or ap -> sta)
    if let Some(c) = re_rel().captures(l) {
        let (dev_mac, ap_mac) = if &c[1] == "sta" {
            (c[2].to_string(), c[4].to_string())
        } else {
            (c[4].to_string(), c[2].to_string())
        };
        let grp = is_group_mac(&dev_mac);
        let dtype = if grp {
            "Multicast / broadcast (not a single device)".to_string()
        } else {
            let vendor = db.lookup(&dev_mac);
            let mut parts: Vec<String> = vec!["Client device".into()];
            if let Some(v) = &vendor {
                parts.push(v.clone());
            }
            if is_randomized(&dev_mac) {
                parts.push("private/randomized MAC (often a phone)".into());
            }
            parts.join(" · ")
        };
        let vendor = if grp { None } else { db.lookup(&dev_mac) };
        let mut p = ParsedLine::bare(LineKind::Station, l, ts);
        p.bssid = Some(dev_mac);
        p.vendor = vendor;
        p.dtype = Some(dtype);
        p.peer = Some(ap_mac);
        p.grp = Some(grp);
        return p;
    }

    let lower = l.to_lowercase();
    let kind = if lower.contains("guru meditation")
        || lower.contains("rst:")
        || lower.contains("backtrace")
        || lower.contains("brownout")
        || lower.contains("panic")
        || lower.contains("abort()")
    {
        LineKind::Crash
    } else if lower.contains("sta:") {
        LineKind::Station
    } else if lower.contains("probe") {
        LineKind::Probe
    } else if lower.contains("beacon") {
        LineKind::Beacon
    } else if lower.contains("esp32 marauder")
        || lower.contains("firmware:")
        || lower.contains("version:")
    {
        LineKind::Boot
    } else if lower.contains("sd card") || lower.contains("gps") {
        LineKind::Sysinfo
    } else {
        LineKind::Line
    };

    ParsedLine::bare(kind, l, ts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oui::OuiDb;

    fn db() -> OuiDb {
        OuiDb::empty()
    }

    #[test]
    fn bare_recon_line_still_parses_without_a_firmware_index() {
        let p = classify("-71 Ch: 6 84:70:D7:E1:4A:A4 ESSID: CafeWifi", &db());
        assert_eq!(p.kind, LineKind::Ap);
        assert_eq!(p.rssi, Some(-71));
        assert_eq!(p.channel, Some(6));
        assert_eq!(p.bssid.as_deref(), Some("84:70:D7:E1:4A:A4"));
        assert_eq!(p.idx, None);
    }

    #[test]
    fn index_prefixed_line_keeps_the_firmware_index_for_targeting() {
        let p = classify("7  -71 Ch: 6 84:70:D7:E1:4A:A4 ESSID: CafeWifi", &db());
        assert_eq!(p.kind, LineKind::Ap);
        assert_eq!(p.idx, Some(7), "select -a speaks this index");
        assert_eq!(p.rssi, Some(-71));
        assert_eq!(p.essid.as_deref(), Some("CafeWifi"));
    }

    #[test]
    fn hidden_ap_is_named_and_described() {
        let p = classify("-71 Ch: 6 84:70:D7:E1:4A:A4 ESSID: ", &db());
        assert!(p.dtype.unwrap().starts_with("Hidden access point"));
    }

    #[test]
    fn station_relationship_still_resolves() {
        let p = classify("1: sta: AA:BB:CC:DD:EE:FF -> ap: 11:22:33:44:55:66", &db());
        assert_eq!(p.kind, LineKind::Station);
        assert_eq!(p.bssid.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(p.peer.as_deref(), Some("11:22:33:44:55:66"));
    }
}
