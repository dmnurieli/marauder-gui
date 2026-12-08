//! OUI / vendor lookup, ported from the web crate's `src/main.rs` `OuiDb`.
//!
//! Loads a Wireshark-format `manuf.txt` (tab-separated) with 24/28/36-bit
//! prefixes. Loading is best-effort: a missing file yields an empty DB so the
//! rest of the app runs fine without it.

use std::collections::HashMap;

/// Vendor database keyed by uppercased hex prefix, split by mask length.
pub struct OuiDb {
    m24: HashMap<String, String>,
    m28: HashMap<String, String>,
    m36: HashMap<String, String>,
}

impl OuiDb {
 /// An empty database (used when no `manuf.txt` is found).
    pub fn empty() -> Self {
        OuiDb {
            m24: HashMap::new(),
            m28: HashMap::new(),
            m36: HashMap::new(),
        }
    }

 /// Load from a Wireshark `manuf.txt`. Never fails — returns an empty DB if
 /// the file is missing or unreadable.
    pub fn load(path: &str) -> Self {
        let mut db = OuiDb::empty();
        if let Ok(txt) = std::fs::read_to_string(path) {
            for line in txt.lines() {
                if line.starts_with('#') || line.trim().is_empty() {
                    continue;
                }
                let mut it = line.split('\t');
                let pfx = it.next().unwrap_or("").trim();
                let short = it.next().unwrap_or("").trim();
                if short.is_empty() {
                    continue;
                }
                let (hexpart, bits) = match pfx.split_once('/') {
                    Some((h, b)) => (h, b.trim().parse::<usize>().unwrap_or(24)),
                    None => (pfx, 24),
                };
                let hex: String = hexpart
.chars()
.filter(|c| c.is_ascii_hexdigit())
.collect::<String>()
.to_uppercase();
                match bits {
                    36 => {
                        if hex.len() >= 9 {
                            db.m36.insert(hex[..9].to_string(), short.to_string());
                        }
                    }
                    28 => {
                        if hex.len() >= 7 {
                            db.m28.insert(hex[..7].to_string(), short.to_string());
                        }
                    }
                    _ => {
                        if hex.len() >= 6 {
                            db.m24.insert(hex[..6].to_string(), short.to_string());
                        }
                    }
                }
            }
        }
        db
    }

 /// Look up a vendor by MAC/BSSID string. Most-specific mask wins.
    pub fn lookup(&self, mac: &str) -> Option<String> {
        let hex: String = mac
.chars()
.filter(|c| c.is_ascii_hexdigit())
.collect::<String>()
.to_uppercase();
        if hex.len() < 6 {
            return None;
        }
        if hex.len() >= 9 {
            if let Some(v) = self.m36.get(&hex[..9]) {
                return Some(v.clone());
            }
        }
        if hex.len() >= 7 {
            if let Some(v) = self.m28.get(&hex[..7]) {
                return Some(v.clone());
            }
        }
        self.m24.get(&hex[..6]).cloned()
    }

 /// Total number of loaded prefixes across all masks.
    pub fn len(&self) -> usize {
        self.m24.len() + self.m28.len() + self.m36.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
