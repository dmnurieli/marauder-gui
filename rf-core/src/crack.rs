//! Offline-crack runner — shells out to `hashcat` / `aircrack-ng` and streams
//! their output back to the UI.
//!
//! The Marauder captures; it cannot crack. This module is the other half of the
//! loop: point it at a `.pcap` (handshake or PMKID) or a `.22000` file, a
//! wordlist, and it reports the tool's own verdict plus a wall-clock
//! time-to-crack — never a guess about whether the key was found.
//!
//! Design notes:
//! - One job at a time, `sh -c` so the hcxtools conversion (when buggy/missing)
//! is visible in the same output stream as the crack itself.
//! - Output is read on two threads into a shared ring; the UI polls, so the
//! app never blocks and never freezes the frame while a crack runs.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const MAX_LINES: usize = 4000;

/// External binaries we look for, in PATH order.
#[derive(Clone, Default)]
pub struct Tools {
    pub hashcat: Option<PathBuf>,
    pub aircrack: Option<PathBuf>,
    pub hcxtools: Option<PathBuf>,
}

impl Tools {
 /// True when at least one cracker exists.
    pub fn any_cracker(&self) -> bool {
        self.hashcat.is_some() || self.aircrack.is_some()
    }
}

fn candidates(bin: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let name = bin.to_string();
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if dir.is_empty() {
                continue;
            }
            out.push(Path::new(dir).join(&name));
        }
    }
    for dir in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        out.push(Path::new(dir).join(&name));
    }
    out
}

/// Resolve a binary on PATH (or in the usual Homebrew prefixes).
pub fn which(bin: &str) -> Option<PathBuf> {
    candidates(bin).into_iter().find(|p| {
        std::fs::metadata(p)
.map(|m| m.is_file())
.unwrap_or(false)
    })
}

/// Detect the cracking toolchain once per frame is cheap, but callers should
/// still cache it — this does a handful of `stat` calls.
pub fn detect_tools() -> Tools {
    Tools {
        hashcat: which("hashcat"),
        aircrack: which("aircrack-ng"),
        hcxtools: which("hcxpcapngtool"),
    }
}

/// Wordlist search: repo-local first, then the usual install locations.
pub fn find_wordlist() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from("wordlists/rockyou.txt"),
        PathBuf::from("rockyou.txt"),
        PathBuf::from("wordlists/10k-most-common.txt"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        candidates.push(home.join("wordlists/rockyou.txt"));
    }
    for p in [
        "/opt/homebrew/share/wordlists/rockyou.txt",
        "/usr/local/share/wordlists/rockyou.txt",
        "/usr/share/wordlists/rockyou.txt",
        "/usr/share/dict/words",
    ] {
        candidates.push(PathBuf::from(p));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Capture files in `dir`, newest first (pcap / cap / pcapng / 22000 / hccapx).
pub fn scan_captures(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = rd
.filter_map(|e| e.ok())
.map(|e| e.path())
.filter(|p| {
            let ext = p
.extension()
.and_then(|e| e.to_str())
.unwrap_or("")
.to_ascii_lowercase();
            matches!(ext.as_str(), "pcap" | "cap" | "pcapng" | "22000" | "hccapx")
        })
.map(|p| {
            let m = std::fs::metadata(&p)
.and_then(|m| m.modified())
.unwrap_or(std::time::UNIX_EPOCH);
            (m, p)
        })
.collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    files.into_iter().map(|(_, p)| p).collect()
}

/// Which cracker to use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CrackMode {
 /// Pick the best tool for the file type (see `plan`).
    Auto,
    Hashcat,
    Aircrack,
}

impl CrackMode {
    pub fn label(self) -> &'static str {
        match self {
            CrackMode::Auto => "auto",
            CrackMode::Hashcat => "hashcat",
            CrackMode::Aircrack => "aircrack-ng",
        }
    }
}

/// Final verdict of a job — taken from the tool's own output, never inferred.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CrackOutcome {
    Running,
 /// Password recovered; the key when the tool printed it.
    Cracked(Option<String>),
 /// Wordlist spent, nothing found.
    Exhausted,
 /// Tool said something fatal, or exited non-zero without a verdict.
    Error(String),
 /// Killed from the UI.
    Stopped,
}

impl CrackOutcome {
    pub fn label(&self) -> String {
        match self {
            CrackOutcome::Running => "running".into(),
            CrackOutcome::Cracked(Some(k)) => format!("cracked: {}", k),
            CrackOutcome::Cracked(None) => "cracked (see potfile)".into(),
            CrackOutcome::Exhausted => "exhausted — not in wordlist".into(),
            CrackOutcome::Error(e) => format!("error: {}", e),
            CrackOutcome::Stopped => "stopped".into(),
        }
    }

    pub fn is_final(&self) -> bool {
        !matches!(self, CrackOutcome::Running)
    }
}

fn shell_quote(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\'', "'\\''");
    format!("'{}'", s)
}

/// Build the command line for a job and, alongside it, the note explaining
/// which tool was chosen and why (shown in the UI so the choice is auditable).
pub fn plan(
    file: &Path,
    wordlist: &Path,
    mode: CrackMode,
    tools: &Tools,
    work_dir: &Path,
) -> (String, String) {
    let ext = file
.extension()
.and_then(|e| e.to_str())
.unwrap_or("")
.to_ascii_lowercase();
    let is_hash = ext == "22000" || ext == "hccapx";

    let mode = match mode {
        CrackMode::Auto => {
            if is_hash {
                CrackMode::Hashcat
            } else if tools.hcxtools.is_some() && tools.hashcat.is_some() {
                CrackMode::Hashcat
            } else {
                CrackMode::Aircrack
            }
        }
        m => m,
    };

    match mode {
        CrackMode::Hashcat => {
            let hashcat = tools
.hashcat
.clone()
.unwrap_or_else(|| PathBuf::from("hashcat"));
            let pot = work_dir.join("hashcat.potfile");
            let host_file = if is_hash {
                file.to_path_buf()
            } else {
                work_dir.join(
                    file.file_stem()
.map(|s| format!("{}.22000", s.to_string_lossy()))
.unwrap_or_else(|| "capture.22000".into()),
                )
            };
            let convert = if is_hash {
                String::new()
            } else {
                match &tools.hcxtools {
                    Some(hcx) => format!(
                        "{} -o {} {} && ",
                        shell_quote(hcx),
                        shell_quote(&host_file),
                        shell_quote(file)
                    ),
                    None => String::new(),
                }
            };
            let line = format!(
                "{}{} -m 22000 -a 0 -w 3 --status --status-timer 2 --potfile-path {} {} {}",
                convert,
                shell_quote(&hashcat),
                shell_quote(&pot),
                shell_quote(&host_file),
                shell_quote(wordlist)
            );
            let note = if convert.is_empty() {
                "hashcat -m 22000 (WPA-PBKDF2-PMKID+EAPOL), straight wordlist attack".to_string()
            } else {
                "hcxpcapngtool converts the pcap to.22000, then hashcat -m 22000".to_string()
            };
            (line, note)
        }
        _ => {
            let aircrack = tools
.aircrack
.clone()
.unwrap_or_else(|| PathBuf::from("aircrack-ng"));
            let line = format!(
                "{} -w {} {}",
                shell_quote(&aircrack),
                shell_quote(wordlist),
                shell_quote(file)
            );
            let note = if tools.hcxtools.is_none() {
                "aircrack-ng on the raw capture (hcxtools not installed — install hcxtools for the hashcat path)"
.to_string()
            } else {
                "aircrack-ng on the raw capture".to_string()
            };
            (line, note)
        }
    }
}

/// Read a verdict out of the cracker's own output. Pure so it can be tested
/// against real `hashcat` / `aircrack-ng` transcripts rather than guessed at.
pub fn verdict_from_lines(lines: &[String]) -> Option<CrackOutcome> {
    for line in lines {
        let l = line.to_ascii_lowercase();
        if l.contains("key found") {
 // aircrack-ng prints: KEY FOUND! [ hunter2 ]
            let key = line
.split('[')
.nth(1)
.map(|s| s.split(']').next().unwrap_or("").trim().to_string())
.filter(|s| !s.is_empty());
            return Some(CrackOutcome::Cracked(key));
        }
        if l.contains("status") && l.contains("cracked") {
            return Some(CrackOutcome::Cracked(None));
        }
        if l.contains("status") && l.contains("exhausted") {
            return Some(CrackOutcome::Exhausted);
        }
        if l.contains("passphrase not in dictionary") {
            return Some(CrackOutcome::Exhausted);
        }
        if l.contains("no hashes loaded") {
            return Some(CrackOutcome::Error("no hashes loaded".into()));
        }
        if l.contains("token length exception") || l.contains("no such file") {
            return Some(CrackOutcome::Error(line.trim().to_string()));
        }
    }
    None
}

/// A running crack process.
pub struct CrackJob {
    pub file: PathBuf,
    pub wordlist: PathBuf,
    pub command_line: String,
    pub note: String,
    pub child: Option<Child>,
    pub out: Arc<Mutex<Vec<String>>>,
    pub started: Instant,
    pub ended: Option<Instant>,
    pub outcome: CrackOutcome,
}

impl CrackJob {
 /// Spawn `sh -c <line>` and stream both pipes into the shared ring.
    pub fn spawn(
        file: &Path,
        wordlist: &Path,
        mode: CrackMode,
        tools: &Tools,
        work_dir: &Path,
    ) -> std::io::Result<CrackJob> {
        let (line, note) = plan(file, wordlist, mode, tools, work_dir);
        let mut child = Command::new("sh")
.arg("-c")
.arg(&line)
.stdin(Stdio::null())
.stdout(Stdio::piped())
.stderr(Stdio::piped())
.spawn()?;

        let out: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        for pipe in [
            child.stdout.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
            child.stderr.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        ]
.into_iter()
.flatten()
        {
            let sink = out.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(pipe);
                let mut buf = String::new();
                loop {
                    buf.clear();
                    match reader.read_line(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => {
                            let line = buf.trim_end().to_string();
 // hashcat redraws status with \r; split those too.
                            for piece in line.split('\r') {
                                let piece = piece.trim();
                                if piece.is_empty() {
                                    continue;
                                }
                                if let Ok(mut v) = sink.lock() {
                                    v.push(piece.to_string());
                                    if v.len() > MAX_LINES {
                                        let drain = v.len() - MAX_LINES;
                                        v.drain(..drain);
                                    }
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        Ok(CrackJob {
            file: file.to_path_buf(),
            wordlist: wordlist.to_path_buf(),
            command_line: line,
            note,
            child: Some(child),
            out,
            started: Instant::now(),
            ended: None,
            outcome: CrackOutcome::Running,
        })
    }

    pub fn lines(&self) -> Vec<String> {
        self.out.lock().map(|v| v.clone()).unwrap_or_default()
    }

 /// Seconds so far: live while running, frozen once the job ends.
    pub fn elapsed(&self) -> f64 {
        match self.ended {
            Some(e) => e.duration_since(self.started).as_secs_f64(),
            None => self.started.elapsed().as_secs_f64(),
        }
    }

 /// Poll the process and read a verdict out of the tool's own output.
 /// Returns true the moment the job transitions to a final outcome.
    pub fn poll(&mut self) -> bool {
        if self.outcome.is_final() {
            return false;
        }
        let lines = self.lines();
        if let Some(mut verdict) = verdict_from_lines(&lines) {
 // hashcat names the hash but not the key; read the potfile instead.
            if let CrackOutcome::Cracked(None) = verdict {
                if let Some(key) = self.potfile_key() {
                    verdict = CrackOutcome::Cracked(Some(key));
                }
            }
            self.outcome = verdict;
        }

 // A printed verdict ends the job even if the process lingers.
        if self.outcome.is_final() {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            self.ended.get_or_insert_with(Instant::now);
            return true;
        }

        if let Some(child) = self.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
 // No verdict printed: fall back to the exit code.
                self.outcome = if status.success() {
                    CrackOutcome::Exhausted
                } else {
                    CrackOutcome::Error(match status.code() {
                        Some(c) => format!("exit {}", c),
                        None => "killed by signal".into(),
                    })
                };
                self.ended = Some(Instant::now());
                self.child = None;
                return true;
            }
        }
        false
    }

 /// The potfile's last line is `<hash>:<password>` — recover the password
 /// hashcat found so the UI can show it rather than "see potfile".
    fn potfile_key(&self) -> Option<String> {
        let pot = self
.file
.parent()
.map(|p| p.join("hashcat.potfile"))
.unwrap_or_else(|| PathBuf::from("hashcat.potfile"));
        let text = std::fs::read_to_string(pot).ok()?;
        let last = text.lines().last()?;
        last.split_once(':').map(|(_, k)| k.trim().to_string())
    }

 /// Kill the process (UI "stop").
    pub fn stop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.child = None;
        if !self.outcome.is_final() || self.outcome == CrackOutcome::Running {
            self.outcome = CrackOutcome::Stopped;
        }
        self.ended.get_or_insert_with(Instant::now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn aircrack_key_found_is_a_verdict_with_the_key() {
        let out = lines(&[
            "                               Aircrack-ng 1.7",
            "      KEY FOUND! [ hunter2 ]",
            "      Master Key     : 11 AA BB",
        ]);
        assert_eq!(
            verdict_from_lines(&out),
            Some(CrackOutcome::Cracked(Some("hunter2".into())))
        );
    }

    #[test]
    fn aircrack_miss_is_exhausted_not_cracked() {
        let out = lines(&[
            "Passphrase not in dictionary",
            "Quitting aircrack-ng...",
        ]);
        assert_eq!(verdict_from_lines(&out), Some(CrackOutcome::Exhausted));
    }

    #[test]
    fn hashcat_status_lines_are_read_from_the_dotted_form() {
        let cracked = lines(&[
            "Session..........: hashcat",
            "Status...........: Cracked",
            "Recovered........: 1/1 (100.00%) Digests",
        ]);
        assert_eq!(
            verdict_from_lines(&cracked),
            Some(CrackOutcome::Cracked(None))
        );
        let spent = lines(&["Status...........: Exhausted"]);
        assert_eq!(verdict_from_lines(&spent), Some(CrackOutcome::Exhausted));
        assert_eq!(
            verdict_from_lines(&lines(&["No hashes loaded."])),
            Some(CrackOutcome::Error("no hashes loaded".into()))
        );
        assert_eq!(verdict_from_lines(&lines(&["Speed.#1: 1 H/s"])), None);
    }

    fn tools(hashcat: bool, aircrack: bool, hcxtools: bool) -> Tools {
        Tools {
            hashcat: hashcat.then(|| PathBuf::from("/opt/homebrew/bin/hashcat")),
            aircrack: aircrack.then(|| PathBuf::from("/opt/homebrew/bin/aircrack-ng")),
            hcxtools: hcxtools.then(|| PathBuf::from("/opt/homebrew/bin/hcxpcapngtool")),
        }
    }

    #[test]
    fn auto_falls_back_to_aircrack_when_hcxtools_is_missing() {
        let (line, note) = plan(
            Path::new("/tmp/cap.pcap"),
            Path::new("/tmp/rockyou.txt"),
            CrackMode::Auto,
            &tools(true, true, false),
            Path::new("/tmp"),
        );
        assert!(line.contains("aircrack-ng' -w"), "{}", line);
        assert!(note.contains("hcxtools not installed"), "{}", note);
    }

    #[test]
    fn auto_converts_with_hcxtools_then_hunts_with_hashcat() {
        let (line, _) = plan(
            Path::new("/tmp/cap.pcap"),
            Path::new("/tmp/rockyou.txt"),
            CrackMode::Auto,
            &tools(true, true, true),
            Path::new("/tmp"),
        );
        assert!(line.contains("hcxpcapngtool' -o"), "{}", line);
        assert!(line.contains("-m 22000"), "{}", line);
        assert!(line.contains("/tmp/cap.22000"), "{}", line);
    }

    #[test]
    fn a_22000_file_skips_conversion() {
        let (line, note) = plan(
            Path::new("/tmp/cap.22000"),
            Path::new("/tmp/rockyou.txt"),
            CrackMode::Auto,
            &tools(true, false, false),
            Path::new("/tmp"),
        );
        assert!(!line.contains("hcxpcapngtool"), "{}", line);
        assert!(line.contains("-m 22000"), "{}", line);
        assert!(note.contains("hashcat"));
    }

    #[test]
    fn paths_with_quotes_are_shell_quoted() {
        let (line, _) = plan(
            Path::new("/tmp/my capture's file.pcap"),
            Path::new("/tmp/wl.txt"),
            CrackMode::Aircrack,
            &tools(false, true, false),
            Path::new("/tmp"),
        );
        assert!(line.contains("'\\''"), "{}", line);
    }
}
