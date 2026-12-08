use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    extract::State,
    response::IntoResponse,
    routing::get,
    Router,
};
use chrono::Local;
use clap::Parser;
use futures::{SinkExt, StreamExt};
use serde::Serialize;
use std::collections::HashMap;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::io::AsyncWriteExt;
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio_serial::SerialPortBuilderExt;
use tower_http::services::ServeDir;

#[derive(Parser, Debug, Clone)]
#[command(name = "marauder-gui")]
struct Args {
 /// Serial device, e.g. /dev/cu.usbmodem01
    #[arg(long, default_value = "/dev/cu.usbmodem01")]
    port: String,
 /// Baud rate
    #[arg(long, default_value_t = 115200)]
    baud: u32,
 /// Bind address (localhost only by default)
    #[arg(long, default_value = "127.0.0.1:7878")]
    bind: String,
 /// Directory for capture logs
    #[arg(long, default_value = "captures")]
    log_dir: String,
 /// Wireshark-format OUI/vendor database (tab separated)
    #[arg(long, default_value = "manuf.txt")]
    manuf: String,
}

// ---------- OUI / vendor database ----------
struct OuiDb {
    m24: HashMap<String, String>,
    m28: HashMap<String, String>,
    m36: HashMap<String, String>,
}
impl OuiDb {
    fn load(path: &str) -> Self {
        let mut m24 = HashMap::new();
        let mut m28 = HashMap::new();
        let mut m36 = HashMap::new();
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
                            m36.insert(hex[..9].to_string(), short.to_string());
                        }
                    }
                    28 => {
                        if hex.len() >= 7 {
                            m28.insert(hex[..7].to_string(), short.to_string());
                        }
                    }
                    _ => {
                        if hex.len() >= 6 {
                            m24.insert(hex[..6].to_string(), short.to_string());
                        }
                    }
                }
            }
        }
        OuiDb { m24, m28, m36 }
    }
    fn lookup(&self, mac: &str) -> Option<String> {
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
    fn len(&self) -> usize {
        self.m24.len() + self.m28.len() + self.m36.len()
    }
}

fn mac_hex(mac: &str) -> String {
    mac.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase()
}
// Locally-administered (randomized/private) MAC: bit 0x02 of first octet.
fn is_randomized(mac: &str) -> bool {
    let hex = mac_hex(mac);
    if hex.len() < 2 {
        return false;
    }
    u8::from_str_radix(&hex[0..2], 16).map(|b| b & 0x02 != 0).unwrap_or(false)
}
fn is_group_mac(mac: &str) -> bool {
    let hex = mac_hex(mac);
    if hex.len() < 2 {
        return false;
    }
 // multicast/broadcast: bit 0x01 of first octet
    u8::from_str_radix(&hex[0..2], 16).map(|b| b & 0x01 != 0).unwrap_or(false)
}

// Guess a device kind from the network name and vendor. Deterministic hints only.
fn device_kind(essid: &str, vendor: Option<&str>) -> Option<&'static str> {
    let e = essid.to_lowercase();
    let v = vendor.unwrap_or("").to_lowercase();
    let any = |s: &str, pats: &[&str]| pats.iter().any(|p| s.contains(p));
    if any(&e, &["envy", "officejet", "deskjet", "laserjet", "printer"])
        || any(&e, &["canon", "epson", "brother"])
        || (e.starts_with("direct-") && e.contains("hp"))
    {
        return Some("Printer");
    }
    if any(&e, &["refrigerator", "fridge", "oven", "dishwasher", "washer", "dryer", "microwave"])
        || e.contains("lg_")
        || any(&e, &["thermostat", "nest", "ecobee"])
    {
        return Some("Appliance / IoT");
    }
    if any(&e, &["roku", "firetv", "fire tv", "chromecast", "bravia", "vizio", "webos", "appletv", "apple tv"])
        || e.contains(" tv")
        || e.ends_with("tv")
    {
        return Some("TV / streaming");
    }
    if any(&e, &["ring", "wyze", "arlo", "camera", "nestcam"]) {
        return Some("Camera");
    }
    if any(&e, &["echo", "alexa", "sonos", "homepod", "googlehome", "google home", "nestaudio"]) {
        return Some("Smart speaker");
    }
    if any(&v, &["hewlett", "hp inc", "canon", "epson", "brother", "lexmark", "zebra"]) {
        return Some("Printer");
    }
    None
}

#[derive(Serialize)]
struct Event<'a> {
    kind: &'a str,
    raw: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rssi: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    channel: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bssid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    essid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dtype: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grp: Option<bool>,
    ts: String,
}

fn classify(line: &str, db: &OuiDb) -> String {
    let l = line.trim();
    let ts = Local::now().format("%H:%M:%S%.3f").to_string();

 // Recon AP line: "-59 Ch: 6 aa:bb:cc:dd:ee:ff ESSID: Demo-NETGEAR 11 14"
    let re_ap = regex::Regex::new(
        r"^(-?\d+)\s+Ch:\s*(\d+)\s+([0-9a-fA-F:]{17})\s+ESSID:\s*(.*)$",
    )
.unwrap();
    if let Some(c) = re_ap.captures(l) {
        let rssi: i32 = c[1].parse().unwrap_or(0);
        let channel: u32 = c[2].parse().unwrap_or(0);
        let bssid = c[3].to_string();
        let rest = c[4].trim().to_string();
        let vendor = db.lookup(&bssid);
 // hidden network: name is blank or just the BSSID echoed back
        let name_clean = rest.trim();
        let hidden = name_clean.is_empty()
            || name_clean.to_lowercase().starts_with(&bssid.to_lowercase());
        let mut parts: Vec<String> = Vec::new();
        parts.push(if hidden { "Hidden access point".into() } else { "Access point".into() });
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
        let ev = Event {
            kind: "ap",
            raw: l.to_string(),
            rssi: Some(rssi),
            channel: Some(channel),
            bssid: Some(bssid),
            essid: Some(rest),
            vendor,
            dtype: Some(dtype),
            peer: None,
            grp: None,
            ts,
        };
        return serde_json::to_string(&ev).unwrap();
    }

 // Station relationship: "1: sta: AA:.. -> ap: BB:.." or ".. ap:.. -> sta:.."
    let re_rel = regex::Regex::new(
        r"^\d+:\s*(sta|ap):\s*([0-9a-fA-F:]{17})\s*->\s*(sta|ap):\s*([0-9a-fA-F:]{17})",
    )
.unwrap();
    if let Some(c) = re_rel.captures(l) {
 // the device we care about is the "sta" side
        let (dev_mac, ap_mac) = if &c[1] == "sta" {
            (c[2].to_string(), c[4].to_string())
        } else {
            (c[4].to_string(), c[2].to_string())
        };
        let grp = is_group_mac(&dev_mac);
        let dtype = if is_group_mac(&dev_mac) {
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
        let ev = Event {
            kind: "station",
            raw: l.to_string(),
            rssi: None,
            channel: None,
            bssid: Some(dev_mac),
            essid: None,
            vendor,
            dtype: Some(dtype),
            peer: Some(ap_mac),
            grp: Some(grp),
            ts,
        };
        return serde_json::to_string(&ev).unwrap();
    }

    let lower = l.to_lowercase();
    let kind = if lower.contains("guru meditation")
        || lower.contains("rst:")
        || lower.contains("backtrace")
        || lower.contains("brownout")
        || lower.contains("panic")
        || lower.contains("abort()")
    {
        "crash"
    } else if lower.contains("sta:") {
        "station"
    } else if lower.contains("probe") {
        "probe"
    } else if lower.contains("beacon") {
        "beacon"
    } else if lower.contains("esp32 marauder")
        || lower.contains("firmware:")
        || lower.contains("version:")
    {
        "boot"
    } else if lower.contains("sd card") || lower.contains("gps") {
        "sysinfo"
    } else {
        "line"
    };
    let ev = Event {
        kind,
        raw: l.to_string(),
        rssi: None,
        channel: None,
        bssid: None,
        essid: None,
        vendor: None,
        dtype: None,
        peer: None,
        grp: None,
        ts,
    };
    serde_json::to_string(&ev).unwrap()
}

#[derive(Clone)]
struct AppState {
    tx: broadcast::Sender<String>,
    cmd_tx: mpsc::Sender<String>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_max_level(tracing::Level::INFO).init();
    let args = Args::parse();
    let (tx, _rx) = broadcast::channel::<String>(4096);
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<String>(256);

    let db = Arc::new(OuiDb::load(&args.manuf));
    println!("Loaded {} vendor prefixes from {}", db.len(), args.manuf);

    std::fs::create_dir_all(&args.log_dir).ok();
    let log_path: PathBuf = PathBuf::from(&args.log_dir).join(format!(
        "gui-session-{}.log",
        Local::now().format("%Y%m%d-%H%M%S")
    ));

    let state = AppState { tx: tx.clone(), cmd_tx };

 // Serial task with auto-reconnect (board reboots mid-scan).
    {
        let tx = tx.clone();
        let args = args.clone();
        let log_path = log_path.clone();
        let db = db.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            use tokio::io::BufReader;
            let mut logf = tokio::fs::OpenOptions::new()
.create(true)
.append(true)
.open(&log_path)
.await
.ok();
            loop {
                match tokio_serial::new(&args.port, args.baud).open_native_async() {
                    Ok(port) => {
                        let _ = tx.send(classify("[gui] serial connected", &db));
                        let (reader, mut writer) = tokio::io::split(port);
                        let mut lines = BufReader::new(reader).lines();
                        let (w_tx, mut w_rx) = mpsc::channel::<String>(64);
                        let writer_task = tokio::spawn(async move {
                            while let Some(cmd) = w_rx.recv().await {
                                let mut c = cmd.clone();
                                if !c.ends_with('\n') {
                                    c.push_str("\r\n");
                                }
                                if writer.write_all(c.as_bytes()).await.is_err() {
                                    break;
                                }
                                let _ = writer.flush().await;
                            }
                        });
                        loop {
                            tokio::select! {
                                maybe_line = lines.next_line() => {
                                    match maybe_line {
                                        Ok(Some(line)) => {
                                            if let Some(f) = logf.as_mut() {
                                                let _ = f.write_all(format!("{}\n", line).as_bytes()).await;
                                                let _ = f.flush().await;
                                            }
                                            let _ = tx.send(classify(&line, &db));
                                        }
                                        _ => break,
                                    }
                                }
                                maybe_cmd = cmd_rx.recv() => {
                                    if let Some(cmd) = maybe_cmd { let _ = w_tx.send(cmd).await; }
                                }
                            }
                        }
                        writer_task.abort();
                        let _ = tx.send(classify("[gui] serial disconnected, reconnecting...", &db));
                    }
                    Err(e) => {
                        let _ = tx.send(classify(
                            &format!("[gui] serial open failed: {} (retrying)", e),
                            &db,
                        ));
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            }
        });
    }

    let app = Router::new()
.route("/ws", get(ws_handler))
.nest_service("/", ServeDir::new("static"))
.with_state(state);

    let addr: SocketAddr = args.bind.parse().expect("bad bind addr");
    println!("Marauder GUI on http://{}  (serial {} @ {})", addr, args.port, args.baud);
    println!("Logging to {}", log_path.display());
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: AppState) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.tx.subscribe();
    let send_task = tokio::spawn(async move {
        while let Ok(msg) = rx.recv().await {
            if sender.send(Message::Text(msg)).await.is_err() {
                break;
            }
        }
    });
    let cmd_tx = state.cmd_tx.clone();
    let recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = receiver.next().await {
            if let Message::Text(t) = msg {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
                    if let Some(cmd) = v.get("cmd").and_then(|c| c.as_str()) {
                        let _ = cmd_tx.send(cmd.to_string()).await;
                    }
                }
            }
        }
    });
    let _ = tokio::join!(send_task, recv_task);
}
