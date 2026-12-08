//! rf-bridge — put the Marauder console on the LAN as a WebSocket.
//!
//! The iPhone app's "Network bridge" transport speaks this protocol. Same line
//! protocol as the serial console, so the app parses it identically:
//!
//! server -> client : one JSON object per line
//! {"type":"line","text":"-58 Ch: 1 aa:.. ESSID: x"}
//! {"type":"status","text":"connected /dev/cu.usbmodem…"}
//! client -> server : the raw CLI command as a text frame ("scanall")
//!
//! Why a bridge: the board can sit on the Mac's USB while the phone is on the
//! same Wi-Fi. Zero firmware requirements — it drives the stock serial CLI.
//!
//! Usage:
//! rf-bridge [--port 8787] [--serial /dev/cu.usbmodem44BD8D71A02C1] [--baud 115200]
//!
//! With no --serial it picks the first usbmodem port it can find.

use std::sync::{Arc, Mutex};

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::IntoResponse,
    routing::get,
    Router,
};
use rf_core::{list_serial_ports, CoreEvent, OuiDb, SerialConnection};
use tokio::sync::broadcast;

#[derive(Clone)]
struct AppState {
    tx: broadcast::Sender<String>,
    conn: Arc<Mutex<SerialConnection>>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut port: u16 = 8787;
    let mut serial: Option<String> = None;
    let mut baud: u32 = 115_200;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" | "-p" => {
                i += 1;
                port = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(8787);
            }
            "--serial" | "-s" => {
                i += 1;
                serial = args.get(i).cloned();
            }
            "--baud" | "-b" => {
                i += 1;
                baud = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(115_200);
            }
            "--help" | "-h" => {
                println!("rf-bridge [--port 8787] [--serial /dev/cu.usbmodem…] [--baud 115200]");
                return Ok(());
            }
            other => eprintln!("ignoring unknown argument: {other}"),
        }
        i += 1;
    }

    let path = match serial {
        Some(p) => p,
        None => list_serial_ports().into_iter().next().unwrap_or_else(|| {
            eprintln!("No usbmodem port found. Plug the board in or pass --serial <path>.");
            std::process::exit(2);
        }),
    };

    println!("rf-bridge: serial {path} @ {baud}");
    let conn = Arc::new(Mutex::new(SerialConnection::connect(
        &path,
        baud,
        Arc::new(OuiDb::load("manuf.txt")),
    )));

    let (tx, _) = broadcast::channel::<String>(512);

 // Pump the serial events into the broadcast channel.
    {
        let tx = tx.clone();
        let conn = conn.clone();
        tokio::task::spawn_blocking(move || loop {
            let event = match conn.lock() { Ok(c) => c.try_recv(), Err(_) => break };
            match event {
                Ok(CoreEvent::Raw(p)) => {
                    let _ = tx.send(json_line(&p.raw));
                }
                Ok(CoreEvent::Status(s)) => {
                    let _ = tx.send(json_status(&s));
                }
                Ok(CoreEvent::Csi(_)) | Ok(CoreEvent::Command(_)) => {}
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    std::thread::sleep(std::time::Duration::from_millis(8));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
            }
        });
    }

    let state = AppState { tx, conn };

    let app = Router::new()
.route("/", get(index))
.route("/ws", get(ws_handler))
.with_state(state);

    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
    println!("rf-bridge: ws://{addr}/ws  (Ctrl-C to stop)");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn json_line(text: &str) -> String {
    format!("{{\"type\":\"line\",\"text\":{}}}", serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into()))
}

fn json_status(text: &str) -> String {
    format!("{{\"type\":\"status\",\"text\":{}}}", serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into()))
}

async fn index() -> impl IntoResponse {
    "rf-bridge: connect a WebSocket to /ws\n"
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(mut socket: WebSocket, state: AppState) {
    let mut rx = state.tx.subscribe();
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
 // The app also sends a JSON hello; anything else is a command.
                        let cmd = if text.trim_start().starts_with('{') {
                            None
                        } else {
                            Some(text.trim().to_string())
                        };
                        if let Some(cmd) = cmd {
                            if !cmd.is_empty() {
                                if let Ok(conn) = state.conn.lock() { conn.send_command(cmd); }
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
            event = rx.recv() => {
                match event {
                    Ok(payload) => {
                        if socket.send(Message::Text(payload)).await.is_err() { break; }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        }
    }
}
