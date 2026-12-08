# marauder-gui

Native macOS tooling for driving an **ESP32 Marauder** board (and a companion
CSI body-radar firmware) over USB serial — without needing a Flipper Zero in
the loop.

> **Scope notice.** These tools are for testing hardware and networks that
> **you own** or are **explicitly authorized** to test. Wireless transmit,
> deauth, beacon spam, jamming, or spoofing against networks or devices you
> do not own / are not authorized to test is illegal. Attack controls in the
> UI stay locked until you unlock them.

## What you get

| Piece | What it is |
|---|---|
| `marauder-gui` | Localhost web dashboard (Axum + static UI) talking to the board over USB-CDC |
| `rf-egui` | Native egui/eframe desktop app on the same `rf-core` library |
| `rf-bridge` | Small WebSocket bridge so a LAN client (e.g. a phone app) can share the console |
| `rf-core` | Shared Rust library: serial auto-detect, Marauder line parsing, CSI parsing, recovery helpers |

## Hardware

- Flipper Zero Wi-Fi Dev Board (**ESP32-S2**) running a **USB-CDC** Marauder
  build (stock Flipper-UART builds will not show up as `/dev/cu.usbmodem*`), **or**
- Any ESP32-S2/S3 Marauder board that exposes a USB serial console at 115200 baud
- A USB-C **data** cable

Optional: flash the companion [csi-radar](https://github.com/dmnurieli/csi-radar)
firmware for the soft-AP body-radar mode.

## Build

```bash
# Rust toolchain (rustup) required
cargo build --release -p marauder-gui -p rf-egui -p rf-bridge
```

Vendor lookup is optional: drop a Wireshark-format `manuf.txt` next to the
binary (or pass `--manuf`) if you want OUI → vendor names. The apps run fine
without it.

## Run

Web dashboard (binds localhost only by default):

```bash
./run.sh                        # or:./target/release/marauder-gui
# open http://127.0.0.1:7878
```

Native desktop app:

```bash
./target/release/rf-egui
```

LAN bridge (for a phone / other client on your network):

```bash
./target/release/rf-bridge --help
```

Close any other serial session (`tio`, `screen`, Arduino Serial Monitor) before
launching — the port is single-owner.

## Safety gates

Transmit / attack buttons stay disabled until you check an explicit
"I am authorized to transmit here" box (off by default) and confirm. The apps
never fire a transmit command on their own.

## Related repos

- [marauder-build-notes](https://github.com/dmnurieli/marauder-build-notes) — how to build the USB-CDC Marauder firmware this GUI expects
- [csi-radar](https://github.com/dmnurieli/csi-radar) — CSI body-radar firmware + host viewer
- Upstream firmware: [justcallmekoko/ESP32Marauder](https://github.com/justcallmekoko/ESP32Marauder)

## License

Apache-2.0. See `LICENSE`.
