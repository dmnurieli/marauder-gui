//! reliability health strip, rendered under the tab bar and always visible.
//!
//! Surfaces, at a glance: last-byte-received age (green/amber/red), the reconnect
//! and auto-reset/recovery counters, the command-queue depth and the most-recent
//! command's state, plus a live-editable stall-watchdog timeout. A red banner
//! appears when rf-core has given up auto-resetting and manual intervention is
//! needed (the native-USB-CDC caveat).

use crate::MarauderApp;
use egui::{Color32, RichText};
use rf_core::{CommandState, TrackedCommand};

const GREEN: Color32 = Color32::from_rgb(60, 220, 90);
const AMBER: Color32 = Color32::from_rgb(230, 190, 60);
const RED: Color32 = Color32::from_rgb(230, 80, 60);
const GREY: Color32 = Color32::from_rgb(150, 150, 150);

/// Color a command state the same way everywhere.
fn state_color(s: CommandState) -> Color32 {
    match s {
        CommandState::Queued => GREY,
        CommandState::Sent => AMBER,
        CommandState::Confirmed => GREEN,
        CommandState::Failed | CommandState::TimedOut => RED,
    }
}

impl MarauderApp {
    pub(crate) fn health_bar(&mut self, ui: &mut egui::Ui) {
        let h = self.health.clone();

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("HEALTH").strong().small());
            ui.separator();

 // --- last-byte-received age (green/amber/red) ---
            let timeout = h.stall_timeout_secs;
            let (age_txt, age_col) = match h.last_byte_age() {
                Some(age) if age < 2.0 => (format!("{:.1}s", age), GREEN),
                Some(age) if age < timeout => (format!("{:.1}s", age), AMBER),
                Some(age) => (format!("{:.1}s", age), RED),
                None => ("—".to_string(), GREY),
            };
            ui.colored_label(age_col, "●")
.on_hover_text("Seconds since the last inbound byte. Red once it exceeds the stall timeout.");
            ui.label(RichText::new(format!("last byte {}", age_txt)).small());
            ui.separator();

 // --- counters ---
            ui.label(RichText::new(format!("reconnects {}", h.reconnects)).small())
.on_hover_text("How many times the serial link dropped and was re-opened.");
            ui.label(
                RichText::new(format!("auto-resets {}", h.auto_resets))
.small()
.color(if h.auto_resets > 0 { AMBER } else { GREY }),
            )
.on_hover_text("Host recovery passes (soft reboot → DTR/RTS pulse → 1200-touch) issued by the stall watchdog.");
            ui.label(
                RichText::new(format!("recoveries {}", h.recoveries))
.small()
.color(if h.recoveries > 0 { GREEN } else { GREY }),
            )
.on_hover_text("Stalls where a reset produced a boot banner and the command was re-issued.");
            ui.separator();

 // --- queue depth + most-recent command state ---
            ui.label(RichText::new(format!("queue {}", h.queue_depth)).small())
.on_hover_text("Commands queued + the one in flight.");
            match h.latest_command() {
                Some(tc) => {
                    ui.label(RichText::new("last cmd").small());
                    ui.label(
                        RichText::new(format!("{} {}", tc.text, tc.state.as_str()))
.small()
.strong()
.color(state_color(tc.state)),
                    )
.on_hover_text(cmd_tooltip(tc));
                }
                None => {
                    ui.label(RichText::new("last cmd —").small().color(GREY));
                }
            }
            ui.separator();

 // --- live-editable stall timeout + attempts ---
            ui.label(RichText::new("stall").small());
            let resp = ui.add(
                egui::DragValue::new(&mut self.stall_timeout_ui)
.range(1.0..=60.0)
.suffix("s")
.speed(0.25),
            );
            if resp.changed() {
                if let Some(conn) = &self.conn {
                    conn.set_stall_timeout(self.stall_timeout_ui as f64);
                }
            }
            resp.on_hover_text("No-inbound-bytes window that declares a stall during an active op.");
            ui.label(RichText::new(format!("attempts {}", h.max_attempts)).small().color(GREY))
.on_hover_text("Max send attempts before a command is marked TimedOut.");

            if ui
.selectable_label(self.show_queue_detail, RichText::new("queue ▾").small())
.clicked()
            {
                self.show_queue_detail = !self.show_queue_detail;
            }
        });

 // --- manual-intervention banner ---
        if h.manual_intervention {
            egui::Frame::none()
.fill(Color32::from_rgb(70, 20, 20))
.inner_margin(5.0)
.show(ui, |ui| {
                    ui.colored_label(
                        Color32::from_rgb(255, 120, 100),
                        format!(
                            "⚠ MANUAL RESET/REPLUG NEEDED — {} recovery passes in a row produced \
                             no boot banner. This ESP32-S2 enumerates as native USB-CDC, so the \
                             DTR/RTS reset is a no-op; the soft 'reboot' command and the 1200-baud \
                             line-coding touch were also tried and did not revive the board. The \
                             command queue is preserved and will resume after you power-cycle the \
                             board. The durable fix is the firmware TWDT (see the marauder-build-notes repo for the firmware TWDT patch).",
                            h.consecutive_failed_resets
                        ),
                    );
                });
        }

 // --- optional queue detail (recent command ring) ---
        if self.show_queue_detail {
            egui::Frame::none()
.fill(Color32::from_rgb(18, 18, 22))
.inner_margin(6.0)
.show(ui, |ui| {
                    ui.label(RichText::new("Recent commands (newest last)").small().strong());
                    if let Some(op) = &h.active_operation {
                        ui.label(
                            RichText::new(format!("active operation: {}", op))
.small()
.color(AMBER),
                        );
                    }
                    egui::ScrollArea::vertical()
.id_salt("queue_detail_scroll")
.max_height(140.0)
.show(ui, |ui| {
                            for tc in h.recent_commands.iter() {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("#{:<3}", tc.id)).small().monospace(),
                                    );
                                    ui.label(
                                        RichText::new(tc.state.as_str())
.small()
.monospace()
.color(state_color(tc.state)),
                                    );
                                    ui.label(RichText::new(&tc.text).small().monospace());
                                    ui.label(
                                        RichText::new(format!("×{}", tc.attempts))
.small()
.color(GREY),
                                    );
                                });
                            }
                            if h.recent_commands.is_empty() {
                                ui.label(RichText::new("(none yet)").small().color(GREY));
                            }
                        });
                });
        }
    }
}

/// Hover text for a tracked command showing its latency where known.
fn cmd_tooltip(tc: &TrackedCommand) -> String {
    let mut s = format!("#{} {} — {}", tc.id, tc.text, tc.state.as_str());
    s.push_str(&format!("\nattempts: {}", tc.attempts));
    if let (Some(sent), Some(conf)) = (tc.sent_at, tc.confirmed_at) {
        let dt = conf.saturating_duration_since(sent).as_millis();
        s.push_str(&format!("\nconfirmed in {} ms", dt));
    } else if let Some(sent) = tc.sent_at {
        s.push_str(&format!("\nsent {:.1}s ago", sent.elapsed().as_secs_f64()));
    }
    s
}
