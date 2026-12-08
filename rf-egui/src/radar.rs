//! Tab 2 — CSI Radar. A 2D top-down green-sweep scope rendered with
//! `ui.painter()`. The red contact's brightness + distance-to-center reflect the
//! `MotionDetector` intensity. A Simulate toggle feeds rf-core's synthetic CSI.

use crate::MarauderApp;
use egui::{Align2, Color32, FontId, Pos2, Stroke};
use std::f32::consts::PI;

const BG: Color32 = Color32::from_rgb(4, 10, 6);
const GREEN: Color32 = Color32::from_rgb(40, 220, 90);
const GREEN_GRID: Color32 = Color32::from_rgb(16, 70, 32);
const GREEN_TEXT: Color32 = Color32::from_rgb(160, 255, 180);
const AMBER: Color32 = Color32::from_rgb(240, 190, 50);
const RED: Color32 = Color32::from_rgb(255, 48, 36);

impl MarauderApp {
    pub(crate) fn ui_radar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("radar_controls").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("CSI Body Radar");
                let mut sim = self.simulate;
                if ui
.checkbox(&mut sim, "Simulate")
.on_hover_text(
                        "Feed rf-core's synthetic CSI (quiet baseline, then a walker) \
                         so this view works with no board.",
                    )
.changed()
                {
                    self.set_simulate(sim);
                }
                if ui.button("recalibrate").clicked() {
                    self.motion.reset();
                    if self.simulate {
                        self.set_simulate(false);
                        self.set_simulate(true);
                    }
                }
            });
            ui.label(
                egui::RichText::new(
                    "CSI needs the CSI firmware flashed + a partner radio joined to SoftAP \
                     'CSI-RADAR'. Real data only arrives when that firmware runs; with Marauder \
                     flashed this tab stays quiet unless Simulate is on. One board = one zone; \
                     dots are motion, not devices.",
                )
.weak()
.small(),
            );
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            self.draw_scope(ui);
        });
    }

    fn draw_scope(&mut self, ui: &mut egui::Ui) {
        let dt = ui.input(|i| i.stable_dt).min(0.1);
        let now = ui.input(|i| i.time) as f32;
        self.sweep = (self.sweep + 1.35 * dt) % (2.0 * PI);

        let size = ui.available_size();
        let side = size.x.min(size.y).max(120.0);
        let (resp, painter) =
            ui.allocate_painter(egui::vec2(size.x, size.y), egui::Sense::hover());
        let rect = resp.rect;
        let center = rect.center();
        let radius = side * 0.40;

 // Background.
        painter.rect_filled(rect, 0.0, BG);

 // Range rings + crosshair.
        for frac in [0.25f32, 0.5, 0.75, 1.0] {
            painter.circle_stroke(center, radius * frac, Stroke::new(1.0, GREEN_GRID));
        }
        painter.line_segment(
            [
                Pos2::new(center.x - radius, center.y),
                Pos2::new(center.x + radius, center.y),
            ],
            Stroke::new(1.0, GREEN_GRID),
        );
        painter.line_segment(
            [
                Pos2::new(center.x, center.y - radius),
                Pos2::new(center.x, center.y + radius),
            ],
            Stroke::new(1.0, GREEN_GRID),
        );

 // Rotating sweep line + a faint fading wedge.
        let tip = Pos2::new(
            center.x + radius * self.sweep.cos(),
            center.y + radius * self.sweep.sin(),
        );
        for i in 0..10 {
            let a = self.sweep - 0.22 * (i as f32 / 10.0);
            let p = Pos2::new(center.x + radius * a.cos(), center.y + radius * a.sin());
            let alpha = (70.0 * (1.0 - i as f32 / 10.0)) as u8;
            painter.line_segment(
                [center, p],
                Stroke::new(1.0, Color32::from_rgba_unmultiplied(30, 180, 70, alpha)),
            );
        }
        painter.line_segment(
            [center, tip],
            Stroke::new(2.0, Color32::from_rgb(90, 255, 120)),
        );
        painter.circle_filled(center, 3.0, GREEN);

 // Contact blob: brighter + nearer center as motion rises.
        let calibrated = self.motion.calibrated;
        let intensity = self.motion.intensity as f32;
        if calibrated && intensity > 0.04 {
            let r_frac = 0.78 - 0.55 * intensity;
            let angle = -PI / 4.0 + 0.35 * (now * 0.35).sin();
            let bx = center.x + radius * r_frac * angle.cos();
            let by = center.y + radius * r_frac * angle.sin();
            let bpos = Pos2::new(bx, by);
 // Glow
            let glow_r = 6.0 + 26.0 * intensity;
            let glow_a = (50.0 + 120.0 * intensity) as u8;
            painter.circle_filled(
                bpos,
                glow_r,
                Color32::from_rgba_unmultiplied(255, 40, 30, glow_a),
            );
 // Core
            let core_r = (4.0 + 10.0 * intensity).max(3.0);
            painter.circle_filled(bpos, core_r, RED);
            painter.circle_stroke(bpos, core_r, Stroke::new(1.0, Color32::from_rgb(230, 255, 230)));
 // Pulse ring on strong motion.
            if intensity > 0.35 {
                let pulse = ((now * 6.0).sin() + 1.0) * 0.5;
                painter.circle_stroke(
                    bpos,
                    core_r + 8.0 + 18.0 * pulse,
                    Stroke::new(1.0, Color32::from_rgb(255, 60, 40)),
                );
            }
        }

 // ---- HUD text ----
        let mono = FontId::monospace(14.0);
        let mono_lg = FontId::monospace(22.0);
        painter.text(
            rect.left_top() + egui::vec2(16.0, 14.0),
            Align2::LEFT_TOP,
            "CSI BODY RADAR",
            mono_lg.clone(),
            GREEN_TEXT,
        );

        let (state, color) = if !calibrated {
            (
                format!(
                    "CALIBRATING {:3}%",
                    (self.motion.calib_progress(self.motion_now()) * 100.0) as i32
                ),
                AMBER,
            )
        } else if self.motion.intensity >= 0.28 {
            ("MOTION".to_string(), RED)
        } else if self.motion.intensity >= 0.12 {
            ("STIR".to_string(), AMBER)
        } else {
            ("QUIET".to_string(), GREEN)
        };
        painter.text(
            rect.right_top() + egui::vec2(-16.0, 14.0),
            Align2::RIGHT_TOP,
            &state,
            mono_lg,
            color,
        );

        let rssi = self
.motion
.rssi
.map(|r| format!("{} dBm", r))
.unwrap_or_else(|| "--".into());
        let ch = self
.motion
.channel
.map(|c| c.to_string())
.unwrap_or_else(|| "--".into());
        let src = if self.simulate {
            "sim".to_string()
        } else if self.connected {
            self.conn_port()
        } else {
            "no source".to_string()
        };
        let lines = [
            format!("source   {}", src),
            format!("packets  {}   {:.1} Hz", self.motion.packets, self.motion.pps),
            format!(
                "ap mac   {}",
                if self.motion.mac.is_empty() {
                    "--"
                } else {
                    &self.motion.mac
                }
            ),
            format!("rssi     {}    ch {}", rssi, ch),
            format!(
                "score    {:.4}   intensity {:.2}",
                self.motion.score, self.motion.intensity
            ),
            "one board = one zone; dots are motion, not devices".to_string(),
        ];
        let mut y = rect.bottom() - 16.0 - 16.0 * lines.len() as f32;
        for (i, text) in lines.iter().enumerate() {
            let c = if i < 5 { GREEN_TEXT } else { GREEN_GRID };
            painter.text(
                Pos2::new(rect.left() + 16.0, y),
                Align2::LEFT_TOP,
                text,
                mono.clone(),
                c,
            );
            y += 16.0;
        }

        if !calibrated {
            painter.text(
                center + egui::vec2(0.0, -10.0),
                Align2::CENTER_CENTER,
                "Keep the room still — capturing empty-room baseline",
                FontId::monospace(14.0),
                AMBER,
            );
        }
    }

 /// Current motion timebase (sim time when simulating, else app elapsed).
    fn motion_now(&self) -> f64 {
        if self.simulate {
            self.sim_time()
        } else {
            self.app_elapsed()
        }
    }
}
