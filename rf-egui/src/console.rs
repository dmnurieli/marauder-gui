//! Tab 3 — Serial Console. The raw, unfiltered serial stream (monospace,
//! scrolling) plus a command input line (Enter sends).

use crate::MarauderApp;
use egui::RichText;

impl MarauderApp {
    pub(crate) fn ui_console(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("console_input").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(">").monospace().strong());
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.console_input)
.hint_text("type a Marauder command and press Enter")
.desired_width(ui.available_width() - 70.0)
.font(egui::TextStyle::Monospace),
                );
                let enter =
                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let clicked = ui.button("send").clicked();
                if (enter || clicked) && !self.console_input.trim().is_empty() {
                    let cmd = self.console_input.trim().to_string();
                    self.send(&cmd);
                    self.push_console(&format!("[gui] → {}", cmd));
                    self.console_input.clear();
                    if enter {
                        resp.request_focus();
                    }
                }
            });
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Serial Console");
                if ui.button("clear").clicked() {
                    self.console_lines.clear();
                }
                ui.label(
                    RichText::new("Unfiltered raw view of everything from the port.")
.weak()
.small(),
                );
            });
            egui::ScrollArea::vertical()
.id_salt("console_scroll")
.auto_shrink([false, false])
.stick_to_bottom(true)
.show(ui, |ui| {
                    for line in &self.console_lines {
                        ui.label(RichText::new(line).monospace().size(12.0));
                    }
                });
        });
    }
}
