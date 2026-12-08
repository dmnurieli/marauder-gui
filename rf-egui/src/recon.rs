//! Tab 1 — Recon / Sniff. Mirrors the web MARAUDER_CTL panel: non-transmit
//! recon/sniff controls (always enabled), target selection, the GATED attack
//! section, a custom-command box, AP + device tables, and the live stream.

use crate::{filter_allows, kind_color, MarauderApp};
use egui::{Color32, RichText};

/// RSSI → color (green strong, amber mid, red weak).
fn rssi_color(rssi: i32) -> Color32 {
    if rssi >= -55 {
        Color32::from_rgb(60, 220, 90)
    } else if rssi >= -70 {
        Color32::from_rgb(210, 200, 70)
    } else {
        Color32::from_rgb(220, 90, 70)
    }
}

impl MarauderApp {
    pub(crate) fn ui_recon(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("recon_controls")
.resizable(true)
.default_width(320.0)
.show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    self.recon_controls(ui);
                });
            });

        egui::TopBottomPanel::bottom("recon_stream")
.resizable(true)
.default_height(240.0)
.show(ctx, |ui| {
                self.recon_stream(ui);
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            self.recon_tables(ui);
        });
    }

    fn recon_controls(&mut self, ui: &mut egui::Ui) {
        ui.heading("Recon / Sniff");
        ui.label(
            RichText::new(
                "Passive, receive-only. Nothing is transmitted. Safe to run anywhere.",
            )
.weak()
.small(),
        );
        ui.add_space(4.0);

 // Non-transmit buttons (command, label, tooltip).
        let recon: &[(&str, &str, &str)] = &[
            ("recon wifi", "recon wifi", "recon wifi — Hops every 2.4GHz channel and lists each access point it hears (signal, channel, BSSID, name). Passive: receive-only."),
            ("scanall", "scanall", "scanall — Scans for both access points AND client devices (stations) at once. Passive: receive-only."),
            ("sniffbeacon", "sniff beacons", "sniff beacons — Shows the raw beacon frames access points broadcast to advertise themselves. Passive."),
            ("sniffprobe", "sniff probes", "sniff probes — Probe requests: nearby devices calling out for networks they remember. Reveals device presence. Passive."),
            ("sniffpmkid", "sniff PMKID", "sniff PMKID — Listens for PMKID handshake material APs leak (crackable offline later). Capture only on your OWN networks. Passive."),
            ("sniffdeauth", "sniff deauth", "sniff deauth — Detects deauthentication frames in the air, i.e. spots someone else kicking devices off Wi-Fi. Passive."),
            ("list -a", "list APs", "list APs — Prints the saved access-point list with their index numbers. Use those numbers in Target selection."),
            ("info", "info", "info — Prints firmware build, chip, and the board's MAC addresses."),
        ];
        egui::Grid::new("recon_btns").num_columns(2).show(ui, |ui| {
            for (i, (cmd, label, help)) in recon.iter().enumerate() {
                if ui.button(*label).on_hover_text(*help).clicked() {
                    self.send(cmd);
                }
                if i % 2 == 1 {
                    ui.end_row();
                }
            }
            if recon.len() % 2 == 1 {
                ui.end_row();
            }
        });
        if ui
.button(RichText::new("■ STOP").color(Color32::from_rgb(255, 170, 60)))
.on_hover_text("STOP — Halts whatever scan, sniff, or attack is running. Press between actions.")
.clicked()
        {
            self.send("stopscan");
 // STOP also closes the experiment row that was running, so the log
 // has a duration for every run the operator actually stopped.
            self.abort_active_experiment("stopped from Recon (STOP)");
        }

        ui.separator();

 // Target selection.
        ui.label(RichText::new("Target selection").strong());
        ui.label(
            RichText::new("Type AP index numbers from the table (e.g. 0,2), or click a row.")
.weak()
.small(),
        );
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.target_field)
.hint_text("0,2")
.desired_width(90.0),
            );
            if ui
.button("select")
.on_hover_text("select — Marks the typed AP indices as the active target set for attacks.")
.clicked()
            {
                let idx = self.target_field.trim().to_string();
                if !idx.is_empty() {
                    self.send(&format!("select -a {}", idx));
                }
            }
            if ui
.button("clear sel")
.on_hover_text("clear sel — Clears the current target selection.")
.clicked()
            {
                self.send("select -a -f");
            }
        });

        ui.separator();

 // ---- GATED attack section ----
        ui.label(
            RichText::new("Active / Attack (own network only)")
.strong()
.color(Color32::from_rgb(255, 120, 90)),
        );
        ui.label(
            RichText::new(
                "These TRANSMIT radio frames. Transmitting against Wi-Fi you don't own \
                 or aren't authorized to test is illegal. Buttons stay locked until you \
                 tick the box.",
            )
.weak()
.small(),
        );
        ui.checkbox(
            &mut self.authorized,
            "I am authorized to transmit here (and own the selected network)",
        )
.on_hover_text(
            "Unlocks the attack buttons. Only tick where you are authorized to transmit.",
        );

        let armed = self.authorized;
        if !armed {
            ui.label(RichText::new("🔒 locked").color(Color32::from_rgb(180, 180, 180)));
        }

        let attacks: &[(&str, &str, &str)] = &[
            ("attack -t deauth", "deauth selected", "PER-TARGET — TRANSMITS deauth frames to knock devices off the AP you SELECTED. Disruptive; illegal against networks you don't own."),
            ("attack -t beacon", "beacon spam", "BROADCAST — TRANSMITS many fake AP beacons into the whole area, flooding every nearby device's Wi-Fi list."),
            ("attack -t probe", "probe flood", "BROADCAST — TRANSMITS a flood of probe-request frames into the area."),
            ("attack -t rickroll", "rickroll", "BROADCAST — TRANSMITS fake APs whose names spell a Rick Astley gag into the whole area."),
            ("evilportal -c start", "evil portal", "PER-TARGET — Stands up a fake captive-portal AP (often mimicking the selected network) to harvest typed credentials. Lab / own-network only."),
        ];
        for (cmd, label, help) in attacks {
            let btn = egui::Button::new(
                RichText::new(format!("⚡ {}", label)).color(if armed {
                    Color32::from_rgb(255, 120, 90)
                } else {
                    Color32::from_rgb(130, 130, 130)
                }),
            );
            if ui.add_enabled(armed, btn).on_hover_text(*help).clicked() {
 // Require a confirm step before any transmit.
                self.pending_attack = Some((cmd.to_string(), label.to_string()));
            }
        }

        ui.separator();

 // Custom command.
        ui.label(RichText::new("Custom command").strong());
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.custom_cmd)
.hint_text("help, settings -r, …")
.desired_width(160.0),
            );
            let enter =
                resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("send").clicked() || enter) && !self.custom_cmd.trim().is_empty() {
                let cmd = self.custom_cmd.trim().to_string();
                self.send(&cmd);
                self.push_console(&format!("[gui] → {}", cmd));
                self.custom_cmd.clear();
            }
        });
    }

    fn recon_tables(&mut self, ui: &mut egui::Ui) {
 // Collect owned snapshots so we can mutate target_field on click.
        let mut aps: Vec<(usize, Option<usize>, i32, u32, String, String, String)> = self
.aps
.values()
.map(|a| {
                (
                    a.idx,
                    a.fw_idx,
                    a.rssi,
                    a.channel,
                    a.bssid.clone(),
                    a.essid.clone(),
                    a.dtype.clone(),
                )
            })
.collect();
        aps.sort_by(|a, b| b.2.cmp(&a.2)); // RSSI desc

        let devices: Vec<(String, String, String, String)> = self
.devices
.values()
.map(|d| {
                let peer = d
.peer
.as_ref()
.map(|p| self.ap_name_for(p))
.unwrap_or_else(|| "—".into());
                (d.mac.clone(), d.dtype.clone(), peer, d.seen.clone())
            })
.collect();

        if let Some(banner) = &self.crash_banner {
            egui::Frame::none()
.fill(Color32::from_rgb(70, 20, 20))
.inner_margin(6.0)
.show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.colored_label(
                            Color32::from_rgb(255, 120, 100),
                            format!("⚠ board crash/reboot: {}", banner),
                        );
                    });
                });
            if ui.button("dismiss crash banner").clicked() {
                self.crash_banner = None;
            }
            ui.add_space(4.0);
        }

        ui.horizontal(|ui| {
            ui.heading(format!("Access Points ({})", aps.len()));
            ui.label(
                RichText::new("~ = row order (no firmware # printed) — confirm with `list -a` before transmitting")
.small()
.weak(),
            );
            if ui
.button("clear tables")
.on_hover_text("Clear both tables on screen (does not touch the board or log).")
.clicked()
            {
                self.aps.clear();
                self.devices.clear();
            }
        });

        let avail = ui.available_height();
        egui::ScrollArea::vertical()
.id_salt("ap_scroll")
.max_height(avail * 0.5)
.show(ui, |ui| {
                egui::Grid::new("ap_table")
.num_columns(6)
.striped(true)
.show(ui, |ui| {
                        ui.label(RichText::new("#").strong());
                        ui.label(RichText::new("RSSI").strong());
                        ui.label(RichText::new("Ch").strong());
                        ui.label(RichText::new("BSSID").strong());
                        ui.label(RichText::new("ESSID").strong());
                        ui.label(RichText::new("Type").strong());
                        ui.end_row();

                        for (host_idx, fw_idx, rssi, ch, bssid, essid, dtype) in &aps {
                            let shown = fw_idx.unwrap_or(*host_idx);
                            let label = if fw_idx.is_some() {
                                RichText::new(shown.to_string()).monospace()
                            } else {
                                RichText::new(format!("{}~", shown))
.monospace()
.color(Color32::from_rgb(200, 170, 90))
                            };
                            let help = if fw_idx.is_some() {
                                "Firmware index — click to set this AP as the attack target."
                            } else {
                                "Row order, not a firmware index (board printed no #). \
                                 Run `list -a` to confirm the real index before transmitting."
                            };
                            if ui
.selectable_label(false, label)
.on_hover_text(help)
.clicked()
                            {
                                self.target_field = shown.to_string();
                            }
                            ui.colored_label(rssi_color(*rssi), format!("{}", rssi));
                            ui.label(format!("{}", ch));
                            ui.label(RichText::new(bssid).monospace());
                            ui.label(if essid.is_empty() { "—" } else { essid });
                            ui.label(RichText::new(dtype).small());
                            ui.end_row();
                        }
                    });
            });

        ui.separator();
        ui.heading(format!("Clients / Devices ({})", devices.len()));
        egui::ScrollArea::vertical()
.id_salt("dev_scroll")
.show(ui, |ui| {
                egui::Grid::new("dev_table")
.num_columns(4)
.striped(true)
.show(ui, |ui| {
                        ui.label(RichText::new("Device MAC").strong());
                        ui.label(RichText::new("Type").strong());
                        ui.label(RichText::new("Talking to").strong());
                        ui.label(RichText::new("Seen").strong());
                        ui.end_row();
                        for (mac, dtype, peer, seen) in &devices {
                            ui.label(RichText::new(mac).monospace());
                            ui.label(RichText::new(dtype).small());
                            ui.label(peer);
                            ui.label(RichText::new(seen).small());
                            ui.end_row();
                        }
                    });
            });
    }

    fn recon_stream(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Live stream").strong());
            ui.checkbox(&mut self.filters.ap, "ap");
            ui.checkbox(&mut self.filters.probe, "probe");
            ui.checkbox(&mut self.filters.beacon, "beacon");
            ui.checkbox(&mut self.filters.sta, "sta");
            ui.checkbox(&mut self.filters.crash, "crash");
            ui.checkbox(&mut self.filters.sys, "sys");
            ui.checkbox(&mut self.filters.other, "other");
            ui.separator();
            ui.checkbox(&mut self.autoscroll, "auto-scroll");
            if ui.button("clear").clicked() {
                self.log.clear();
                self.crash_banner = None;
            }
        });

        egui::ScrollArea::vertical()
.id_salt("stream_scroll")
.auto_shrink([false, false])
.stick_to_bottom(self.autoscroll)
.show(ui, |ui| {
                for line in &self.log {
                    if filter_allows(&self.filters, line.kind) {
                        ui.label(
                            RichText::new(&line.text)
.monospace()
.size(12.0)
.color(kind_color(line.kind)),
                        );
                    }
                }
            });
    }
}
