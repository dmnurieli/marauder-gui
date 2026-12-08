//! Tab 4 — Experiments + the offline crack pipeline.
//!
//! Two halves of the same loop:
//! left — the preset ladder. Starting a run records a row (preset, exact
//! command, resolved target BSSID, clock) and sends the command.
//! center — the run log: status, duration, and the measured result, which is
//! the only part a later reader actually cares about.
//! bottom — offline crack: point hashcat/aircrack-ng at the capture the run
//! produced and read back a wall-clock time-to-crack.
//!
//! Transmit presets obey the same gate as the attack buttons: the authorization
//! checkbox must be ticked, and a confirm window shows the resolved SSID/BSSID
//! so a wrong AP index is visible BEFORE the board transmits.

use crate::MarauderApp;
use egui::{Color32, RichText};
use rf_core::{CrackMode, CrackOutcome, RunStatus, Tier, PRESETS};

const RED: Color32 = Color32::from_rgb(255, 120, 90);
const AMBER: Color32 = Color32::from_rgb(255, 170, 60);
const GREEN: Color32 = Color32::from_rgb(60, 200, 110);
const GREY: Color32 = Color32::from_rgb(160, 160, 160);

fn status_color(s: RunStatus) -> Color32 {
    match s {
        RunStatus::Running => AMBER,
        RunStatus::Done => GREEN,
        RunStatus::Failed => RED,
        RunStatus::Aborted => GREY,
    }
}

fn outcome_color(o: &CrackOutcome) -> Color32 {
    match o {
        CrackOutcome::Running => AMBER,
        CrackOutcome::Cracked(_) => GREEN,
        CrackOutcome::Exhausted => GREY,
        CrackOutcome::Error(_) => RED,
        CrackOutcome::Stopped => GREY,
    }
}

/// `12.4s` / `3m 04s` / `1h 12m`.
pub fn fmt_secs(s: f64) -> String {
    if s < 90.0 {
        format!("{:.1}s", s)
    } else if s < 3600.0 {
        format!("{}m {:02}s", (s / 60.0).floor() as u64, (s % 60.0) as u64)
    } else {
        format!("{}h {:02}m", (s / 3600.0).floor() as u64, ((s % 3600.0) / 60.0) as u64)
    }
}

/// One preset row: a compact button on the left, its raw command in faint mono
/// on the right. A framed row reads as an action; a bare label reads as text.
fn preset_row(
    ui: &mut egui::Ui,
    name: &str,
    command: &str,
    color: Color32,
    enabled: bool,
) -> egui::Response {
    ui.horizontal(|ui| {
        let btn = egui::Button::new(RichText::new(name).color(color).size(13.0))
.min_size(egui::vec2(0.0, 21.0))
.fill(Color32::from_rgb(24, 26, 30));
        let resp = ui.add_enabled(enabled, btn);
 // Command sits flush right so the column lines up regardless of name length.
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(6.0);
            ui.label(
                RichText::new(command)
.monospace()
.size(10.0)
.color(Color32::from_gray(110)),
            );
        });
        resp
    })
.inner
}

/// Fixed-width, ellipsis-truncated table cell — egui grids do not shrink a
/// column on their own, so width is set explicitly and long text is truncated.
fn cell(
    ui: &mut egui::Ui,
    text: String,
    w: f32,
    mono: bool,
    small: bool,
    color: Color32,
) -> egui::Response {
    ui.scope(|ui| {
        ui.set_max_width(w);
        let mut rt = RichText::new(text).color(color);
        if mono {
            rt = rt.monospace();
        }
        if small {
            rt = rt.small();
        }
        ui.add(egui::Label::new(rt).truncate())
    })
.inner
}

impl MarauderApp {
    pub(crate) fn ui_experiments(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("exp_presets")
.resizable(true)
.default_width(336.0)
.width_range(280.0..=520.0)
.show(ctx, |ui| {
                egui::ScrollArea::vertical()
.auto_shrink([false, true])
.show(ui, |ui| {
                        self.exp_presets(ui);
                    });
            });

        egui::TopBottomPanel::bottom("crack_panel")
.resizable(true)
.default_height(310.0)
.show(ctx, |ui| {
                self.crack_panel(ui);
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            self.exp_runs(ui);
        });

        self.exp_confirm_modal(ctx);
    }

 // ---------- presets ----------

    fn exp_presets(&mut self, ui: &mut egui::Ui) {
        ui.heading("Experiments");
        ui.label(
            RichText::new(
                "A run is a record: preset, exact command, resolved target BSSID, clock, and the \
                 measured result. Passive presets are receive-only.",
            )
.weak()
.small(),
        );
        ui.add_space(6.0);

        let armed = self.authorized;
        let mut start: Option<usize> = None;

        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.label(RichText::new("PASSIVE — receive-only").strong().color(GREEN));
            for (i, p) in PRESETS.iter().enumerate() {
                if p.tier != Tier::Passive {
                    continue;
                }
                let resp = preset_row(ui, p.name, p.command, Color32::from_rgb(190, 220, 200), true);
                let resp = resp.on_hover_text(format!(
                    "{}\n\nmeasure: {}\ncmd: {}",
                    p.hypothesis, p.measure, p.command
                ));
                if resp.clicked() {
                    start = Some(i);
                }
            }

            ui.add_space(10.0);
            ui.label(RichText::new("TRANSMIT — own network only").strong().color(RED));
            if !armed {
                ui.label(
                    RichText::new("🔒 locked — tick the authorization box in Recon / Sniff")
.small()
.color(AMBER),
                );
            }
            for (i, p) in PRESETS.iter().enumerate() {
                if p.tier != Tier::Transmit {
                    continue;
                }
                let color = if armed { RED } else { Color32::from_gray(120) };
                let resp = preset_row(ui, &format!("⚡ {}", p.name), p.command, color, armed);
                let resp = resp.on_hover_text(format!(
                    "{}\n\nmeasure: {}\ncmd: {}\n\nTRANSMITS radio frames.",
                    p.hypothesis, p.measure, p.command
                ));
                if armed && resp.clicked() {
                    start = Some(i);
                }
            }
        });

        ui.add_space(10.0);
        ui.separator();
        let targets = if self.target_field.trim().is_empty() {
            "no target selected — click an AP row in Recon / Sniff".to_string()
        } else {
            let (bssids, ssids) = self.resolve_targets();
            if bssids.is_empty() {
                format!("target {} — no matching AP row yet", self.target_field.trim())
            } else {
                format!("target {} -> {} [{}]", self.target_field.trim(), ssids, bssids)
            }
        };
        ui.label(RichText::new(targets).small().color(GREY));

        if let Some(i) = start {
            let transmit = PRESETS[i].tier == Tier::Transmit;
            if transmit {
 // Confirm before any transmit — resolved BSSID shown in the modal.
                self.pending_experiment = Some(i);
            } else {
                self.start_experiment(i);
            }
        }
    }


 /// Map the typed AP index field to (BSSID list, SSID list) using the rows we
 /// have actually seen. Prefers the firmware-reported index when the board
 /// printed one, and falls back to the host-assigned row order.
    pub(crate) fn resolve_targets(&self) -> (String, String) {
        let field = self.target_field.trim();
        if field.is_empty() {
            return (String::new(), String::new());
        }
        let mut bssids: Vec<String> = Vec::new();
        let mut ssids: Vec<String> = Vec::new();
        for token in field.split(',') {
            let Ok(n) = token.trim().parse::<usize>() else {
                continue;
            };
            let hit = self
.aps
.values()
.find(|a| a.fw_idx == Some(n))
.or_else(|| self.aps.values().find(|a| a.idx == n));
            if let Some(a) = hit {
                if !bssids.contains(&a.bssid) {
                    bssids.push(a.bssid.clone());
                    ssids.push(if a.essid.is_empty() {
                        "(hidden)".to_string()
                    } else {
                        a.essid.clone()
                    });
                }
            }
        }
        (bssids.join(","), ssids.join(" | "))
    }

 /// Record the start of a run, then send its command.
    pub(crate) fn start_experiment(&mut self, preset_idx: usize) {
        let Some(p) = PRESETS.get(preset_idx) else {
            return;
        };
        let (bssid, ssid) = self.resolve_targets();
        let idx_field = self.target_field.trim().to_string();
        let i = self.exp.start(p.name, p.command, &idx_field, &bssid, &ssid);
        self.exp_selected = Some(i);
        self.send(p.command);
        self.push_console(&format!("[exp #{}] -> {} ({})", self.exp.runs[i].id, p.command, p.name));

 // Instant commands are idle as soon as the board confirms them.
        if rf_core::is_instant(p.command) {
            self.exp.finish(i, RunStatus::Done, "instant command confirmed");
        }
    }

 /// Close the newest running run (called by STOP, and by the run editor).
    pub(crate) fn abort_active_experiment(&mut self, why: &str) {
        if let Some(i) = self.exp.active() {
            self.exp.finish(i, RunStatus::Aborted, why);
        }
    }

 // ---------- run log ----------

    fn exp_runs(&mut self, ui: &mut egui::Ui) {
        egui::TopBottomPanel::top("exp_head")
.show_inside(ui, |ui| self.exp_header(ui));
        egui::TopBottomPanel::bottom("exp_editor")
.show_inside(ui, |ui| self.run_editor(ui));
        egui::CentralPanel::default().show_inside(ui, |ui| self.exp_table(ui));
    }

    fn exp_header(&mut self, ui: &mut egui::Ui) {
        let (total, done, failed) = self.exp.counts();
        ui.horizontal(|ui| {
            ui.heading("Run log");
            ui.label(
                RichText::new(format!(
                    "{} runs · {} done · {} failed/aborted",
                    total, done, failed
                ))
.small()
.color(GREY),
            );
            ui.separator();
            if ui
.button("reload file")
.on_hover_text(format!("Re-read {}", self.exp.path.display()))
.clicked()
            {
                self.exp.reload();
            }
            if ui
.button("export.md")
.on_hover_text("Write a markdown receipt ledger next to the capture log.")
.clicked()
            {
                let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
                let path = self.exp_dir.join(format!("experiments-report-{}.md", stamp));
                let md = self.exp.to_markdown();
                if std::fs::write(&path, md).is_ok() {
                    self.crack_status = format!("wrote {}", path.display());
                } else {
                    self.crack_status = format!("could not write {}", path.display());
                }
            }
            if ui
.button("copy md")
.on_hover_text("Copy the ledger to the clipboard.")
.clicked()
            {
                let md = self.exp.to_markdown();
                ui.output_mut(|o| o.copied_text = md);
            }
        });
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("log: {}", self.exp.path.display()))
.small()
.monospace()
.color(GREY),
            );
        });
        ui.add_space(3.0);
    }

    fn exp_table(&mut self, ui: &mut egui::Ui) {
        let mut select: Option<usize> = None;
        let result_w = (ui.available_width() - 660.0).max(90.0);

        egui::ScrollArea::vertical()
.id_salt("exp_runs_scroll")
.auto_shrink([false, false])
.show(ui, |ui| {
                if self.exp.runs.is_empty() {
                    ui.label(
                        RichText::new(
                            "No runs yet — pick a preset on the left. Every run keeps its clock, its \
                             resolved target, and the result you type below.",
                        )
.weak()
.small(),
                    );
                    return;
                }
                egui::Grid::new("exp_runs_grid")
.num_columns(7)
.striped(true)
.spacing([10.0, 3.0])
.show(ui, |ui| {
                        for h in ["#", "status", "preset", "command", "target", "dur", "result"] {
                            ui.label(RichText::new(h).small().strong().color(GREY));
                        }
                        ui.end_row();

                        for (i, r) in self.exp.runs.iter().enumerate() {
                            let selected = self.exp_selected == Some(i);

 // `#` doubles as the row selector.
                            let id_label = egui::SelectableLabel::new(
                                selected,
                                RichText::new(r.id.to_string()).monospace().small(),
                            );
                            let hit = ui
.scope(|ui| {
                                    ui.set_max_width(30.0);
                                    ui.add_sized([30.0, 16.0], id_label)
                                })
.inner;
                            if hit.clicked() {
                                select = Some(i);
                            }

                            cell(
                                ui,
                                r.status.label().to_string(),
                                64.0,
                                true,
                                true,
                                status_color(r.status),
                            );
                            cell(ui, r.preset.clone(), 160.0, false, true, Color32::from_gray(200));
                            cell(ui, r.command.clone(), 132.0, true, true, Color32::from_gray(150));
                            cell(
                                ui,
                                r.target_label(),
                                210.0,
                                false,
                                true,
                                if r.target_bssid.is_empty() {
                                    GREY
                                } else {
                                    Color32::from_rgb(150, 190, 230)
                                },
                            );
                            cell(
                                ui,
                                fmt_secs(r.elapsed()),
                                58.0,
                                true,
                                true,
                                if r.status == RunStatus::Running { AMBER } else { GREY },
                            );
                            let shown = if r.result.trim().is_empty() {
                                "—".to_string()
                            } else {
                                r.result.replace('\n', " / ")
                            };
                            let resp = cell(
                                ui,
                                shown,
                                result_w,
                                false,
                                true,
                                if selected {
                                    Color32::from_gray(235)
                                } else {
                                    Color32::from_gray(175)
                                },
                            );
                            if !r.result.trim().is_empty() {
                                resp.on_hover_text(&r.result);
                            }
                            ui.end_row();
                        }
                    });
            });

        if let Some(i) = select {
            self.exp_selected = Some(i);
        }
    }


    fn run_editor(&mut self, ui: &mut egui::Ui) {
        let Some(i) = self.exp_selected.filter(|i| *i < self.exp.runs.len()) else {
            ui.label(
                RichText::new("Select a run to write down what it measured.")
.weak()
.small(),
            );
            return;
        };

        let running = self.exp.runs[i].status == RunStatus::Running;
        let header = format!(
            "run #{} · {} · {}",
            self.exp.runs[i].id,
            self.exp.runs[i].preset,
            self.exp.runs[i].command
        );
        ui.horizontal(|ui| {
            ui.label(RichText::new(header).strong());
            ui.label(
                RichText::new(format!(
                    "{} · started {}",
                    fmt_secs(self.exp.runs[i].elapsed()),
                    self.exp.runs[i].started_at
                ))
.small()
.color(GREY),
            );
        });
        ui.label(
            RichText::new("What did it measure? (this field is the deliverable)")
.small()
.weak(),
        );
        ui.add(
            egui::TextEdit::multiline(&mut self.exp.runs[i].result)
.desired_rows(2)
.desired_width(f32::INFINITY)
.hint_text("e.g. 3 devices leaked 7 SSIDs; 2 of 3 randomise their MAC"),
        );
        ui.horizontal(|ui| {
            if ui
.button("save result")
.on_hover_text("Append this row to experiments.jsonl")
.clicked()
            {
                self.exp.save(i);
            }
            if running {
                if ui.button("finish: done").clicked() {
                    self.exp.finish(i, RunStatus::Done, "");
                }
                if ui.button("finish: failed").clicked() {
                    self.exp.finish(i, RunStatus::Failed, "");
                }
                if ui.button(RichText::new("abort").color(AMBER)).clicked() {
                    self.send("stopscan");
                    self.exp.finish(i, RunStatus::Aborted, "aborted by operator");
                }
            }
            ui.label(
                RichText::new(if running {
                    "open — press save result to persist what you measured"
                } else {
                    "closed"
                })
.small()
.color(GREY),
            );
        });
    }

 // ---------- confirm (transmit) ----------

    fn exp_confirm_modal(&mut self, ctx: &egui::Context) {
        let Some(i) = self.pending_experiment else {
            return;
        };
        let Some(p) = PRESETS.get(i) else {
            self.pending_experiment = None;
            return;
        };
        let (bssid, ssid) = self.resolve_targets();
        let mut go = false;
        let mut cancel = false;

        egui::Window::new("⚡ Confirm experiment transmit")
.collapsible(false)
.resizable(false)
.anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
.show(ctx, |ui| {
                ui.label(RichText::new(p.name).strong().color(RED));
                ui.label(RichText::new(p.hypothesis).small().weak());
                ui.add_space(4.0);
                ui.label(format!("Command: {}", p.command));
                ui.label(
                    RichText::new(format!(
                        "Selected index(es): {}",
                        if self.target_field.trim().is_empty() {
                            "— (none)"
                        } else {
                            self.target_field.trim()
                        }
                    ))
.monospace()
.small(),
                );
                if bssid.is_empty() {
                    ui.label(
                        RichText::new("⚠ no AP row resolves from that index — check `list -a` first")
.small()
.color(AMBER),
                    );
                } else {
                    ui.label(
                        RichText::new(format!("Resolves to: {}", ssid))
.small()
.color(Color32::from_rgb(150, 190, 230)),
                    );
                    ui.label(RichText::new(format!("BSSID: {}", bssid)).small().monospace());
                }
                ui.add_space(6.0);
                ui.label(RichText::new(p.measure).small().weak());
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Send").color(RED)).clicked() {
                        go = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });

        if go {
            self.pending_experiment = None;
            self.start_experiment(i);
        } else if cancel {
            self.pending_experiment = None;
        }
    }

 // ---------- offline crack ----------

    fn crack_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Offline crack");
            ui.label(
                RichText::new("the board captures; this cracks")
.small()
.weak(),
            );
            ui.separator();
            let t = &self.tools;
            let tool = |ui: &mut egui::Ui, name: &str, ok: bool| {
                ui.label(
                    RichText::new(format!("{} {}", if ok { "✔" } else { "✖" }, name))
.small()
.color(if ok { GREEN } else { AMBER }),
                );
            };
            tool(ui, "hashcat", t.hashcat.is_some());
            tool(ui, "aircrack-ng", t.aircrack.is_some());
            tool(ui, "hcxtools", t.hcxtools.is_some());
            if t.hcxtools.is_none() {
                ui.label(
                    RichText::new("(brew install hcxtools for the.22000 path)")
.small()
.color(GREY),
                );
            }
        });

        ui.add_space(2.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("capture").small());
            egui::ComboBox::from_id_salt("crack_file_combo")
.selected_text(if self.crack_file.is_empty() {
                    "— pick —".to_string()
                } else {
                    std::path::Path::new(&self.crack_file)
.file_name()
.map(|s| s.to_string_lossy().to_string())
.unwrap_or_else(|| self.crack_file.clone())
                })
.width(220.0)
.show_ui(ui, |ui| {
                    if self.captures.is_empty() {
                        ui.label("no.pcap/.cap/.22000 in captures/");
                    }
                    for f in self.captures.clone() {
                        let label = f
.file_name()
.map(|s| s.to_string_lossy().to_string())
.unwrap_or_default();
                        if ui.selectable_label(self.crack_file == f.to_string_lossy(), label).clicked() {
                            self.crack_file = f.to_string_lossy().to_string();
                        }
                    }
                });
            if ui
.button("↻")
.on_hover_text("Rescan captures/ for capture files")
.clicked()
            {
                self.captures = rf_core::scan_captures(&self.exp_dir);
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.crack_file)
.desired_width(260.0)
.hint_text("/path/to/capture.pcap"),
            );
        });

        ui.horizontal(|ui| {
            ui.label(RichText::new("wordlist").small());
            ui.add(
                egui::TextEdit::singleline(&mut self.crack_wordlist)
.desired_width(340.0)
.hint_text("rockyou.txt"),
            );
            if ui.button("find").on_hover_text("Look in the usual wordlist locations").clicked() {
                self.crack_wordlist = rf_core::find_wordlist()
.map(|p| p.to_string_lossy().to_string())
.unwrap_or_default();
            }
            ui.separator();
            ui.label(RichText::new("tool").small());
            ui.selectable_value(&mut self.crack_mode, CrackMode::Auto, "auto");
            ui.selectable_value(&mut self.crack_mode, CrackMode::Hashcat, "hashcat");
            ui.selectable_value(&mut self.crack_mode, CrackMode::Aircrack, "aircrack-ng");

            let busy = self.crack_job.is_some();
            let ready = !self.crack_file.trim().is_empty() && !self.crack_wordlist.trim().is_empty();
            if ui
.add_enabled(!busy && ready, egui::Button::new("start crack"))
.clicked()
            {
                self.start_crack();
            }
            if busy && ui.button(RichText::new("stop").color(AMBER)).clicked() {
                if let Some(job) = self.crack_job.as_mut() {
                    job.stop();
                    self.crack_result = Some((job.outcome.clone(), job.elapsed()));
                }
                self.crack_job = None;
            }
        });

 // Show the exact command line that would run, so the tool choice is auditable.
        if self.crack_job.is_none() {
            let file = std::path::PathBuf::from(self.crack_file.trim());
            let wl = std::path::PathBuf::from(self.crack_wordlist.trim());
            if !file.as_os_str().is_empty() && !wl.as_os_str().is_empty() {
                let (line, note) = rf_core::plan(&file, &wl, self.crack_mode, &self.tools, &self.exp_dir);
                ui.label(RichText::new(note).small().weak());
                ui.label(RichText::new(line).small().monospace().color(GREY));
            }
        }

        ui.separator();
        ui.horizontal(|ui| {
            if let Some(job) = &self.crack_job {
                ui.label(
                    RichText::new(format!("elapsed {}", fmt_secs(job.elapsed())))
.monospace()
.strong()
.color(AMBER),
                );
                ui.label(
                    RichText::new(job.outcome.label())
.small()
.color(outcome_color(&job.outcome)),
                );
            } else if let Some((outcome, secs)) = &self.crack_result {
                let cracked = matches!(outcome, CrackOutcome::Cracked(_));
                ui.label(
                    RichText::new(format!(
                        "{} {}",
                        if cracked { "TIME TO CRACK" } else { "result" },
                        fmt_secs(*secs)
                    ))
.monospace()
.strong()
.color(outcome_color(outcome)),
                );
                ui.label(RichText::new(outcome.label()).small().color(outcome_color(outcome)));
                if let Some(i) = self.exp_selected.filter(|i| *i < self.exp.runs.len()) {
                    if ui
.button("write to run")
.on_hover_text(format!("Append this verdict to run #{}", self.exp.runs[i].id))
.clicked()
                    {
                        let line = format!("crack: {} after {}", outcome.label(), fmt_secs(*secs));
                        let existing = self.exp.runs[i].result.trim().to_string();
                        self.exp.runs[i].result = if existing.is_empty() {
                            line
                        } else {
                            format!("{}\n{}", existing, line)
                        };
                        self.exp.save(i);
                    }
                }
            } else {
                let ready = !self.crack_file.trim().is_empty() && !self.crack_wordlist.trim().is_empty();
                ui.label(
                    RichText::new(if ready {
                        "ready — press start crack"
                    } else {
                        "idle — pick a capture and a wordlist"
                    })
.small()
.color(GREY),
                );
            }
            if !self.crack_status.is_empty() {
                ui.separator();
                ui.label(RichText::new(&self.crack_status).small().weak());
            }
        });

 // Raw tool output.
        let lines: Vec<String> = match &self.crack_job {
            Some(j) => j.lines(),
            None => Vec::new(),
        };
        let start = lines.len().saturating_sub(400);
        egui::ScrollArea::vertical()
.id_salt("crack_out")
.stick_to_bottom(true)
.auto_shrink([false, false])
.show(ui, |ui| {
                for l in &lines[start..] {
                    ui.label(RichText::new(l).monospace().size(11.0).color(Color32::from_rgb(190, 190, 190)));
                }
            });
    }

    pub(crate) fn start_crack(&mut self) {
        let file = std::path::PathBuf::from(self.crack_file.trim());
        let wl = std::path::PathBuf::from(self.crack_wordlist.trim());
        if !file.is_file() {
            self.crack_status = format!("no such file: {}", file.display());
            return;
        }
        if !wl.is_file() {
            self.crack_status = format!("no such wordlist: {}", wl.display());
            return;
        }
        match rf_core::CrackJob::spawn(&file, &wl, self.crack_mode, &self.tools, &self.exp_dir) {
            Ok(job) => {
                self.push_console(&format!("[crack] $ {}", job.command_line));
                self.crack_status = String::new();
                self.crack_result = None;
                self.crack_job = Some(job);
            }
            Err(e) => self.crack_status = format!("spawn failed: {}", e),
        }
    }
}
