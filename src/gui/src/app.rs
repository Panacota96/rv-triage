//! The window. Drawing only: rules live in `state.rs`, work lives in the core (on a worker thread).
//! Rakvor dark theme; interface language EN/ES/FR switchable at any time (texts from i18n "ui").
//!
//! Layout: header + elevation banner on top, the collection settings on the left (source, groups, users,
//! hashes, package/reports, trust, Start), the progress and the results table in the centre.

use crate::help::Help;
use crate::state::{GuiState, Phase, SourceKind};
use eframe::egui;
use rv_triage_core::collect::Group;
use rv_triage_core::{Event, HashAlgo, RunConfig, RunSummary, TOOL_VERSION};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

// Rakvor palette
const NIGHT: egui::Color32 = egui::Color32::from_rgb(0x0D, 0x11, 0x17);
const NIGHT2: egui::Color32 = egui::Color32::from_rgb(0x1A, 0x1F, 0x26);
const BLUE: egui::Color32 = egui::Color32::from_rgb(0x2A, 0x5C, 0xFF);
const VIOLET: egui::Color32 = egui::Color32::from_rgb(0x6B, 0x00, 0xFF);
const CYAN: egui::Color32 = egui::Color32::from_rgb(0x00, 0xE5, 0xFF);
const MIST: egui::Color32 = egui::Color32::from_rgb(0xE6, 0xE6, 0xE6);
const AMBER: egui::Color32 = egui::Color32::from_rgb(0xFF, 0xB0, 0x40);
const GREEN: egui::Color32 = egui::Color32::from_rgb(0x5C, 0xD6, 0x8A);
const RED: egui::Color32 = egui::Color32::from_rgb(0xFF, 0x6B, 0x6B);
const UI_LANGS: [(&str, &str); 3] = [("en", "English"), ("es", "Español"), ("fr", "Français")];

enum Msg {
    Event(Event),
    Done(Result<RunSummary, String>),
}

pub struct HashInvApp {
    state: GuiState,
    rx: Option<Receiver<Msg>>,
    /// `RunFinished`, held back until the worker's result arrives: the window stays locked until then.
    final_event: Option<Event>,
    worker: Option<JoinHandle<()>>,
    cancel: Arc<AtomicBool>,
    closing: bool,
    run_error: bool,
    started: Option<Instant>,
    notice: Option<String>,
    themed: bool,
    /// The "How to use" panel (help.rs) over the registry help_fields::SCREENS.
    help: Help,
}

/// Applies the Rakvor dark theme.
pub fn apply_theme(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = NIGHT;
    v.window_fill = NIGHT2;
    v.extreme_bg_color = NIGHT2; // text fields
    v.widgets.inactive.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(0x2B, 0x32, 0x40));
    v.widgets.noninteractive.bg_stroke =
        egui::Stroke::new(1.0, egui::Color32::from_rgb(0x2B, 0x32, 0x40));
    v.faint_bg_color = NIGHT2;
    v.override_text_color = Some(MIST);
    v.selection.bg_fill = BLUE;
    v.hyperlink_color = CYAN;
    v.widgets.inactive.bg_fill = NIGHT2;
    v.widgets.inactive.weak_bg_fill = NIGHT2;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, CYAN);
    v.widgets.active.bg_fill = BLUE;
    ctx.set_visuals(v);
}

/// A left-aligned, truncated table cell of a fixed width.
fn cell(ui: &mut egui::Ui, width: f32, height: f32, text: impl Into<egui::WidgetText>) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_width(width);
            ui.add(egui::Label::new(text).truncate());
        },
    );
}

impl HashInvApp {
    pub fn new() -> Self {
        Self::from_state(GuiState::default())
    }

    /// A window on prepared settings (tests, the screenshot example).
    pub fn from_state(state: GuiState) -> Self {
        HashInvApp {
            state,
            rx: None,
            final_event: None,
            worker: None,
            cancel: Arc::new(AtomicBool::new(false)),
            closing: false,
            run_error: false,
            started: None,
            notice: None,
            themed: false,
            help: Help::new(
                |l| rv_triage_core::i18n::catalog(l).root(),
                crate::help_fields::SCREENS,
            ),
        }
    }

    pub fn state(&self) -> &GuiState {
        &self.state
    }

    /// The help panel state for headless tests and screenshots.
    pub fn help(&self) -> &Help {
        &self.help
    }

    /// Starts from the executable's arguments: a folder or image file given to the exe becomes the source;
    /// `--elevation-requested-at` (from "Restart as administrator") is recorded; `--case-dir` is ignored with a
    /// note (a collection writes a package, registered afterwards with rv-hashinv).
    pub fn from_launch(args: crate::launch::LaunchArgs) -> Self {
        let mut app = Self::new();
        if let Some(at) = &args.elevation_requested_at {
            app.state.restarted_after_request(at);
        }
        let mut notes = args.notes.clone();
        if let Some(first) = args.inputs.first() {
            app.state.set_source_from_path(first);
        }
        for extra in args.inputs.iter().skip(1) {
            notes.push(format!(
                "one source per collection: {} ignored",
                extra.display()
            ));
        }
        if let Some(dir) = &args.case_dir {
            notes.push(format!(
                "{} {} ignored: a collection writes a package; register it with rv-hashinv",
                crate::launch::CASE_DIR_FLAG,
                dir.display()
            ));
        }
        for n in &notes {
            app.state.note_launch_problem(n);
        }
        if !notes.is_empty() {
            app.notice = Some(notes.join("\n"));
        }
        app
    }

    fn start(&mut self, ctx: &egui::Context) {
        let cfg: RunConfig = match self.state.to_config() {
            Ok(c) => c,
            Err(e) => {
                self.notice = Some(e);
                return;
            }
        };
        self.notice = None;
        self.state.start();
        self.cancel.store(false, Ordering::SeqCst);
        self.closing = false;
        self.run_error = false;
        self.started = Some(Instant::now());
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let cancel = self.cancel.clone();
        let repaint = ctx.clone();
        self.worker = Some(std::thread::spawn(move || {
            let tx2 = tx.clone();
            let r2 = repaint.clone();
            let mut sink = move |e: &Event| {
                let _ = tx2.send(Msg::Event(e.clone()));
                r2.request_repaint();
            };
            let result = rv_triage_core::run(&cfg, &mut sink, &cancel);
            let _ = tx.send(Msg::Done(result));
            repaint.request_repaint();
        }));
    }

    fn drain(&mut self) {
        let Some(rx) = &self.rx else { return };
        let mut finished = false;
        loop {
            let m = match rx.try_recv() {
                Ok(m) => m,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if let Some(e) = self.final_event.take() {
                        self.state.apply(&e);
                    }
                    if !finished {
                        self.state.fail(self.state.tr("worker_interrupted"));
                        finished = true;
                    }
                    break;
                }
            };
            if matches!(m, Msg::Done(_))
                && let Some(e) = self.final_event.take()
            {
                self.state.apply(&e);
            }
            match m {
                Msg::Event(e @ Event::RunFinished { .. }) => self.final_event = Some(e),
                Msg::Event(e) => {
                    self.run_error |= matches!(&e, Event::Error { path: None, .. });
                    if let Event::Timestamp { status, reason, .. } = &e
                        && status != "ok"
                    {
                        self.state
                            .warnings
                            .push(format!("timestamp: {}", reason.as_deref().unwrap_or("-")));
                    }
                    self.state.apply(&e)
                }
                Msg::Done(Ok(_)) => finished = true,
                Msg::Done(Err(e)) => {
                    self.state.fail(e);
                    finished = true;
                }
            }
        }
        if finished {
            self.rx = None;
            self.started = None;
            // Files can be dropped again: the refusal no longer applies.
            if self.notice.as_ref().is_some_and(|n| {
                ["en", "es", "fr"]
                    .iter()
                    .any(|l| *n == rv_triage_core::i18n::catalog(l).ui("drop_ignored_running"))
            }) {
                self.notice = None;
            }
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        self.brand_header(ui);
        Self::update_banner(ui, &self.state.ui_lang);
    }

    /// The start-up release check (rv_triage_core::update): a line with the release page when a newer release is
    /// published; nothing while it runs, when it is turned off or when it could not be made.
    fn update_banner(ui: &mut egui::Ui, lang: &str) {
        use rv_triage_core::update;
        match update::gui_check() {
            Some(None) => ui
                .ctx()
                .request_repaint_after(std::time::Duration::from_millis(500)),
            Some(Some(c)) => {
                if let (Some(text), update::Check::Available { url, .. }) =
                    (update::banner(&c, "RV Triage", lang), &c)
                {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(egui::Color32::from_rgb(0xF5, 0xB0, 0x41), text);
                        ui.hyperlink_to(url.as_str(), url.as_str());
                    });
                }
            }
            None => {}
        }
    }

    fn brand_header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(38.0, 38.0), egui::Sense::hover());
            ui.painter().rect(
                rect,
                8.0,
                NIGHT2,
                egui::Stroke::new(2.0, BLUE),
                egui::StrokeKind::Inside,
            );
            ui.painter().text(
                rect.center() - egui::vec2(0.0, 3.0),
                egui::Align2::CENTER_CENTER,
                "RV",
                egui::FontId::proportional(16.0),
                MIST,
            );
            ui.painter().line_segment(
                [
                    rect.center() + egui::vec2(-8.0, 10.0),
                    rect.center() + egui::vec2(8.0, 10.0),
                ],
                egui::Stroke::new(2.0, CYAN),
            );
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("R A K V O R  \u{00B7}  RV Triage")
                        .strong()
                        .size(16.0),
                );
                let desc = rv_triage_core::i18n::catalog(&self.state.ui_lang).brand()["descriptor"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                ui.label(egui::RichText::new(desc).color(CYAN).size(10.0));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let current = UI_LANGS
                    .iter()
                    .find(|(k, _)| *k == self.state.ui_lang)
                    .map(|(_, v)| *v)
                    .unwrap_or("English");
                // The "How to use" panel of this screen (help.rs; R-045), rightmost in the top bar.
                self.help.how_to_use(ui, "main");
                ui.add_space(8.0);
                let mut chosen = None;
                let r = egui::ComboBox::from_id_salt("ui-lang")
                    .selected_text(current)
                    .show_ui(ui, |ui| {
                        for (k, v) in UI_LANGS {
                            if ui.selectable_label(self.state.ui_lang == k, v).clicked() {
                                chosen = Some(k);
                            }
                        }
                    });
                self.help.field_tip(r.response, "main", "ui_lang");
                if let Some(k) = chosen {
                    self.state.set_ui_lang(k);
                    self.help.set_lang(&self.state.ui_lang);
                }
                ui.label(self.help.field_label("main", "ui_lang"));
                ui.weak(format!("v{}", TOOL_VERSION));
            });
        });
        ui.weak(self.state.tr("audit_note"));
        let (r, _) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 3.0), egui::Sense::hover());
        let third = r.width() / 3.0;
        for (i, c) in [BLUE, VIOLET, CYAN].iter().enumerate() {
            ui.painter().rect_filled(
                egui::Rect::from_min_size(
                    r.min + egui::vec2(third * i as f32, 0.0),
                    egui::vec2(third, 3.0),
                ),
                0.0,
                *c,
            );
        }
        ui.add_space(4.0);
        self.elevation_banner(ui);
    }

    /// Elevated: what that gives. Not elevated: what will be missing, and the relaunch button.
    fn elevation_banner(&mut self, ui: &mut egui::Ui) {
        let (fill, text) = if self.state.elevated {
            (
                egui::Color32::from_rgb(0x10, 0x2A, 0x1C),
                self.state.tr("elevated_ok"),
            )
        } else {
            (
                egui::Color32::from_rgb(0x33, 0x26, 0x0E),
                self.state.tr("elevated_no"),
            )
        };
        egui::Frame::new()
            .fill(fill)
            .corner_radius(6.0)
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    if self.state.elevated {
                        ui.label(egui::RichText::new(text).color(GREEN).strong());
                        return;
                    }
                    let label = self.state.tr("restart_admin");
                    let tip = self.state.tr("restart_admin_tip");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let b = ui
                            .add_enabled(!self.state.is_running(), egui::Button::new(label))
                            .on_hover_text(tip);
                        if self.help.field_tip(b, "main", "restart_admin").clicked() {
                            let at = self.state.request_elevation();
                            match crate::launch::relaunch_elevated(&at) {
                                Ok(()) => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
                                Err(e) => {
                                    self.state.elevation_failed(&e);
                                    self.notice =
                                        Some(format!("{}: {}", self.state.tr("restart_failed"), e));
                                }
                            }
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(
                                egui::Label::new(egui::RichText::new(text).color(AMBER).strong())
                                    .wrap(),
                            );
                        });
                    });
                });
            });
    }

    fn section_title(ui: &mut egui::Ui, text: String) -> egui::Response {
        ui.add_space(6.0);
        ui.label(egui::RichText::new(text).color(CYAN).strong().size(15.0))
    }

    #[cfg(windows)]
    fn pick_source(&mut self, k: SourceKind) {
        let picked = match k {
            SourceKind::Live => None,
            SourceKind::Image => rfd::FileDialog::new()
                .add_filter("Volume image", &["dd", "img", "raw", "001", "bin"])
                .add_filter("*", &["*"])
                .pick_file(),
            SourceKind::Directory => rfd::FileDialog::new().pick_folder(),
        };
        if let Some(p) = picked {
            self.state.set_source(k, &p.display().to_string());
        }
    }

    fn source_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        Self::section_title(ui, self.state.tr("source"));
        ui.add(egui::Label::new(egui::RichText::new(self.state.tr("source_help")).weak()).wrap());
        ui.add_enabled_ui(enabled, |ui| {
            for (k, key) in [
                (SourceKind::Live, "source_live"),
                (SourceKind::Image, "source_image"),
                (SourceKind::Directory, "source_folder"),
            ] {
                let r = ui.radio(self.state.source_kind == k, self.state.tr(key));
                let r = match k {
                    SourceKind::Live => self.help.field_tip(r, "main", "source_live"),
                    SourceKind::Image => self.help.field_tip(r, "main", "source_image"),
                    SourceKind::Directory => self.help.field_tip(r, "main", "source_folder"),
                };
                if r.clicked() && self.state.source_kind != k {
                    self.state.set_source_kind(k);
                    #[cfg(windows)]
                    self.pick_source(k);
                }
            }
            if self.state.source_kind != SourceKind::Live {
                ui.horizontal(|ui| {
                    let hint = self.help.field_label("main", "source_path");
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.state.source_path)
                            .hint_text(hint)
                            .desired_width(300.0),
                    );
                    if self.help.field_tip(r, "main", "source_path").lost_focus() {
                        self.state.commit_entries();
                    }
                    #[cfg(windows)]
                    {
                        let r = ui.button(self.state.tr("choose"));
                        if self.help.field_tip(r, "main", "choose").clicked() {
                            let k = self.state.source_kind;
                            self.pick_source(k);
                        }
                    }
                });
            }
            // A folder or image dropped on the window becomes the source.
            let dropped: Option<PathBuf> = ui.ctx().input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .map(|f| f.path().to_path_buf())
                    .find(|p| !p.as_os_str().is_empty())
            });
            if dropped.is_some() && self.state.is_running() {
                if !self.closing {
                    self.notice = Some(self.state.tr("drop_ignored_running"));
                }
            } else if let Some(p) = dropped {
                self.state.set_source_from_path(&p);
            }
        });
    }

    fn groups_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        let heading = Self::section_title(ui, self.help.field_label("main", "groups"));
        self.help.field_tip(heading, "main", "groups");
        ui.add_enabled_ui(enabled, |ui| {
            egui::Grid::new("groups-grid")
                .num_columns(2)
                .spacing([16.0, 4.0])
                .show(ui, |ui| {
                    for (i, g) in Group::ALL.into_iter().enumerate() {
                        let mut on = self.state.groups.contains(&g);
                        let can = self.state.can_toggle_group(g);
                        let mut tick = || {
                            ui.add_enabled(
                                can,
                                egui::Checkbox::new(&mut on, self.state.group_label(g.name())),
                            )
                        };
                        let help = &self.help;
                        let mut r = match g {
                            Group::Volatile => help.field_tip(tick(), "main", "group_volatile"),
                            Group::Evtx => help.field_tip(tick(), "main", "group_evtx"),
                            Group::Hives => help.field_tip(tick(), "main", "group_hives"),
                            Group::Prefetch => help.field_tip(tick(), "main", "group_prefetch"),
                            Group::Browsers => help.field_tip(tick(), "main", "group_browsers"),
                            Group::Tasks => help.field_tip(tick(), "main", "group_tasks"),
                        };

                        if g == Group::Volatile {
                            r = r
                                .on_hover_text(self.state.tr("volatile_help"))
                                .on_disabled_hover_text(self.state.tr("volatile_only_live"));
                        }
                        if r.changed() {
                            self.state.toggle_group(g);
                        }
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
            if !self.state.volatile_available() {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(self.state.tr("volatile_only_live")).weak(),
                    )
                    .wrap(),
                );
            }
            ui.horizontal(|ui| {
                ui.label(self.help.field_label("main", "users"));
                let hint = self.state.tr("users_hint");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.state.users)
                        .hint_text(hint)
                        .desired_width(ui.available_width()),
                );
                if self.help.field_tip(r, "main", "users").lost_focus() {
                    self.state.commit_entries();
                }
            });
        });
    }

    fn hashing_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        let heading = Self::section_title(ui, self.help.field_label("main", "hashes"));
        self.help.field_tip(heading, "main", "hashes");
        ui.add_enabled_ui(enabled, |ui| {
            ui.horizontal_wrapped(|ui| {
                for a in HashAlgo::ALL {
                    let mut on = self.state.selected.contains(&a);
                    let tip = if self.state.can_toggle(a) {
                        String::new()
                    } else if on {
                        self.state.tr("hash_tip_one")
                    } else {
                        self.state.tr("hash_tip_two")
                    };
                    let can_toggle = self.state.can_toggle(a);
                    let mut tick =
                        || ui.add_enabled(can_toggle, egui::Checkbox::new(&mut on, a.name()));
                    let help = &self.help;
                    let r = match a {
                        HashAlgo::Md5 => help.field_tip(tick(), "main", "md5"),
                        HashAlgo::Sha1 => help.field_tip(tick(), "main", "sha1"),
                        HashAlgo::Sha256 => help.field_tip(tick(), "main", "sha256"),
                        HashAlgo::Sha512 => help.field_tip(tick(), "main", "sha512"),
                        HashAlgo::Sha3_256 => help.field_tip(tick(), "main", "sha3_256"),
                        HashAlgo::Blake3 => help.field_tip(tick(), "main", "blake3"),
                    };
                    let r = if tip.is_empty() {
                        r
                    } else {
                        r.on_disabled_hover_text(tip)
                    };
                    if r.changed()
                        && let Err(e) = self.state.toggle_algo(a)
                    {
                        self.notice = Some(e);
                    }
                }
            });
        });
    }

    fn report_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        Self::section_title(ui, self.state.tr("reports"));
        let tr = |k: &str| self.state.tr(k);
        let (l_browse, l_hint, l_all, l_out_hint) = (
            tr("browse"),
            tr("case_hint"),
            tr("lang_all"),
            tr("out_hint"),
        );
        let (l_same, l_same_warn) = (tr("allow_same_volume"), tr("allow_same_volume_warn"));
        let help = &self.help;
        let (l_lang, l_out, l_exam, l_case) = (
            help.field_label("main", "report_lang"),
            help.field_label("main", "out_dir"),
            help.field_label("main", "examiner"),
            help.field_label("main", "case_id"),
        );
        ui.add_enabled_ui(enabled, |ui| {
            egui::Grid::new("report-grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label(l_out);
                    ui.horizontal(|ui| {
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.state.out_dir)
                                .hint_text(l_out_hint)
                                .desired_width(250.0),
                        );
                        if help.field_tip(r, "main", "out_dir").lost_focus() {
                            self.state.commit_entries();
                        }
                        #[cfg(windows)]
                        {
                            let r = ui.button(&l_browse);
                            if help.field_tip(r, "main", "browse_out").clicked()
                                && let Some(d) = rfd::FileDialog::new().pick_folder()
                            {
                                self.state.set_out_dir(&d.display().to_string());
                            }
                        }
                        let _ = &l_browse;
                    });
                    ui.end_row();
                    ui.label("");
                    let mut same = self.state.allow_same_volume;
                    let r = ui.checkbox(&mut same, l_same);
                    if help.field_tip(r, "main", "allow_same_volume").changed() {
                        self.state.set_allow_same_volume(same);
                    }
                    ui.end_row();
                    ui.label(l_lang);
                    let choices = [
                        ("en", "English".to_string()),
                        ("es", "Español".to_string()),
                        ("fr", "Français".to_string()),
                        ("all", l_all),
                    ];
                    let current = choices
                        .iter()
                        .find(|(k, _)| *k == self.state.lang)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default();
                    let mut chosen = None;
                    let r = egui::ComboBox::from_id_salt("lang")
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            for (k, v) in &choices {
                                if ui.selectable_label(self.state.lang == *k, v).clicked() {
                                    chosen = Some(*k);
                                }
                            }
                        });
                    help.field_tip(r.response, "main", "report_lang");
                    if let Some(k) = chosen {
                        self.state.set_lang(k);
                    }
                    ui.end_row();
                    ui.label(l_exam);
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.state.actor).desired_width(250.0),
                    );
                    if help.field_tip(r, "main", "examiner").lost_focus() {
                        self.state.commit_entries();
                    }
                    ui.end_row();
                    ui.label(l_case);
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.state.case_id)
                            .hint_text(l_hint)
                            .desired_width(250.0),
                    );
                    if help.field_tip(r, "main", "case_id").lost_focus() {
                        self.state.commit_entries();
                    }
                    ui.end_row();
                });
            if self.state.allow_same_volume {
                ui.add(egui::Label::new(egui::RichText::new(l_same_warn).color(AMBER)).wrap());
            }
        });
    }

    fn trust_section(&mut self, ui: &mut egui::Ui, enabled: bool) {
        Self::section_title(ui, self.state.tr("trust"));
        let tr = |k: &str| self.state.tr(k);
        let (l_co, l_fr, l_tsa, l_browse) = (tr("jur_co"), tr("jur_fr"), tr("tsa"), tr("browse"));
        let help = &self.help;
        let (l_jur, l_cert, l_pass) = (
            help.field_label("main", "jurisdiction"),
            help.field_label("main", "sign_cert"),
            help.field_label("main", "sign_pass"),
        );
        ui.add_enabled_ui(enabled, |ui| {
            egui::Grid::new("trust-grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label(l_jur);
                    let current = if self.state.jurisdiction == "fr" {
                        l_fr.clone()
                    } else {
                        l_co.clone()
                    };
                    let mut chosen = None;
                    let r = egui::ComboBox::from_id_salt("jur")
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(self.state.jurisdiction == "co", &l_co)
                                .clicked()
                            {
                                chosen = Some("co");
                            }
                            if ui
                                .selectable_label(self.state.jurisdiction == "fr", &l_fr)
                                .clicked()
                            {
                                chosen = Some("fr");
                            }
                        });
                    help.field_tip(r.response, "main", "jurisdiction");
                    if let Some(j) = chosen {
                        self.state.set_jurisdiction(j);
                    }
                    ui.end_row();
                    ui.label(l_tsa);
                    ui.horizontal(|ui| {
                        let mut on = self.state.timestamp;
                        let mut url = self.state.tsa_url.clone();
                        let c = help.field_tip(ui.checkbox(&mut on, ""), "main", "tsa");
                        let t = ui.add_enabled(
                            on,
                            egui::TextEdit::singleline(&mut url)
                                .hint_text(help.field_label("main", "tsa_url"))
                                .desired_width(230.0),
                        );
                        let t = help.field_tip(t, "main", "tsa_url");
                        if c.changed() || t.lost_focus() {
                            self.state.set_timestamp(on, &url);
                        } else {
                            self.state.tsa_url = url;
                        }
                    });
                    ui.end_row();
                    ui.label(l_cert);
                    ui.horizontal(|ui| {
                        let mut path = self.state.sign_cert.clone();
                        let r = ui.add(egui::TextEdit::singleline(&mut path).desired_width(160.0));
                        let r = help.field_tip(r, "main", "sign_cert");
                        if r.lost_focus() || r.changed() {
                            self.state.set_sign_cert(&path);
                        }
                        #[cfg(windows)]
                        {
                            let r = ui.button(&l_browse);
                            if help.field_tip(r, "main", "browse_cert").clicked()
                                && let Some(f) = rfd::FileDialog::new()
                                    .add_filter("PKCS#12", &["p12", "pfx"])
                                    .pick_file()
                            {
                                self.state.set_sign_cert(&f.display().to_string());
                            }
                        }
                        let _ = &l_browse;
                    });
                    ui.end_row();
                    ui.label(l_pass);
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.state.sign_password)
                            .password(true)
                            .desired_width(230.0),
                    );
                    help.field_tip(r, "main", "sign_pass");
                    ui.end_row();
                });
        });
    }

    fn start_row(&mut self, ui: &mut egui::Ui) {
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if self.state.is_running() {
                let r = ui.button(self.state.tr("cancel"));
                if self.help.field_tip(r, "main", "cancel").clicked() && !self.closing {
                    self.cancel.store(true, Ordering::SeqCst);
                    self.notice = Some(self.state.tr("cancelling"));
                }
            } else {
                let start = egui::Button::new(
                    egui::RichText::new(self.state.tr("start"))
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(BLUE);
                let r = ui.add_enabled(self.state.can_start(), start);
                let r = match self.state.start_blocker() {
                    Some(why) => r.on_disabled_hover_text(why),
                    None => r,
                };
                let r = self.help.field_tip(r, "main", "start");
                if r.clicked() {
                    let ctx = ui.ctx().clone();
                    self.start(&ctx);
                }
                if let Some(why) = self.state.start_blocker() {
                    ui.weak(why);
                }
            }
        });
        if let Some(n) = &self.notice {
            ui.add(egui::Label::new(egui::RichText::new(n).color(AMBER)).wrap());
        }
        ui.add_space(6.0);
    }

    fn progress_section(&mut self, ui: &mut egui::Ui) {
        ui.add(
            egui::ProgressBar::new(self.state.fraction())
                .text(self.state.progress_text())
                .fill(BLUE)
                .animate(self.state.is_running()),
        );
        let step = self.state.step_text();
        if !step.is_empty() && self.state.is_running() {
            ui.label(egui::RichText::new(step).color(CYAN));
        }
        let live = self.started.map(|s| s.elapsed().as_millis() as u64);
        ui.label(self.state.timing_text(live));
        if !self.state.current_item.is_empty() {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!(
                        "{}: {}",
                        self.state.tr("now"),
                        self.state.current_item
                    ))
                    .weak(),
                )
                .truncate(),
            );
        }
        match &self.state.phase {
            Phase::Failed(e) => {
                ui.colored_label(RED, format!("{}: {}", self.state.tr("failed"), e));
            }
            Phase::Finished | Phase::Cancelled => {
                if let Some(o) = self.state.outcome.clone() {
                    ui.separator();
                    let title = if self.state.phase == Phase::Cancelled {
                        self.state.tr("cancelled")
                    } else {
                        self.state.tr("done")
                    };
                    let (c, n) = self.state.counts();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new(title).color(CYAN).strong());
                        ui.label(format!(
                            "{} {} \u{00B7} {} {} \u{00B7} {} {} \u{00B7} {} {} \u{00B7} {}: {} / {} / {} / {}",
                            c,
                            self.state.tr("collected_count"),
                            n,
                            self.state.tr("not_collected_count"),
                            o.items,
                            self.state.tr("files"),
                            o.errors,
                            self.state.tr("errors"),
                            self.state.tr("findings"),
                            o.high,
                            o.medium,
                            o.low,
                            o.info
                        ));
                    });
                    ui.horizontal_wrapped(|ui| {
                        let r = ui.button(self.state.tr("open_package"));
                        if self.help.field_tip(r, "main", "open_package").clicked() {
                            open_path(&o.package);
                        }
                        let r = ui.button(self.state.tr("open_report"));
                        if self.help.field_tip(r, "main", "open_report").clicked() {
                            open_path(&o.report);
                        }
                        let r = ui.button(self.state.tr("open_logs"));
                        if self.help.field_tip(r, "main", "open_logs").clicked() {
                            open_path(&o.log_dir);
                        }
                    });
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(self.state.tr("register_hint")).color(CYAN),
                        )
                        .wrap(),
                    );
                }
            }
            _ => {}
        }
        if !self.state.warnings.is_empty() {
            let section = egui::CollapsingHeader::new(format!(
                "{} ({})",
                self.help.field_label("main", "warnings"),
                self.state.warnings.len()
            ))
            .default_open(true)
            .show(ui, |ui| {
                for w in &self.state.warnings {
                    ui.label(w);
                }
            });
            self.help
                .field_tip(section.header_response, "main", "warnings");
        }
    }

    fn results_section(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        let (c, n) = self.state.counts();
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(self.state.tr("results"))
                    .color(CYAN)
                    .strong()
                    .size(15.0),
            );
            ui.weak(format!(
                "{} {} \u{00B7} {} {}",
                c,
                self.state.tr("collected_count"),
                n,
                self.state.tr("not_collected_count")
            ));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut only = self.state.not_collected_only;
                let r = ui.checkbox(&mut only, self.state.tr("not_collected_only"));
                if self
                    .help
                    .field_tip(r, "main", "not_collected_only")
                    .changed()
                {
                    self.state.set_not_collected_only(only);
                }
            });
        });
        ui.weak(self.state.tr("results_note"));
        let row_h = 20.0;
        let total = ui.available_width();
        let (w_group, w_status, w_finding) = (120.0, 100.0, 250.0);
        let spacing = ui.spacing().item_spacing.x * 3.0;
        let w_source = (total - w_group - w_status - w_finding - spacing - 12.0).max(120.0);
        ui.horizontal(|ui| {
            for (w, key) in [
                (w_group, "col_group"),
                (w_source, "col_source"),
                (w_status, "col_status"),
                (w_finding, "col_finding"),
            ] {
                cell(
                    ui,
                    w,
                    row_h,
                    egui::RichText::new(self.state.tr(key)).strong(),
                );
            }
        });
        ui.separator();
        let rows: Vec<_> = self.state.visible_rows().into_iter().cloned().collect();
        if rows.is_empty() {
            ui.weak(self.state.tr("no_results"));
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("results")
            .auto_shrink([false, false])
            .show_rows(ui, row_h, rows.len(), |ui, range| {
                for r in &rows[range] {
                    ui.horizontal(|ui| {
                        cell(ui, w_group, row_h, self.state.group_label(&r.group));
                        cell(
                            ui,
                            w_source,
                            row_h,
                            egui::RichText::new(&r.source).size(12.5),
                        );
                        let color = if r.collected() { GREEN } else { AMBER };
                        cell(
                            ui,
                            w_status,
                            row_h,
                            egui::RichText::new(self.state.status_label(&r.status)).color(color),
                        );
                        cell(ui, w_finding, row_h, self.state.finding_text(&r.code));
                    })
                    .response
                    .on_hover_text(&r.source);
                }
            });
    }

    /// Draws one frame (also used by the headless screenshot example).
    pub fn draw(&mut self, ui: &mut egui::Ui) {
        if !self.themed {
            apply_theme(ui.ctx());
            self.themed = true;
        }
        self.help.set_lang(&self.state.ui_lang);
        if !self.closing {
            self.drain();
        }
        if self.state.clear_stale_run() {
            self.notice = None;
        }
        if self.rx.is_some() {
            // Keep polling through RunFinished until Done or disconnect.
            // Keep the elapsed timer moving even when no event arrives (large files).
            ui.ctx().request_repaint_after(Duration::from_millis(200));
        }
        let enabled = !self.state.is_running();
        egui::Panel::top("header").show(ui, |ui| {
            ui.add_space(4.0);
            self.header(ui);
            ui.add_space(4.0);
        });
        egui::Panel::left("settings")
            .resizable(true)
            .default_size(500.0)
            .size_range(380.0..=700.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("settings-scroll")
                    .show(ui, |ui| {
                        self.source_section(ui, enabled);
                        self.groups_section(ui, enabled);
                        self.hashing_section(ui, enabled);
                        self.report_section(ui, enabled);
                        self.trust_section(ui, enabled);
                        self.start_row(ui);
                    });
            });
        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(6.0);
            self.progress_section(ui);
            self.results_section(ui);
        });
        self.help.show(ui.ctx());
        for (action, details) in self.help.take_events() {
            self.state.note_help(&action, details);
        }
    }
}

impl Default for HashInvApp {
    fn default() -> Self {
        Self::new()
    }
}

fn open_path(p: &Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(p).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(p).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(p).spawn();
}

impl eframe::App for HashInvApp {
    // Also called while the window is minimized, when ui is not.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.rx.is_some() && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.cancel.store(true, Ordering::SeqCst);
            self.closing = true;
            self.notice = Some(self.state.tr("closing"));
        }
        if !self.closing {
            return;
        }
        self.drain();
        if self.rx.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
            return;
        }
        self.closing = false;
        self.notice = None;
        if self.run_error || matches!(self.state.phase, Phase::Failed(_)) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }

    // On exits that bypass logic the worker still needs to finish the audit log.
    fn on_exit(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch::parse_launch_args;

    #[test]
    fn the_window_stays_locked_until_the_result_arrives() {
        for delivered in [true, false] {
            let mut app = HashInvApp::new();
            app.state.phase = crate::state::Phase::Running;
            let (tx, rx) = channel();
            app.rx = Some(rx);
            tx.send(Msg::Event(Event::RunFinished {
                items: 4,
                bytes: 400,
                errors: 0,
                elapsed_ms: 8000,
                high: 0,
                medium: 0,
                low: 0,
                info: 0,
                report_dir: "out/reports/R".into(),
                log_dir: "out/logs/R".into(),
                cancelled: false,
            }))
            .unwrap();
            app.drain();
            assert!(app.state.is_running() && !app.state.can_start() && app.rx.is_some());
            if delivered {
                tx.send(Msg::Done(Ok(RunSummary::default()))).unwrap();
            }
            drop(tx);
            app.drain();
            assert!(!app.state.is_running() && app.rx.is_none());
            assert_eq!(
                matches!(app.state.phase, crate::state::Phase::Failed(_)),
                !delivered
            );
        }
    }

    #[test]
    fn a_drop_during_a_run_changes_nothing_and_says_so() {
        #[derive(Debug)]
        struct DropFile(PathBuf);
        impl egui::DroppedFile for DropFile {
            fn path(&self) -> &std::path::Path {
                &self.0
            }

            fn bytes(&self) -> Result<Vec<u8>, String> {
                unreachable!("drops use only the path")
            }
        }

        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        for lang in ["en", "es", "fr"] {
            let mut app = HashInvApp::new();
            app.state.ui_lang = lang.into();
            let ctx = egui::Context::default();
            let drop_file = |app: &mut HashInvApp, path: &std::path::Path| {
                let raw = egui::RawInput {
                    dropped_files: vec![std::sync::Arc::new(DropFile(path.into()))],
                    ..Default::default()
                };
                let mut out = ctx.run_ui(raw, |ui| app.draw(ui));
                out.textures_delta.clear();
            };
            let shown = first.path().display().to_string();
            drop_file(&mut app, first.path());
            assert_eq!(app.state.source_path, shown);
            app.state.phase = crate::state::Phase::Running;
            drop_file(&mut app, second.path());
            assert_eq!(app.state.source_path, shown);
            let message = app.state.tr("drop_ignored_running");
            assert_ne!(message, "drop_ignored_running");
            assert_eq!(app.notice.as_ref(), Some(&message));
            // The refusal disappears with the run, also when the language changed meanwhile.
            app.state.ui_lang = if lang == "en" { "fr" } else { "en" }.into();
            let (tx, rx) = channel();
            app.rx = Some(rx);
            tx.send(Msg::Done(Err("stopped".into()))).unwrap();
            app.drain();
            assert_eq!(app.notice, None);
        }
    }

    #[test]
    fn silent_disconnect_drains_then_fails() {
        let mut app = HashInvApp::new();
        app.state.start();
        app.started = Some(Instant::now());
        let (tx, rx) = channel();
        app.rx = Some(rx);
        app.drain();
        assert!(app.state.is_running());
        tx.send(Msg::Event(Event::ItemStarted {
            index: 1,
            path: "queued".into(),
            size: 1,
        }))
        .unwrap();
        drop(tx);
        app.drain();
        assert_eq!(app.state.current_item, "queued");
        let message = app.state.tr("worker_interrupted");
        assert_ne!(message, "worker_interrupted");
        assert!(matches!(&app.state.phase, Phase::Failed(m) if *m == message));
        assert!(app.rx.is_none() && app.started.is_none());
    }

    #[test]
    fn done_before_disconnect_keeps_results() {
        let mut app = HashInvApp::new();
        app.state.start();
        let (tx, rx) = channel();
        app.rx = Some(rx);
        tx.send(Msg::Done(Ok(RunSummary {
            run_id: "completed".into(),
            ..Default::default()
        })))
        .unwrap();
        drop(tx);
        app.drain();
        assert!(app.rx.is_none());
        assert!(!matches!(app.state.phase, Phase::Failed(_)));
    }

    /// Set in the child process of the two tests below: the folder it works in.
    const CLOSE_CHILD: &str = "RV_TEST_CLOSE_CHILD";

    /// What eframe does when the window goes away: `on_exit`, then the process ends with whatever is still running.
    fn close_the_process(mut app: HashInvApp) -> ! {
        eframe::App::on_exit(&mut app);
        std::process::exit(0)
    }

    fn child_dir() -> Option<PathBuf> {
        let dir = std::env::var_os(CLOSE_CHILD)?;
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(120));
            std::process::exit(2);
        });
        Some(dir.into())
    }

    fn collection(dir: &Path) -> HashInvApp {
        let src = dir.join("source");
        crate::state::tests::windows_like(&src);
        let mut app = HashInvApp::new();
        app.state
            .set_source(SourceKind::Directory, &src.display().to_string());
        app.state
            .set_out_dir(&dir.join("out").display().to_string());
        app.state.timestamp = false;
        app
    }

    #[test]
    fn starting_a_run_clears_previous_error_and_cancel_flags() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = collection(dir.path());
        app.run_error = true;
        app.cancel.store(true, Ordering::SeqCst);
        app.start(&egui::Context::default());
        assert!(!app.run_error);
        assert!(!app.cancel.load(Ordering::SeqCst));
        eframe::App::on_exit(&mut app);
    }

    fn wait_for_cancel(cancel: &AtomicBool) {
        while !cancel.load(Ordering::SeqCst) {
            std::thread::park_timeout(Duration::from_millis(1));
        }
    }

    // Stop at the first successful copy so even a fast collection has partial results.
    fn copying(dir: &Path) -> HashInvApp {
        let mut app = collection(dir);
        let cfg = app.state.to_config().unwrap();
        app.state.start();
        let (ready, copied) = channel();
        let (tx, rx) = channel();
        app.rx = Some(rx);
        let cancel = app.cancel.clone();
        app.worker = Some(std::thread::spawn(move || {
            let mut sink = |e: &Event| {
                tx.send(Msg::Event(e.clone())).unwrap();
                if matches!(e, Event::Artifact { status, .. } if status == "collected") {
                    ready.send(()).unwrap();
                    wait_for_cancel(&cancel);
                }
            };
            let result = rv_triage_core::run(&cfg, &mut sink, &cancel);
            tx.send(Msg::Done(result)).unwrap();
        }));
        copied.recv_timeout(Duration::from_secs(60)).unwrap();
        app
    }

    /// Runs `test` again in a process of its own, which must close itself, and returns the actions in its audit log.
    fn audit_after_close(test: &str) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("app::tests::{test}"), "--nocapture"])
            .env(CLOSE_CHILD, dir.path())
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let run = std::fs::read_dir(dir.path().join("out/logs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let audit = run.path().join("audit.jsonl");
        rv_triage_core::audit::verify(&audit).unwrap();
        std::fs::read_to_string(audit)
            .unwrap()
            .lines()
            .map(|l| {
                let entry: serde_json::Value = serde_json::from_str(l).unwrap();
                entry["action"].as_str().unwrap().to_string()
            })
            .collect()
    }

    #[test]
    fn closing_during_a_run_still_ends_the_audit_log() {
        if let Some(dir) = child_dir() {
            close_the_process(copying(&dir));
        }
        let log = audit_after_close("closing_during_a_run_still_ends_the_audit_log");
        assert!(log.iter().any(|a| a == "run_cancelled"), "{log:?}");
        assert_eq!(log.last().unwrap(), "run_finished", "{log:?}");
    }

    #[test]
    fn closing_during_the_timestamp_request_still_ends_the_audit_log() {
        if let Some(dir) = child_dir() {
            let tsa = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", tsa.local_addr().unwrap());
            let mut app = collection(&dir);
            app.state.set_timestamp(true, &url);
            app.start(&egui::Context::default());
            assert!(app.state.is_running(), "{:?}", app.notice);
            let (request, _) = tsa.accept().unwrap();
            let cancel = app.cancel.clone();
            std::thread::spawn(move || {
                wait_for_cancel(&cancel);
                drop(request);
            });
            close_the_process(app);
        }
        let log =
            audit_after_close("closing_during_the_timestamp_request_still_ends_the_audit_log");
        assert!(log.iter().any(|a| a == "timestamp_pending"), "{log:?}");
        assert_eq!(log.last().unwrap(), "run_finished", "{log:?}");
    }

    /// An app whose run is `work`, which gets the cancel flag and the channel to the window.
    fn app_running(
        work: impl FnOnce(&AtomicBool, &std::sync::mpsc::Sender<Msg>) + Send + 'static,
    ) -> HashInvApp {
        let mut app = HashInvApp::new();
        app.state.start();
        let (tx, rx) = channel();
        app.rx = Some(rx);
        let cancel = app.cancel.clone();
        app.worker = Some(std::thread::spawn(move || work(&cancel, &tx)));
        app
    }

    /// One pass of the window as eframe runs it (only the logic while minimized) and what it asked eframe to do.
    fn commands(
        app: &mut HashInvApp,
        ctx: &egui::Context,
        close: bool,
        minimized: bool,
    ) -> Vec<egui::ViewportCommand> {
        let mut frame = eframe::Frame::_new_kittest();
        let mut raw = egui::RawInput::default();
        if close {
            let root = raw.viewports.entry(egui::ViewportId::ROOT).or_default();
            root.events.push(egui::ViewportEvent::Close);
        }
        if minimized {
            let mut out = ctx.run_logic(&raw, |ctx| eframe::App::logic(app, ctx, &mut frame));
            out.viewport_commands.remove(&egui::ViewportId::ROOT)
        } else {
            let mut out = ctx.run_ui(raw, |ui| {
                eframe::App::logic(app, ui.ctx(), &mut frame);
                eframe::App::ui(app, ui, &mut frame);
            });
            out.textures_delta.clear();
            out.viewport_output
                .remove(&egui::ViewportId::ROOT)
                .map(|v| v.commands)
        }
        .unwrap_or_default()
    }

    /// The same, as (stay open, close).
    fn pass(
        app: &mut HashInvApp,
        ctx: &egui::Context,
        close: bool,
        minimized: bool,
    ) -> (bool, bool) {
        let commands = commands(app, ctx, close, minimized);
        (
            commands.contains(&egui::ViewportCommand::CancelClose),
            commands.contains(&egui::ViewportCommand::Close),
        )
    }

    fn wait_for_worker(app: &mut HashInvApp) {
        let _ = app.worker.take().unwrap().join();
    }

    #[test]
    fn the_window_stays_until_the_cancelled_run_has_ended() {
        for minimized in [false, true] {
            let ctx = egui::Context::default();
            let (finish, wait) = channel::<()>();
            let mut app = app_running(move |cancel, tx| {
                wait.recv_timeout(Duration::from_secs(60)).unwrap();
                assert!(cancel.load(Ordering::SeqCst));
                tx.send(Msg::Event(Event::Error {
                    path: Some("unreadable.txt".into()),
                    message: "access denied".into(),
                }))
                .unwrap();
                tx.send(Msg::Done(Ok(RunSummary::default()))).unwrap();
            });
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, false));
            assert!(!app.cancel.load(Ordering::SeqCst));
            // Every close request is held while the worker is busy, and the window keeps running.
            assert_eq!(pass(&mut app, &ctx, true, minimized), (true, false));
            assert!(app.cancel.load(Ordering::SeqCst));
            assert_eq!(app.notice, Some(app.state.tr("closing")));
            assert_eq!(pass(&mut app, &ctx, true, minimized), (true, false));
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, false));
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, false));
            assert!(ctx.has_requested_repaint(), "nothing would wake the window");
            finish.send(()).unwrap();
            wait_for_worker(&mut app);
            assert_eq!(pass(&mut app, &ctx, false, minimized), (false, true));
            assert_eq!(pass(&mut app, &ctx, true, minimized), (false, false));
        }
    }

    #[test]
    fn a_problem_while_closing_is_shown_before_the_window_goes() {
        #[derive(Clone, Copy, PartialEq)]
        enum Problem {
            Failed,
            Panicked,
            CaseLog,
        }
        for problem in [Problem::Failed, Problem::Panicked, Problem::CaseLog] {
            let ctx = egui::Context::default();
            let (finish, wait) = channel::<()>();
            let mut app = app_running(move |_, tx| {
                wait.recv_timeout(Duration::from_secs(60)).unwrap();
                assert!(problem != Problem::Panicked, "expected by this test");
                let result = if problem == Problem::CaseLog {
                    tx.send(Msg::Event(Event::Error {
                        path: None,
                        message: "case log: run_finished not recorded".into(),
                    }))
                    .unwrap();
                    Ok(RunSummary::default())
                } else {
                    Err("disk full".into())
                };
                tx.send(Msg::Done(result)).unwrap();
            });
            assert_eq!(pass(&mut app, &ctx, true, false), (true, false));
            finish.send(()).unwrap();
            wait_for_worker(&mut app);
            // Closed from the taskbar while minimized: the window comes back to show the problem.
            let asked = commands(&mut app, &ctx, false, true);
            assert!(asked.contains(&egui::ViewportCommand::Minimized(false)));
            assert!(asked.contains(&egui::ViewportCommand::Focus));
            assert!(!asked.contains(&egui::ViewportCommand::Close));
            assert_eq!(app.notice, None);
            match problem {
                Problem::Failed => assert_eq!(app.state.phase, Phase::Failed("disk full".into())),
                Problem::Panicked => assert_eq!(
                    app.state.phase,
                    Phase::Failed(app.state.tr("worker_interrupted"))
                ),
                Problem::CaseLog => assert!(app.state.warnings[0].contains("case log")),
            }
            // Nothing is left to wait for: the next close goes through.
            assert_eq!(pass(&mut app, &ctx, true, false), (false, false));
        }
    }

    #[test]
    fn the_partial_results_of_a_real_collection_do_not_hold_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        let mut app = copying(dir.path());
        let (held, closed) = pass(&mut app, &ctx, true, true);
        assert!(held && app.cancel.load(Ordering::SeqCst));
        wait_for_worker(&mut app);
        if !closed {
            assert_eq!(pass(&mut app, &ctx, false, true), (false, true));
        }
        assert_eq!(app.state.phase, Phase::Cancelled);
        assert_eq!(app.state.counts().0, 1);
        let outcome = app.state.outcome.unwrap();
        assert!(outcome.items >= 1);
        assert!(outcome.package.join("manifest.json").is_file());
        assert!(outcome.report.is_file());
    }

    #[test]
    fn a_run_that_ended_before_does_not_hold_the_window() {
        for failed in [false, true] {
            let ctx = egui::Context::default();
            let mut app = app_running(move |_, tx| {
                let result = if failed {
                    Err("disk full".into())
                } else {
                    Ok(RunSummary::default())
                };
                tx.send(Msg::Done(result)).unwrap();
            });
            wait_for_worker(&mut app);
            assert_eq!(pass(&mut app, &ctx, false, false), (false, false));
            assert_eq!(pass(&mut app, &ctx, true, false), (false, false));
        }
    }

    fn launch(args: &[&str]) -> HashInvApp {
        HashInvApp::from_launch(parse_launch_args(args.iter().map(std::ffi::OsString::from)))
    }

    fn actions(app: &HashInvApp) -> Vec<&str> {
        app.state
            .ui_actions
            .iter()
            .map(|(a, _)| a.as_str())
            .collect()
    }

    /// Every registered help field is drawn with its tooltip in the run state where the GUI shows it, and nothing
    /// unregistered is drawn: Live and image sources, idle, running and finished, elevated or not.
    #[test]
    fn drawn_help_matches_the_registry_across_run_states() {
        const RESULTS: &[&str] = &["open_package", "open_report", "open_logs", "warnings"];
        const PATH_ONLY: &[&str] = &["source_path", "choose"];
        const WINDOWS_ONLY: &[&str] = &["choose", "browse_out", "browse_cert"];

        for (kind, phase, elevated) in [
            (SourceKind::Live, Phase::Idle, false),
            (SourceKind::Image, Phase::Idle, true),
            (SourceKind::Directory, Phase::Running, false),
            (SourceKind::Live, Phase::Finished, true),
        ] {
            let mut state = GuiState::default();
            state.set_source(kind, "disk.dd");
            state.elevated = elevated;
            state.phase = phase.clone();
            if phase == Phase::Finished {
                state.outcome = Some(crate::state::Outcome::default());
                state.warnings.push("Example warning".into());
            }
            let mut app = HashInvApp::from_state(state);
            let ctx = egui::Context::default();
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 900.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| app.draw(ui));
            // Headless: no renderer applies the font atlas upload, so drop it explicitly.
            out.textures_delta.clear();
            let mut expected: Vec<_> = crate::help_fields::SCREENS[0]
                .fields
                .iter()
                .filter(|f| {
                    let shown = match f.id {
                        "restart_admin" => !elevated,
                        "start" => phase != Phase::Running,
                        "cancel" => phase == Phase::Running,
                        id if RESULTS.contains(&id) => phase == Phase::Finished,
                        id if PATH_ONLY.contains(&id) => kind != SourceKind::Live,
                        _ => true,
                    };
                    shown && (cfg!(windows) || !WINDOWS_ONLY.contains(&f.id))
                })
                .map(|f| ("main".to_owned(), f.id.to_owned()))
                .collect();
            expected.sort_unstable();
            assert_eq!(app.help.drawn(), expected, "{kind:?} {phase:?}");
        }
    }

    #[test]
    fn a_path_given_to_the_exe_becomes_the_source() {
        let app = launch(&["disk.dd"]);
        assert_eq!(app.state.source_kind, SourceKind::Image);
        assert_eq!(app.state.source_path, "disk.dd");
        assert_eq!(actions(&app), ["ui_source_changed"]);
        assert!(app.notice.is_none());
        let dir = std::env::temp_dir();
        let app = launch(&[dir.to_str().unwrap(), "extra.dd"]);
        assert_eq!(app.state.source_kind, SourceKind::Directory);
        assert_eq!(
            actions(&app),
            ["ui_source_changed", "ui_launch_argument_ignored"]
        );
        assert!(
            app.notice
                .as_deref()
                .is_some_and(|n| n.contains("extra.dd"))
        );
    }

    #[test]
    fn launch_without_arguments_is_the_live_system() {
        let app = launch(&[]);
        assert_eq!(app.state.source_kind, SourceKind::Live);
        assert!(actions(&app).is_empty());
    }

    #[test]
    fn case_dir_from_the_launcher_is_noted_and_ignored() {
        for args in [&["--case-dir", "X"][..], &["--case-dir"][..]] {
            let app = launch(args);
            assert_eq!(actions(&app), ["ui_launch_argument_ignored"], "{:?}", args);
            let d = &app.state.ui_actions[0].1;
            assert!(d["at_utc"].as_str().is_some_and(|t| t.ends_with('Z')));
            assert!(
                app.notice
                    .as_deref()
                    .is_some_and(|n| n.contains("--case-dir"))
            );
        }
    }

    #[test]
    fn elevated_relaunch_is_recorded_in_the_new_window() {
        let app = launch(&["--elevation-requested-at=2026-11-15T10:00:00Z"]);
        assert_eq!(actions(&app), ["ui_restarted_as_admin"]);
        let d = &app.state.ui_actions[0].1;
        assert_eq!(d["requested_at_utc"], "2026-11-15T10:00:00Z");
        assert_eq!(d["elevated"], app.state.elevated);
    }
}
