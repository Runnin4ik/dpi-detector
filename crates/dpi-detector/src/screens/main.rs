//! The main menu: language, IP version, concurrency, fingerprint and the test
//! checkboxes, and the loop that runs it until a selection is made.

use crossterm::execute;
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use dpi_core::config::AppConfig;
use crate::i18n::{Language, Messages, fingerprint_label, format_bidi, get_messages};
use crate::state::SavedState;
use dpi_core::net::fingerprint::TlsFingerprint;
use dpi_core::net::netinfo::ipv6_supported;
use dpi_core::profile::RegionProfile;
use futures_util::StreamExt;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::TestSelection;
use crate::render::{
    BOX_WIDTH, asc, ascii_mode, clean_output, frame_home, frame_repaint, output_str,
    panel_to_string, plain_mode, render_banner, strip_ansi_len,
};
use crate::tui::input::nav_key;
use crate::screens::legend::{MenuAction, legend_loop};
use crate::update::{ReleaseInfo, version_badge_lang};

#[derive(Debug, Clone)]
pub(crate) struct MenuSelection {
    pub selected_tests: String,
    pub ip_version: String, // "ipv4" or "ipv6"
    pub concurrency: usize,
    /// Seconds one phase of a probe waits, HTTP/TLS/QUIC alike: the value the
    /// menu's Timeout row was left on (`AppConfig::timeout`).
    pub timeout: f64,
    pub language: Language,
    pub tls_fingerprint: TlsFingerprint,
    /// The interface the probes leave through, when the user picked one: `None`
    /// is the routing table.
    pub interface: Option<String>,
    /// Test 2's shipped target list: the row between Timeout and the tests.
    pub preset: dpi_core::config::DomainPreset,
}

/// The Timeout row steps one second at a time inside this range. Both ends are
/// the practical ones: a second is the shortest window a router link answers in,
/// a minute the longest a silent target is worth waiting out.
pub(crate) const TIMEOUT_MIN_SECS: f64 = 1.0;
pub(crate) const TIMEOUT_MAX_SECS: f64 = 60.0;

/// The timeout as the menu prints it: whole seconds without a trailing `.0`, in
/// the spelling the rest of the tool uses for seconds (`0.2s`).
fn timeout_value(timeout: f64) -> String {
    format!("{}s", timeout)
}

/// Applies the interface a menu selection carries to the process-wide bind.
///
/// The bind is a global rather than a field of the run, so *every* place that
/// takes a `MenuSelection` has to call this: a run that returned to the menu with
/// `M` and picked another interface kept the first one, because the second
/// selection only updated the locals beside it.
pub(crate) fn apply_interface(selection: &MenuSelection) {
    match &selection.interface {
        Some(name) => dpi_core::net::bind::set_target(dpi_core::net::bind::resolve(name)),
        None => dpi_core::net::bind::set_target(None),
    }
}

pub(crate) enum MenuResult {
    Run(MenuSelection),
    /// Leaving the menu without a run. Nothing is recorded here: the file is
    /// written where a run starts, so looking through the options and pressing
    /// `Q` leaves it exactly as it was.
    Quit,
}

/// Shared slot for the background version check: None = pending.
pub(crate) type VersionSlot = Arc<Mutex<Option<Option<ReleaseInfo>>>>;

/// Probes whether this terminal supports raw mode (TUI) without visible side effects.
pub(crate) fn tui_available() -> bool {
    if enable_raw_mode().is_err() {
        return false;
    }
    let _ = disable_raw_mode();
    true
}

/// Restores the cursor and leaves raw mode on drop, so an early return, a
/// cancelled future, or a panic cannot leave the terminal stuck in raw mode
/// with the cursor hidden.
pub(crate) struct RawModeGuard;

impl RawModeGuard {
    pub(crate) fn enter() -> Option<Self> {
        if enable_raw_mode().is_err() {
            return None;
        }
        let mut out = std::io::stdout();
        let _ = execute!(out, crossterm::cursor::Hide);
        Some(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        let _ = execute!(out, crossterm::cursor::Show);
        let _ = disable_raw_mode();
    }
}

pub(crate) async fn run_interactive_menu(
    initial_lang: Language,
    profile: RegionProfile,
    cfg: &AppConfig,
    saved: &SavedState,
    tests_start: &str,
    badge: &str,
    latest_slot: &VersionSlot,
) -> MenuResult {
    // Nothing is cleared: the frame is painted at the cursor and repainted in
    // place (`frame_home`), so everything a run printed above it stays on
    // screen and in the scrollback.
    let Some(_guard) = RawModeGuard::enter() else {
        // No terminal to draw on: no menu was shown, so no run was chosen.
        return MenuResult::Quit;
    };

    run_menu_loop(initial_lang, profile, cfg, saved, tests_start, badge, latest_slot).await
}


/// Resolves the banner badge against the background version-check slot:
/// a pending fetch keeps the initial "checking..." text, a finished fetch
/// renders the real badge (version or failure notice) instead of going stale.
fn current_badge(_initial: &str, latest_slot: &VersionSlot, lang: Language) -> String {
    let msg = get_messages(lang);
    match latest_slot.lock() {
        Ok(guard) => match &*guard {
            None => msg.checking_updates.to_string(),
            Some(maybe) => version_badge_lang(maybe.as_ref(), lang),
        },
        Err(_) => msg.checking_updates.to_string(),
    }
}

const MENU_FIXED_ROWS: usize = 7;

fn step_index(idx: usize, len: usize, forward: bool) -> usize {
    if len == 0 {
        return 0;
    }
    if forward {
        (idx + 1) % len
    } else {
        (idx + len - 1) % len
    }
}

struct MenuState {
    current_lang: Language,
    msg: Messages,
    ip_version: String,
    presets: Vec<usize>,
    conc_idx: usize,
    fp_idx: usize,
    ifaces: Vec<dpi_core::net::bind::BindTarget>,
    iface_idx: usize,
    v6_supported: bool,
    timeout: f64,
    preset_idx: usize,
    selected_tests: HashSet<char>,
}

impl MenuState {
    /// Steps the setting on `cursor` forward (`Right`/Space) or backward
    /// (`Left`), or toggles the test checkbox when `cursor` is on a test row.
    fn step_row(&mut self, cursor: usize, test_options: &[(char, &str)], forward: bool) {
        match cursor {
            0 => {
                let all = Language::ALL;
                let cur_idx = all.iter().position(|&l| l == self.current_lang).unwrap_or(0);
                self.current_lang = all[step_index(cur_idx, all.len(), forward)];
                self.msg = get_messages(self.current_lang);
            }
            1 => {
                self.iface_idx = step_index(self.iface_idx, self.ifaces.len() + 1, forward);
            }
            2 => {
                if self.v6_supported {
                    self.ip_version = if self.ip_version == "ipv4" {
                        "ipv6".to_string()
                    } else {
                        "ipv4".to_string()
                    };
                }
            }
            3 => {
                self.conc_idx = step_index(self.conc_idx, self.presets.len(), forward);
            }
            4 => {
                self.fp_idx = step_index(self.fp_idx, TlsFingerprint::ALL.len(), forward);
            }
            5 => {
                self.timeout = if forward {
                    (self.timeout + 1.0).min(TIMEOUT_MAX_SECS)
                } else {
                    (self.timeout - 1.0).max(TIMEOUT_MIN_SECS)
                };
            }
            6 => {
                let all = dpi_core::config::DomainPreset::ALL;
                self.preset_idx = step_index(self.preset_idx, all.len(), forward);
            }
            _ => {
                if let Some(t_idx) = cursor.checked_sub(MENU_FIXED_ROWS)
                    && let Some(&(digit, _)) = test_options.get(t_idx)
                {
                    toggle_test(&mut self.selected_tests, digit);
                }
            }
        }
    }

    fn iface_label(&self) -> String {
        self.iface_idx
            .checked_sub(1)
            .and_then(|pos| self.ifaces.get(pos))
            .map_or_else(
                || self.msg.menu_interface_auto.to_string(),
                |target| target.label.clone(),
            )
    }

    fn to_selection(&self) -> MenuSelection {
        MenuSelection {
            selected_tests: sorted_selection(&self.selected_tests),
            ip_version: self.ip_version.clone(),
            concurrency: self.presets[self.conc_idx],
            timeout: self.timeout,
            language: self.current_lang,
            tls_fingerprint: TlsFingerprint::ALL[self.fp_idx],
            interface: self
                .iface_idx
                .checked_sub(1)
                .and_then(|pos| self.ifaces.get(pos))
                .map(|target| target.name.clone()),
            preset: dpi_core::config::DomainPreset::ALL[self.preset_idx],
        }
    }
}

async fn run_menu_loop(
    initial_lang: Language,
    profile: RegionProfile,
    cfg: &AppConfig,
    saved: &SavedState,
    tests_start: &str,
    badge: &str,
    latest_slot: &VersionSlot,
) -> MenuResult {
    let mut cursor = 0usize;
    let mut ip_version = cfg.ip_version.clone();
    if ip_version != "ipv4" && ip_version != "ipv6" {
        ip_version = "ipv4".to_string();
    }
    let presets = if cfg.concurrency_presets.is_empty() {
        vec![1, 5, 20, 50, 100]
    } else {
        cfg.concurrency_presets.clone()
    };
    let mut conc_idx = presets
        .iter()
        .position(|&p| p == cfg.max_concurrent)
        .unwrap_or_else(|| {
            presets.iter().position(|&p| p == 50).unwrap_or(0)
        });
    if conc_idx >= presets.len() {
        conc_idx = 0;
    }
    // The saved profile when there is one, else the configured one: the menu is
    // the last place the user chose it, and `config.yml` is the fallback.
    let fp_start = saved
        .fingerprint
        .as_deref()
        .and_then(TlsFingerprint::parse)
        .unwrap_or_else(|| TlsFingerprint::from_config(cfg));
    let fp_idx = TlsFingerprint::ALL.iter().position(|&f| f == fp_start).unwrap_or(0);
    // Interfaces a probe can actually leave through, and index 0 for the routing
    // table — the answer every run gave before this row existed. The list is read
    // once: it cannot change while the menu is open in any way that matters, and
    // re-reading it on every keypress would make the cursor jump under the user.
    let ifaces: Vec<dpi_core::net::bind::BindTarget> = dpi_core::net::bind::interfaces()
        .iter()
        .filter_map(|i| dpi_core::net::bind::resolve(&i.name))
        .collect();
    let iface_idx = dpi_core::net::bind::target()
        .and_then(|t| {
            ifaces
                .iter()
                .position(|i| i.name == t.name)
                .map(|pos| pos + 1)
        })
        .unwrap_or(0);
    // The menu's last timeout, else the configured one, kept inside the row's
    // range: a config or a hand-edited state file must not put the row outside
    // what the arrows can step through.
    let timeout = saved.timeout().unwrap_or(cfg.timeout).clamp(TIMEOUT_MIN_SECS, TIMEOUT_MAX_SECS);
    // The saved preset when there is one, else the default list: the menu is the
    // last place the user chose it, and `--preset` is what a run outside the menu
    // takes. A hand-edited state file cannot name a list that does not exist —
    // `SavedState::preset` drops a token the enum does not parse.
    let preset_idx = saved
        .preset()
        .and_then(|preset| dpi_core::config::DomainPreset::ALL.iter().position(|&p| p == preset))
        .unwrap_or(0);

    // What the run was asked for: the flag or the menu's last selection, already
    // resolved by `main.rs` — a `--domain` run must not be re-ticked from the
    // file, so this is the resolved string and not the raw state.
    let selected_tests: HashSet<char> =
        tests_start.chars().filter(|c| ('0'..='7').contains(c)).collect();

    let mut state = MenuState {
        current_lang: initial_lang,
        msg: get_messages(initial_lang),
        ip_version,
        presets,
        conc_idx,
        fp_idx,
        ifaces,
        iface_idx,
        v6_supported: ipv6_supported(),
        timeout,
        preset_idx,
        selected_tests,
    };

    // Paint state: a full clear+redraw several times a second flickers, so
    // repaint only on the first paint, a keypress, or a badge/row change.
    let mut last_badge = String::new();
    // Widest row of the previous frame: the next repaint pads every row to at
    // least this, so a line that shrank cannot leave glyphs behind.
    let mut prev_max = 0usize;
    // Rows the frame on screen occupies: the next repaint steps back over them
    // so the frame is redrawn where it is, not at the top of the buffer.
    let mut drawn = 0u16;
    let mut dirty = true;
    // Empty-selection warning ("Выберите хотя бы один тест"): shown until the
    // next keypress.
    let mut notice: Option<String> = None;
    let mut reader = EventStream::new();
    loop {
        let test_options = get_test_options(&state.msg);
        let total_rows = MENU_FIXED_ROWS + test_options.len();

        // Re-resolve every iteration, repaint only on change.
        let live_badge = current_badge(badge, latest_slot, state.current_lang);
        if dirty || live_badge != last_badge {
            draw_menu(
                cursor,
                state.current_lang,
                &state.ip_version,
                state.presets[state.conc_idx],
                state.timeout,
                dpi_core::config::DomainPreset::ALL[state.preset_idx],
                &state.presets,
                TlsFingerprint::ALL[state.fp_idx],
                state.v6_supported,
                &test_options,
                &state.selected_tests,
                &state.msg,
                state.iface_label(),
                profile,
                &live_badge,
                notice.as_deref(),
                &mut prev_max,
                &mut drawn,
            );
            last_badge = live_badge;
            dirty = false;
        }
        let event = tokio::select! {
            maybe_event = reader.next() => {
                match maybe_event {
                    Some(Ok(ev)) => Some(ev),
                    _ => return MenuResult::Quit,
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(250)) => {
                None
            }
        };

        let Some(Event::Key(KeyEvent { code, modifiers, kind, .. })) = event else {
            continue;
        };
        if kind != KeyEventKind::Press {
            continue;
        }
            dirty = true;
            notice = None;
            let code = match code {
                KeyCode::Char(c) => KeyCode::Char(nav_key(c)),
                other => other,
            };
            if modifiers.contains(KeyModifiers::CONTROL) && (code == KeyCode::Char('c') || code == KeyCode::Char('C')) {
                return MenuResult::Quit;
            }
            match code {
                // Navigation: UP (Arrows, WASD, Vim, BackTab)
                KeyCode::Up
                | KeyCode::BackTab
                | KeyCode::Char('w')
                | KeyCode::Char('W')
                | KeyCode::Char('z')
                | KeyCode::Char('Z')
                | KeyCode::Char('k')
                | KeyCode::Char('K') => {
                    cursor = (cursor + total_rows - 1) % total_rows;
                }

                // Navigation: DOWN (Arrows, WASD, Vim, Tab)
                KeyCode::Down
                | KeyCode::Tab
                | KeyCode::Char('s')
                | KeyCode::Char('S')
                | KeyCode::Char('j')
                | KeyCode::Char('J') => {
                    cursor = (cursor + 1) % total_rows;
                }

                // Navigation: LEFT / PREVIOUS (Arrows, WASD, Vim, '-')
                KeyCode::Left
                | KeyCode::Char('a')
                | KeyCode::Char('A')
                | KeyCode::Char('h')
                | KeyCode::Char('H')
                | KeyCode::Char('-')
                | KeyCode::Char('<') => {
                    state.step_row(cursor, &test_options, false);
                }

                // Navigation: RIGHT / NEXT (Arrows, WASD, Vim, '+') or toggle (Space / 'x')
                KeyCode::Right
                | KeyCode::Char('d')
                | KeyCode::Char('D')
                | KeyCode::Char('l')
                | KeyCode::Char('L')
                | KeyCode::Char('+')
                | KeyCode::Char('>')
                | KeyCode::Char(' ')
                | KeyCode::Char('x')
                | KeyCode::Char('X') => {
                    state.step_row(cursor, &test_options, true);
                }

                // Direct toggle by digit
                KeyCode::Char(c @ '0'..='7') => {
                    toggle_test(&mut state.selected_tests, c);
                }

                // Start tests: Enter or 'r' (Run) / 'g' (Go)
                KeyCode::Enter
                | KeyCode::Char('r')
                | KeyCode::Char('R')
                | KeyCode::Char('g')
                | KeyCode::Char('G') => {
                    if state.selected_tests.is_empty() {
                        // Refuse to run when no test is checked.
                        notice = Some(state.msg.menu_need_one.to_string());
                        continue;
                    }
                    return MenuResult::Run(state.to_selection());
                }

                // Quit: 'q' or Esc. Nothing is recorded here — the state file is
                // written where a run starts, so a look through the options that
                // ends in `Q` leaves it as it was.
                KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => return MenuResult::Quit,
                _ => {}
            }
    }
}

fn radio_btn(selected: bool) -> &'static str {
    if ascii_mode() {
        if selected {
            "\x1b[1;32m(x)\x1b[0m"
        } else {
            "\x1b[2m( )\x1b[0m"
        }
    } else {
        if selected {
            "\x1b[1;32m●\x1b[0m"
        } else {
            "\x1b[2m○\x1b[0m"
        }
    }
}

/// The menu's box, borders and rows included: what `draw_menu` paints between the
/// banner and the footer. Pure, so the layout it is responsible for — no row wider
/// than `BOX_WIDTH`, whatever the language, the interface name or the row the
/// cursor is on — is measurable without a terminal.
///
/// Takes the same positional order as `draw_menu` (see there), minus the banner,
/// the footer, the notice and the two frame counters.
#[allow(clippy::too_many_arguments, reason = "the menu's whole state comes from the input loop; a bundle struct would exist for this one call")]
fn menu_rows(
    cursor: usize,
    current_lang: Language,
    ip_version: &str,
    concurrency: usize,
    timeout: f64,
    preset: dpi_core::config::DomainPreset,
    presets: &[usize],
    fingerprint: TlsFingerprint,
    v6_supported: bool,
    test_options: &[(char, &str)],
    selected_tests: &HashSet<char>,
    msg: &Messages,
    iface_value: &str,
) -> Vec<String> {
    let mut lines = Vec::new();
    let offset = 7;

    // Language row
    let lang_opts = Language::ALL
        .iter()
        .map(|&l| {
            let lbl = if ascii_mode() {
                l.label_ascii().to_string()
            } else {
                format_bidi(l.label(), l)
            };
            format!("{} {}", radio_btn(l == current_lang), lbl)
        })
        .collect::<Vec<_>>()
        .join(" ");
    let lang_cursor = if cursor == 0 { "►" } else { " " };
    let lang_lbl = format!("{}:", msg.menu_language.trim_end_matches(':'));
    lines.push(format!("  {} {} {}", lang_cursor, pad_width(&lang_lbl, 16), lang_opts));

    // Interface row: a cycler rather than a radio list, because a router reports
    // dozens of interfaces and the panel has one line for them.
    let iface_cursor = if cursor == 1 { "►" } else { " " };
    let iface_lbl = format!("{}:", msg.menu_interface.trim_end_matches(':'));
    lines.push(format!("  {} {} < {} >", iface_cursor, pad_width(&iface_lbl, 16), iface_value));

    // IP version row
    let ip_opts = if v6_supported {
        if ip_version == "ipv4" {
            format!("{} IPv4   {} IPv6", radio_btn(true), radio_btn(false))
        } else {
            format!("{} IPv4   {} IPv6", radio_btn(false), radio_btn(true))
        }
    } else {
        let word = if ascii_mode() { msg.unavailable_ascii } else { msg.unavailable };
        let unavail = format!("({})", word);
        let off_str = if ascii_mode() { "( )" } else { "○" };
        format!("{} IPv4   \x1b[2m{} IPv6 {}\x1b[0m", radio_btn(true), off_str, unavail)
    };
    let ip_cursor = if cursor == 2 { "►" } else { " " };
    let ip_lbl = format!("{}:", msg.menu_ip_version.trim_end_matches(':'));
    lines.push(format!("  {} {} {}", ip_cursor, pad_width(&ip_lbl, 16), ip_opts));

    // Concurrency row
    let conc_opts = presets
        .iter()
        .map(|&p| {
            format!("{} {}", radio_btn(p == concurrency), p)
        })
        .collect::<Vec<_>>()
        .join("   ");
    let conc_cursor = if cursor == 3 { "►" } else { " " };
    let conc_lbl = format!("{}:", msg.menu_concurrency.trim_end_matches(':'));
    lines.push(format!("  {} {} {}", conc_cursor, pad_width(&conc_lbl, 16), conc_opts));
    // Fingerprint row: only the active profile is drawn. All four names side by
    // side are wider than the box, and cycling through them is what the change
    // keys already do; the index above says more profiles exist.
    let fp_index = TlsFingerprint::ALL
        .iter()
        .position(|&f| f == fingerprint)
        .unwrap_or(0);
    let fp_opt = format!(
        "{} \x1b[2m[{}/{}]\x1b[0m",
        fingerprint_label(fingerprint, current_lang),
        fp_index + 1,
        TlsFingerprint::ALL.len()
    );
    let fp_cursor = if cursor == 4 { "►" } else { " " };
    let fp_lbl = format!("{}:", msg.fingerprint_label.trim_end_matches(':'));
    lines.push(format!("  {} {} {}", fp_cursor, pad_width(&fp_lbl, 16), fp_opt));
    // Timeout row: a stepper, not a cycler — every second from 1 to 60 is a value
    // a user may want, so the arrows move by one instead of jumping between
    // presets. The value is one window for HTTP, TLS and QUIC alike.
    let timeout_cursor = if cursor == 5 { "►" } else { " " };
    let timeout_lbl = format!("{}:", msg.timeout_label.trim_end_matches(':'));
    lines.push(format!(
        "  {} {} < {} >",
        timeout_cursor,
        pad_width(&timeout_lbl, 16),
        timeout_value(timeout)
    ));
    // Preset row: a cycler over the three shipped lists, the same shape as the
    // interface row — three names fit on one line and the arrows walk them.
    let preset_cursor = if cursor == 6 { "►" } else { " " };
    let preset_lbl = format!("{}:", msg.menu_preset.trim_end_matches(':'));
    lines.push(format!(
        "  {} {} < {} >",
        preset_cursor,
        pad_width(&preset_lbl, 16),
        preset.as_str()
    ));
    lines.push(format!("  {}", "─".repeat(BOX_WIDTH - 8)));
    for (i, (digit, label)) in test_options.iter().enumerate() {
        let is_selected = selected_tests.contains(digit);
        let check_box = if is_selected {
            "\x1b[1;32m[√]\x1b[0m"
        } else {
            "\x1b[2m[ ]\x1b[0m"
        };
        let row_cursor = if cursor == i + offset { "►" } else { " " };
        let prefix = format!("  {} {} {}. ", row_cursor, check_box, digit);
        let content = format_bidi(label, current_lang);
        lines.push(format!("{}{}", prefix, content));
    }
    // The box comes from the shared panel helper: border glyphs, title padding
    // and the per-row pad to the right edge live in one place, the same one the
    // legend and netinfo panels are drawn with.
    panel_to_string(&format_bidi(msg.menu_title, current_lang), &lines)
        .lines()
        .map(clean_output)
        .collect()
}

#[allow(clippy::too_many_arguments, reason = "the menu's whole state comes from the input loop; a bundle struct would exist for this one call")]
fn draw_menu(
    cursor: usize,
    current_lang: Language,
    ip_version: &str,
    concurrency: usize,
    timeout: f64,
    preset: dpi_core::config::DomainPreset,
    presets: &[usize],
    fingerprint: TlsFingerprint,
    v6_supported: bool,
    test_options: &[(char, &str)],
    selected_tests: &HashSet<char>,
    msg: &Messages,
    iface_value: String,
    profile: RegionProfile,
    badge: &str,
    notice: Option<&str>,
    prev_max: &mut usize,
    drawn: &mut u16,
) {
    let mut rows: Vec<String> = Vec::with_capacity(24);
    for row in render_banner(msg, profile, badge).split('\n') {
        rows.push(clean_output(row));
    }
    rows.extend(menu_rows(
        cursor,
        current_lang,
        ip_version,
        concurrency,
        timeout,
        preset,
        presets,
        fingerprint,
        v6_supported,
        test_options,
        selected_tests,
        msg,
        &iface_value,
    ));

    rows.push(clean_output(&asc(&hotkey_row(msg, current_lang, plain_mode()))));

    let notice_str = if let Some(n) = notice {
        clean_output(&format!("\x1b[1;33m{}\x1b[0m", format_bidi(n, current_lang)))
    } else {
        String::new()
    };
    rows.push(notice_str);

    frame_home(*drawn);
    output_str(&frame_repaint(&rows, prev_max));
    *drawn = rows.len() as u16;
}

/// Hotkey footer of the menu: each key chip followed by its label, groups
/// separated by spaces. No `│` between the groups: the glyph is East Asian
/// Ambiguous (a console with a CJK font draws it two columns wide, which the
/// width math does not know), and dropping it also keeps the longest footer -
/// the Farsi one - inside a standard 80-column console.
///
/// `plain` is passed in rather than read from the global so both branches can
/// be measured in tests.
fn hotkey_row(msg: &Messages, lang: Language, plain: bool) -> String {
    super::keycap_row(lang, plain, &[
        ("↑↓/WS", msg.menu_hw_row, "46"),
        ("←→/AD", msg.menu_hw_change, "46"),
        ("0-7", msg.menu_hw_tests, "46"),
        ("Enter", msg.menu_hw_start, "42"),
        ("Q", msg.menu_hw_quit, "41"),
    ])
}

pub(crate) fn pad_width(s: &str, target_width: usize) -> String {
    let w = strip_ansi_len(s);
    if w >= target_width {
        s.to_string()
    } else {
        format!("{}{}", s, " ".repeat(target_width - w))
    }
}



/// Toggles a test checkbox: the digit is added if absent, removed if present.
pub(crate) fn toggle_test(selected: &mut HashSet<char>, digit: char) {
    if !selected.remove(&digit) {
        selected.insert(digit);
    }
}

/// Sorted selection string, e.g. {'3','1'} → "13".
pub(crate) fn sorted_selection(selected: &HashSet<char>) -> String {
    let mut v: Vec<char> = selected.iter().copied().collect();
    v.sort_unstable();
    v.into_iter().collect()
}


/// The menu's test rows in digit order. The labels come from [`Messages`], which
/// is where the digit-to-test mapping lives; the table here is only its order.
fn get_test_options(msg: &Messages) -> [(char, &'static str); 8] {
    std::array::from_fn(|i| {
        let digit = char::from(b'0' + i as u8);
        (digit, msg.menu_test_label(digit))
    })
}

/// The interactive menu, and then the legend screen for as long as the selection
/// is only the legend.
///
/// A legend-only selection has nothing to run, so the legend text stands in for
/// the run. It used to be printed once and its own menu key was answered by
/// running the (empty) selection again: the screen came back with the post-run
/// panel and only the *second* press opened the menu. The key now does what it
/// says, and the screen ends when the selection can actually run.
pub(crate) async fn menu_until_something_to_run(
    lang: Language,
    profile: RegionProfile,
    cfg: &AppConfig,
    saved: &SavedState,
    tests_start: &str,
    badge: &str,
    version_slot: &VersionSlot,
) -> MenuResult {
    loop {
        let chosen =
            match run_interactive_menu(lang, profile, cfg, saved, tests_start, badge, version_slot).await {
            MenuResult::Run(chosen) => chosen,
            MenuResult::Quit => return MenuResult::Quit,
        };
        if !TestSelection::parse(&chosen.selected_tests).only_legend {
            return MenuResult::Run(chosen);
        }
        match legend_loop(chosen.language, &get_messages(chosen.language)) {
            MenuAction::Menu => continue,
            // The legend was left for good without a run: the selection stays
            // unrecorded, exactly as if the menu itself had been quit.
            MenuAction::Quit => return MenuResult::Quit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::strip_ansi;
    use crate::tui::widgets::asc_with;
    /// The footer is the widest row of the menu, and on a Win7 console it must
    /// not wrap: 80 columns is the legacy default. Measured with the ASCII
    /// glyphs too, where `^v`/`<->` are wider than `↑↓`/`←→`.
    #[test]
    fn hotkey_row_fits_an_eighty_column_console() {
        for lang in Language::ALL {
            let msg = get_messages(lang);
            for plain in [false, true] {
                for ascii in [false, true] {
                    let row = asc_with(&hotkey_row(&msg, lang, plain), ascii);
                    let w = strip_ansi_len(&row);
                    assert!(
                        w <= 79,
                        "footer for {lang:?} plain={plain} ascii={ascii} is {w} columns: {row}"
                    );
                    // The chip carries its own single pad space; anything
                    // wider is an indent. No bar between the key groups (it is
                    // East Asian Ambiguous and doubles on CJK consoles).
                    let visible = strip_ansi(&row);
                    let lead = visible.chars().take_while(|c| *c == ' ').count();
                    assert!(lead <= 1, "footer is indented by {lead}: {visible}");
                    if !plain && !ascii {
                        assert_eq!(lead, 1, "the chip keeps its pad space: {visible}");
                        // The pad space lives inside the chip escape, so the
                        // row starts with the color, not a plain space.
                        assert!(
                            row.starts_with("\x1b[1;46;37m "),
                            "the leading pad space must be colored: {row:?}"
                        );
                    }
                    assert!(!visible.contains('│') && !visible.contains('|'), "footer has a bar: {visible}");
                    // The menu exposes digits 0..=7; the hint must match them.
                    assert!(visible.contains("0-7"), "footer must advertise 0-7: {visible}");
                    assert!(!visible.contains("0-8"), "menu has no digit 8 row: {visible}");
                }
            }
        }
    }

    #[test]
    fn test_toggle_and_sort() {
        let mut s = HashSet::new();
        toggle_test(&mut s, '3');
        toggle_test(&mut s, '1');
        assert_eq!(sorted_selection(&s), "13");
        toggle_test(&mut s, '1');
        assert_eq!(sorted_selection(&s), "3");
    }

    /// Stepping a menu row backward or forward wraps cyclers at both ends,
    /// clamps timeout inside `TIMEOUT_MIN_SECS..=TIMEOUT_MAX_SECS`, leaves the
    /// IP version row locked when IPv6 is unavailable, and toggles test rows.
    #[test]
    fn test_step_row_cycles_every_row_and_respects_bounds() {
        let iface = dpi_core::net::bind::BindTarget {
            name: "eth0".to_string(),
            v4: Some("192.0.2.1".parse().expect("doc ip")),
            v6: None,
            label: "eth0 (192.0.2.1)".to_string(),
            device: false,
        };
        let mut state = MenuState {
            current_lang: Language::ALL[0],
            msg: get_messages(Language::ALL[0]),
            ip_version: "ipv4".to_string(),
            presets: vec![1, 5, 20],
            conc_idx: 0,
            fp_idx: 0,
            ifaces: vec![iface],
            iface_idx: 0,
            v6_supported: false,
            timeout: TIMEOUT_MIN_SECS,
            preset_idx: 0,
            selected_tests: ['1'].into_iter().collect(),
        };
        let test_options = get_test_options(&state.msg);

        // Row 0: language wraps both ways and refreshes `msg`.
        state.step_row(0, &test_options, false);
        assert_eq!(state.current_lang, *Language::ALL.last().expect("non-empty"));
        assert_eq!(state.msg.lang, state.current_lang);
        state.step_row(0, &test_options, true);
        assert_eq!(state.current_lang, Language::ALL[0]);

        // Row 1: interface slots include auto (0) plus each resolved interface.
        state.step_row(1, &test_options, false);
        assert_eq!(state.iface_idx, 1);
        state.step_row(1, &test_options, true);
        assert_eq!(state.iface_idx, 0);

        // Row 2: IPv6 stays locked when unsupported, toggles when supported.
        state.step_row(2, &test_options, true);
        assert_eq!(state.ip_version, "ipv4");
        state.v6_supported = true;
        state.step_row(2, &test_options, true);
        assert_eq!(state.ip_version, "ipv6");
        state.step_row(2, &test_options, false);
        assert_eq!(state.ip_version, "ipv4");

        // Row 3 & 4 & 6: concurrency, fingerprint, and preset wrap at 0.
        state.step_row(3, &test_options, false);
        assert_eq!(state.conc_idx, 2);
        state.step_row(4, &test_options, false);
        assert_eq!(state.fp_idx, TlsFingerprint::ALL.len() - 1);
        state.step_row(6, &test_options, false);
        assert_eq!(state.preset_idx, dpi_core::config::DomainPreset::ALL.len() - 1);

        // Row 5: timeout clamps rather than wrapping.
        state.step_row(5, &test_options, false);
        assert_eq!(state.timeout, TIMEOUT_MIN_SECS);
        state.timeout = TIMEOUT_MAX_SECS;
        state.step_row(5, &test_options, true);
        assert_eq!(state.timeout, TIMEOUT_MAX_SECS);
        state.step_row(5, &test_options, false);
        assert_eq!(state.timeout, TIMEOUT_MAX_SECS - 1.0);

        // Row >= 7: toggles the corresponding test digit in either direction.
        state.step_row(MENU_FIXED_ROWS + 1, &test_options, true);
        assert!(!state.selected_tests.contains(&'1'));
        state.step_row(MENU_FIXED_ROWS + 1, &test_options, false);
        assert!(state.selected_tests.contains(&'1'));
    }

    #[test]
    fn test_menu_selection_with_language() {
        let sel = MenuSelection {
            selected_tests: "123".to_string(),
            ip_version: "ipv4".to_string(),
            concurrency: 50,
            timeout: 8.0,
            language: Language::Ru,
            tls_fingerprint: TlsFingerprint::Rustls,
            interface: None,
            preset: dpi_core::config::DomainPreset::Default,
        };
        assert_eq!(sel.language, Language::Ru);
        assert_eq!(sel.selected_tests, "123");
        assert!(sel.interface.is_none(), "the routing table is the default");
    }

    /// A selection's interface always reaches the process-wide bind: the call
    /// was missing from the post-run path, so a second trip through the menu with
    /// `M` kept testing whatever the first trip picked.
    #[test]
    fn a_selection_applies_its_interface() {
        use dpi_core::net::bind;

        let mut sel = MenuSelection {
            selected_tests: "1".to_string(),
            ip_version: "ipv4".to_string(),
            concurrency: 50,
            timeout: 8.0,
            language: Language::Ru,
            tls_fingerprint: TlsFingerprint::Rustls,
            interface: None,
            preset: dpi_core::config::DomainPreset::Default,
        };
        bind::set_target(Some(bind::BindTarget {
            name: "example0".to_string(),
            v4: Some("192.0.2.9".parse().expect("documentation address")),
            v6: None,
            label: "example0 (192.0.2.9)".to_string(),
            device: false,
        }));
        apply_interface(&sel);
        assert!(bind::target().is_none(), "an empty row clears the bind");

        // Whatever this machine has: the name the menu shows is the name that
        // ends up bound, and a name that resolves to nothing clears it rather
        // than leaving the previous choice in place.
        if let Some(iface) = bind::interfaces().iter().find_map(|i| bind::resolve(&i.name)) {
            sel.interface = Some(iface.name.clone());
            apply_interface(&sel);
            assert_eq!(bind::target().map(|t| t.name), Some(iface.name));
        }
        sel.interface = Some("no-such-interface-2791".to_string());
        apply_interface(&sel);
        assert!(bind::target().is_none(), "a name that resolves to nothing binds nothing");
    }

    /// The Timeout row: the seconds the run will use, with the cursor marker on
    /// it only while the cursor is there.
    #[test]
    fn test_the_timeout_row_shows_the_seconds_the_run_will_use() {
        let msg = get_messages(Language::En);
        let test_options = get_test_options(&msg);
        let selected: HashSet<char> = ['2'].into_iter().collect();
        let row = |cursor: usize| {
            menu_rows(
                cursor,
                Language::En,
                "ipv4",
                50,
                15.0,
                dpi_core::config::DomainPreset::Default,
                &[1, 5, 20, 50, 100],
                TlsFingerprint::Rustls,
                true,
                &test_options,
                &selected,
                &msg,
                "auto",
            )
            .into_iter()
            .find(|line| line.contains("15s"))
            .expect("the timeout row is drawn")
        };
        assert!(row(5).contains('►'), "the cursor row is marked");
        assert!(!row(0).contains('►'), "a row the cursor is away from is not marked");
    }

    /// The menu is a fixed-width box and every row in it is exactly that wide. The
    /// panel helper pads a line to the right edge, so a row *wider* than the box
    /// keeps its length and the border loses its shape instead of wrapping.
    ///
    /// Measured on the rows `draw_menu` paints — `menu_rows` is the whole box — and
    /// not on a copy of them: the label column is 16 wide, the row the cursor is on
    /// draws a `►`, the fingerprint row prints one of thirty labels, the IPv6 row
    /// has two forms, and the interface line carries a name that comes from the OS.
    ///
    /// The one thing this cannot measure is `--ascii`, whose glyph set is a
    /// `OnceLock` set once per process: `panel_with` applies `asc` before it pads,
    /// so that mode's wider `(x)`/`( )` are accounted for there, and the footer test
    /// above is the one that measures it.
    #[test]
    fn test_menu_rows_fit_in_box_for_all_languages() {
        let presets = [1usize, 5, 20, 50, 100];
        for lang in Language::ALL {
            let msg = get_messages(lang);
            let test_options = get_test_options(&msg);
            let selected: HashSet<char> = ['1', '3'].into_iter().collect();
            // 0..=14 is every row the cursor can be on: the seven fixed rows,
            // then the eight test rows `menu_rows` numbers from its own `offset`.
            for cursor in 0..=14 {
                for ip_version in ["ipv4", "ipv6"] {
                    for v6_supported in [true, false] {
                        for iface in [
                            msg.menu_interface_auto,
                            // 37 columns: an adapter name plus an address is what
                            // the menu shows, and the row holds 43 of them.
                            "Realtek PCIe GbE Controller (10.0.0.1)",
                        ] {
                            let rows = menu_rows(
                                cursor,
                                lang,
                                ip_version,
                                50,
                                8.0,
                                dpi_core::config::DomainPreset::Default,
                                &presets,
                                TlsFingerprint::Chrome146,
                                v6_supported,
                                &test_options,
                                &selected,
                                &msg,
                                iface,
                            );
                            for row in &rows {
                                assert_eq!(
                                    strip_ansi_len(row),
                                    BOX_WIDTH,
                                    "cursor {cursor} ip {ip_version} v6 {v6_supported} iface {iface:?} {lang:?}: {row:?}"
                                );
                            }
                        }
                    }
                }
            }

            // Every profile, since the row shows one label at a time and a longer
            // label must not push the box border out.
            for fingerprint in TlsFingerprint::ALL {
                let rows = menu_rows(
                    4,
                    lang,
                    "ipv4",
                    100,
                    60.0,
                    dpi_core::config::DomainPreset::Default,
                    &presets,
                    fingerprint,
                    true,
                    &test_options,
                    &selected,
                    &msg,
                    "eth0",
                );
                for row in &rows {
                    assert_eq!(
                        strip_ansi_len(row),
                        BOX_WIDTH,
                        "{} {lang:?}: {row:?}",
                        fingerprint.code()
                    );
                }
            }
        }
    }
}
