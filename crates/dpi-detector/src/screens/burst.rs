//! Test 6's settings screen: handshake count, timeout, the delay between the
//! starts of two attempts, host and the ClientHello profiles a burst run
//! reproduces.

use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use dpi_core::config::clean_domain;
use crate::i18n::{Language, Messages, format_bidi, get_messages};
use dpi_core::net::fingerprint::TlsFingerprint;
use dpi_core::probe::burst::{
    BURST_MAX_ATTEMPTS, BURST_MAX_LAUNCH_GAP_MS, BURST_MAX_TIMEOUT_SECS, BURST_MIN_ATTEMPTS,
    BURST_MIN_LAUNCH_GAP_MS, BURST_MIN_TIMEOUT_SECS, BurstAlpn, BurstSettings, BurstTlsVersion,
};
use futures_util::StreamExt;

use crate::render::{
    asc, clean_output, frame_home, frame_repaint, output_str, panel_to_string, plain_mode,
    strip_ansi_len,
};
use crate::tui::input::{nav_key, normalize_key_char};
use crate::screens::main::{RawModeGuard, pad_width};

/// What the settings screen hands back to the runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BurstChoice {
    pub settings: BurstSettings,
    /// `None` = the configured domain list (the same set test 2 uses).
    pub domain: Option<String>,
}

/// Rows of the settings screen, in cursor order.
const BURST_ROW_ATTEMPTS: usize = 0;
const BURST_ROW_TIMEOUT: usize = 1;
const BURST_ROW_GAP: usize = 2;
const BURST_ROW_TLS: usize = 3;
const BURST_ROW_HTTP: usize = 4;
const BURST_ROW_DOMAIN: usize = 5;
const BURST_ROW_PROFILES: usize = 6;
/// Label column of the settings screen: wide enough for the longest label at
/// the widest language, so the values line up in one column.
const BURST_LABEL_WIDTH: usize = 25;
/// How far one press moves the launch-gap row, in milliseconds: the row's unit,
/// so the 20 ms default is two presses away from zero.
const BURST_GAP_STEP_MS: u64 = 10;
/// Inner cells of the domain input box (`[ ` … ` ]` is drawn around them).
const BURST_INPUT_WIDTH: usize = 34;
/// Longest domain box content: a pasted list would otherwise become the SNI.
const DOMAIN_MAX_CHARS: usize = 120;
/// Background of the domain input box while its row is selected but not being
/// typed into, and while it is: grey reads as "a field you can open", the blue
/// as "the keyboard goes here". The text colors keep the two states apart on a
/// light console theme too. All five are the 16-colour set on purpose: the
/// legacy console translator maps exactly those to `SetConsoleTextAttribute`,
/// while a 256-colour code would leave a Windows 7/8 console with no background
/// at all.
const IDLE_BG: &str = "\x1b[100m";
const IDLE_FG: &str = "\x1b[37m";
const TYPED_FG: &str = "\x1b[97m";
const EDITING_BG: &str = "\x1b[44m";
const EDITING_FG: &str = "\x1b[97m";

/// The last `width` characters of the text: the caret sits at the end, so a long
/// host keeps its end in view rather than its beginning.
fn tail_of(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count > width {
        text.chars().skip(count - width).collect()
    } else {
        text.to_string()
    }
}

/// Test 6's own screen: how many handshakes at once, how long each may take, how
/// far apart their starts are, which host, and which ClientHello profiles.
///
/// Returns `None` when the user cancels (Q/Esc/Ctrl-C): the caller then skips
/// test 6 instead of running it with guesses. The screen is only shown for an
/// interactive run whose command line does not already describe the burst; a
/// piped `-t 6` and a `-t 6` that names any of the test's own axes both take the
/// values from the CLI. Either way the values it opens on are the CLI's own, with
/// the defaults standing in for whatever the CLI left out, and a row changes one
/// only when it is stepped.
///
/// `domain_count` is the size of the *configured* list — what an empty box means
/// — not the size of the current selection, and `current_domain` is the host the
/// caller probed last, drawn in the box.
pub(crate) async fn burst_settings_menu(
    lang: Language,
    initial: &BurstSettings,
    domain_count: usize,
    current_domain: Option<&str>,
) -> Option<BurstChoice> {
    let _guard = RawModeGuard::enter()?;
    let msg = get_messages(lang);
    burst_settings_loop(&msg, lang, initial, domain_count, current_domain).await
}

/// Mutable state of the burst settings editor, bundled so rendering, stepping
/// and confirmation share named fields instead of positional integer lists.
struct BurstEditorState<'a> {
    cursor: usize,
    attempts: usize,
    timeout_secs: u64,
    gap_ms: u64,
    tls: BurstTlsVersion,
    alpn: BurstAlpn,
    text: String,
    edited: bool,
    editing: bool,
    profile_index: usize,
    profiles: Vec<TlsFingerprint>,
    given: &'a [TlsFingerprint],
    domain_count: usize,
}

impl<'a> BurstEditorState<'a> {
    fn new(initial: &'a BurstSettings, domain_count: usize, current_domain: Option<&str>) -> Self {
        // The list the run was configured with: the CLI's names, or the default set
        // when it named none. It is the cycler's last position and what the row opens
        // on, so a launch from a terminal runs what the CLI asked for and falls back
        // to the defaults for everything the CLI left out — a row changes a value
        // only when it is stepped.
        let given = initial.profiles.as_slice();
        // The row and the plan are the same value, so what Enter starts is what the
        // row says.
        let profile_index = profile_index_of(given);
        let profiles = profiles_for_index(profile_index, given);
        Self {
            cursor: BURST_ROW_ATTEMPTS,
            attempts: initial.attempts,
            timeout_secs: initial.timeout.as_secs(),
            gap_ms: initial.launch_gap.as_millis() as u64,
            tls: initial.tls,
            alpn: initial.alpn,
            // The box opens holding the host the caller probed last, so a repeated run
            // shows what it is about to probe, and the first typed character replaces it
            // — with the caret at the end, typing into a prefilled box read as an append
            // to a domain the user meant to replace. Emptying the box means the
            // configured list again.
            text: current_domain.unwrap_or_default().to_string(),
            edited: current_domain.is_none(),
            editing: false,
            profile_index,
            profiles,
            given,
            domain_count,
        }
    }

    /// Steps the active row down (`forward == false`) or up (`forward == true`)
    /// while outside the domain input field; pressing Right on the domain row
    /// enters editing mode.
    fn step_row(&mut self, forward: bool) {
        match self.cursor {
            BURST_ROW_DOMAIN if forward => self.editing = true,
            BURST_ROW_ATTEMPTS => {
                self.attempts = cycle(self.attempts, forward, BURST_MIN_ATTEMPTS, BURST_MAX_ATTEMPTS);
            }
            BURST_ROW_TIMEOUT => {
                self.timeout_secs = if forward {
                    self.timeout_secs.saturating_add(1).min(BURST_MAX_TIMEOUT_SECS)
                } else {
                    self.timeout_secs.saturating_sub(1).max(BURST_MIN_TIMEOUT_SECS)
                };
            }
            BURST_ROW_GAP => self.gap_ms = step_gap(self.gap_ms, forward),
            // The TLS axis has three values, so each direction steps it.
            BURST_ROW_TLS => self.tls = flip_tls(self.tls, forward),
            // The ALPN axis has three values too, and the third one leaves
            // TCP: `h3` runs over QUIC.
            BURST_ROW_HTTP => self.alpn = flip_alpn(self.alpn, forward),
            BURST_ROW_PROFILES => {
                let next = if forward {
                    (self.profile_index + 1) % PROFILE_CHOICES
                } else {
                    (self.profile_index + PROFILE_CHOICES - 1) % PROFILE_CHOICES
                };
                self.profile_index = next;
                self.profiles = profiles_for_index(next, self.given);
            }
            _ => {}
        }
    }

    fn push_char(&mut self, c: char) {
        domain_push(&mut self.text, c, &mut self.edited);
    }

    /// Confirms the edited state into a [`BurstChoice`], cleaning the domain
    /// box and preserving fields the screen has no row for (`variant`).
    fn finish(self, initial: &BurstSettings) -> BurstChoice {
        // The same cleaner the configured list goes through, so a pasted
        // URL probes its host and an empty box means that list.
        let domain = clean_domain(&self.text);
        let settings = finish_burst_settings(
            BurstSettings::clamped(
                self.attempts,
                self.timeout_secs,
                self.gap_ms,
                self.tls,
                self.alpn,
                self.profiles,
            ),
            initial,
        );
        BurstChoice { settings, domain }
    }

    /// Draws the settings screen from the editor's current state.
    fn render(&self, msg: &Messages, lang: Language, prev_max: &mut usize, drawn: &mut u16) {
        let rows = self.rows(msg, lang);
        frame_home(*drawn);
        output_str(&frame_repaint(&rows, prev_max));
        *drawn = rows.len() as u16;
    }

    /// Builds the settings screen's rows, borders and footer included. Pure, so
    /// the layout (a row never wider than the box, the prompt under the input
    /// box) is testable without a terminal.
    fn rows(&self, msg: &Messages, lang: Language) -> Vec<String> {
        let label = |s: &str| format_bidi(s, lang);
        let mark = |row: usize| if self.cursor == row { "►" } else { " " };
        let field = |row: usize, name: &str, value: String| {
            let name = if name.is_empty() {
                String::new()
            } else {
                format!("{}:", name.trim_end_matches(':'))
            };
            format!("  {} {} {}", mark(row), pad_width(&label(&name), BURST_LABEL_WIDTH), value)
        };
        let steer = |row: usize, value: String| {
            if self.cursor == row {
                format!("\x1b[1;33m<\x1b[0m {} \x1b[1;33m>\x1b[0m", value)
            } else {
                format!("< {} >", value)
            }
        };

        let mut lines: Vec<String> = Vec::with_capacity(8);
        lines.push(field(BURST_ROW_ATTEMPTS, msg.burst_field_attempts, steer(BURST_ROW_ATTEMPTS, self.attempts.to_string())));
        lines.push(field(BURST_ROW_TIMEOUT, msg.burst_field_timeout, steer(BURST_ROW_TIMEOUT, self.timeout_secs.to_string())));
        // The unit of the value is translated, so the whole template comes from
        // `Messages` (rule 6) instead of a format literal here.
        let gap_value = msg.burst_gap_value.replacen("{}", &self.gap_ms.to_string(), 1);
        lines.push(field(BURST_ROW_GAP, msg.burst_field_gap, steer(BURST_ROW_GAP, gap_value)));
        // Canonical protocol tokens, never translated (rule 4).
        lines.push(field(BURST_ROW_TLS, msg.burst_field_tls, steer(BURST_ROW_TLS, self.tls.token().to_string())));
        lines.push(field(BURST_ROW_HTTP, msg.burst_field_http, steer(BURST_ROW_HTTP, self.alpn.token().to_string())));

        // Domain: an input box whose own background carries the state — dark grey
        // while the row is only selected (letters are still hotkeys), blue while it
        // is being typed into (letters become text). The brackets and the pad are
        // painted with the same background, so the box reads as one field instead of
        // a color behind some text.
        let domain_value = {
            let (background, foreground, inner, visible) = if self.editing {
                let shown = tail_of(&self.text, BURST_INPUT_WIDTH - 1);
                let visible = shown.chars().count() + 1;
                (EDITING_BG, EDITING_FG, format!("{}\x1b[1;33m▏", shown), visible)
            } else if self.text.is_empty() {
                let placeholder = label(msg.burst_domain_placeholder);
                // Translated text, so it is measured in display columns: a Chinese
                // glyph is two of them, and counting characters left the box five
                // columns wider than the panel in Chinese.
                let visible = strip_ansi_len(&placeholder);
                (IDLE_BG, IDLE_FG, placeholder, visible)
            } else {
                let shown = tail_of(&self.text, BURST_INPUT_WIDTH);
                let visible = shown.chars().count();
                (IDLE_BG, TYPED_FG, shown, visible)
            };
            format!(
                "{}{}[ {}{} ]\x1b[0m",
                background,
                foreground,
                inner,
                " ".repeat(BURST_INPUT_WIDTH.saturating_sub(visible))
            )
        };
        lines.push(field(BURST_ROW_DOMAIN, msg.burst_field_domain, domain_value));
        // The value column of the row above, so the prompt sits under the field.
        lines.push(format!(
            "{}{}\x1b[2m{} ({})\x1b[0m",
            " ".repeat(4 + BURST_LABEL_WIDTH),
            " ",
            label(msg.burst_domain_default_hint),
            self.domain_count
        ));

        // Profiles cycle like the main menu's fingerprint row: one value with its
        // position, moved by the same keys. The first value is every shape at once —
        // the run then puts one shape per row of the table — and the last is the list
        // the run was configured with, which is the position the row opens on: what
        // the row says is what Enter starts, whether that is one shape, all of them,
        // or the names the CLI was given.
        let profile_value = {
            let name = if self.profile_index == PROFILE_GIVEN {
                profile_list_label(self.given)
            } else if self.profile_index == 0 {
                label(msg.burst_profiles_all)
            } else {
                // Latin with the pinned version, like the table headers: the cycler
                // names the exact shape the run will use (rule 4, never translated).
                TlsFingerprint::ALL[self.profile_index - 1].display_label().to_string()
            };
            format!("{} \x1b[2m[{}/{}]\x1b[0m", name, self.profile_index + 1, PROFILE_CHOICES)
        };
        lines.push(field(BURST_ROW_PROFILES, msg.burst_field_profiles, profile_value));

        // Same shared box as the menu: the settings screen used to carry its own
        // copy of the border, the title pad and the per-row pad.
        let mut rows: Vec<String> = panel_to_string(&format_bidi(msg.burst_settings_title, lang), &lines)
            .lines()
            .map(clean_output)
            .collect();
        rows.push(clean_output(&asc(&burst_hotkey_row(msg, lang, plain_mode()))));
        rows
    }
}

async fn burst_settings_loop(
    msg: &Messages,
    lang: Language,
    initial: &BurstSettings,
    domain_count: usize,
    current_domain: Option<&str>,
) -> Option<BurstChoice> {
    let mut state = BurstEditorState::new(initial, domain_count, current_domain);
    let mut prev_max = 0usize;
    let mut drawn = 0u16;
    let mut reader = EventStream::new();

    loop {
        state.render(msg, lang, &mut prev_max, &mut drawn);

        let ev = match reader.next().await {
            Some(Ok(ev)) => ev,
            _ => return None,
        };
        let Event::Key(KeyEvent { code, modifiers, kind, .. }) = ev else {
            continue;
        };
        if kind != KeyEventKind::Press {
            continue;
        }
        let code = match code {
            KeyCode::Char(c) => KeyCode::Char(normalize_key_char(c)),
            other => other,
        };
        if modifiers.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c') | KeyCode::Char('C')) {
            return None;
        }
        // Outside the text field a key is a command, so it resolves through the
        // layout mapping like every other screen; inside it, letters are text
        // and must arrive exactly as typed.
        let code = if state.editing {
            code
        } else {
            match code {
                KeyCode::Char(c) => KeyCode::Char(nav_key(c)),
                other => other,
            }
        };
        // The domain field has two states: inactive (a grey input box) and
        // editing, entered with Right and left with Left. Only while editing are
        // the letters text — `w`/`a`/`s`/`d`/`q` are host characters there, so a
        // domain that contains one of them stays typable.
        match code {
            KeyCode::Esc => return None,
            KeyCode::Up | KeyCode::BackTab => {
                state.cursor = state.cursor.saturating_sub(1);
                state.editing = false;
            }
            KeyCode::Down | KeyCode::Tab => {
                state.cursor = (state.cursor + 1).min(BURST_ROW_PROFILES);
                state.editing = false;
            }
            KeyCode::Char('q') | KeyCode::Char('Q') if !state.editing => return None,
            KeyCode::Char('w')
            | KeyCode::Char('W')
            | KeyCode::Char('z')
            | KeyCode::Char('Z')
            | KeyCode::Char('k')
            | KeyCode::Char('K')
            if !state.editing => {
                state.cursor = state.cursor.saturating_sub(1);
                state.editing = false;
            }
            KeyCode::Char('s')
            | KeyCode::Char('S')
            | KeyCode::Char('j')
            | KeyCode::Char('J')
            if !state.editing => {
                state.cursor = (state.cursor + 1).min(BURST_ROW_PROFILES);
                state.editing = false;
            }
            KeyCode::Enter => return Some(state.finish(initial)),
            // Left leaves the field, and outside it steps a value down.
            KeyCode::Left if state.editing => state.editing = false,
            KeyCode::Left
            | KeyCode::Char('a')
            | KeyCode::Char('A')
            | KeyCode::Char('h')
            | KeyCode::Char('H')
            | KeyCode::Char('-')
            | KeyCode::Char('<')
            if !state.editing => state.step_row(false),
            // Right enters the field, and outside it steps a value up.
            KeyCode::Right
            | KeyCode::Char('d')
            | KeyCode::Char('D')
            | KeyCode::Char('l')
            | KeyCode::Char('L')
            | KeyCode::Char('+')
            | KeyCode::Char('>')
            if !state.editing => state.step_row(true),
            KeyCode::Backspace if state.editing => {
                state.text.pop();
                state.edited = true;
            }
            KeyCode::Delete if state.editing => {
                state.text.clear();
                state.edited = true;
            }
            KeyCode::Char(c) if state.editing => {
                state.push_char(c);
            }
            _ => {}
        }
    }
}

/// Preserves fields that the settings screen has no row for (`variant`) when
/// confirming edited [`BurstSettings`].
fn finish_burst_settings(mut settings: BurstSettings, initial: &BurstSettings) -> BurstSettings {
    settings.variant = initial.variant.clone();
    settings
}

/// Applies one typed character to the domain box.
///
/// Everything printable is accepted, because pasting a URL is normal and the
/// host is what [`clean_domain`] extracts when the screen is submitted — keeping
/// only host characters here turned `https://info.paymaster.ru` into
/// `https:info.paymaster.ru`, a name that resolves to nothing. The first
/// character after the box opened replaces the host the caller showed, so typing
/// over a prefilled box is an edit rather than an append.
fn domain_push(text: &mut String, c: char, edited: &mut bool) {
    if !*edited {
        text.clear();
        *edited = true;
    }
    if c.is_ascii_graphic() && text.chars().count() < DOMAIN_MAX_CHARS {
        text.push(c);
    }
}

/// Cycles the three-valued TLS axis: the browser's offer, then each pinned
/// version. Ordered so the first two entries read as "what a browser sends" and
/// "the same shape with one version" — the pair a 1.3-only middlebox separates.
const TLS_CHOICES: [BurstTlsVersion; 3] = [
    BurstTlsVersion::Tls13And12,
    BurstTlsVersion::Tls13Only,
    BurstTlsVersion::Tls12Only,
];

/// Steps a bounded value with wrap-around, the way the fingerprint cycler does:
/// leaving the floor lands on the ceiling and leaving the ceiling lands on the
/// floor, so a row offering `1..=100` has the far end one key away.
fn cycle(value: usize, forward: bool, min: usize, max: usize) -> usize {
    if forward {
        if value >= max {
            min
        } else {
            value + 1
        }
    } else if value <= min {
        max
    } else {
        value - 1
    }
}

/// One press of the launch-gap row: [`BURST_GAP_STEP_MS`] in the pressed
/// direction, held at the bounds the core declares. It deliberately does not
/// wrap the way [`cycle`] does — zero is a value a run may want (the whole round
/// at one instant), so stepping down from it must stay there instead of jumping
/// to a full second.
fn step_gap(gap_ms: u64, forward: bool) -> u64 {
    let stepped = if forward {
        gap_ms.saturating_add(BURST_GAP_STEP_MS)
    } else {
        gap_ms.saturating_sub(BURST_GAP_STEP_MS)
    };
    stepped.clamp(BURST_MIN_LAUNCH_GAP_MS, BURST_MAX_LAUNCH_GAP_MS)
}

/// Either direction steps through [`TLS_CHOICES`].
fn flip_tls(tls: BurstTlsVersion, forward: bool) -> BurstTlsVersion {
    let at = TLS_CHOICES.iter().position(|choice| *choice == tls).unwrap_or(0);
    let next = if forward {
        (at + 1) % TLS_CHOICES.len()
    } else {
        (at + TLS_CHOICES.len() - 1) % TLS_CHOICES.len()
    };
    TLS_CHOICES[next]
}

/// Choices of the ALPN cycler: the browsers' own list, HTTP/1.1 alone, and the
/// one value that changes the transport — `h3` runs over QUIC, so that round
/// leaves TCP and the TLS row stops applying to it (`BurstAlpn::is_quic`).
const ALPN_CHOICES: [BurstAlpn; 3] = [BurstAlpn::Http2, BurstAlpn::Http11, BurstAlpn::H3];

/// Either direction steps through [`ALPN_CHOICES`], the way [`flip_tls`] steps
/// through its three.
fn flip_alpn(alpn: BurstAlpn, forward: bool) -> BurstAlpn {
    let at = ALPN_CHOICES.iter().position(|choice| *choice == alpn).unwrap_or(0);
    let next = if forward {
        (at + 1) % ALPN_CHOICES.len()
    } else {
        (at + ALPN_CHOICES.len() - 1) % ALPN_CHOICES.len()
    };
    ALPN_CHOICES[next]
}

/// Positions of the profiles cycler: `0` = every shape, `1..=ALL.len()` = that
/// shape alone, and `PROFILE_GIVEN` = the list the run was configured with (the
/// CLI's names, or the default set). That last position is why the count is two
/// more than the shapes: a set of several shapes that is not the whole list has
/// no other position to be shown in, and a screen that cannot show what the CLI
/// asked for used to replace it with the whole list instead.
const PROFILE_CHOICES: usize = TlsFingerprint::ALL.len() + 2;
/// The last position: the configured list itself, shown as its names.
const PROFILE_GIVEN: usize = PROFILE_CHOICES - 1;
/// Characters the row spends on those names before it says how many are left.
/// The value column of the widest row holds 26 next to the position counter and
/// the `< >` of the selected row, so a longer list cannot widen the box.
const PROFILE_LIST_CHARS: usize = 26;

/// The cycler position a selection corresponds to: `0` = every shape, `1+n` =
/// the n-th shape alone, `PROFILE_GIVEN` = the list as it came in. A set of
/// several shapes that is not the whole list opens on that last position, so
/// opening the screen never widens or narrows what the CLI asked for.
fn profile_index_of(profiles: &[TlsFingerprint]) -> usize {
    if profiles.len() == TlsFingerprint::ALL.len() {
        0
    } else if profiles.len() == 1 {
        TlsFingerprint::ALL
            .iter()
            .position(|f| *f == profiles[0])
            .map(|i| i + 1)
            .unwrap_or(PROFILE_GIVEN)
    } else {
        PROFILE_GIVEN
    }
}

/// The selection a cycler position means: every shape, that one alone, or the
/// configured list itself.
fn profiles_for_index(index: usize, given: &[TlsFingerprint]) -> Vec<TlsFingerprint> {
    if index == 0 {
        TlsFingerprint::ALL.to_vec()
    } else if index == PROFILE_GIVEN {
        given.to_vec()
    } else {
        vec![TlsFingerprint::ALL[index.min(PROFILE_GIVEN - 1) - 1]]
    }
}

/// A list of shapes as names, as many as the row holds, and how many were left
/// out: `RUSTLS, CHROME 146 +2`. Latin either way (rule 4), so the names are the
/// table's own headers rather than a translation of them.
fn profile_list_label(profiles: &[TlsFingerprint]) -> String {
    let names: Vec<&str> = profiles.iter().map(|f| f.display_label()).collect();
    let full = names.join(", ");
    if full.chars().count() <= PROFILE_LIST_CHARS {
        return full;
    }
    for keep in (1..names.len()).rev() {
        let candidate = format!("{} +{}", names[..keep].join(", "), names.len() - keep);
        if candidate.chars().count() <= PROFILE_LIST_CHARS {
            return candidate;
        }
    }
    names.first().copied().unwrap_or_default().to_string()
}

/// Footer of the settings screen: the same keycap style as the main menu. The
/// key legend lives here only — the screen itself carries no second copy of it.
fn burst_hotkey_row(msg: &Messages, lang: Language, plain: bool) -> String {
    super::keycap_row(lang, plain, &[
        ("↑↓/WS", msg.menu_hw_row, "46"),
        ("←→/AD", msg.menu_hw_change, "46"),
        ("Enter", msg.menu_hw_start, "42"),
        ("Q", msg.menu_hw_quit, "41"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{BOX_WIDTH, strip_ansi, strip_ansi_len};

    fn test_editor(given: &[TlsFingerprint]) -> BurstEditorState<'_> {
        BurstEditorState {
            cursor: BURST_ROW_DOMAIN,
            attempts: 4,
            timeout_secs: 8,
            gap_ms: 20,
            tls: BurstTlsVersion::Tls13And12,
            alpn: BurstAlpn::Http2,
            text: String::new(),
            edited: true,
            editing: false,
            profile_index: 0,
            profiles: given.to_vec(),
            given,
            domain_count: 35,
        }
    }

    /// The settings screen is a fixed-width box: every row must be exactly the
    /// box width, an inactive empty field prompts how to start typing, and the
    /// default it falls back to is printed on the line under it, in the value
    /// column of the row above.
    #[test]
    fn burst_settings_rows_align_and_prompt() {
        let msg = get_messages(Language::Ru);

        let empty = test_editor(&TlsFingerprint::DEFAULT_SET).rows(&msg, Language::Ru);
        // The last row is the footer, which lives outside the box.
        for row in empty.iter().take(empty.len() - 1) {
            assert_eq!(strip_ansi_len(row), BOX_WIDTH, "{row:?}");
        }
        // Text is asserted without its styling: the escapes sit between words.
        let joined = strip_ansi(&empty.join("\n"));
        assert!(joined.contains("Переключитесь для ввода"), "{joined}");
        assert!(joined.contains("По умолчанию — все домены (35)"), "{joined}");
        // The launch-gap row sits directly under the timeout row and renders the
        // value through the language's own template — the number with the unit
        // the language spells.
        let row_at = |needle: &str| {
            empty
                .iter()
                .position(|row| strip_ansi(row).contains(needle))
                .unwrap_or_else(|| panic!("no row with {needle:?}"))
        };
        let timeout_at = row_at(msg.burst_field_timeout);
        let gap_at = row_at(msg.burst_field_gap);
        assert_eq!(gap_at, timeout_at + 1, "the gap row follows the timeout row");
        assert!(strip_ansi(&empty[gap_at]).contains("20мс"), "{}", strip_ansi(&empty[gap_at]));
        // The cycler's position and size come from the profile table, so this
        // is the count the tool actually offers rather than a number here.
        assert!(joined.contains(&format!("все [1/{PROFILE_CHOICES}]")), "{joined}");

        // Measured without styling: an escape contains '[' and would be mistaken
        // for the input box.
        let field_row = strip_ansi(empty.iter().find(|r| r.contains("Переключитесь")).expect("field row"));
        let hint_row = strip_ansi(empty.iter().find(|r| r.contains("По умолчанию")).expect("hint row"));
        // Column, not byte offset: the box border and the labels are multi-byte.
        let field_col = strip_ansi_len(&field_row[..field_row.find('[').expect("input box")]);
        let hint_col = strip_ansi_len(&hint_row[..hint_row.find("По").expect("prompt")]);
        assert_eq!(field_col, hint_col, "prompt must sit under the field");

        // Typing replaces the prompt; the caret marks the active field, and the
        // row still fits the box.
        let typed = BurstEditorState {
            alpn: BurstAlpn::Http11,
            text: "www.google.com".to_string(),
            editing: true,
            ..test_editor(&TlsFingerprint::DEFAULT_SET)
        }
        .rows(&msg, Language::Ru);
        for row in typed.iter().take(typed.len() - 1) {
            assert_eq!(strip_ansi_len(row), BOX_WIDTH, "{row:?}");
        }
        let joined = strip_ansi(&typed.join("\n"));
        assert!(joined.contains("www.google.com"), "{joined}");
        assert!(!joined.contains("Переключитесь для ввода"), "{joined}");

        // A single-profile selection is what the cycler shows after a press: the
        // position counts the `all` entry, so CHROME is its place in the full
        // list plus one — and it is named with the version it reproduces, not
        // with the bare family.
        let chrome = [TlsFingerprint::Chrome107];
        let single = BurstEditorState {
            cursor: BURST_ROW_PROFILES,
            tls: BurstTlsVersion::Tls12Only,
            profile_index: profile_index_of(&chrome),
            ..test_editor(&chrome)
        }
        .rows(&msg, Language::Ru);
        let chrome_position = TlsFingerprint::ALL
            .iter()
            .position(|f| *f == TlsFingerprint::Chrome107)
            .expect("the cycler lists chrome")
            + 2;
        assert!(
            strip_ansi(&single.join("\n"))
                .contains(&format!("CHROME 107 [{chrome_position}/{PROFILE_CHOICES}]")),
            "{}",
            strip_ansi(&single.join("\n"))
        );
    }

    /// The box is a fixed width in every language, not only the one the layout
    /// test draws: a translated label can be longer than the column it is padded
    /// to — the launch-gap row's Russian label is exactly that column — and a
    /// label past it pushes the right border out of line instead of wrapping.
    #[test]
    fn the_settings_box_fits_every_language() {
        let state = test_editor(&TlsFingerprint::DEFAULT_SET);
        for lang in Language::ALL {
            let msg = get_messages(lang);
            let rows = state.rows(&msg, lang);
            // The last row is the footer, which lives outside the box.
            for row in rows.iter().take(rows.len() - 1) {
                assert_eq!(strip_ansi_len(row), BOX_WIDTH, "{lang:?}: {row:?}");
            }
        }
    }

    /// The row opens on the list the run was configured with and keeps it: a
    /// launch from a terminal that named two profiles, or none at all, runs
    /// exactly those, and the row names them instead of widening the request to
    /// every shape.
    #[test]
    fn the_row_opens_on_the_list_the_run_was_given() {
        let msg = get_messages(Language::Ru);
        let incoming = [TlsFingerprint::Chrome146, TlsFingerprint::Chrome107];
        assert_eq!(profile_index_of(&incoming), PROFILE_GIVEN, "a comma list has its own position");
        let chosen = profiles_for_index(profile_index_of(&incoming), &incoming);
        assert_eq!(chosen, incoming.to_vec(), "and the screen keeps it");
        let rows = BurstEditorState {
            cursor: BURST_ROW_PROFILES,
            profile_index: profile_index_of(&chosen),
            ..test_editor(&incoming)
        }
        .rows(&msg, Language::Ru);
        for row in rows.iter().take(rows.len() - 1) {
            assert_eq!(strip_ansi_len(row), BOX_WIDTH, "{row:?}");
        }
        let joined = strip_ansi(&rows.join("\n"));
        assert!(
            joined.contains(&format!("CHROME 146, CHROME 107 [{PROFILE_CHOICES}/{PROFILE_CHOICES}]")),
            "{joined}"
        );
        assert!(!joined.contains("все ["), "never widened to every shape: {joined}");

        // The default set is the same case, and it is the one a launch without
        // the flag hits: the row says which shapes will run, not `все`.
        let defaults = TlsFingerprint::DEFAULT_SET.to_vec();
        assert_eq!(profile_index_of(&defaults), PROFILE_GIVEN, "the default set opens on itself");
        assert_eq!(profiles_for_index(PROFILE_GIVEN, &defaults), defaults);
        let rows = BurstEditorState {
            cursor: BURST_ROW_PROFILES,
            profile_index: PROFILE_GIVEN,
            ..test_editor(&defaults)
        }
        .rows(&msg, Language::Ru);
        for row in rows.iter().take(rows.len() - 1) {
            assert_eq!(strip_ansi_len(row), BOX_WIDTH, "{row:?}");
        }
        let joined = strip_ansi(&rows.join("\n"));
        assert!(joined.contains(TlsFingerprint::DEFAULT_SET[0].display_label()), "{joined}");
        assert!(!joined.contains("все ["), "the default set is not `all`: {joined}");

        // A list too long for the value column keeps the box and says how many
        // names it left out.
        let all = TlsFingerprint::ALL.to_vec();
        let label = profile_list_label(&all);
        assert!(label.chars().count() <= PROFILE_LIST_CHARS, "{label:?}");
        assert!(label.contains('+'), "a truncated list counts the rest: {label:?}");
        let rows = BurstEditorState {
            cursor: BURST_ROW_PROFILES,
            profile_index: PROFILE_GIVEN,
            ..test_editor(&all)
        }
        .rows(&msg, Language::Ru);
        for row in rows.iter().take(rows.len() - 1) {
            assert_eq!(strip_ansi_len(row), BOX_WIDTH, "{row:?}");
        }
        // A list that fits is spelled out in full.
        assert_eq!(profile_list_label(&incoming), "CHROME 146, CHROME 107");
    }

    /// The attempts row is a cycler over the whole range: stepping past either end
    /// wraps, so the ceiling is one key away from the floor.
    #[test]
    fn the_attempts_cycler_wraps_at_both_ends() {
        let (min, max) = (BURST_MIN_ATTEMPTS, BURST_MAX_ATTEMPTS);
        assert_eq!((min, max), (1, 100), "the row offers one connection to a hundred");
        assert_eq!(cycle(min, false, min, max), max, "left from the floor lands on the ceiling");
        assert_eq!(cycle(max, true, min, max), min, "right from the ceiling lands on the floor");
        assert_eq!(cycle(5, false, min, max), 4);
        assert_eq!(cycle(5, true, min, max), 6);
    }

    /// The launch-gap row steps by ten milliseconds and holds at the bounds the
    /// core declares. It does not wrap the way the attempts row does: zero is a
    /// real value — the whole round at one instant — so stepping down from it
    /// must stay there instead of jumping to a full second.
    #[test]
    fn the_gap_row_steps_by_ten_and_stops_at_the_bounds() {
        assert_eq!(BURST_GAP_STEP_MS, 10, "one press is ten milliseconds");
        assert_eq!((BURST_MIN_LAUNCH_GAP_MS, BURST_MAX_LAUNCH_GAP_MS), (0, 1000));
        assert_eq!(step_gap(20, true), 30);
        assert_eq!(step_gap(20, false), 10);
        assert_eq!(step_gap(BURST_MIN_LAUNCH_GAP_MS, false), BURST_MIN_LAUNCH_GAP_MS, "zero stays zero");
        assert_eq!(step_gap(BURST_MAX_LAUNCH_GAP_MS, true), BURST_MAX_LAUNCH_GAP_MS, "the ceiling holds");
        assert_eq!(step_gap(BURST_MAX_LAUNCH_GAP_MS - 1, true), BURST_MAX_LAUNCH_GAP_MS, "and the last press lands on it");
    }

    /// The ALPN row offers the browsers' own list, HTTP/1.1 alone, and `h3` — the
    /// one value that leaves TCP. It must be reachable in both directions, never
    /// skipped, and every value it can land on must be one the CLI takes.
    #[test]
    fn the_alpn_cycler_reaches_the_quic_value_in_both_directions() {
        assert_eq!(ALPN_CHOICES.len(), 3, "every value the axis has");
        assert_eq!(flip_alpn(BurstAlpn::Http2, true), BurstAlpn::Http11);
        assert_eq!(flip_alpn(BurstAlpn::Http11, true), BurstAlpn::H3);
        assert_eq!(flip_alpn(BurstAlpn::H3, true), BurstAlpn::Http2, "forward wraps");
        assert_eq!(flip_alpn(BurstAlpn::Http2, false), BurstAlpn::H3, "backward reaches h3 too");
        assert_eq!(flip_alpn(BurstAlpn::H3, false), BurstAlpn::Http11);
        let mut alpn = BurstAlpn::Http2;
        for _ in 0..ALPN_CHOICES.len() {
            alpn = flip_alpn(alpn, true);
        }
        assert_eq!(alpn, BurstAlpn::Http2, "a full turn comes back");
        for value in ALPN_CHOICES {
            assert_eq!(BurstAlpn::parse(value.token()), Some(value), "{value:?}");
        }
    }

    /// The row offers every shape the detector can present, one press away, the
    /// whole list, and the configured list — the run that fills the table with a
    /// row per shape, and the run the CLI described.
    #[test]
    fn the_profile_cycler_reaches_every_shape_and_the_whole_list() {
        assert_eq!(PROFILE_CHOICES, TlsFingerprint::ALL.len() + 2, "every shape, plus all, plus the given list");
        assert_eq!(PROFILE_GIVEN, PROFILE_CHOICES - 1, "the given list is the last position");
        let given = TlsFingerprint::DEFAULT_SET.to_vec();
        assert_eq!(profiles_for_index(0, &given), TlsFingerprint::ALL.to_vec(), "the first value is all");
        assert_eq!(profile_index_of(&TlsFingerprint::ALL), 0, "and it round-trips");
        for index in 1..PROFILE_GIVEN {
            let chosen = profiles_for_index(index, &given);
            assert_eq!(chosen.len(), 1, "{index}: one shape at a time");
            assert_eq!(chosen[0], TlsFingerprint::ALL[index - 1]);
            assert_eq!(profile_index_of(&chosen), index, "the position round-trips");
        }
        assert_eq!(profiles_for_index(PROFILE_GIVEN, &given), given, "the last value is the given list");
        assert_eq!(profile_index_of(&given), PROFILE_GIVEN, "and it round-trips too");
        // A full turn comes back to where it started, whichever position that is.
        let mut index = profile_index_of(&given);
        for _ in 0..PROFILE_CHOICES {
            index = (index + 1) % PROFILE_CHOICES;
        }
        assert_eq!(index, profile_index_of(&given), "a full turn comes back");
    }

    /// A pasted URL must survive in the box and come out as its host, not as the
    /// scheme plus a colon: dropping the slashes as they arrived produced
    /// `https:info.paymaster.ru`, which is not a name any resolver knows.
    #[test]
    fn domain_box_accepts_a_pasted_url_and_hands_back_its_host() {
        let mut text = String::new();
        let mut edited = true;
        for c in "https://info.paymaster.ru/path?q=1".chars() {
            domain_push(&mut text, c, &mut edited);
        }
        assert_eq!(text, "https://info.paymaster.ru/path?q=1");
        assert_eq!(clean_domain(&text), Some("info.paymaster.ru".to_string()));

        // The first character replaces a prefilled host instead of appending to
        // it; typing over the box is how a domain gets corrected.
        let mut text = "ely.by".to_string();
        let mut edited = false;
        domain_push(&mut text, 'e', &mut edited);
        assert_eq!(text, "e");

        // A stray space or a control character never reaches the box, and a
        // pasted blob cannot grow past the cap.
        let mut text = String::new();
        let mut edited = true;
        domain_push(&mut text, ' ', &mut edited);
        domain_push(&mut text, '\u{1b}', &mut edited);
        assert!(text.is_empty(), "{text:?}");
        for _ in 0..(DOMAIN_MAX_CHARS + 10) {
            domain_push(&mut text, 'a', &mut edited);
        }
        assert_eq!(text.chars().count(), DOMAIN_MAX_CHARS);
    }

    /// The domain box announces its state with its own background — grey while
    /// the row is only selected, blue while it is being typed into — and the
    /// brackets and pad carry it too, so the box reads as one field. A pair of
    /// screenshots is not something a test can hold, so the escapes are.
    #[test]
    fn burst_domain_box_paints_its_state() {
        let msg = get_messages(Language::Ru);
        let box_row = |editing: bool, text: &str| {
            BurstEditorState {
                text: text.to_string(),
                editing,
                ..test_editor(&TlsFingerprint::DEFAULT_SET)
            }
            .rows(&msg, Language::Ru)
            .into_iter()
            .find(|row| row.contains("[ ") && row.contains(" ]"))
            .expect("domain input box")
        };

        let idle = box_row(false, "");
        assert!(idle.contains(IDLE_BG) && idle.contains(IDLE_FG), "{idle:?}");
        assert!(!idle.contains(EDITING_BG), "a selected row is not an open field: {idle:?}");

        let typed = box_row(false, "www.google.com");
        assert!(typed.contains(IDLE_BG) && typed.contains(TYPED_FG), "{typed:?}");
        assert!(typed.contains("www.google.com"), "{typed:?}");

        let editing = box_row(true, "www.google.com");
        assert!(editing.contains(EDITING_BG) && editing.contains(EDITING_FG), "{editing:?}");
        assert!(!editing.contains(IDLE_BG), "an open field must not look selected: {editing:?}");
        assert!(editing.contains('▏'), "the caret marks the active field: {editing:?}");
    }

    /// The keycaps of both screens must not exceed an 80-column console.
    #[test]
    fn burst_footer_fits_an_eighty_column_console() {
        for lang in Language::ALL {
            let msg = get_messages(lang);
            for plain in [false, true] {
                let footer = burst_hotkey_row(&msg, lang, plain);
                assert!(strip_ansi_len(&footer) <= 80, "{:?}: {footer}", lang);
            }
        }
    }

    /// Confirming the settings screen must preserve `initial.variant` (which
    /// has no editor row) instead of dropping it to `None`.
    #[test]
    fn burst_settings_confirm_preserves_initial_variant() {
        let variant = dpi_core::net::fingerprint::HelloVariant::parse("+grease")
            .expect("valid variant");
        let initial = BurstSettings {
            variant: Some(variant.clone()),
            ..BurstSettings::default()
        };
        let confirmed = finish_burst_settings(
            BurstSettings::clamped(
                5,
                10,
                30,
                BurstTlsVersion::Tls13Only,
                BurstAlpn::Http11,
                vec![TlsFingerprint::Chrome146],
            ),
            &initial,
        );
        assert_eq!(confirmed.variant, Some(variant));
        assert_eq!(confirmed.attempts, 5);
    }

    /// Stepping each editor row and confirming through `BurstEditorState`
    /// keeps the domain editing gate, profile cycler, and `initial.variant`
    /// intact.
    #[test]
    fn burst_editor_state_steps_rows_and_finishes() {
        let variant = dpi_core::net::fingerprint::HelloVariant::parse("+grease")
            .expect("valid variant");
        let initial = BurstSettings {
            variant: Some(variant.clone()),
            ..BurstSettings::default()
        };
        let mut state = BurstEditorState::new(&initial, 12, Some("old.example"));
        assert!(!state.editing);

        state.cursor = BURST_ROW_ATTEMPTS;
        state.step_row(true);
        assert_eq!(state.attempts, initial.attempts + 1);

        state.cursor = BURST_ROW_DOMAIN;
        state.step_row(false);
        assert!(!state.editing, "Left never opens the domain box");
        state.step_row(true);
        assert!(state.editing, "Right opens the domain box");
        for c in "https://new.example/x".chars() {
            state.push_char(c);
        }

        let choice = state.finish(&initial);
        assert_eq!(choice.domain.as_deref(), Some("new.example"));
        assert_eq!(choice.settings.attempts, initial.attempts + 1);
        assert_eq!(choice.settings.variant, Some(variant));
    }
}
