//! Test orchestration: one `run_test_suite` call drives every selected test,
//! collects the rows it produced and emits both the human report and the JSON
//! document. Split out of `main` so the CLI/TUI shell and the run logic do not
//! share one 1700-line file.

use std::collections::HashSet;
use std::io::{self, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use dpi_core::classify::Detail;
use dpi_core::config::{
    clean_domain, embedded_burst_domains,
    embedded_quic_unsupported, embedded_tcp16_targets, embedded_whitelist_sni,
    load_domains_from_file, load_quic_unsupported, load_tcp16_targets_from_file,
    load_whitelist_sni, resource_path, AppConfig, Tcp16Target,
};
use dpi_core::probe::tcp16::Tcp16Row;
use dpi_core::probe::dns_avail::check_dns_availability;
use dpi_core::dns::parse_socks_proxy;
use dpi_core::dns::udp::probe_udp_dns;
use crate::i18n::{legend_text, sanitize_peer_text, Language, Messages};
use dpi_core::net::fingerprint::{HelloVariant, TlsFingerprint};
use dpi_core::net::netinfo::{detect_bypass_tools, fetch_public_ips, get_system_dns, is_tun_name};
use dpi_core::probe::ggc_speed::{measure, mint, named_targets, scan_cluster, SpeedNode, SpeedTarget};
use dpi_core::probe::burst::{
    answered_status, burst_targets, BurstAlpn, BurstObserver, BurstProfileReport, BurstSettings,
    BurstTarget, BurstTlsVersion, BURST_DEFAULT_ATTEMPTS, BURST_DEFAULT_LAUNCH_GAP_MS,
    BURST_DEFAULT_TIMEOUT_SECS,
};
use dpi_core::dns::cymru::{fetch_ip_cymru, gather_node_facts, IpCymruInfo};
use dpi_core::net::ggc::{
    candidate_ggc_host, fetch_ggc_mapping, node_name_is_local_ru, placement,
    GgcMapping, GgcNodeFacts, GgcPlacement,
};
use dpi_core::probe::domains::{
    check_domains, collect_stub_ips, domain_stats, IpFamily,
};
use dpi_core::probe::telegram::run_telegram_full;
use dpi_core::probe::whitelist::run_whitelist_sni;
use dpi_core::probe::{check_tcp_16_20, domains};
use dpi_core::profile::RegionProfile;
use dpi_core::{PhaseProgress, ProgressTick};
use tokio::sync::Semaphore;

use crate::args::CliArgs;
use crate::render::{
    render_banner, render_burst_table, render_ggc_speed,
    render_dns_availability, render_dns_endpoints, render_dns_resolve_notes, render_domain_table, render_intercept_notice, render_netinfo_panel, render_summary, render_tcp_table, render_telegram,
    render_whitelist, LiveProgress,
    NetFamilyInfo, NetInfoData, NetTtlb, Spinner, SummaryData,
};
use crate::{tcp16_detail, Emitter};

/// The domains to probe: `-d` names first, then `--domains`/the configured file,
/// then the embedded list, then the profile's own.
///
/// A list the user named *is* the run's target set, so it either yields targets
/// or comes back as an error: `--domains /typo.txt`, a `--domains` file that
/// parses to nothing and a `-d` list whose every entry `clean_domain` filtered
/// away all used to end as a "successful" run that probed nothing. The
/// configured and embedded lists are preferences, so those still fall through.
pub(crate) fn load_domains(
    args: &CliArgs,
    cfg: &AppConfig,
    profile: RegionProfile,
    preset: dpi_core::config::DomainPreset,
    msg: &Messages,
) -> io::Result<Vec<String>> {
    // A preset replaces the shipped pair — the file name and the embedded list —
    // so `--preset youtube` reads `domains-youtube.txt` beside the binary and
    // falls back to the YouTube list inside it. The `default` preset keeps the
    // configured `domains_file`, which is the key an operator has always been
    // able to point somewhere else. `-d` and `--domains` still outrank both,
    // because a list the operator named *is* the run's target set.
    let (file, embedded) = match preset {
        dpi_core::config::DomainPreset::Default => (cfg.domains_file.as_str(), preset.embedded()),
        other => (other.file_name(), other.embedded()),
    };
    load_domain_set(args, profile, file, embedded, msg)
}

/// Test 6's shipped target file. Deliberately not the configured `domains_file`:
/// that one belongs to test 2, and a `domains.txt` sitting next to the binary
/// would otherwise put the censored-sites list in front of test 6's own hosts.
const BURST_DOMAINS_FILE: &str = "burst-domains.txt";

/// Test 6's targets, by the same precedence with its own list.
///
/// `-d` and `--domains` still pick the hosts for a run — someone who wrote a
/// list out means it. What this does not do is fall back to the censored sites
/// test 2 measures: a host that is already blocked cannot say whether connecting
/// to it N times is what broke it.
pub(crate) fn load_burst_domains(args: &CliArgs, profile: RegionProfile, msg: &Messages) -> io::Result<Vec<String>> {
    load_domain_set(args, profile, BURST_DOMAINS_FILE, embedded_burst_domains(), msg)
}

fn load_domain_set(
    args: &CliArgs,
    profile: RegionProfile,
    file_name: &str,
    embedded: Vec<String>,
    msg: &Messages,
) -> io::Result<Vec<String>> {
    // The two ways a list the operator named can come back empty are refused
    // here rather than turned into a run with no targets: `empty_named_list` is
    // the reason the caller's notice (`domains_load_failed`) prints in its `{}`
    // slot, and it names the source the notice cannot tell apart by itself.
    if !args.domain.is_empty() {
        let named: Vec<String> = args.domain.iter().filter_map(|d| clean_domain(d)).collect();
        if named.is_empty() {
            return Err(empty_named_list(msg, "-d"));
        }
        return Ok(named);
    }
    if let Some(path) = &args.domains {
        // A file the user named is the run's target list, so a path that cannot
        // be read is reported rather than swapped for an empty one: `--domains
        // /typo.txt` used to end as a "successful" run that probed nothing. The
        // path is folded into the error because the OS message alone does not
        // say which file it was.
        let from_file = load_domains_from_file(path)
            .map_err(|err| io::Error::new(err.kind(), format!("{path}: {err}")))?;
        // A file that reads but holds no domain (blank lines and `#` comments
        // only) is the same empty run, so it is refused the same way.
        if from_file.is_empty() {
            return Err(empty_named_list(msg, path));
        }
        return Ok(from_file);
    }
    let from_file = load_domains_from_file(resource_path(file_name)).unwrap_or_default();
    if !from_file.is_empty() {
        return Ok(from_file);
    }
    if !embedded.is_empty() {
        return Ok(embedded);
    }
    Ok(profile.default_domains().iter().map(|s| s.to_string()).collect())
}

/// The preset this run used, as the machine-readable token.
///
/// Resolved from the same `--preset` token the loader resolved, through the same
/// `DomainPreset::parse`, so the document cannot name a list other than the one
/// that was probed. An absent or unknown token is the default preset, which is
/// what the loader fell back to as well.
pub(crate) fn preset_token(args: &CliArgs) -> &'static str {
    args.preset
        .as_deref()
        .and_then(dpi_core::config::DomainPreset::parse)
        .unwrap_or(dpi_core::config::DomainPreset::Default)
        .as_str()
}

/// The error for a list the operator named that holds nothing to probe.
///
/// An `io::Error` — and so exit code 2 at the caller — rather than an empty
/// `Ok`: a run with no targets prints a report of nothing and exits zero, which
/// reads as "nothing was blocked". The source is folded in because the notice
/// alone does not say whether it was `-d` or the `--domains` file.
fn empty_named_list(msg: &Messages, source: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        msg.domains_list_empty.replace("{}", source),
    )
}

/// The 16 KB-test targets: `--tcp16`, then the configured file, then the
/// embedded list, then the shipped defaults.
///
/// The one error that comes back is the file `--tcp16` named: it *is* the run's
/// target list, so the caller reports it instead of firing at the shipped hosts
/// the operator never asked for.
pub(crate) fn load_tcp16_targets(args: &CliArgs, cfg: &AppConfig) -> io::Result<Vec<Tcp16Target>> {
    if let Some(path) = &args.tcp16 {
        // The path is folded into the error because the OS message alone does
        // not say which file it was.
        let from_file = load_tcp16_targets_from_file(path)
            .map_err(|err| io::Error::new(err.kind(), format!("{path}: {err}")))?;
        // A file that parses to zero targets is refused the same way an empty
        // `--domains` file is: silently substituting the embedded list would
        // fire at hosts the operator never asked for.
        if from_file.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{path}: empty target list"),
            ));
        }
        return Ok(from_file);
    }
    let from_file = load_tcp16_targets_from_file(resource_path(&cfg.tcp16_file)).unwrap_or_default();
    if !from_file.is_empty() {
        return Ok(from_file);
    }
    Ok(embedded_tcp16_targets())
}

/// A list read from the configured file, the embedded one when the file is
/// absent, empty or unreadable.
///
/// Two lists are read this way — the white-SNI list and the hosts that serve no
/// HTTP/3 — and each carried its own copy of the same twenty lines: the same
/// `NotFound` silence, the same stderr notice for any other error, the same
/// fallback. A change to one of them (the notice's shape, what counts as
/// absent) had to find the other.
///
/// A file that is there but cannot be read is reported and then treated as
/// absent: the embedded list is the documented fallback, and the notice is what
/// lets an operator tell an unreadable file from a missing one — which is why a
/// missing file (the normal case on a router) stays silent. The notice goes to
/// stderr, so `--json` stdout stays byte-clean.
fn load_or_embedded<T>(
    path: std::path::PathBuf,
    load: impl FnOnce(&std::path::Path) -> io::Result<Vec<T>>,
    embedded: impl FnOnce() -> Vec<T>,
    unreadable: &str,
) -> Vec<T> {
    let from_file = match load(&path) {
        Ok(list) => list,
        Err(err) => {
            if err.kind() != io::ErrorKind::NotFound {
                eprintln!(
                    "{}",
                    unreadable.replacen("{}", &format!("{}: {err}", path.display()), 1)
                );
            }
            Vec::new()
        }
    };
    if from_file.is_empty() { embedded() } else { from_file }
}

/// The white-SNI list: the configured file, else the embedded one. There is no
/// flag for it, and test 4 reports itself unavailable when this is empty.
pub(crate) fn load_whitelist_sni_list(cfg: &AppConfig, msg: &Messages) -> Vec<(String, usize)> {
    load_or_embedded(
        resource_path(&cfg.whitelist_sni_file),
        |p: &std::path::Path| load_whitelist_sni(p),
        embedded_whitelist_sni,
        msg.whitelist_load_failed,
    )
}

pub(crate) fn load_quic_unsupported_list(cfg: &AppConfig, msg: &Messages) -> Vec<String> {
    load_or_embedded(
        resource_path(&cfg.quic_unsupported_file),
        |p: &std::path::Path| load_quic_unsupported(p),
        embedded_quic_unsupported,
        msg.quic_unsupported_load_failed,
    )
}

pub(crate) fn mask_proxy(url: &str) -> String {
    // socks5://user:pass@host → socks5://user:***@host
    match url.find('@') {
        Some(at) => {
            let (left, right) = url.split_at(at);
            match left.rfind(':') {
                Some(colon) if left[..colon].contains("://") => {
                    format!("{}:***{}", &left[..colon], right)
                }
                _ => url.to_string(),
            }
        }
        None => url.to_string(),
    }
}

/// Builds one per-family fact. A Cymru field the lookup did not answer stays
/// `None`, which is what the panel renders as its red localized timeout cell —
/// "not measured" is a state of the value, not a value of its own, so it must
/// not be spelled out here.
pub(crate) fn family_info(ip: Option<(IpAddr, u64)>, extra: Option<IpCymruInfo>) -> Option<NetFamilyInfo> {
    let (addr, ms) = ip?;
    let (subnet, org, asn, cc) = match extra {
        Some(e) => (e.subnet, e.org, Some(e.asn), e.country),
        None => (None, None, None, None),
    };
    Some(NetFamilyInfo {
        ip: Some(addr.to_string()),
        ttlb: NetTtlb::Ms(ms),
        subnet,
        org,
        asn,
        cc,
    })
}

/// Both lookups dead: every cell of both families is the panel's timeout cell.
pub(crate) fn timeout_family() -> NetFamilyInfo {
    NetFamilyInfo {
        ip: None,
        ttlb: NetTtlb::Timeout,
        subnet: None,
        org: None,
        asn: None,
        cc: None,
    }
}

/// The hosts a run probes once the settings screen has answered: the typed host
/// replaces the configured list for that run, and an empty box goes back to it.
///
/// The screen opens with the last answer already in its box, so an empty box is
/// the user having cleared it. Treating empty as "reuse the previous answer"
/// ran the host typed twenty minutes earlier while the box looked empty.
pub(crate) fn burst_targets_after_screen(defaults: &[String], choice: Option<&str>) -> Vec<String> {
    match choice {
        Some(domain) => vec![domain.to_string()],
        None => defaults.to_vec(),
    }
}

/// Everything test 6 needs: the burst shape and the hosts to fire it at.
pub(crate) struct BurstPlan {
    pub(crate) settings: BurstSettings,
    pub(crate) targets: Vec<String>,
}

/// Reports an unknown test 6 axis value (TLS version, ALPN) and keeps the
/// default, the way an unknown profile name is reported rather than swapped
/// silently.
pub(crate) fn warn_unknown_axis(msg: &Messages, args: &CliArgs, flag: &str, value: &str, fallback: &str) {
    if args.json {
        return;
    }
    eprintln!(
        "{}",
        msg.warn_unknown_flag_value
            .replacen("{}", flag, 1)
            .replacen("{}", value, 1)
            .replacen("{}", fallback, 1)
    );
}

/// One row of the axes table: the flag and where it lands in `CliArgs`.
type BurstAxis = (&'static str, fn(&CliArgs) -> bool);

/// Test 6's own axes, each with the flag that names it and where that flag lands
/// in `CliArgs`. The table is the source of truth for the screen-skip rule, and a
/// test holds it against the command the parser builds: a test-6 flag added
/// without a row here would leave the settings screen in front of the very run
/// that named it.
pub(crate) const BURST_AXES: [BurstAxis; 7] = [
    ("--burst", |args| args.burst.is_some()),
    ("--burst-timeout", |args| args.burst_timeout.is_some()),
    ("--burst-gap", |args| args.burst_gap.is_some()),
    ("--burst-profiles", |args| args.burst_profiles.is_some()),
    ("--burst-tls", |args| args.burst_tls.is_some()),
    ("--burst-alpn", |args| args.burst_alpn.is_some()),
    ("--burst-variant", |args| args.burst_variant.is_some()),
];

/// Whether the command line names any of test 6's own axes. A run that does is
/// the operator's own word about how the burst goes, so it starts straight away
/// instead of opening the settings screen: the flags are the answer, and
/// everything they leave out comes from the defaults. `--trace` is not one of
/// them — it says what to record, not how the burst goes.
pub(crate) fn burst_axes_given(args: &CliArgs) -> bool {
    BURST_AXES.iter().any(|(_, given)| given(args))
}

/// Builds test 6's plan from the CLI. An unknown profile name is reported (the
/// test then runs the profiles it did understand) rather than silently swapped
/// for a different set.
pub(crate) fn burst_plan_from_cli(args: &CliArgs, domains: &[String], msg: &Messages) -> BurstPlan {
    let (profiles, unknown) = match &args.burst_profiles {
        Some(value) => TlsFingerprint::parse_list(value),
        None => (TlsFingerprint::DEFAULT_SET.to_vec(), Vec::new()),
    };
    if !args.json {
        for token in unknown {
            let fallback =
                profiles.iter().map(|f| f.display_label()).collect::<Vec<_>>().join(", ");
            eprintln!(
                "{}",
                msg.warn_unknown_fingerprint.replacen("{}", &token, 1).replacen("{}", &fallback, 1)
            );
        }
    }
    let tls = match &args.burst_tls {
        Some(value) => BurstTlsVersion::parse(value).unwrap_or_else(|| {
            warn_unknown_axis(msg, args, "--burst-tls", value, BurstTlsVersion::default().code());
            BurstTlsVersion::default()
        }),
        None => BurstTlsVersion::default(),
    };
    let alpn = match &args.burst_alpn {
        Some(value) => BurstAlpn::parse(value).unwrap_or_else(|| {
            warn_unknown_axis(msg, args, "--burst-alpn", value, BurstAlpn::default().token());
            BurstAlpn::default()
        }),
        None => BurstAlpn::default(),
    };
    // Fatal rather than a warning, the way an interface name that matches nothing
    // is: carrying on would fire the profiles as they are while the caller
    // believes a variant was tested, and that is a wrong answer instead of a
    // missing one. Every other axis keeps its default and says so.
    let variant = match &args.burst_variant {
        Some(value) => match HelloVariant::parse(value) {
            Ok(variant) => Some(variant),
            Err(reason) => {
                eprintln!(
                    "{}",
                    msg.burst_variant_bad.replacen("{}", value, 1).replacen("{}", &reason.to_string(), 1)
                );
                std::process::exit(2);
            }
        },
        None => None,
    };
    let mut settings = BurstSettings::clamped(
        args.burst.unwrap_or(BURST_DEFAULT_ATTEMPTS),
        args.burst_timeout.unwrap_or(BURST_DEFAULT_TIMEOUT_SECS),
        args.burst_gap.unwrap_or(BURST_DEFAULT_LAUNCH_GAP_MS),
        tls,
        alpn,
        profiles,
    );
    settings.variant = variant;
    // `all` and any long explicit list cost a handshake per profile per host per
    // version axis, so the price is stated before the run rather than discovered
    // in the wall clock. The default set stays quiet: it is the budget a run
    // without flags already assumes.
    if !args.json && settings.profiles.len() > TlsFingerprint::DEFAULT_SET.len() {
        eprintln!(
            "{}",
            msg.warn_burst_budget
                .replacen("{}", &settings.profiles.len().to_string(), 1)
                .replacen("{}", &TlsFingerprint::DEFAULT_SET.len().to_string(), 1)
        );
    }
    // `-d` picks the targets, exactly as it does for test 2 — and goes through
    // the same cleaner, so `-d https://host/path` probes `host` instead of a name
    // no resolver knows. An input that cleans to nothing falls back to the
    // configured list rather than firing at no target at all.
    let targets = if args.domain.is_empty() {
        domains.to_vec()
    } else {
        let cleaned: Vec<String> = args.domain.iter().filter_map(|d| clean_domain(d)).collect();
        if cleaned.is_empty() {
            domains.to_vec()
        } else {
            cleaned
        }
    };
    BurstPlan { settings, targets }
}

/// Draws the burst's live line: the shape on the wire right now, which round
/// that is of how many, how many hosts of the round are done, and the clock.
pub(crate) struct BurstLine {
    live: Arc<LiveProgress>,
    msg: Messages,
}

impl BurstObserver for BurstLine {
    fn round_started(&self, fingerprint: TlsFingerprint, index: usize, total: usize, hosts: usize) {
        // `LiveProgress` resets its clock on every `set`, so the timer reads as
        // the round's elapsed time rather than the whole run's.
        self.live.set(
            format!(
                "{}: {} {}/{}",
                self.msg.burst_testing,
                fingerprint.display_label(),
                index + 1,
                total
            ),
            hosts,
        );
    }

    fn host_finished(&self) {
        self.live.tick();
    }
}

/// `--trace`: one line per attempt of test 6, written the moment the attempt
/// exists.
///
/// The line is machine-readable on purpose — a UTC stamp, the round, the shape,
/// the host, the attempt, the status token, the detail code and the milliseconds
/// — so a round that fell over can be read back afterwards (`grep safari
/// trace.log`) or watched live in a second window (`Get-Content -Wait`) while
/// the screen redraws. It carries no translated text, so it reads the same in
/// every language, and it never touches stdout: the frame and the table stay
/// where they were.
struct TraceObserver {
    /// The queue into the writer thread. A `Mutex` for `Sync`, not for
    /// contention — the burst loop is its only sender, and a send on an
    /// unbounded channel only enqueues, so the lock never spans I/O.
    out: std::sync::Mutex<TraceWriter>,
    round: std::sync::Mutex<(usize, usize)>,
}

/// The thread that owns a `--trace` sink.
///
/// The burst loop runs on the one runtime thread the TUI draws on, and `--trace`
/// is aimed at routers, where the file is flash rather than page cache: a
/// write+flush per attempt from there stalls the probes and the screen with
/// them. One thread fed over a channel keeps the order the lines were produced
/// in and still flushes each line, which is what a live `Get-Content -Wait`
/// tailing the file needs.
struct TraceWriter {
    /// `None` once the writer is dropped: the channel has to be closed before
    /// the thread can be joined, and a field is only dropped *after* `drop`
    /// returns, so the close has to be an explicit take.
    tx: Option<std::sync::mpsc::Sender<String>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TraceWriter {
    fn spawn(out: Box<dyn Write + Send>) -> Self {
        // Unbounded on purpose: a bounded `send` would block the runtime thread
        // exactly when the sink is slow, which is the stall this thread exists
        // to remove. The queue only grows if the file cannot keep up with the
        // probes.
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let thread = std::thread::spawn(move || {
            let mut out = out;
            // Ends when the observer drops its sender.
            while let Ok(line) = rx.recv() {
                // A failed write is not worth stopping a diagnostic run for.
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            }
        });
        Self { tx: Some(tx), thread: Some(thread) }
    }

    fn send(&self, line: String) {
        if let Some(tx) = &self.tx {
            // A writer that is gone leaves the run untraced rather than failing.
            let _ = tx.send(line);
        }
    }
}

impl Drop for TraceWriter {
    fn drop(&mut self) {
        // Close the channel, then wait for the queue to drain: the last lines of
        // a round are the interesting ones, and the process may exit the moment
        // the run ends.
        self.tx = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl TraceObserver {
    /// `None` when no trace was asked for, or when the file it named cannot be
    /// opened — in which case the run continues untraced and says why.
    fn new(target: Option<&str>, msg: &Messages) -> Option<Self> {
        let target = target?;
        let out: Box<dyn Write + Send> = if target.is_empty() {
            Box::new(std::io::stderr())
        } else {
            match std::fs::File::create(target) {
                Ok(file) => Box::new(file),
                Err(err) => {
                    eprintln!(
                        "{}",
                        msg.trace_open_failed
                            .replacen("{}", &format!("{target}: {err}"), 1)
                    );
                    return None;
                }
            }
        };
        Some(Self {
            out: std::sync::Mutex::new(TraceWriter::spawn(out)),
            round: std::sync::Mutex::new((0, 0)),
        })
    }

    fn line(&self, text: String) {
        if let Ok(out) = self.out.lock() {
            out.send(text);
        }
    }
}

impl BurstObserver for TraceObserver {
    fn round_started(&self, fingerprint: TlsFingerprint, index: usize, total: usize, hosts: usize) {
        if let Ok(mut round) = self.round.lock() {
            *round = (index, total);
        }
        self.line(format!(
            "{}  round {}/{} {} ({}) hosts={hosts}",
            utc_clock(),
            index + 1,
            total,
            fingerprint.display_label(),
            fingerprint.code()
        ));
    }

    fn host_probed(&self, fingerprint: TlsFingerprint, domain: &str, report: &BurstProfileReport) {
        let (index, total) = self.round.lock().map(|r| *r).unwrap_or((0, 0));
        let safe_domain = sanitize_peer_text(domain);
        for (attempt, result) in report.attempts.iter().enumerate() {
            let safe_detail = sanitize_peer_text(&result.detail.code());
            self.line(format!(
                "{}  r{}/{} {:<8} {:<28} #{:<2} {:<12} {:<40} {:>5} ms",
                utc_clock(),
                index + 1,
                total,
                fingerprint.code(),
                safe_domain,
                attempt + 1,
                result.status.as_str(),
                safe_detail,
                result.ms,
            ));
        }
    }
}

/// UTC, because a timezone database is not worth carrying for a trace: the lines
/// only have to line up with each other and with the run.
fn utc_clock() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{:02}:{:02}:{:02}Z", (secs / 3600) % 24, (secs / 60) % 60, secs % 60)
}

/// The observers one run may have: the live line when the terminal can take one,
/// and the trace when `--trace` asked for it. Either may be absent, so neither
/// mode has to know about the other.
struct Observers<'a> {
    line: Option<&'a BurstLine>,
    trace: Option<&'a TraceObserver>,
}

impl BurstObserver for Observers<'_> {
    fn round_started(&self, fingerprint: TlsFingerprint, index: usize, total: usize, hosts: usize) {
        if let Some(line) = self.line {
            line.round_started(fingerprint, index, total, hosts);
        }
        if let Some(trace) = self.trace {
            trace.round_started(fingerprint, index, total, hosts);
        }
    }

    fn host_finished(&self) {
        if let Some(line) = self.line {
            line.host_finished();
        }
    }

    fn host_probed(&self, fingerprint: TlsFingerprint, domain: &str, report: &BurstProfileReport) {
        if let Some(trace) = self.trace {
            trace.host_probed(fingerprint, domain, report);
        }
    }
}

/// Test 2's target list: the run's own domains plus the GGC hosts.
///
/// Extra hosts in the same list — the rows, the columns and the row semantics
/// are what they were — each only when the run does not already probe it, so a
/// cluster already in `domains.txt` stays one row instead of two. An empty
/// `ggc_hosts` is the list as it came in.
fn with_ggc_target(domains: &[String], ggc_hosts: &[&str]) -> Vec<String> {
    let mut targets = domains.to_vec();
    for host in ggc_hosts {
        if !targets.iter().any(|d| d.as_str() == *host) {
            targets.push((*host).to_string());
        }
    }
    targets
}

/// The hosts test 2 adds for the GGC pair: the node the mapping named, then the
/// measured control beside it.
///
/// Built only from a named node. The control is there to be read against our
/// node's row — that is the whole point of the pair — so a run whose mapping
/// answered nothing adds neither: one row with no counterpart explains nothing.
fn ggc_extra_targets<'a>(node_host: Option<&'a str>, control_hosts: &'a [&'a str]) -> Vec<&'a str> {
    let Some(node_host) = node_host else {
        return Vec::new();
    };
    let mut hosts = vec![node_host];
    hosts.extend_from_slice(control_hosts);
    hosts
}

/// Where a node sits, from the facts gathered for it and this run's own ASN.
///
/// One function for both halves of the pair: the node the mapping named carries
/// the mapping's own name verdict as its fallback, the control the name verdict
/// of its host — no mapping names it. `None` facts (nothing answered, or test 0
/// gathered none) and a `None` run ASN both leave the name deciding, exactly as
/// the line did before it could read an address.
fn node_placement(
    mapping: Option<&GgcMapping>,
    facts: Option<&GgcNodeFacts>,
    run_asn: Option<&str>,
) -> GgcPlacement {
    let name_local_ru = match mapping {
        Some(m) => m.is_local_ru,
        None => facts.map(|f| node_name_is_local_ru(&f.host)).unwrap_or(false),
    };
    placement(facts.and_then(|f| f.asn.as_deref()), run_asn, name_local_ru)
}

/// The parenthesised description of a node on the `GGC:` line.
///
/// By address when the ASN is known — the placement and `AS<n>`, which is what
/// the address measured — and by the name's own verdict otherwise, in the two
/// strings the line always had. The name is not printed beside an ASN: the two
/// can disagree (that is what the address rule is for), so the line says what
/// was measured and not both readings of it.
fn ggc_node_text(asn: Option<&str>, placed: GgcPlacement, name_local_ru: bool, msg: &Messages) -> String {
    let Some(asn) = asn else {
        return if name_local_ru { msg.ggc_local_ru } else { msg.ggc_foreign_pop }.to_string();
    };
    format!("{}, {}", placement_text(placed, msg), msg.ggc_as.replacen("{}", &sanitize_peer_text(asn), 1))
}

/// The label of a placement read from an address.
fn placement_text(placed: GgcPlacement, msg: &Messages) -> &'static str {
    match placed {
        GgcPlacement::Local => msg.ggc_placement_local,
        GgcPlacement::Global => msg.ggc_placement_global,
        GgcPlacement::Other => msg.ggc_placement_other,
    }
}

/// The budget for one node's lookup: the name resolves first, then Team Cymru
/// answers about that address, both inside this one deadline.
///
/// The node and the control are looked up together, so a run waits it once at
/// worst. It is the same 5 s the redirector and the run's own Cymru lookup get,
/// and the inner lookups are bounded by it in turn, so a dead DoH endpoint
/// cannot turn a diagnostic into a stall.
const GGC_NODE_FACTS_BUDGET: Duration = Duration::from_secs(5);

/// Whether the address the GGC mapping answered for differs from the run's own
/// public IPv4.
///
/// `Some(true)` only when both addresses were known and are not the same;
/// `None` when either is missing — a dead public-IP echo or a mapping line
/// without an address leaves the comparison unmeasured, not `false`. That is
/// the shape the wrapper key takes: present means "measured and different".
fn ggc_address_mismatch(
    public_v4: Option<Ipv4Addr>,
    mapping: Option<&GgcMapping>,
) -> Option<bool> {
    let public = IpAddr::V4(public_v4?);
    (public != mapping?.client_ip?).then_some(true)
}

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter per input the run needs; the shell holds each of them separately and a wrapper struct would only move the same list one level down"
)]
pub(crate) async fn run_test_suite(
    tests_str: &str,
    concurrency: usize,
    args: &CliArgs,
    cfg: &AppConfig,
    domains: &[String],
    tcp_items: &[dpi_core::config::Tcp16Target],
    whitelist_sni: &[(String, usize)],
    burst: &BurstPlan,
    msg: &Messages,
    profile: RegionProfile,
    lang: Language,
    badge: &str,
    intercept: Option<&dpi_core::net::netinfo::Intercept>,
    banner_done: bool,
    emitter: &mut Emitter,
) {
    let tests = crate::TestSelection::parse(tests_str);

    let mut results = crate::json::Results::default();

    if !args.json && !banner_done {
        emitter.emit(&render_banner(msg, profile, badge));
    }
    // What the run means depends on whether the bypass sees it, so this comes
    // before any result: a reader who sees only the tables must not have to
    // guess which of the two worlds they were measured in.
    if let Some(notice) = render_intercept_notice(msg, intercept) {
        emitter.emit(&notice);
    }

    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    // Live progress lines on a TTY only;
    // pipes and --json stay byte-clean.
    let live = LiveProgress::new();
    let phases: Option<PhaseProgress> = if !args.json && std::io::stderr().is_terminal() {
        let live_c = Arc::clone(&live);
        let live_b = Arc::clone(&live);
        let msg_copy = *msg;
        Some(PhaseProgress {
            on_phase: Arc::new(move |phase: dpi_core::PhaseId, total: usize| {
                // Stages of test 2 share one line, so a new stage advances its
                // own counter instead of starting a line of its own.
                if let Some(block) = phase.stage_block() {
                    live_c.set_total(block, total);
                    let tick_c = Arc::clone(&live_c);
                    let tick: ProgressTick = Arc::new(move || tick_c.bump(block));
                    return tick;
                }
                let desc = msg_copy.phase_text(phase);
                live_c.set(desc, total);
                let tick_c = Arc::clone(&live_c);
                let tick: ProgressTick = Arc::new(move || tick_c.tick());
                tick
            }),
            on_blocks: Arc::new(move |phase: dpi_core::PhaseId, blocks: &[(dpi_core::ProgressBlock, usize)]| {
                let desc = msg_copy.phase_text(phase);
                live_b.set_blocks(desc, blocks);
                let tick_c = Arc::clone(&live_b);
                let tick: dpi_core::BlockTick = Arc::new(move |block| tick_c.bump(block));
                tick
            }),
        })
    } else {
        None
    };
    let family = IpFamily::from_config(&cfg.ip_version);
    // The proxy is validated here, not carried further: test 1's DNS path parses
    // the same URL itself (`check_dns_availability`) and no other probe speaks
    // SOCKS. A URL the SOCKS5 code cannot use is a rejected input, so it has to
    // be readable in `--json` too, where the emitter writes nothing — the notice
    // goes to stderr there and stdout stays the machine document.
    if let Some(url) = cfg.effective_proxy()
        && let Err(e) = parse_socks_proxy(url)
    {
        let masked = mask_proxy(url);
        let notice = msg.invalid_proxy_err.replacen("{}", &masked, 1).replacen("{}", &e.to_string(), 1);
        emitter.emit(&notice);
        if args.json {
            eprint!("{}", notice);
        }
    }

    let mut dns_stats = None;
    let mut dom_stats = None;
    let mut tcp_summary = None;
    let mut tg_full = None;

    // The redirector's answer about this address: names the cache node this
    // address is steered to, which is both the line test 0 prints and the one
    // extra host test 2 measures. Fetched once, before both blocks, so a run
    // that has both tests reads a single answer: with test 0 in the run it rides
    // along with the public-IP race and shares its clock, and with only test 2
    // the redirector gets its own 5 s budget instead.
    let mut ggc: Option<GgcMapping>;
    // Whether the redirector was already queried in this run, so test 8 reuses
    // `ggc_host` instead of making a second mapping request.
    let mut ggc_fetched = false;
    // The node test 2 adds for it, and the address measurement that places it.
    // Derived where the mapping lands rather than where it is used, so `--json`
    // can take the mapping itself without copying it out from under test 2.
    let mut ggc_host: Option<String> = None;
    // What the node's own name resolves to and what Cymru says about that
    // address, plus the same facts for the control node measured beside it.
    // Filled only when the mapping named a node: the pair is the point.
    let mut ggc_node_facts: Option<GgcNodeFacts> = None;
    let mut ggc_control: Option<GgcNodeFacts> = None;
    // This run's own ASN, as test 0's Cymru lookup filled it — the other half of
    // the address comparison. `None` (test 0 out of the run, or its lookup dead)
    // leaves the placement to the name.
    let mut run_asn: Option<String> = None;
    // Whether that answer is about a *different* address than the run's own
    // public IPv4 — the split-routing shape behind an HTTP 403 on video. Only
    // test 0's public-IP echo can say, so a run without test 0 leaves it `None`.
    let mut ggc_ip_mismatch: Option<bool> = None;

    // ── Test 0: network & system ──
    if tests.net {
        let spinner = (!args.json).then(|| Spinner::start(msg.fetching_net_info));
        // The cap must clear the inner budgets (3.5 s public-IP race then 5 s
        // Cymru, both bounding their whole fetch): with a smaller one a slow
        // but working network would print "network information unavailable"
        // instead of the panel with its red timeout rows.
        //
        // The GGC mapping is the other control-plane lookup: it names the cache
        // node this address is steered to, which is what explains what test 2
        // measured. It leaves beside the public-IP race rather than after it, so
        // the two share one clock instead of adding up, and its own 5 s budget
        // bounds the redirector alone.
        let net_fut = tokio::time::timeout(Duration::from_secs(10), async {
            let ips = fetch_public_ips(
                &cfg.ip4_lookup_urls,
                &cfg.ip6_lookup_urls,
                Duration::from_millis(3500),
            )
            .await;
            let (v4_extra, v6_extra) = tokio::join!(
                async {
                    match ips.v4 {
                        Some((ip, _)) => {
                            fetch_ip_cymru(&IpAddr::V4(ip), &cfg.cymru_doh_servers, Duration::from_secs(5)).await
                        }
                        None => None,
                    }
                },
                async {
                    match ips.v6 {
                        Some((ip, _)) => {
                            fetch_ip_cymru(&IpAddr::V6(ip), &cfg.cymru_doh_servers, Duration::from_secs(5)).await
                        }
                        None => None,
                    }
                }
            );
            (ips, v4_extra, v6_extra)
        });
        // A redirector that does not answer within its budget leaves `ggc`
        // `None`, which is the report's `unknown` line — never a failed run.
        let (net_data, mapping) = tokio::join!(
            net_fut,
            fetch_ggc_mapping(Duration::from_secs(5)),
        );
        ggc = mapping;
        ggc_fetched = true;
        ggc_host = ggc.as_ref().map(|m| candidate_ggc_host(&m.cluster_id));
        if let Some(s) = spinner {
            s.finish();
        }

        // Both of these shell out on Windows (`route print`, `tasklist`, 5 s
        // caps) and read the registry, so on the single-threaded runtime they
        // would block the worker — and the badge poll with it. They are
        // independent, so they run on the blocking pool together; a join error
        // only happens when the runtime is shutting down, and a default value
        // then says "unknown" rather than failing the run.
        let (mut dns_info, bypass) = {
            let signatures = cfg.bypass_tools();
            let dns = tokio::task::spawn_blocking(get_system_dns);
            let tools = tokio::task::spawn_blocking(move || detect_bypass_tools(&signatures));
            let (dns, tools) = tokio::join!(dns, tools);
            (dns.unwrap_or_default(), tools.unwrap_or_default())
        };

        if let Ok((ips, v4_extra, v6_extra)) = net_data {
            // The mapping answered for the address it saw; the echo above says
            // which address this run actually leaves through. A difference is
            // the split-routing shape (or a VPN) that breaks playback with an
            // HTTP 403: the media token is bound to the address that fetched the
            // manifest. A dead echo leaves it unmeasured rather than wrong.
            ggc_ip_mismatch = ggc_address_mismatch(ips.v4.map(|(ip, _)| ip), ggc.as_ref());
            // Upstream router / VPN relay: whoami.akamai.net via local candidates.
            let mut candidates: Vec<IpAddr> = Vec::new();
            for (ip_str, _) in &dns_info.active {
                if let Ok(ip) = ip_str.parse::<IpAddr>()
                    && domains::is_local_or_relay_ip(&ip) && !candidates.contains(&ip)
                {
                    candidates.push(ip);
                }
            }
            if let Some(gw) = dns_info.gateway
                && domains::is_local_or_relay_ip(&gw) && !candidates.contains(&gw)
            {
                candidates.push(gw);
            }
            let mut upstream: Option<String> = None;
            for cand in &candidates {
                let server = SocketAddr::new(*cand, 53);
                if let Ok((addrs, _)) =
                    probe_udp_dns(server, "whoami.akamai.net", Duration::from_secs(2), None).await
                    && let Some(up) = addrs.first()
                {
                    let mut text = up.to_string();
                    if let Some(extra) =
                        fetch_ip_cymru(up, &cfg.cymru_doh_servers, Duration::from_secs(5)).await
                        && let Some(org) = extra.org.as_ref()
                        && !org.is_empty()
                    {
                        text += &format!(" ({})", org);
                    }
                    upstream = Some(text);
                    break;
                }
            }
            if let Some(up) = upstream {
                let a_name = dns_info.active_name.clone().unwrap_or_default();
                let label = if is_tun_name(&a_name) { msg.upstream_vpn } else { msg.router_resolver };
                dns_info.upstream = Some(up);
                dns_info.upstream_label = Some(label.to_string());
            }

            // The run's own AS, kept for the GGC placement: the panel reports it
            // either way, and the node's address is read against it.
            run_asn = v4_extra.as_ref().map(|c| c.asn.clone());

            let v4 = family_info(ips.v4.map(|(ip, ms)| (IpAddr::V4(ip), ms)), v4_extra.clone());
            let v6 = ips.v6.map(|(ip, ms)| (IpAddr::V6(ip), ms));
            let v6 = family_info(v6, v6_extra);
            // Both lookups dead: both families render as the panel's red
            // timeout cells.
            let (v4, v6) = match (&v4, &v6) {
                (None, None) => (Some(timeout_family()), Some(timeout_family())),
                _ => (v4, v6),
            };
            let data = NetInfoData { v4, v6, empty: false };
            if !args.json {
                emitter.emit(&render_netinfo_panel(&data, &dns_info, &bypass, msg));
            } else {
                let mut tun: Vec<String> = Vec::new();
                if let Some(ref n) = dns_info.active_name
                    && is_tun_name(n) && !tun.contains(n)
                {
                    tun.push(n.clone());
                }
                for (_, n) in &dns_info.other_static {
                    if is_tun_name(n) && !tun.contains(n) {
                        tun.push(n.clone());
                    }
                }
                let endpoint = |ip: Option<IpAddr>, latency_ms: Option<u64>| {
                    ip.zip(latency_ms)
                        .map(|(ip, latency_ms)| crate::json::Endpoint { ip: ip.to_string(), latency_ms })
                };
                results.network_info = Some(crate::json::NetworkInfo {
                    ipv4: endpoint(ips.v4.map(|(ip, _)| IpAddr::V4(ip)), ips.v4.map(|(_, lat)| lat)),
                    ipv6: endpoint(ips.v6.map(|(ip, _)| IpAddr::V6(ip)), ips.v6.map(|(_, lat)| lat)),
                    v4_asn: v4_extra.as_ref().map(|c| c.asn.clone()),
                    v4_org: v4_extra.as_ref().and_then(|c| c.org.clone()),
                    v4_cc: v4_extra.as_ref().and_then(|c| c.country.clone()),
                    upstream: dns_info.upstream.clone(),
                    system_dns: dns_info.nameservers.iter().map(|ip| ip.to_string()).collect(),
                    gateway: dns_info.gateway.map(|g| g.to_string()),
                    tun,
                    bypass_tools: bypass,
                });
            }
        } else if !args.json {
            emitter.emit(msg.net_info_unavailable);
        }

        // The node's address is what places it, not its name. The name is a
        // convention: it read a locally named Google PoP as a foreign node, and
        // it would read an operator's own cache as
        // foreign whenever the operator named the cluster something the tables
        // do not carry. The address is resolved and looked up through the same
        // Cymru path test 0 uses for this run's own address, and only when the
        // mapping named a node — the pair is what the row explains.
        if let Some(host) = ggc_host.as_deref() {
            let controls = async {
                for candidate in &cfg.ggc_control_hosts {
                    let facts = gather_node_facts(candidate, &cfg.cymru_doh_servers, GGC_NODE_FACTS_BUDGET).await;
                    // Only what answered is a control: a name that did not
                    // resolve has no row to read the node against.
                    if facts.answered() {
                        return Some(facts);
                    }
                }
                None
            };
            let (node, control) = tokio::join!(
                gather_node_facts(host, &cfg.cymru_doh_servers, GGC_NODE_FACTS_BUDGET),
                controls,
            );
            ggc_node_facts = Some(node);
            ggc_control = control;
        }

        // The mapping is the redirector's answer about this address, so it is
        // reported whatever the public-IP race did: a dead lookup there says
        // nothing about the cache node. `None` is the `unknown` line and the
        // absent `--json` key alike.
        if args.json {
            if let Some(mapping) = ggc.take() {
                results.ggc = Some(crate::json::GgcReport {
                    placement: node_placement(Some(&mapping), ggc_node_facts.as_ref(), run_asn.as_deref()),
                    address: ggc_node_facts.as_ref().and_then(|f| f.address).map(|ip| ip.to_string()),
                    asn: ggc_node_facts.as_ref().and_then(|f| f.asn.clone()),
                    org: ggc_node_facts.as_ref().and_then(|f| f.org.clone()),
                    mapping,
                });
            }
            results.ggc_control = ggc_control.as_ref().map(|facts| crate::json::GgcControl {
                host: facts.host.clone(),
                placement: node_placement(None, Some(facts), run_asn.as_deref()),
                address: facts.address.map(|ip| ip.to_string()),
                asn: facts.asn.clone(),
                org: facts.org.clone(),
            });
            results.ggc_ip_mismatch = ggc_ip_mismatch;
        } else {
            // The control's clause rides on the same line, so the node reads
            // against a node in Google's own network instead of standing alone.
            let control_clause = ggc_control.as_ref().map_or_else(String::new, |facts| {
                msg.ggc_control
                    .replacen("{}", &sanitize_peer_text(&facts.host), 1)
                    .replacen(
                        "{}",
                        &ggc_node_text(
                            facts.asn.as_deref(),
                            node_placement(None, Some(facts), run_asn.as_deref()),
                            node_name_is_local_ru(&facts.host),
                            msg,
                        ),
                        1,
                    )
            });
            let line = match ggc.as_ref() {
                Some(m) => format!(
                    "{}: {} ({}){}\n",
                    msg.ggc_label,
                    sanitize_peer_text(&m.cluster_id),
                    ggc_node_text(
                        ggc_node_facts.as_ref().and_then(|f| f.asn.as_deref()),
                        node_placement(Some(m), ggc_node_facts.as_ref(), run_asn.as_deref()),
                        m.is_local_ru,
                        msg,
                    ),
                    control_clause,
                ),
                None => format!("{}: {}\n", msg.ggc_label, msg.ggc_unknown),
            };
            emitter.emit(&line);
            // Said right under the mapping line it belongs to: the node is the
            // right one for the address the redirector saw, and what breaks the
            // stream is that this run's own address is not that address.
            if ggc_ip_mismatch == Some(true)
                && let Some(ip) = ggc.as_ref().and_then(|m| m.client_ip)
            {
                emitter.emit(&format!(
                    "{}\n",
                    msg.ggc_ip_mismatch.replacen("{}", &ip.to_string(), 1)
                ));
            }
        }

    } else if tests.domains {
        // No public-IP echo in this run — that belongs to test 0 — but test 2
        // still probes the node the redirector named, so the redirector is asked
        // on its own budget here.
        ggc = fetch_ggc_mapping(Duration::from_secs(5)).await;
        ggc_fetched = true;
        ggc_host = ggc.as_ref().map(|m| candidate_ggc_host(&m.cluster_id));
    }
    // ── Test 1: DNS availability ──
    if tests.dns {
        if cfg.availability_servers().is_empty() {
            if !args.json {
                emitter.emit(msg.dns_servers_empty_skip);
            }
        } else {
            let report = check_dns_availability(cfg, phases.clone(), concurrency).await;
            live.finish();
            if !args.json {
                emitter.emit(&render_dns_endpoints(&report, msg));
                emitter.emit(&render_dns_availability(&report, cfg, msg));
            } else {
                let s = &report.stats;
                results.dns_availability = Some(crate::json::DnsAvailability {
                    doh_ok: s.doh_ok,
                    doh_total: s.doh_total,
                    dot_ok: s.dot_ok,
                    dot_total: s.dot_total,
                    udp_ok: s.udp_ok,
                    udp_total: s.udp_total,
                    no_ca_bundle: s.no_ca_bundle,
                    hijacked_brands: s.hijacked_brands.clone(),
                    resolvers_total: s.resolvers_total,
                    subst_sub: s.subst_sub,
                    subst_total: s.subst_total,
                    fakeip_sub: s.fakeip_sub,
                    failures: report
                        .endpoint_failures()
                        .into_iter()
                        .map(|f| crate::json::DnsEndpointFailure {
                            provider: f.provider,
                            protocol: f.kind.as_str(),
                            endpoint: f.endpoint,
                            ok: f.ok,
                            total: f.total,
                            status: f.reason.as_ref().map(|r| r.status.as_str()),
                            detail: f.reason.as_ref().map(|r| r.detail.code().into_owned()),
                        })
                        .collect(),
                });
            }
            dns_stats = Some(report.stats.clone());
        }
    }

    // ── Test 2: domains (resolve → TLS1.3 → TLS1.2 → HTTP) ──
    if tests.domains {
        // The node the redirector named rides in the same target list, with the
        // measured control beside it: test 2 is where the mapping becomes a
        // measurement instead of a note, and the pair is what the row shows.
        let controls: Vec<&str> = cfg.ggc_control_hosts.iter().map(String::as_str).collect();
        let targets = with_ggc_target(domains, &ggc_extra_targets(ggc_host.as_deref(), &controls));
        if !args.json {
            emitter.emit(&format!(
                "\n{}  {}: {} | {}: {} | {}: {}s\n\n",
                msg.domains_check_header,
                msg.targets_label,
                targets.len(),
                msg.ip_col,
                if cfg.ip_version == "ipv6" { "IPv6" } else { "IPv4" },
                msg.timeout_label,
                cfg.timeout
            ));
        }
        // Silent stub collection with its own timeout.
        let stub_ips: HashSet<IpAddr> = tokio::time::timeout(
            Duration::from_secs_f64(cfg.stub_ips_timeout),
            collect_stub_ips(cfg),
        )
        .await
        .unwrap_or_default();

        // The hosts whose endpoint serves no HTTP/3: no Initial goes out for
        // them, their cell is a dash, and the QUIC column — the live line and the
        // summary alike — counts only the rows that can answer it.
        let quic_unsupported = load_quic_unsupported_list(cfg, msg);
        let quic_total = targets
            .iter()
            .filter(|d| domains::quic_applicable(d, &quic_unsupported))
            .count();

        // Every column is on the road from the first second: the five stages are
        // pipelined per domain, so there is no stage start to announce — the line
        // reads as one progressing run, not as five that scroll away.
        if !args.json {
            live.begin_stages(
                msg.stages_label.to_string(),
                &[
                    (dpi_core::ProgressBlock::DomainDns, targets.len()),
                    (dpi_core::ProgressBlock::DomainTls13, targets.len()),
                    (dpi_core::ProgressBlock::DomainTls12, targets.len()),
                    (dpi_core::ProgressBlock::DomainHttp, targets.len()),
                    (dpi_core::ProgressBlock::DomainQuic, quic_total),
                ],
            );
        }
        let entries =
            check_domains(&targets, family, cfg, &stub_ips, &quic_unsupported, &sem, phases.clone()).await;
        live.finish();

        let stats = domain_stats(&entries);
        if !args.json {
            emitter.emit(&render_domain_table(&entries, msg));
            emitter.emit(&render_dns_resolve_notes(&entries, msg));
        } else {
            results.domain_inspection = Some(
                entries
                    .iter()
                    .map(|e| {
                        // The same cells the table draws, from the same function:
                        // a `RU CA` badge in the table and an `ok` in the document
                        // is exactly the disagreement Rule 5 exists to prevent.
                        let (http, tls12, tls13, quic, _details) =
                            dpi_core::probe::domains::build_domain_row(e);
                        crate::json::DomainRow {
                            domain: e.domain.clone(),
                            resolved: e.resolved.map(|ip| ip.to_string()),
                            http: http.as_str(),
                            http_detail: e.http.detail.clone(),
                            tls12: tls12.as_str(),
                            tls12_detail: e.t12.detail.clone(),
                            tls13: tls13.as_str(),
                            tls13_detail: e.t13.detail.clone(),
                            quic: quic.as_str(),
                            quic_detail: e.quic.detail.clone(),
                            cert_detail: e.cert_mark(),
                        }
                    })
                    .collect(),
            );
        }
        dom_stats = Some(stats);
    }

    // ── Test 3: TCP 16–20 KB ──
    if tests.tcp {
        if !args.json {
            emitter.emit(&format!(
                "\n{}  {}: {} | {}: {}s\n",
                msg.tcp16_check_title,
                msg.targets_label,
                tcp_items.len(),
                msg.timeout_label,
                cfg.fat_connect_timeout
            ));
            emitter.emit(&format!("{}\n", msg.checking_status));
        }
        let mut rows: Vec<Tcp16Row> = Vec::new();
        let tcp_tick = phases
            .as_ref()
            .map(|p| (p.on_phase)(dpi_core::PhaseId::Tcp16, tcp_items.len()));
        let mut handles = Vec::new();
        // One config for every task instead of one per target: the shipped
        // config carries the whole DNS server list, and 104 clones of it were
        // alive at once while the tasks queued on the semaphore.
        let cfg_arc = Arc::new(cfg.clone());
        for item in tcp_items {
            let item = item.clone();
            let cfg_c = Arc::clone(&cfg_arc);
            let sem_c = Arc::clone(&sem);
            let tick = tcp_tick.clone();
            handles.push(tokio::spawn(async move {
                let port = item.port;
                let sni = if port == 80 {
                    String::new()
                } else {
                    item.sni.clone().unwrap_or_else(|| cfg_c.fat_default_sni.clone())
                };
                let t0 = Instant::now();
                let (status, detail, _rtt) =
                    check_tcp_16_20(&item.ip, port, &sni, &cfg_c, &sem_c, None).await;
                let elapsed = t0.elapsed().as_secs_f64();
                let detail = tcp16_detail(detail, elapsed);
                let asn_str = item.display_asn();
                // Ticked by the probe itself, never by the collector loop: the
                // counter is a live reading and a slow target must not hold it.
                if let Some(t) = tick.as_ref() {
                    t();
                }
                (item.id, asn_str, item.provider, status, detail)
            }));
        }
        for h in handles {
            if let Ok((id, asn, provider, status, detail)) = h.await {
                rows.push(Tcp16Row { id, asn, provider, status, detail });
            }
        }
        // The verdict tally, by the classifier's own predicates: the badge is a
        // Latin label, not a contract, and no status spells "mixed". Mixed is a
        // property of the run — part of the list answered, part was cut — so it
        // is read off the two totals and drives the warning under the table. A
        // timeout is neither: the probe never learned what happened there.
        let mut ok = 0usize;
        let mut blocked = 0usize;
        for row in &rows {
            if row.status.is_ok_status() {
                ok += 1;
            } else if row.status.is_blocked() {
                blocked += 1;
            }
        }
        let mixed = ok > 0 && blocked > 0;
        tcp_summary = Some((ok, blocked, usize::from(mixed), rows.len()));
        live.finish();
        if !args.json {
            emitter.emit(&render_tcp_table(&rows, msg));
        } else {
            results.tcp16 = Some(rows.clone());
        }
    }

    // ── Test 4: white SNI ──
    if tests.sni {
        if whitelist_sni.is_empty() {
            if !args.json {
                emitter.emit(msg.whitelist_skipped);
            }
        } else {
            let port443: Vec<_> = tcp_items.iter().filter(|t| t.port == 443).collect();
            if !args.json {
                let mut asns = std::collections::HashSet::new();
                for t in &port443 {
                    let k = t.asn.trim().to_uppercase();
                    asns.insert(if k.is_empty() { t.ip.clone() } else { k });
                }
                emitter.emit(&format!(
                    "\n{}  AS: {} | {}: {} | SNI: {} | {}: {}\n",
                    msg.menu_test_sni,
                    asns.len(),
                    msg.ip_col,
                    port443.len(),
                    whitelist_sni.len(),
                    msg.batch_label,
                    cfg.sni_batch_size
                ));
                emitter.emit(&format!("{}\n", msg.phase_sni_base));
            }
            let report = run_whitelist_sni(tcp_items, whitelist_sni, cfg, &sem, phases.clone()).await;
            live.finish();
            if !args.json {
                if report.detected_as > 0 {
                    let pmsg = msg.phase_sni_parallel
                        .replacen("{}", &report.detected_as.to_string(), 1)
                        .replacen("{}", &cfg.sni_batch_size.to_string(), 1)
                        .replacen("{}", &cfg.sni_top_n.to_string(), 1);
                    emitter.emit(&format!("{}\n\n", pmsg));
                }
                emitter.emit(&render_whitelist(&report, port443.len(), msg));
            } else {
                results.whitelist_sni = Some(crate::json::WhitelistSni {
                    detected_as: report.detected_as,
                    found_as: report.found_as,
                });
            }
        }
    }

    // ── Test 5: Telegram ──
    if tests.telegram {
        let rep = run_telegram_full(cfg, phases.clone()).await;
        live.finish();
        if !args.json {
            emitter.emit(&render_telegram(&rep, msg));
        } else {
            let transfer = |t: &dpi_core::probe::telegram::TransferStats| crate::json::Transfer {
                status: t.status,
                avg_bps: t.avg_bps,
                peak_bps: t.peak_bps,
                bytes: t.bytes_total,
                drop_at_sec: t.drop_at_sec,
            };
            results.telegram = Some(crate::json::Telegram {
                verdict: rep.verdict.clone(),
                download: transfer(&rep.download),
                upload: transfer(&rep.upload),
                dc_reachable: rep.dc_reachable,
                dc_total: rep.dc_total,
            });
        }
        tg_full = Some(rep);
    }

    // ── Test 6: fingerprint / Siberian blocking (overlapping handshakes) ──
    if tests.burst {
        let settings = &burst.settings;
        // Profile-major: `burst_targets` probes every target with the first
        // shape to the end before the next shape starts, so a block one shape
        // triggers can never be read as the other's result. The simultaneity the
        // test measures is *within* a host (its N handshakes all leave together);
        // hosts inside one shape overlap like any other phase of the suite.
        let targets: Vec<BurstTarget> = burst.targets.iter().map(BurstTarget::new).collect();
        // No banner and no header block: the test says what it is doing on one
        // live line that names the shape currently on the wire and how far the
        // run has got, and nothing else is printed until the table.
        let line = BurstLine { live: Arc::clone(&live), msg: *msg };
        let trace = TraceObserver::new(args.trace.as_deref(), msg);
        let observers = Observers {
            line: (!args.json && std::io::stderr().is_terminal()).then_some(&line),
            trace: trace.as_ref(),
        };
        let reports = burst_targets(cfg, &targets, settings, concurrency, &observers).await;
        if !args.json && std::io::stderr().is_terminal() {
            live.finish();
        }

        if !args.json {
            emitter.emit(&render_burst_table(&reports, settings, msg));
        } else {
            let domains_wire: Vec<crate::json::BurstDomain> = reports
                .iter()
                .map(|report| crate::json::BurstDomain {
                    domain: report.domain.clone(),
                    resolved: report.resolved.map(|ip| ip.to_string()),
                    profiles: report
                        .profiles
                        .iter()
                        .map(|profile| {
                            let failed = profile.attempts.iter().find(|a| !answered_status(a.status));
                            let stat = crate::json::BurstProfile {
                                answered: profile.answered(),
                                attempts: profile.attempts.len(),
                                statuses: profile.attempts.iter().map(|a| a.status.as_str()).collect(),
                                detail: failed.map(|a| a.detail.clone()).unwrap_or(Detail::None),
                            };
                            (profile.fingerprint.code().to_string(), stat)
                        })
                        .collect(),
                })
                .collect();
            results.fingerprint_burst = Some(crate::json::FingerprintBurst {
                attempts: settings.attempts,
                // A QUIC round has one version to offer, so the axis the operator
                // left on the command line is not what ran: the report says the
                // truth rather than the setting (`BurstAlpn::is_quic`).
                tls: if settings.alpn.is_quic() {
                    "1.3".to_string()
                } else {
                    settings.tls.code().to_string()
                },
                alpn: settings.alpn.token().to_string(),
                timeout_secs: settings.timeout.as_secs(),
                gap_ms: settings.launch_gap.as_millis() as u64,
                profiles: settings.profiles.iter().map(|f| f.code().to_string()).collect(),
                variant: settings.variant.as_ref().map(HelloVariant::name),
                domains: domains_wire,
            });
        }
    }

    // ── Test 8: the delivery node's throughput ──
    if tests.speed {
        match mint(cfg, &sem).await {
            Ok(source) => {
                let mut targets = Vec::with_capacity(2);
                if let Some(ip) = dpi_core::probe::domains::resolve_ip(&source.host, family).await {
                    targets.push(SpeedTarget {
                        host: source.host.clone(),
                        address: Some(ip),
                        node: SpeedNode::UrlNode,
                        name: None,
                    });
                }
                // The cluster the redirector names is the second address of the
                // same hostname: a node of another network answers 400, so only
                // an address of this cluster can be measured under the URL's
                // own SNI. Reuse the mapping if test 0 or test 2 already asked
                // the redirector; otherwise ask on the same 5 s budget.
                let mapped_host = if ggc_fetched {
                    ggc_host.clone()
                } else {
                    fetch_ggc_mapping(Duration::from_secs(5))
                        .await
                        .map(|m| candidate_ggc_host(&m.cluster_id))
                };
                if let Some(node_host) = mapped_host
                    && let Some(ip) = dpi_core::probe::domains::resolve_ip(&node_host, family).await
                {
                    let already = targets.first().and_then(|t| t.address) == Some(ip);
                    if !already {
                        targets.push(SpeedTarget {
                            host: source.host.clone(),
                            address: Some(ip),
                            node: SpeedNode::MappedCluster,
                            name: None,
                        });
                    }
                }
                // The steering named one node; its siblings answer to the same
                // cluster under other indexes (`rr1---…`, `rr2---…`). Resolving
                // them costs a handful of DNS queries and no traffic to the
                // addresses, so it runs before the walk — which then skips
                // whatever the names already found.
                for target in named_targets(&source, family).await {
                    if !targets.iter().any(|known| known.address == target.address) {
                        targets.push(target);
                    }
                }
                // The walk asks the rest of the node's block: the signed URL
                // is bound to the cluster, not to an address, so a node of
                // this cluster serves it and a node of another network
                // answers 400. Off unless the operator set GGC_SCAN_PREFIX —
                // it is a scan, and a scan is theirs to ask for.
                let mut scan = None;
                if cfg.ggc_scan_prefix > 0
                    && let Some(base) = targets.first().and_then(|target| target.address)
                {
                    let skip: Vec<std::net::IpAddr> = targets
                        .iter()
                        .filter_map(|target| target.address)
                        .collect();
                    scan = scan_cluster(cfg, &source, base, cfg.ggc_scan_prefix, &skip, &sem).await;
                    if let Some(report) = &scan {
                        targets.extend(report.targets.iter().cloned());
                    }
                }
                let mut rows = Vec::with_capacity(targets.len());
                for target in &targets {
                    rows.push((target.clone(), measure(cfg, &source, target, &sem).await));
                }
                if !args.json {
                    emitter.emit(&render_ggc_speed(&source, &rows, scan.as_ref(), msg));
                } else {
                    results.ggc_speed = Some(crate::json::GgcSpeed {
                        host: source.host.clone(),
                        itag: source.itag,
                        content_length: source.content_length,
                        scan: scan.as_ref().map(|report| crate::json::GgcScan {
                            prefix: report.prefix.clone(),
                            scanned: report.scanned,
                            nodes: report.targets.len(),
                            complete: report.complete,
                        }),
                        nodes: rows
                            .iter()
                            .map(|(target, attempt)| crate::json::GgcSpeedNode {
                                address: target.address.map(|a| a.to_string()),
                                node: target.node.token(),
                                status: attempt.status.as_str(),
                                detail: attempt.detail.clone(),
                                bytes: attempt.bytes,
                                ttfb_ms: attempt.ttfb_ms,
                                ms: attempt.ms,
                                mb_per_sec: attempt.mb_per_sec(),
                                location: attempt.location_host.clone(),
                                name: target.name.clone(),
                            })
                            .collect(),
                    });
                }
            }
            Err(error) => {
                // No URL means no measurement at all; the run says why and
                // carries on, the same way a dead mapping endpoint does.
                let safe_error = sanitize_peer_text(&error.to_string());
                tracing::warn!("GGC speed: {safe_error}");
                if !args.json {
                    emitter.emit(&format!("{}: {safe_error}\n", msg.ggc_speed_unavailable));
                }
            }
        }
    }

    // ── Test 7: legend ──
    if tests.legend && !args.json {
        emitter.emit(&legend_text(lang, msg));
    }

    // ── Summary ──
    if !args.json {
        let summary = render_summary(
            &SummaryData {
                run_dns: tests.dns,
                dns: dns_stats.as_ref(),
                domains: dom_stats.as_ref(),
                tcp: tcp_summary,
                run_telegram: tests.telegram,
                telegram: tg_full.as_ref(),
            },
            msg,
        );
        if !summary.is_empty() {
            emitter.emit(&summary);
        }
    }

    if args.json {
        let payload = crate::json::Report {
            schema_version: crate::json::SCHEMA_VERSION,
            version: env!("CARGO_PKG_VERSION"),
            profile: profile.code(),
            domain_preset: preset_token(args),
            tls_fingerprint: TlsFingerprint::from_config(cfg).code().to_string(),
            results,
        };
        match serde_json::to_string_pretty(&payload) {
            Ok(text) => {
                println!("{}", text);
                if let Some(out_path) = &args.output {
                    // The document is already on stdout, so a failed save is a warning
                    // and not a fatal error — but it cannot be silent: `--json` is the
                    // mode nobody watches, and a script that asked for the file will
                    // assume it is there. Same message as the interactive export
                    // (`tui/screens/post_run.rs`), on stderr, so stdout stays
                    // byte-identical.
                    if let Err(err) = std::fs::write(out_path, &text) {
                        eprintln!("{}", msg.report_save_fail.replace("{}", &err.to_string()));
                    }
                }
            }
            Err(err) => {
                eprintln!("JSON serialization error: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::get_messages;

    fn targets_arg(domain: &[&str], domains: Option<&std::path::Path>) -> CliArgs {
        CliArgs {
            domain: domain.iter().map(|d| d.to_string()).collect(),
            domains: domains.map(|p| p.to_string_lossy().into_owned()),
            ..CliArgs::default()
        }
    }

    /// A list the operator named *is* the run's target set, so an empty one is
    /// refused. It used to come back as `Ok(vec![])`: the run then probed
    /// nothing, printed a report of nothing and exited zero — which an operator
    /// reads as "nothing was blocked".
    #[test]
    fn an_empty_named_target_list_is_an_error() {
        let msg = get_messages(Language::En);
        let cfg = AppConfig::default();
        let profile = RegionProfile::Ru;

        // `-d ""` and `-d "   "`: `clean_domain` keeps neither.
        let err = load_domains(&targets_arg(&["", "   "], None), &cfg, profile, dpi_core::config::DomainPreset::Default, &msg).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(err.to_string().contains("-d"), "the failed flag is named: {err}");

        // `--domains` on a file that reads but holds no domain (comments and
        // blank lines only) is the same empty run.
        let path = std::env::temp_dir().join("dpi-detector-empty-domains.txt");
        std::fs::write(&path, "# only a comment\n\n").unwrap();
        let err = load_domains(&targets_arg(&[], Some(&path)), &cfg, profile, dpi_core::config::DomainPreset::Default, &msg).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(
            err.to_string().contains("dpi-detector-empty-domains.txt"),
            "the failed file is named: {err}"
        );

        // A path that cannot be read keeps the OS error kind — the path is
        // folded into the message, and `main.rs` maps the kind to exit code 2.
        let missing = std::path::Path::new("/no/such/domains.txt");
        let err = load_domains(&targets_arg(&[], Some(missing)), &cfg, profile, dpi_core::config::DomainPreset::Default, &msg).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert!(err.to_string().contains("/no/such/domains.txt"), "the failed file is named: {err}");

        // An entry that does clean is still the run's list: the check rejects an
        // empty result, not a list with anything left in it.
        let kept = load_domains(&targets_arg(&["Example.COM/some/path", "   "], None), &cfg, profile, dpi_core::config::DomainPreset::Default, &msg).unwrap();
        assert_eq!(kept, vec!["example.com".to_string()]);
    }

    /// The `results.ggc_ip_mismatch` predicate: `Some(true)` is the only value
    /// it ever produces, which is what makes the key mean "measured and
    /// different" — absent (`None`) covers both "no mapping" and "the mapping
    /// said nothing about the address".
    #[test]
    fn ggc_mismatch_is_only_true_when_both_addresses_differ() {
        let mapping = |ip: Option<&str>| GgcMapping {
            client_ip: ip.map(|s| s.parse::<IpAddr>().unwrap()),
            cluster_id: "example-iar2".to_string(),
            prefix: "198.51.100.0/22".to_string(),
            is_local_ru: true,
        };
        let run = "203.0.113.7".parse::<Ipv4Addr>().unwrap();

        // Both addresses known and the same: the mapping is about this run.
        assert_eq!(ggc_address_mismatch(Some(run), Some(&mapping(Some("203.0.113.7")))), None);
        // Both known and different: the split-routing case the warning names.
        assert_eq!(ggc_address_mismatch(Some(run), Some(&mapping(Some("198.51.100.9")))), Some(true));
        // An address on either side missing is unmeasured, never "same".
        assert_eq!(ggc_address_mismatch(None, Some(&mapping(Some("198.51.100.9")))), None);
        assert_eq!(ggc_address_mismatch(Some(run), Some(&mapping(None))), None);
        assert_eq!(ggc_address_mismatch(Some(run), None), None);
    }

    /// Test 2's extra hosts: the mapped node and the measured control beside it,
    /// each appended once and never twice. Pins the pair rule the row rests on —
    /// a run that already lists either host keeps one row of it, and the
    /// dedupe is by host, not by position.
    #[test]
    fn the_control_node_rides_beside_the_mapped_one_once_each() {
        let domains = vec!["youtube.com".to_string()];
        let node = "r1.mts-msk1.googlevideo.com";
        let control = "r1.control-example.googlevideo.com";

        assert_eq!(
            with_ggc_target(&domains, &[node, control]),
            vec!["youtube.com".to_string(), node.to_string(), control.to_string()]
        );
        // Already targets of the run: one row each, not two.
        let with_both = vec![node.to_string(), control.to_string()];
        assert_eq!(with_ggc_target(&with_both, &[node, control]), with_both);
        // The control already a target of the run, our node not: the node is
        // added and the control stays one row.
        let with_control = vec![control.to_string()];
        assert_eq!(
            with_ggc_target(&with_control, &[node, control]),
            vec![control.to_string(), node.to_string()]
        );
        // No GGC hosts at all: the list as it came in.
        assert_eq!(with_ggc_target(&domains, &[]), domains);
    }

    /// What test 2 adds, and when: the control is the counterpart of our node's
    /// row, so a mapping that named nothing adds neither. Pins the failure the
    /// standalone control would be — a "global PoP" row with nothing to contrast
    /// it against, which is the mapping's `unknown` case.
    #[test]
    fn the_control_is_added_only_beside_a_named_node() {
        let node = "r1.mts-msk1.googlevideo.com";
        let control = "r1.control-example.googlevideo.com";
        assert_eq!(ggc_extra_targets(Some(node), &[control]), vec![node, control]);
        assert_eq!(ggc_extra_targets(None, &[control]), Vec::<&str>::new());
    }

    /// The line's two readings of a node: by the address when the ASN is known
    /// (placement plus `AS<n>`), by the name otherwise, in the strings the line
    /// has always printed. Pins that the fallback wording survives the address
    /// rule and that the two are never printed at once — they can disagree, and
    /// a line saying both would leave the reader to pick.
    #[test]
    fn the_node_description_is_the_address_or_the_name_but_not_both() {
        let msg = get_messages(Language::En);

        // Address known: the placement and the AS.
        assert_eq!(
            ggc_node_text(Some("64500"), GgcPlacement::Local, false, &msg),
            "local cache, AS64500"
        );
        assert_eq!(
            ggc_node_text(Some("15169"), GgcPlacement::Global, true, &msg),
            "global PoP, AS15169"
        );
        assert_eq!(
            ggc_node_text(Some("8359"), GgcPlacement::Other, true, &msg),
            "other network, AS8359"
        );
        // No ASN: the name's own verdict, in the original wording, whatever the
        // placement function made of it.
        assert_eq!(ggc_node_text(None, GgcPlacement::Local, true, &msg), "local RU cache");
        assert_eq!(ggc_node_text(None, GgcPlacement::Other, false, &msg), "foreign PoP");
    }

    /// The placement the report carries for each half of the pair: the mapped
    /// node from the mapping's name verdict, the control from its own host name,
    /// and the run's ASN deciding both when the facts answered.
    #[test]
    fn the_pair_is_placed_by_address_and_falls_back_by_name() {
        let mapping = GgcMapping {
            client_ip: Some("203.0.113.7".parse().expect("an IPv4 address")),
            cluster_id: "example-iar2".to_string(),
            prefix: "198.51.100.0/22".to_string(),
            is_local_ru: true,
        };
        let node = GgcNodeFacts {
            host: "r1.mts-msk1.googlevideo.com".to_string(),
            address: Some("192.0.2.76".parse().expect("an IPv4 address")),
            asn: Some("64500".to_string()),
            org: Some("PROVIDER-AS".to_string()),
        };
        let control = GgcNodeFacts {
            host: "r1.control-example.googlevideo.com".to_string(),
            address: Some("203.0.113.129".parse().expect("an IPv4 address")),
            asn: Some("15169".to_string()),
            org: Some("GOOGLE".to_string()),
        };

        // Both answered and the run's own AS is known: the addresses decide —
        // the node is in the run's own AS, the control in Google's network.
        assert_eq!(node_placement(Some(&mapping), Some(&node), Some("64500")), GgcPlacement::Local);
        assert_eq!(node_placement(None, Some(&control), Some("64500")), GgcPlacement::Global);
        // The run's own ASN missing — test 0 out of the run: Google's AS still
        // places the control, because that fact needs no second side, while the
        // node's AS alone says nothing and the mapping's name verdict stands.
        assert_eq!(node_placement(Some(&mapping), Some(&node), None), GgcPlacement::Local);
        assert_eq!(node_placement(None, Some(&control), None), GgcPlacement::Global);
        // No facts at all (nothing resolved, or the deadline ran out): the
        // mapping's verdict for the node, the control's own host name for the
        // control — and the control's name is not local, so it stays unplaced.
        assert_eq!(node_placement(Some(&mapping), None, Some("64500")), GgcPlacement::Local);
        assert_eq!(node_placement(None, None, Some("64500")), GgcPlacement::Other);
    }

    /// The control's name is not local, so its placement is the address's answer
    /// and not the name's: the control is in Google's own network, which the
    /// tables cannot read out of its name.
    #[test]
    fn the_control_is_placed_by_its_address_not_its_name() {
        let control = "r1.control-example.googlevideo.com";
        assert!(!node_name_is_local_ru(control));
        assert_eq!(placement(Some("15169"), Some("64500"), node_name_is_local_ru(control)), GgcPlacement::Global);
    }

    /// The screen-skip rule is driven by a table, so the table has to name every
    /// flag the parser builds: one added without a row here would leave the
    /// settings screen in front of the run that named it.
    #[test]
    fn every_burst_flag_is_in_the_axes_table() {
        let msg = get_messages(Language::En);
        let mut declared: Vec<String> = crate::args::command(&msg)
            .get_arguments()
            .map(|arg| format!("--{}", arg.get_id()))
            .filter(|flag| flag.starts_with("--burst"))
            .collect();
        let mut listed: Vec<String> = BURST_AXES.iter().map(|(flag, _)| flag.to_string()).collect();
        declared.sort();
        listed.sort();
        assert_eq!(declared, listed, "a test-6 flag outside the table brings the screen back");
    }

    /// A bare `-t 6` asks — it is the one form that has nothing to go on — and any
    /// single axis is enough to start without the screen.
    #[test]
    fn a_named_axis_skips_the_settings_screen() {
        assert!(!burst_axes_given(&CliArgs::default()), "a bare `-t 6` still asks");
        let one_axis = [
            CliArgs { burst: Some(10), ..CliArgs::default() },
            CliArgs { burst_timeout: Some(8), ..CliArgs::default() },
            CliArgs { burst_gap: Some(20), ..CliArgs::default() },
            CliArgs { burst_profiles: Some("chrome146".to_string()), ..CliArgs::default() },
            CliArgs { burst_tls: Some("1.3".to_string()), ..CliArgs::default() },
            CliArgs { burst_alpn: Some("h2".to_string()), ..CliArgs::default() },
            CliArgs { burst_variant: Some("+grease".to_string()), ..CliArgs::default() },
        ];
        assert_eq!(one_axis.len(), BURST_AXES.len(), "one case per axis");
        for args in one_axis {
            assert!(burst_axes_given(&args), "{args:?}");
        }
        // `--trace` records a run, it does not describe one: the screen still asks.
        assert!(!burst_axes_given(&CliArgs { trace: Some(String::new()), ..CliArgs::default() }));
    }

    /// An explicit `--tcp16` file that parses to zero targets must return `Err`
    /// instead of silently falling back to the embedded targets and probing
    /// hosts the operator never asked for.
    #[test]
    fn an_empty_explicit_tcp16_file_is_an_error() {
        let cfg = AppConfig::default();
        let path = std::env::temp_dir().join(format!(
            "dpi-detector-empty-tcp16-{}.json",
            std::process::id()
        ));
        std::fs::write(&path, "[]").unwrap();
        let args = CliArgs {
            tcp16: Some(path.to_string_lossy().into_owned()),
            ..CliArgs::default()
        };
        let err = load_tcp16_targets(&args, &cfg).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(
            err.to_string().contains("dpi-detector-empty-tcp16-"),
            "the failed file is named: {err}"
        );

        let missing = CliArgs {
            tcp16: Some("/no/such/tcp16.json".to_string()),
            ..CliArgs::default()
        };
        let err = load_tcp16_targets(&missing, &cfg).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert!(err.to_string().contains("/no/such/tcp16.json"), "{err}");
    }

    /// `--trace` lines must strip `\r`, `\n`, and terminal escape sequences
    /// from domain and peer-derived detail text so a peer cannot forge extra
    /// trace lines or inject terminal escapes.
    #[test]
    fn trace_observer_sanitizes_domain_and_detail() {
        use std::sync::Mutex;

        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().expect("lock").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let buf = Arc::new(Mutex::new(Vec::new()));
        let observer = TraceObserver {
            out: Mutex::new(TraceWriter::spawn(Box::new(SharedBuf(Arc::clone(&buf))))),
            round: Mutex::new((0, 1)),
        };
        let report = BurstProfileReport {
            fingerprint: TlsFingerprint::Rustls,
            attempts: vec![dpi_core::probe::burst::BurstAttempt {
                status: dpi_core::classify::DpiStatus::TlsErr,
                detail: Detail::Other("bad\r\nforged\x1b]0;PWNED\x07line".to_string()),
                ms: 42,
            }],
        };
        observer.host_probed(TlsFingerprint::Rustls, "evil\r\n\x1b[2J.example", &report);
        drop(observer);

        let text = String::from_utf8(buf.lock().expect("lock").clone()).expect("utf8");
        assert_eq!(text.lines().count(), 1, "control newlines must not forge trace lines:\n{text:?}");
        assert!(!text.contains('\r'), "CR must be stripped: {text:?}");
        assert!(!text.contains('\x1b'), "ESC must be stripped: {text:?}");
        assert!(!text.contains("PWNED"), "OSC payload must be stripped: {text:?}");
        assert!(text.contains("evil.example"), "{text:?}");
    }
}

