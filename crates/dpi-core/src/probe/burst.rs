//! Test 6: repeated-attempt stress per SNI.
//!
//! Reproduces the class of throttling where a handful of connections with one
//! fingerprint makes a site unreachable for a while: every attempt is its own
//! TCP connection carrying a full (non-resumed) ClientHello of the selected
//! profile, and then one `GET /` over whatever protocol the handshake
//! negotiated. What the test reports is how many of the N came back whole and
//! the classified verdict of each that did not.
//!
//! The attempts of a round are **launched a gap apart and overlap**: the trigger
//! this test reproduces watches a rate (several connection attempts inside a
//! window of a few hundred milliseconds), so attempts spread over the length of a
//! slow link never reach it — but a round fired at a single instant is answered
//! before the block can land, letting all of them through and hiding the block
//! until the next run. How long that gap is, is a setting
//! ([`BURST_DEFAULT_LAUNCH_GAP_MS`] and the bounds beside it), and the attempt the
//! block lands on is the verdict the report shows.
//!
//! The handshake alone is not the whole story: a shape can be answered and then
//! cut, redirected or blocked the moment the request goes out, which is the
//! behaviour the test exists to catch. The request is identical for every shape
//! (the profile only changes the client's identity), so the attempts stay
//! comparable.
//!
//! The probes of test 2 answer "is this site reachable"; this one answers "does
//! the act of asking N times change the answer", which needs a fresh session per
//! attempt and the same request for every shape — the shape and the count of
//! previous attempts must be the only differences between two attempts.
//!
//! Profiles are fired **one at a time over the whole target list**: every host
//! is probed with the first shape to the end before any host sees the second.
//! Hosts inside one shape may overlap (bounded by the caller), but two shapes
//! are never in flight together — a block one shape triggers would otherwise be
//! read into the other shape's column.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::ProtocolVersion;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::classify::{
    classify_connect_error_full, classify_ssl_error, ConnectionStage, DpiProbeStream,
    DpiProbeTracker, Detail, DpiStatus, ProbeStage,
};
use crate::config::AppConfig;
use crate::net::fingerprint::{HelloVariant, TlsFingerprint};
use crate::net::connector::{DpiTlsConnector, RustlsConnector};
use crate::probe::domains::{resolve_ip, IpFamily};
use crate::net::http::check_http;
use parking_lot::Mutex;
use crate::net::tcp::dial_tcp;
use crate::net::tls::TlsProfile;

/// Port every attempt dials (the probes' TLS column uses the same one).
pub const BURST_PORT: u16 = 443;
/// Bounds of the per-round attempt count — the connections one shape fires at
/// one host, [`BURST_DEFAULT_LAUNCH_GAP_MS`] apart. One is a single connection, the
/// floor the settings row wraps around to; a hundred is the ceiling, high enough to
/// flood deliberately (crossing a rate threshold is the question the test asks) and
/// still a bound, so a mistyped `--burst` cannot turn the run into an accident.
/// The default is the sample the table is read at: ten attempts per shape per
/// host, so a rate reads in tenths and a shape that passes half the time shows
/// as that rather than as a coin flip.
pub const BURST_MIN_ATTEMPTS: usize = 1;
pub const BURST_MAX_ATTEMPTS: usize = 100;
pub const BURST_DEFAULT_ATTEMPTS: usize = 10;
/// Bounds of the delay between the starts of two consecutive attempts of one
/// round, in whole milliseconds — the knob behind `--burst-gap` and the settings
/// screen's row.
///
/// The attempts of a round overlap, and this is the setting that keeps them from
/// being a single instant. The trigger this test reproduces is a *rate* — several
/// connection attempts inside a window of a few hundred milliseconds — and a
/// round that waits for each attempt to finish before starting the next never
/// reaches that rate on anything but a fast link. Firing them all at once answers
/// the wrong question the other way round: every attempt is already established
/// by the time the block lands, so the whole round passes and the block only
/// shows up in the *next* one.
///
/// Zero is the "no gap" end — exactly that case: the whole round goes out at one
/// instant, it is answered before the block can land, and a block the run itself
/// triggered stays invisible until the next run. It is still offered, because a
/// stand that wants the round to be one instant can ask for it.
///
/// A thousand is the ceiling: ten attempts spread over nine seconds are already
/// past any window a trigger would plausibly use, so a larger gap would stop
/// measuring the rate the test is about.
///
/// The default, 20 ms, keeps a five-attempt round inside any window a trigger
/// would plausibly use (80 ms end to end), while still leaving the block room to
/// land *between* two starts — which is what makes the refusal visible in the run
/// that caused it, at the index of the attempt it landed on.
pub const BURST_MIN_LAUNCH_GAP_MS: u64 = 0;
pub const BURST_MAX_LAUNCH_GAP_MS: u64 = 1000;
pub const BURST_DEFAULT_LAUNCH_GAP_MS: u64 = 20;
/// Bounds of the per-attempt timeout, in whole seconds.
pub const BURST_MIN_TIMEOUT_SECS: u64 = 1;
pub const BURST_MAX_TIMEOUT_SECS: u64 = 60;
pub const BURST_DEFAULT_TIMEOUT_SECS: u64 = 8;

/// Which TLS the run asks for.
///
/// `Tls13And12` is the browser's own offer: Chrome, Safari and Firefox all offer
/// 1.2 and 1.3 together, so this axis sends the profile's real hello — the same
/// one tests 3 and 4 send — and then requires the answer to be 1.3
/// (`answered`). It is the default because it is the shape a browser puts on
/// the wire.
///
/// `Tls13Only` and `Tls12Only` are deliberately clients that offer one version
/// alone: a hello offering both is never answered with 1.2, so nothing else can
/// ask whether a 1.2 handshake survives on this network — and a middlebox that
/// treats a one-version hello differently from a browser's is exactly what the
/// 1.3-only axis looks for. Same trade as test 2's two columns, whose builders
/// these are. See `offer_for`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BurstTlsVersion {
    #[default]
    Tls13And12,
    Tls13Only,
    Tls12Only,
}

impl BurstTlsVersion {
    /// Canonical token for the report and the screen (rule 4, never translated).
    pub fn token(self) -> &'static str {
        match self {
            Self::Tls13And12 => "TLS 1.3+1.2",
            Self::Tls13Only => "TLS 1.3",
            Self::Tls12Only => "TLS 1.2",
        }
    }

    /// Machine value for the JSON payload and the CLI.
    pub fn code(self) -> &'static str {
        match self {
            Self::Tls13And12 => "1.3+1.2",
            Self::Tls13Only => "1.3",
            Self::Tls12Only => "1.2",
        }
    }

    /// Parses a CLI/config value. `None` for anything unknown.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim().to_ascii_lowercase();
        let value = value.trim_start_matches("tls").trim_start_matches(['v', ' ']);
        match value {
            "1.3+1.2" | "1.2+1.3" | "13+12" | "both" | "any" => Some(Self::Tls13And12),
            "1.3" | "13" => Some(Self::Tls13Only),
            "1.2" | "12" => Some(Self::Tls12Only),
            _ => None,
        }
    }
}

/// What the burst offers in ALPN.
///
/// `Http2` is the browsers' own list (`h2, http/1.1`), `Http11` asks for
/// HTTP/1.1 alone. It shapes the ClientHello (and JA4's ALPN field), and it
/// decides which client speaks the request that follows the handshake.
///
/// `H3` is not another list over the same transport: HTTP/3 runs over QUIC
/// (RFC 9114 §3), so this choice takes the round off TCP entirely — one Initial
/// per attempt on UDP 443, TLS 1.3 by construction, and the same hello edits
/// test 2's QUIC column sends. The `tls` axis is inert here and the report says
/// `1.3`, because a QUIC client has no other version to offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BurstAlpn {
    #[default]
    Http2,
    Http11,
    H3,
}

impl BurstAlpn {
    /// Canonical token for the report and the screen (rule 4, never translated).
    pub fn token(self) -> &'static str {
        match self {
            Self::Http2 => "h2",
            Self::Http11 => "http/1.1",
            Self::H3 => "h3",
        }
    }

    /// The ALPN list this choice offers, `None` meaning "the profile's own".
    pub fn offered(self) -> Option<Vec<Vec<u8>>> {
        match self {
            Self::Http2 => None,
            Self::Http11 => Some(vec![b"http/1.1".to_vec()]),
            // The QUIC hello writes `h3` into the ClientHello itself
            // (`probe::quic::quic_hello`); a TCP profile never gets this list.
            Self::H3 => Some(vec![b"h3".to_vec()]),
        }
    }

    /// True for the choice that leaves TCP: the round fires QUIC Initials.
    ///
    /// One predicate, so the two places that have to branch — the round and the
    /// report's `tls` field — cannot disagree about which transport ran.
    pub fn is_quic(self) -> bool {
        self == Self::H3
    }

    /// Parses a CLI/screen value. `None` for anything unknown.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "h2" | "http2" | "http/2" => Some(Self::Http2),
            "http1.1" | "http/1.1" | "h1" | "http" => Some(Self::Http11),
            "h3" | "http3" | "http/3" => Some(Self::H3),
            _ => None,
        }
    }
}

/// What to fire: how many overlapping handshakes, how long each may take, which
/// TLS version and ALPN they offer, and with which ClientHello shapes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurstSettings {
    /// Never zero: `clamped` raises it to `BURST_MIN_ATTEMPTS`, and a round with
    /// a hand-built zero fires that minimum rather than reporting an empty
    /// result set as if it were a measurement.
    pub attempts: usize,
    pub timeout: Duration,
    /// Delay between the starts of two consecutive attempts of one round: the
    /// later starts wait `launch_gap × index` after the first. Zero fires the
    /// whole round at one instant — see [`BURST_MIN_LAUNCH_GAP_MS`] for what that
    /// costs.
    pub launch_gap: Duration,
    /// Pinned TLS version of every handshake in the run.
    pub tls: BurstTlsVersion,
    /// ALPN list the run offers.
    pub alpn: BurstAlpn,
    /// One round per profile over the whole target list, in this order: the
    /// shapes are never interleaved, so a block triggered by one of them cannot
    /// be read as the next one's.
    pub profiles: Vec<TlsFingerprint>,
    /// One edit applied to every profile's ClientHello, so a verdict can be read
    /// against the shape it differs from in exactly one field — see
    /// [`HelloVariant`]. `None` fires the profiles as they are.
    pub variant: Option<HelloVariant>,
}

/// One host of a run: what goes into the SNI, and the address to dial when it is
/// already known (the suite's earlier phases, or a test stand).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurstTarget {
    pub domain: String,
    pub address: Option<SocketAddr>,
}

impl BurstTarget {
    /// A host that still has to be resolved when the run starts.
    pub fn new(domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            address: None,
        }
    }
}

impl Default for BurstSettings {
    fn default() -> Self {
        Self {
            attempts: BURST_DEFAULT_ATTEMPTS,
            timeout: Duration::from_secs(BURST_DEFAULT_TIMEOUT_SECS),
            launch_gap: Duration::from_millis(BURST_DEFAULT_LAUNCH_GAP_MS),
            tls: BurstTlsVersion::default(),
            alpn: BurstAlpn::default(),
            profiles: TlsFingerprint::DEFAULT_SET.to_vec(),
            variant: None,
        }
    }
}

impl BurstSettings {
    /// Clamps interactive input into the range the test stays meaningful in.
    pub fn clamped(
        attempts: usize,
        timeout_secs: u64,
        launch_gap_ms: u64,
        tls: BurstTlsVersion,
        alpn: BurstAlpn,
        profiles: Vec<TlsFingerprint>,
    ) -> Self {
        Self {
            attempts: attempts.clamp(BURST_MIN_ATTEMPTS, BURST_MAX_ATTEMPTS),
            timeout: Duration::from_secs(timeout_secs.clamp(BURST_MIN_TIMEOUT_SECS, BURST_MAX_TIMEOUT_SECS)),
            launch_gap: Duration::from_millis(
                launch_gap_ms.clamp(BURST_MIN_LAUNCH_GAP_MS, BURST_MAX_LAUNCH_GAP_MS),
            ),
            tls,
            alpn,
            profiles: if profiles.is_empty() {
                TlsFingerprint::DEFAULT_SET.to_vec()
            } else {
                profiles
            },
            variant: None,
        }
    }
}

/// What every attempt of one round shares: the shape being fired, the axis it
/// asks for, and the config the request phase reads its timeouts from.
#[derive(Clone)]
struct Round {
    fingerprint: TlsFingerprint,
    axis: BurstTlsVersion,
    /// Shared, never copied: an `AppConfig` carries the whole DNS server list,
    /// and a deep clone per profile × target piles up hundreds of thousands of
    /// allocations per run while the tasks wait on the gate — the same reason
    /// `probe/whitelist.rs` holds one `Arc<AppConfig>` for every probe task.
    cfg: Arc<AppConfig>,
}

/// One attempt — handshake then `GET /`: its verdict, why, and how long it took.
#[derive(Debug, Clone)]
pub struct BurstAttempt {
    pub status: DpiStatus,
    pub detail: Detail,
    pub ms: u64,
}

/// Every attempt of one profile against one host.
#[derive(Debug, Clone)]
pub struct BurstProfileReport {
    pub fingerprint: TlsFingerprint,
    pub attempts: Vec<BurstAttempt>,
}

impl BurstProfileReport {
    /// Attempts that came back whole: the handshake was answered *and* the
    /// request returned something the probes call OK — over QUIC, the Initial was
    /// answered with a ServerHello or an authenticated Retry
    /// ([`answered_status`]). A row that handshook and then got nothing back is a
    /// lost attempt, not an answered one.
    pub fn answered(&self) -> usize {
        self.attempts.iter().filter(|a| answered_status(a.status)).count()
    }

    /// Attempts that got nothing back.
    pub fn lost(&self) -> usize {
        self.attempts.len() - self.answered()
    }

    /// Mean duration of the attempts this profile answered, in whole
    /// milliseconds — the number the table prints beside `M/N`.
    ///
    /// The mean is over the attempts the ratio counts, so the two describe one
    /// set: a cell reads "how many came back, and how fast". A lost attempt's
    /// duration is the window it waited out, which would read as a response time
    /// it never got, and a profile that answered none has no mean at all.
    pub fn avg_ms(&self) -> Option<u64> {
        let (sum, count) = self
            .attempts
            .iter()
            .filter(|a| answered_status(a.status))
            .fold((0u64, 0u64), |(sum, count), a| (sum + a.ms, count + 1));
        (count > 0).then(|| sum / count)
    }

    /// Every failure of this profile, grouped by the status it produced: most
    /// frequent first, ties in the order the statuses were first seen, empty
    /// when nothing failed. Grouping by status is what a row displays — the
    /// detail behind it stays in the JSON.
    pub fn failure_counts(&self) -> Vec<(DpiStatus, usize)> {
        group_failures(self.attempts.iter().map(|a| a.status))
    }
}

/// True for a verdict that means "the endpoint did what this round asked".
///
/// [`DpiStatus::Ok`] is the TCP answer and [`DpiStatus::QuicOk`] the QUIC one — a
/// ServerHello, or a Retry whose integrity tag checked out. A QUIC status can
/// only come from a QUIC round, so one predicate serves both transports and the
/// table's `M/N` reads the same in either mode. Without it a working h3 round
/// printed `0/3` and listed its own `OK` among the failures.
pub fn answered_status(status: DpiStatus) -> bool {
    status.is_ok_status() || status == DpiStatus::QuicOk
}

/// The failures among `statuses`, grouped by status and ordered the way every
/// detail row reads them: most frequent first. The sort is stable, so two
/// statuses with the same count keep the order they were first seen in and the
/// same input always renders the same row.
pub fn group_failures(statuses: impl Iterator<Item = DpiStatus>) -> Vec<(DpiStatus, usize)> {
    let mut counts: Vec<(DpiStatus, usize)> = Vec::new();
    for status in statuses.filter(|s| !answered_status(*s)) {
        match counts.iter_mut().find(|(seen, _)| *seen == status) {
            Some(entry) => entry.1 += 1,
            None => counts.push((status, 1)),
        }
    }
    counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    counts
}

/// One host: its resolved address (when resolution worked) and one report per
/// profile that was fired at it.
#[derive(Debug, Clone)]
pub struct BurstReport {
    pub domain: String,
    pub resolved: Option<IpAddr>,
    pub profiles: Vec<BurstProfileReport>,
}

impl BurstReport {
    pub fn total(&self) -> usize {
        self.profiles.iter().map(|p| p.attempts.len()).sum()
    }

    pub fn answered(&self) -> usize {
        self.profiles.iter().map(|p| p.answered()).sum()
    }

    pub fn lost(&self) -> usize {
        self.total() - self.answered()
    }

    /// A host that lost at least one attempt in any profile.
    pub fn has_losses(&self) -> bool {
        self.profiles.iter().any(|p| p.lost() > 0)
    }

    /// Every failure of this host across every profile, grouped by status and
    /// ordered like a detail row: most frequent first, ties in the order the
    /// statuses were first seen, empty when every attempt was answered.
    pub fn failure_counts(&self) -> Vec<(DpiStatus, usize)> {
        group_failures(self.profiles.iter().flat_map(|p| p.attempts.iter()).map(|a| a.status))
    }
}

/// Follows a burst round by round. The runner draws its live line from this;
/// the no-op implementation below lets tests and library callers ignore it.
pub trait BurstObserver {
    /// A profile round starts: `index` (0-based) of `total` shapes is about to
    /// be fired at `hosts` resolved targets.
    fn round_started(
        &self,
        _fingerprint: TlsFingerprint,
        _index: usize,
        _total: usize,
        _hosts: usize,
    ) {
    }

    /// One host finished its round, answered or not.
    fn host_finished(&self) {}

    /// One host's round landed, with every attempt it produced.
    ///
    /// The live line counts hosts and ignores this; a trace prints the attempts
    /// the moment they exist, which is what turns "SAFARI 0/4" into a status and
    /// a millisecond count per attempt. A caller that wants neither implements
    /// nothing.
    fn host_probed(
        &self,
        _fingerprint: TlsFingerprint,
        _domain: &str,
        _report: &BurstProfileReport,
    ) {
    }
}

impl BurstObserver for () {}

/// Fires every profile at every target, one profile at a time.
///
/// The outer loop is the profile: all targets are probed with the first shape,
/// then all of them with the second, and so on. Targets inside one shape run
/// concurrently, `concurrency` at a time like the rest of the suite, so a round
/// takes about as long as its slowest host — what must not happen is two shapes
/// being in flight together, because a block one of them triggers would then be
/// read as the other's result.
pub async fn burst_targets(
    cfg: &AppConfig,
    targets: &[BurstTarget],
    settings: &BurstSettings,
    concurrency: usize,
    observer: &dyn BurstObserver,
) -> Vec<BurstReport> {
    let gate = Arc::new(Semaphore::new(concurrency.max(1)));
    // One config for every profile × target task instead of one per task: each
    // deep clone carries the whole DNS server list, and the clones pile up
    // while the tasks wait on the gate. Override `timeout` with the burst
    // setting once here so `check_http` honors `settings.timeout` too.
    let mut cfg = cfg.clone();
    cfg.timeout = settings.timeout.as_secs_f64();
    let cfg = Arc::new(cfg);
    let addresses = resolve_targets(&cfg, targets, &gate).await;
    let mut reports: Vec<BurstReport> = targets
        .iter()
        .zip(&addresses)
        .map(|(target, address)| BurstReport {
            domain: target.domain.clone(),
            resolved: address.map(|address| address.ip()),
            profiles: Vec::new(),
        })
        .collect();

    // Unresolved hosts are not probed, so they must not count towards the
    // round's total either.
    let hosts = addresses.iter().filter(|address| address.is_some()).count();
    for (index, &fingerprint) in settings.profiles.iter().enumerate() {
        observer.round_started(fingerprint, index, settings.profiles.len(), hosts);
        let mut rounds = JoinSet::new();
        for (index, target) in targets.iter().enumerate() {
            let Some(address) = addresses[index] else {
                continue;
            };
            let domain = target.domain.clone();
            let settings = settings.clone();
            let gate = Arc::clone(&gate);
            let cfg = Arc::clone(&cfg);
            rounds.spawn(async move {
                let _permit = crate::probe::permit(&gate).await;
                let report = burst_profile(&address, &domain, fingerprint, &settings, &cfg).await;
                (index, report)
            });
        }
        while let Some(joined) = rounds.join_next().await {
            observer.host_finished();
            if let Ok((index, report)) = joined {
                observer.host_probed(fingerprint, &targets[index].domain, &report);
                reports[index].profiles.push(report);
            }
        }
    }

    reports
}

/// Resolves every target that came without an address, so the profile rounds
/// share one lookup per host instead of repeating it for every shape.
async fn resolve_targets(
    cfg: &Arc<AppConfig>,
    targets: &[BurstTarget],
    gate: &Arc<Semaphore>,
) -> Vec<Option<SocketAddr>> {
    let mut addresses: Vec<Option<SocketAddr>> = vec![None; targets.len()];
    let mut lookups = JoinSet::new();
    for (index, target) in targets.iter().enumerate() {
        if let Some(address) = target.address {
            addresses[index] = Some(address);
            continue;
        }
        let domain = target.domain.clone();
        let cfg = Arc::clone(cfg);
        let gate = Arc::clone(gate);
        lookups.spawn(async move {
            let _permit = crate::probe::permit(&gate).await;
            let address = resolve_ip(&domain, IpFamily::from_config(&cfg.ip_version))
                .await
                .map(|ip| SocketAddr::new(ip, BURST_PORT));
            (index, address)
        });
    }
    while let Some(joined) = lookups.join_next().await {
        if let Ok((index, address)) = joined {
            addresses[index] = address;
        }
    }
    addresses
}

/// One profile's round against one address: the first attempt goes out at once
/// and every next one [`BurstSettings::launch_gap`] later, so the whole round
/// overlaps without being a single instant.
///
/// Overlapping is the measurement. The attempts have to be close enough together
/// to reach the rate a throttling trigger watches for — on a slow link, a round
/// that waits for each attempt to finish never gets there — and far enough apart
/// that the block, once triggered, lands *between* two starts instead of after
/// all of them. Three attempts is the shortest run that can show it: the first
/// two answer, the third is refused, and `M/N` reads 2.
///
/// With [`BurstAlpn::H3`] the same overlap runs over QUIC — see `quic_profile`.
pub async fn burst_profile(
    addr: &SocketAddr,
    domain: &str,
    fingerprint: TlsFingerprint,
    settings: &BurstSettings,
    cfg: &Arc<AppConfig>,
) -> BurstProfileReport {
    // HTTP/3 is QUIC, so this round never builds a TLS profile: the offer, the
    // hello edits and the verdicts all belong to `probe::quic`.
    if settings.alpn.is_quic() {
        return quic_profile(addr, domain, fingerprint, settings).await;
    }
    let mut profile = offer_for(settings.tls, fingerprint);
    if let Some(alpn) = settings.alpn.offered() {
        profile = profile.alpn(alpn);
    }
    // Ensure direct callers of `burst_profile` also honor `settings.timeout`
    // inside `check_http`, avoiding a clone when `burst_targets` already set it.
    let target_timeout = settings.timeout.as_secs_f64();
    let round_cfg = if (cfg.timeout - target_timeout).abs() > f64::EPSILON {
        let mut c = (**cfg).clone();
        c.timeout = target_timeout;
        Arc::new(c)
    } else {
        Arc::clone(cfg)
    };
    let round = Arc::new(Round { fingerprint, axis: settings.tls, cfg: round_cfg });

    run_round(*addr, domain, fingerprint, settings, |spec| {
        // A connector per attempt, not per round. The `ClientConfig` owns the
        // session-ticket store, so one shared connector lets the third attempt
        // resume the session the first one opened — and a resumed hello carries a
        // PSK and a different extension set, which is not the shape this round
        // claims to measure. `create_tls_config` documents the same reasoning for
        // the probes: a private store per connection is what keeps one probe's
        // ticket out of the next probe's ClientHello.
        let profile = profile.clone();
        let round = Arc::clone(&round);
        async move {
            let connector = RustlsConnector::with_variant(profile, spec.variant.as_ref());
            match connect_attempt(spec.addr, spec.limit).await {
                Ok((stream, tracker)) => {
                    handshake_attempt(&connector, &spec.domain, stream, tracker, spec.limit, &round)
                        .await
                }
                // A dial that never came up is this attempt's whole result.
                Err(attempt) => attempt,
            }
        }
    })
    .await
}

/// One profile's round over QUIC: the same overlap as the TCP round, one attempt
/// per slot, and the window the operator set for each.
///
/// The verdicts are the QUIC column's own (`probe::quic`), so a round reads
/// `ok`/`closed`/`spoof`/`timeout` in the words that column prints — one physics,
/// one vocabulary. The attempt carries the column's retransmit ladder
/// ([`crate::probe::quic::attempt_once`]), truncated by the operator's window
/// rather than stretching it: without the repeat, a host that answers only a
/// repeated flight reads as `TIMEOUT` — a verdict about our own probe.
async fn quic_profile(
    addr: &SocketAddr,
    domain: &str,
    fingerprint: TlsFingerprint,
    settings: &BurstSettings,
) -> BurstProfileReport {
    run_round(*addr, domain, fingerprint, settings, |spec| async move {
        let started = Instant::now();
        let (status, detail) = crate::probe::quic::attempt_once(
            spec.addr,
            &spec.domain,
            spec.fingerprint,
            spec.limit,
            spec.variant.as_ref(),
        )
        .await;
        BurstAttempt { status, detail, ms: started.elapsed().as_millis() as u64 }
    })
    .await
}

/// Shared per-attempt context handed to each round's attempt builder.
struct AttemptSpec {
    addr: SocketAddr,
    domain: Arc<str>,
    fingerprint: TlsFingerprint,
    limit: Duration,
    variant: Option<HelloVariant>,
}

/// Runs one profile's round: schedules overlapping attempts spaced
/// [`BurstSettings::launch_gap`] apart and collects their verdicts in launch
/// order.
async fn run_round<F, Fut>(
    addr: SocketAddr,
    domain: &str,
    fingerprint: TlsFingerprint,
    settings: &BurstSettings,
    mut make_attempt: F,
) -> BurstProfileReport
where
    F: FnMut(AttemptSpec) -> Fut,
    Fut: Future<Output = BurstAttempt> + Send + 'static,
{
    // The fields are public, so a hand-built `BurstSettings { attempts: 0 }`
    // reaches here without passing through `clamped`; a zero-attempt round
    // would report an empty result set that reads like a measurement. Fire the
    // round `clamped` would have produced instead.
    let round_attempts = settings.attempts.max(BURST_MIN_ATTEMPTS);
    let launch_gap = settings.launch_gap;
    let domain: Arc<str> = Arc::from(domain);

    let mut launches = JoinSet::new();
    for index in 0..round_attempts {
        let attempt = make_attempt(AttemptSpec {
            addr,
            domain: Arc::clone(&domain),
            fingerprint,
            limit: settings.timeout,
            variant: settings.variant.clone(),
        });
        launches.spawn(async move {
            // The clock, not the previous attempt's completion: this is what
            // keeps the round inside a rate window on a slow link.
            if index > 0 {
                tokio::time::sleep(launch_gap * index as u32).await;
            }
            (index, attempt.await)
        });
    }

    // Collected by launch order, which is the order the report prints them in:
    // the k-th line is the k-th connection that went out, not the k-th that
    // finished.
    let mut slots: Vec<Option<BurstAttempt>> = vec![None; round_attempts];
    while let Some(joined) = launches.join_next().await {
        if let Ok((index, attempt)) = joined {
            slots[index] = Some(attempt);
        }
    }
    let attempts = slots
        .into_iter()
        .map(|slot| {
            slot.unwrap_or_else(|| BurstAttempt {
                status: DpiStatus::Err,
                detail: Detail::Other("attempt aborted".to_string()),
                ms: 0,
            })
        })
        .collect();
    BurstProfileReport { fingerprint, attempts }
}

/// Dials one attempt, classifying a failed connect exactly like the probes do.
async fn connect_attempt(
    addr: SocketAddr,
    limit: Duration,
) -> Result<(DpiProbeStream<TcpStream>, DpiProbeTracker), BurstAttempt> {
    let started = Instant::now();
    let ms = |started: Instant| started.elapsed().as_millis() as u64;
    match dial_tcp(&addr, limit).await {
        Ok(stream) => {
            let tracker = DpiProbeTracker::new();
            Ok((DpiProbeStream::new(stream, tracker.clone()), tracker))
        }
        Err(e) => {
            let (status, detail) = e.verdict();
            Err(BurstAttempt { status, detail, ms: ms(started) })
        }
    }
}

/// The TLS offer one axis of the run presents.
///
/// [`BurstTlsVersion::Tls13And12`] is the *browser's own* hello: Chrome, Safari
/// and Firefox all offer 1.2 and 1.3 together, so a hello pinned to 1.3 would be
/// a shape no client sends — and when the test asks whether *this shape* is
/// blocked, the offer has to be the real one (pinned to 1.3 the extension body
/// reads `[GREASE, 0x0304]` instead of `[GREASE, 0x0304, 0x0303]`, and the
/// padding that fills the hello to 512 bytes is two bytes short of the
/// browser's). The handshake still has to come back 1.3 — see [`answered`].
///
/// The two pinned axes are synthetic on purpose, and they are test 2's two
/// columns: a client that offers both versions is never answered with 1.2, so
/// only a 1.2-only hello can ask whether a 1.2 handshake survives — and only a
/// 1.3-only hello can ask whether a middlebox treats a one-version offer
/// differently from the browser's.
fn offer_for(axis: BurstTlsVersion, fingerprint: TlsFingerprint) -> TlsProfile {
    match axis {
        BurstTlsVersion::Tls13And12 => TlsProfile::insecure(fingerprint),
        BurstTlsVersion::Tls13Only => TlsProfile::insecure(fingerprint).tls13(),
        BurstTlsVersion::Tls12Only => TlsProfile::insecure(fingerprint).tls12(),
    }
}

/// What a *completed* handshake means for the axis that asked for it.
///
/// The browser-offer axis offers both versions, so a peer that answers 1.2
/// answered — but not with what the axis is about, and reporting it as plain
/// success would hide a downgrade. `NoTls13` is the same verdict the classifier
/// reaches when a server turns out not to speak 1.3, and the badge already says
/// so. The pinned axes cannot negotiate the other version at all, so anything
/// that completes there is the answer they asked for; a peer that cannot speak
/// it fails the handshake instead, and the classifier reports that as
/// `NoTls13` on its own.
fn answered(axis: BurstTlsVersion, negotiated: Option<ProtocolVersion>) -> (DpiStatus, Detail) {
    match (axis, negotiated) {
        (BurstTlsVersion::Tls13And12, Some(ProtocolVersion::TLSv1_2)) => {
            (DpiStatus::NoTls13, Detail::NoTls13)
        }
        _ => (DpiStatus::Ok, Detail::None),
    }
}

/// Runs the attempt: the handshake, and — when it completes with the version
/// the axis asked for — the request under `limit` ([`check_http`]). The clock
/// covers the whole attempt, dial excluded: what the reported duration compares
/// across attempts is the answer the host gave, not how long the previous one
/// took.
async fn handshake_attempt(
    connector: &RustlsConnector,
    domain: &str,
    stream: DpiProbeStream<TcpStream>,
    tracker: DpiProbeTracker,
    limit: Duration,
    round: &Round,
) -> BurstAttempt {
    let Round { fingerprint, axis, cfg } = round;
    let (fingerprint, axis) = (*fingerprint, *axis);
    let started = Instant::now();
    let elapsed = |started: Instant| started.elapsed().as_millis() as u64;
    let server_name = match ServerName::try_from(domain.to_string()) {
        Ok(name) => name,
        Err(e) => {
            return BurstAttempt {
                status: DpiStatus::Err,
                detail: Detail::Other(format!("bad SNI: {}", e)),
                ms: elapsed(started),
            }
        }
    };
    match timeout(limit, connector.connect(server_name, stream)).await {
        Ok(Ok(stream)) => {
            let negotiated = stream.get_ref().1.protocol_version();
            let (axis_status, axis_detail) = answered(axis, negotiated);
            // A peer that answered the browser's offer with 1.2 answered, but
            // not with what the axis is about: return immediately instead of
            // wasting an HTTP request whose verdict would be discarded.
            if axis_status != DpiStatus::Ok {
                return BurstAttempt { status: axis_status, detail: axis_detail, ms: elapsed(started) };
            }
            let stage = Arc::new(Mutex::new(ProbeStage::TlsConnected));
            // The request is the second half of the attempt. A shape can be
            // answered and then cut, redirected or blocked the moment the
            // request goes out, and that is exactly what the test is for.
            let (status, detail, _) = match timeout(
                limit,
                check_http(stream, domain, cfg, fingerprint, &stage, false),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => (
                    DpiStatus::ReadTimeout,
                    Detail::at_kb(Detail::ReadTimeoutWord, 0.0),
                    0,
                ),
            };
            BurstAttempt { status, detail, ms: elapsed(started) }
        }
        Ok(Err(e)) => {
            // Same order as `check_domain_tls`: the stream wrapper sees a reset
            // or a premature EOF that the error alone would not name.
            let st = tracker.state.lock();
            if let Some(status) = st.last_status {
                let detail = st.last_error_msg.clone().unwrap_or(Detail::RstHello);
                return BurstAttempt { status, detail, ms: elapsed(started) };
            }
            drop(st);
            let msg = e.to_string();
            let (status, detail) = classify_connect_error_full(&msg, e.raw_os_error(), Some(e.kind()), 0, ProbeStage::TlsHandshake);
            if status != DpiStatus::Unknown {
                return BurstAttempt { status, detail, ms: elapsed(started) };
            }
            let (status, detail) = classify_ssl_error(&msg, 0, ConnectionStage::TlsClientHelloSent);
            BurstAttempt { status, detail, ms: elapsed(started) }
        }
        Err(_) => BurstAttempt {
            status: DpiStatus::TlsDropped,
            detail: Detail::TlsHandshakeTimeout,
            ms: elapsed(started),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use parking_lot::Mutex;
    use tokio::net::TcpListener;

    use super::*;

    fn settings(attempts: usize, timeout_ms: u64, profiles: Vec<TlsFingerprint>) -> BurstSettings {
        BurstSettings {
            attempts,
            timeout: Duration::from_millis(timeout_ms),
            profiles,
            ..BurstSettings::default()
        }
    }

    /// A listener that accepts and immediately closes: every attempt must come
    /// back classified (one report per attempt, no hangs) with nothing answered.
    #[tokio::test]
    async fn every_attempt_is_reported_when_the_peer_resets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accept = tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((stream, _)) = listener.accept().await {
                    drop(stream);
                }
            }
        });

        let report = burst_profile(&addr, "example.com", TlsFingerprint::Rustls, &settings(3, 3000, vec![]), &Arc::new(AppConfig::default())).await;
        let _ = accept.await;

        assert_eq!(report.attempts.len(), 3);
        assert_eq!(report.answered(), 0);
        assert_eq!(report.lost(), 3);
        for attempt in &report.attempts {
            assert_ne!(attempt.status, DpiStatus::Unknown, "{:?}", attempt);
            assert!(!attempt.detail.is_none());
        }
    }

    /// A peer that accepts and then stays silent must be reported as a handshake
    /// timeout — not as a hang, and not as a connect failure.
    #[tokio::test]
    async fn a_silent_peer_times_out_as_tls_dropped() {
        // Bound but never accepted: the dial completes through the backlog and
        // the ClientHello goes unanswered.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let started = Instant::now();
        let report = burst_profile(&addr, "example.com", TlsFingerprint::Rustls, &settings(2, 400, vec![]), &Arc::new(AppConfig::default())).await;
        let elapsed = started.elapsed();
        drop(listener);

        assert_eq!(report.attempts.len(), 2);
        for attempt in &report.attempts {
            assert_eq!(attempt.status, DpiStatus::TlsDropped, "{:?}", attempt);
            assert_eq!(attempt.detail, Detail::TlsHandshakeTimeout);
        }
        // Every attempt pays its own 400 ms, and the round is not the sum of
        // them: the attempts overlap, so the second is already waiting when the
        // first gives up and the round costs about one timeout. One after
        // another it would need 800 ms, which is what the upper bound rules out.
        assert!(elapsed >= Duration::from_millis(400), "round took {elapsed:?}");
        assert!(elapsed < Duration::from_millis(780), "round took {elapsed:?}");
    }

    /// The gap is the setting, not a constant: the last start of a round waits
    /// `(attempts - 1) × launch_gap` after the first, and a gap of zero fires the
    /// whole round at one instant.
    #[tokio::test]
    async fn the_launch_gap_delays_the_later_starts() {
        // Bound but never accepted: every attempt goes unanswered and dies on its
        // own timeout, so the round ends one timeout after its last start.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let mut spread = settings(3, 300, vec![]);
        spread.launch_gap = Duration::from_millis(400);
        let started = Instant::now();
        let spread_report = burst_profile(&addr, "example.com", TlsFingerprint::Rustls, &spread, &Arc::new(AppConfig::default())).await;
        let spread_elapsed = started.elapsed();

        let mut instant = settings(3, 300, vec![]);
        instant.launch_gap = Duration::ZERO;
        let started = Instant::now();
        let instant_report = burst_profile(&addr, "example.com", TlsFingerprint::Rustls, &instant, &Arc::new(AppConfig::default())).await;
        let instant_elapsed = started.elapsed();
        drop(listener);

        assert_eq!(spread_report.attempts.len(), 3);
        assert_eq!(instant_report.attempts.len(), 3);
        // Two 400 ms gaps put the last start 800 ms out and it then pays its own
        // 300 ms timeout; with no gap all three start at once and the round is
        // one timeout long. The bounds are wide on purpose — they separate the
        // two rounds, they do not measure the scheduler.
        assert!(spread_elapsed >= Duration::from_millis(1000), "spread round took {spread_elapsed:?}");
        assert!(instant_elapsed < Duration::from_millis(900), "instant round took {instant_elapsed:?}");
    }

    /// Nothing answers the dial. Windows may either refuse the loopback SYN or
    /// drop it silently, so the assertion is on the invariant: every attempt
    /// comes back as a connect verdict with a reason, nothing is counted as an
    /// answer, and the round stays inside its budget.
    ///
    /// The attempts are separate sockets and are deliberately not required to
    /// agree: the kernel's answer to a closed loopback port can land right on the
    /// dial budget, so one attempt can time out while the next is refused —
    /// measured on a Windows runner, `syn_dropped` at 2001 ms beside `refused` at
    /// 2006 ms. That is the platform answering late, not a verdict leaking from
    /// one attempt into the other.
    #[tokio::test]
    async fn a_dead_dial_is_reported_as_a_connect_verdict() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);

        let started = Instant::now();
        let report = burst_profile(&addr, "example.com", TlsFingerprint::Rustls, &settings(2, 2000, vec![]), &Arc::new(AppConfig::default())).await;
        let elapsed = started.elapsed();

        assert_eq!(report.attempts.len(), 2);
        assert_eq!(report.answered(), 0);
        for attempt in &report.attempts {
            assert!(
                matches!(attempt.status, DpiStatus::Refused | DpiStatus::TcpRst | DpiStatus::SynDropped),
                "{:?}",
                attempt
            );
            assert!(!attempt.detail.is_none());
        }
        // Dead dials come back at once, so the round's budget is the slowest of
        // the two plus the gap between them — the assertion is that it ends, not
        // that it ends fast.
        assert!(elapsed < Duration::from_millis(5200), "round took {elapsed:?}");
    }

    /// The browser-offer axis sends the browser's own offer — both versions in
    /// the list — because test 6 asks whether a *browser shape* gets blocked, and
    /// a hello pinned to 1.3 is a shape no browser sends. The two pinned axes are
    /// test 2's builders: a client offering both is never answered with 1.2, so
    /// only a 1.2-only hello can ask whether such a handshake survives, and only
    /// a 1.3-only one can ask whether a one-version offer is treated differently.
    /// A peer that answers the browser offer with 1.2 answered, but not with what
    /// the axis is about, and must not be reported as a plain success.
    #[test]
    fn the_tls13_axis_offers_both_versions_and_answers_a_downgrade() {
        let chrome = TlsFingerprint::Chrome107;
        assert_eq!(
            offer_for(BurstTlsVersion::Tls13And12, chrome).version,
            crate::net::tls::TlsVersion::Any
        );
        assert_eq!(
            offer_for(BurstTlsVersion::Tls13Only, chrome).version,
            crate::net::tls::TlsVersion::Tls13
        );
        assert_eq!(
            offer_for(BurstTlsVersion::Tls12Only, chrome).version,
            crate::net::tls::TlsVersion::Tls12
        );

        assert_eq!(answered(BurstTlsVersion::Tls13And12, None), (DpiStatus::Ok, Detail::None));
        assert_eq!(
            answered(BurstTlsVersion::Tls13And12, Some(ProtocolVersion::TLSv1_3)),
            (DpiStatus::Ok, Detail::None)
        );
        assert_eq!(
            answered(BurstTlsVersion::Tls13And12, Some(ProtocolVersion::TLSv1_2)),
            (DpiStatus::NoTls13, Detail::NoTls13)
        );
        assert_eq!(
            answered(BurstTlsVersion::Tls12Only, Some(ProtocolVersion::TLSv1_2)),
            (DpiStatus::Ok, Detail::None)
        );
        // A pinned axis cannot reach the other version, so a completed handshake
        // there is the answer it asked for.
        assert_eq!(
            answered(BurstTlsVersion::Tls13Only, Some(ProtocolVersion::TLSv1_3)),
            (DpiStatus::Ok, Detail::None)
        );
        assert_eq!(
            answered(BurstTlsVersion::Tls12Only, Some(ProtocolVersion::TLSv1_3)),
            (DpiStatus::Ok, Detail::None)
        );
    }

    /// The cipher list of the hello a profile writes on `axis` — the same
    /// [`offer_for`] the run builds, so a stand names a shape by what the run
    /// actually sent, not by what a hand-built profile would have sent.
    ///
    /// Extension order is not part of the comparison: rustls shuffles it on
    /// every handshake (the Firefox/Chrome/Safari shapes pin their own order
    /// through the vendored profile), so only the cipher list is stable enough to
    /// name a shape arriving at a stand.
    fn hello_ciphers(fingerprint: TlsFingerprint, axis: BurstTlsVersion) -> String {
        let config = crate::net::tls::create_tls_config(&offer_for(axis, fingerprint));
        let name = ServerName::try_from("example.com").expect("valid name");
        let mut conn = rustls::ClientConnection::new(config, name).expect("client conn");
        let mut buf = Vec::new();
        conn.write_tls(&mut buf).expect("write ClientHello");
        let ja3 = crate::net::ja3::client_hello_ja3(&buf);
        ja3.split(',').nth(1).expect("cipher list").to_string()
    }

    /// What the stands see: which shapes are open right now (keyed by stand and
    /// connection, since every stand numbers its own), whether two of them were
    /// ever open together, and any hello that was neither of the two (which would
    /// mean the stand is not looking at what the test thinks it is).
    #[derive(Clone, Default)]
    struct Witness {
        open: OpenRuns,
        overlapped: Arc<AtomicBool>,
        unexpected: Arc<Mutex<Vec<String>>>,
    }

    /// Open runs as (stand, connection) pairs with the shape each one proved.
    type OpenRuns = Arc<Mutex<Vec<((usize, usize), TlsFingerprint)>>>;

    /// Accepts `count` ClientHellos, names each shape by its cipher list and
    /// holds it open for `hold`. Two of these with different holds are how the
    /// ordering test makes one target's round outlast the other's.
    async fn stand(
        tag: usize,
        listener: TcpListener,
        count: usize,
        hold: Duration,
        ciphers: (String, String),
        witness: Witness,
    ) {
        use tokio::io::AsyncReadExt;

        for connection in 0..count {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut record = vec![0u8; 5];
            if stream.read_exact(&mut record).await.is_err() {
                continue;
            }
            let length = u16::from_be_bytes([record[3], record[4]]) as usize;
            record.resize(5 + length, 0);
            if stream.read_exact(&mut record[5..]).await.is_err() {
                continue;
            }
            let ja3 = crate::net::ja3::client_hello_ja3(&record);
            let sent = ja3.split(',').nth(1).unwrap_or_default();
            let profile = if sent == ciphers.0 {
                TlsFingerprint::Rustls
            } else if sent == ciphers.1 {
                TlsFingerprint::Chrome107
            } else {
                witness.unexpected.lock().push(ja3);
                continue;
            };
            {
                let mut open = witness.open.lock();
                if open.iter().any(|(_, other)| *other != profile) {
                    witness.overlapped.store(true, Ordering::SeqCst);
                }
                open.push(((tag, connection), profile));
            }
            tokio::time::sleep(hold).await;
            witness.open.lock().retain(|((open_tag, open_connection), _)| {
                (*open_tag, *open_connection) != (tag, connection)
            });
        }
    }

    /// Two shapes must never be in flight at the same time, however many targets
    /// a run has: every target is probed with the first shape before any target
    /// sees the second.
    ///
    /// The stands are what makes the property observable: the first target holds
    /// every connection it accepts, the second closes at once, so a run that let
    /// hosts drift apart would put the fast target on the second shape while the
    /// slow one is still on the first — which is exactly what `overlapped`
    /// records (and what the previous host-major loop did).
    #[tokio::test]
    async fn profiles_are_fired_one_after_another_across_targets() {
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let fast_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let slow_addr = slow_listener.local_addr().expect("addr");
        let fast_addr = fast_listener.local_addr().expect("addr");

        let axis = BurstTlsVersion::default();
        let ciphers = (hello_ciphers(TlsFingerprint::Rustls, axis), hello_ciphers(TlsFingerprint::Chrome107, axis));
        let witness = Witness::default();
        let slow = tokio::spawn(stand(
            0,
            slow_listener,
            4,
            Duration::from_millis(300),
            ciphers.clone(),
            witness.clone(),
        ));
        let fast = tokio::spawn(stand(1, fast_listener, 4, Duration::from_millis(5), ciphers, witness.clone()));

        let targets = vec![
            BurstTarget { domain: "slow.example".to_string(), address: Some(slow_addr) },
            BurstTarget { domain: "fast.example".to_string(), address: Some(fast_addr) },
        ];
        let plan = settings(2, 4000, vec![TlsFingerprint::Rustls, TlsFingerprint::Chrome107]);
        // The live line the runner draws comes from the observer: a round must
        // be announced once, in the order the profiles are fired, or the line
        // would name a shape that is not on the wire.
        #[derive(Default)]
        struct Rounds {
            started: std::sync::Mutex<Vec<(TlsFingerprint, usize, usize, usize)>>,
            finished: std::sync::atomic::AtomicUsize,
            probed: std::sync::Mutex<Vec<String>>,
        }
        impl BurstObserver for Rounds {
            fn round_started(&self, fp: TlsFingerprint, index: usize, total: usize, hosts: usize) {
                self.started.lock().expect("lock").push((fp, index, total, hosts));
            }
            fn host_finished(&self) {
                self.finished.fetch_add(1, Ordering::SeqCst);
            }
            fn host_probed(&self, fp: TlsFingerprint, domain: &str, report: &BurstProfileReport) {
                self.probed
                    .lock()
                    .expect("lock")
                    .push(format!("{} {domain} x{}", fp.code(), report.attempts.len()));
            }
        }
        let rounds = Rounds::default();
        let reports = burst_targets(&AppConfig::default(), &targets, &plan, 4, &rounds).await;

        slow.await.expect("slow stand");
        fast.await.expect("fast stand");

        assert!(
            witness.unexpected.lock().is_empty(),
            "unexpected ClientHellos: {:?}",
            witness.unexpected.lock()
        );
        assert!(!witness.overlapped.load(Ordering::SeqCst), "two shapes were in flight at the same time");
        assert_eq!(
            *rounds.started.lock().expect("lock"),
            vec![
                (TlsFingerprint::Rustls, 0, 2, 2),
                (TlsFingerprint::Chrome107, 1, 2, 2),
            ]
        );
        assert_eq!(rounds.finished.load(Ordering::SeqCst), 4, "one tick per host per round");
        // The trace reads this: every host's round arrives once per shape, with
        // the attempts it produced — silent hosts are not silently dropped.
        let mut probed = rounds.probed.lock().expect("lock").clone();
        probed.sort();
        assert_eq!(
            probed,
            vec![
                "chrome107 fast.example x2",
                "chrome107 slow.example x2",
                "rustls fast.example x2",
                "rustls slow.example x2",
            ]
        );
        assert_eq!(reports.len(), 2);
        for report in &reports {
            let shapes: Vec<TlsFingerprint> = report.profiles.iter().map(|p| p.fingerprint).collect();
            assert_eq!(shapes, vec![TlsFingerprint::Rustls, TlsFingerprint::Chrome107], "{report:?}");
            for profile in &report.profiles {
                assert_eq!(profile.attempts.len(), 2);
            }
        }
    }

    #[test]
    fn settings_are_clamped_into_the_meaningful_range() {
        let axes = (BurstTlsVersion::Tls13And12, BurstAlpn::Http2);
        assert_eq!(BurstSettings::clamped(0, 0, 20, axes.0, axes.1, vec![]).attempts, BURST_MIN_ATTEMPTS);
        assert_eq!(BurstSettings::clamped(999, 999, 20, axes.0, axes.1, vec![]).attempts, BURST_MAX_ATTEMPTS);
        assert_eq!(
            BurstSettings::clamped(4, 0, 20, axes.0, axes.1, vec![]).timeout,
            Duration::from_secs(BURST_MIN_TIMEOUT_SECS)
        );
        assert_eq!(
            BurstSettings::clamped(4, 999, 20, axes.0, axes.1, vec![]).timeout,
            Duration::from_secs(BURST_MAX_TIMEOUT_SECS)
        );
        // The gap clamps the same way: zero is a real value — the whole round at
        // one instant — not a typo to be lifted to the default, and the ceiling
        // is what stops a mistyped `--burst-gap` from spreading a round over
        // minutes.
        assert_eq!(
            BurstSettings::clamped(4, 8, 0, axes.0, axes.1, vec![]).launch_gap,
            Duration::from_millis(BURST_MIN_LAUNCH_GAP_MS)
        );
        assert_eq!(
            BurstSettings::clamped(4, 8, 9999, axes.0, axes.1, vec![]).launch_gap,
            Duration::from_millis(BURST_MAX_LAUNCH_GAP_MS)
        );
        assert_eq!(
            BurstSettings::clamped(4, 8, 30, axes.0, axes.1, vec![]).launch_gap,
            Duration::from_millis(30),
            "a value inside the range is kept"
        );
        // An empty profile set means "no preference", not "run nothing" — and
        // "no preference" is the default set, not everything: `all` is an
        // explicit request (`--burst-profiles all`), and the two lists stopped
        // being the same one the day the mobile and older rows arrived.
        assert_eq!(
            BurstSettings::clamped(4, 8, 20, axes.0, axes.1, vec![]).profiles,
            TlsFingerprint::DEFAULT_SET.to_vec()
        );
        // The axes survive clamping untouched.
        let kept = BurstSettings::clamped(4, 8, 20, BurstTlsVersion::Tls12Only, BurstAlpn::Http11, vec![]);
        assert_eq!((kept.tls, kept.alpn), (BurstTlsVersion::Tls12Only, BurstAlpn::Http11));
        assert_eq!(BurstSettings::default().attempts, BURST_DEFAULT_ATTEMPTS);
        assert_eq!(
            BurstSettings::default().launch_gap,
            Duration::from_millis(BURST_DEFAULT_LAUNCH_GAP_MS)
        );
        // Defaults keep what a browser sends: both versions, and the profile's
        // own `h2, http/1.1`.
        let default = BurstSettings::default();
        assert_eq!((default.tls, default.alpn), (BurstTlsVersion::Tls13And12, BurstAlpn::Http2));
        assert!(default.alpn.offered().is_none());
    }

    /// The axes are what the screen and the CLI offer, so every spelling of every
    /// value must parse — and nothing else may.
    #[test]
    fn burst_axes_parse_their_values() {
        for value in ["1.3+1.2", "1.2+1.3", "tls1.3+1.2", "TLS 1.3+1.2", "both"] {
            assert_eq!(
                BurstTlsVersion::parse(value),
                Some(BurstTlsVersion::Tls13And12),
                "{value}"
            );
        }
        for value in ["1.3", "13", "tls1.3", "TLS 1.3"] {
            assert_eq!(BurstTlsVersion::parse(value), Some(BurstTlsVersion::Tls13Only), "{value}");
        }
        for value in ["1.2", "12", "tls1.2", "TLS 1.2"] {
            assert_eq!(BurstTlsVersion::parse(value), Some(BurstTlsVersion::Tls12Only), "{value}");
        }
        assert_eq!(BurstTlsVersion::parse("1.1"), None);
        assert_eq!(BurstTlsVersion::parse(""), None);

        for value in ["h2", "http2", "HTTP/2"] {
            assert_eq!(BurstAlpn::parse(value), Some(BurstAlpn::Http2), "{value}");
        }
        for value in ["http/1.1", "http1.1", "h1", "http"] {
            assert_eq!(BurstAlpn::parse(value), Some(BurstAlpn::Http11), "{value}");
        }
        for value in ["h3", "http3", "HTTP/3"] {
            assert_eq!(BurstAlpn::parse(value), Some(BurstAlpn::H3), "{value}");
        }
        assert_eq!(BurstAlpn::parse(""), None);

        // The HTTP/1.1 choice is the one that has to replace the profile's list.
        assert_eq!(BurstAlpn::Http11.offered(), Some(vec![b"http/1.1".to_vec()]));
        assert_eq!(BurstAlpn::Http2.token(), "h2");
        assert_eq!(BurstAlpn::Http11.token(), "http/1.1");
        // `h3` is the one value that changes the transport, and the report reads
        // that from this predicate alone.
        assert_eq!(BurstAlpn::H3.token(), "h3");
        assert!(BurstAlpn::H3.is_quic());
        assert!(!BurstAlpn::Http2.is_quic());
        assert!(!BurstAlpn::Http11.is_quic());
        assert_eq!(BurstTlsVersion::Tls13And12.code(), "1.3+1.2");
        assert_eq!(BurstTlsVersion::Tls13Only.code(), "1.3");
        assert_eq!(BurstTlsVersion::Tls12Only.token(), "TLS 1.2");
        assert_eq!(BurstTlsVersion::Tls13And12.token(), "TLS 1.3+1.2");
    }

    /// The mean beside `M/N` is over the attempts the ratio counts, so a lost
    /// attempt's wait — the whole window — never reads as a response time, and a
    /// profile that answered none has no mean to print.
    #[test]
    fn the_mean_duration_covers_the_attempts_the_ratio_counts() {
        let profile = |statuses: &[(DpiStatus, u64)]| BurstProfileReport {
            fingerprint: TlsFingerprint::Chrome107,
            attempts: statuses
                .iter()
                .map(|(status, ms)| BurstAttempt { status: *status, detail: Detail::None, ms: *ms })
                .collect(),
        };

        assert_eq!(profile(&[(DpiStatus::Ok, 100), (DpiStatus::Ok, 300)]).avg_ms(), Some(200));
        // A reset is not an answer: its 30 ms stays out, and the mean is over the
        // one attempt that came back.
        assert_eq!(profile(&[(DpiStatus::Ok, 100), (DpiStatus::TlsRst, 30)]).avg_ms(), Some(100));
        // The QUIC answer counts exactly like the TCP one.
        assert_eq!(profile(&[(DpiStatus::QuicOk, 800)]).avg_ms(), Some(800));
        assert_eq!(profile(&[(DpiStatus::TlsRst, 30)]).avg_ms(), None);
        assert_eq!(profile(&[]).avg_ms(), None);
    }

    /// The reply a local peer sends for one client datagram: a ServerHello sealed
    /// with the Initial keys that datagram's destination connection ID derives.
    ///
    /// Per datagram, not per socket: every attempt binds its own client socket and
    /// picks its own connection IDs, so a reply sealed with the first attempt's
    /// keys opens for nobody else — which is what a cached `state` here produced.
    fn server_hello_reply(datagram: &[u8]) -> Vec<u8> {
        let dcid_len = usize::from(datagram[5]);
        let dcid = datagram[6..6 + dcid_len].to_vec();
        let at = 6 + dcid_len;
        let scid_len = usize::from(datagram[at]);
        let scid = datagram[at + 1..at + 1 + scid_len].to_vec();
        // The client's destination connection ID is what both directions of the
        // Initial keys come from (RFC 9001 §5.2), and its source ID is who the
        // reply is addressed to.
        let keys = crate::net::quic::InitialKeys::derive(&dcid).expect("initial keys");
        // A ServerHello is `0x02`, its three-byte length, then the body: the
        // ladder reads the handshake type and the retry random.
        let mut hello = vec![0x02, 0x00, 0x00, 0x2c, 0x03, 0x03];
        hello.extend_from_slice(&[0x11; 32]);
        let mut frames = vec![0x06]; // CRYPTO
        crate::net::quic::write_varint(&mut frames, 0);
        crate::net::quic::write_varint(&mut frames, hello.len() as u64);
        frames.extend_from_slice(&hello);
        crate::net::quic::seal_server_initial(&keys, &scid, &dcid, 0, frames)
            .expect("a sealed reply")
    }

    /// A round over QUIC answers when the peer seals a ServerHello back, and the
    /// verdicts are the QUIC column's own — the round reads `ok` in the words
    /// that column prints, because it is the same attempt primitive.
    #[tokio::test]
    async fn a_quic_round_reads_the_server_hello_its_peer_sends() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("a local socket");
        let addr = server.local_addr().expect("an address");
        let answering = tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            while let Ok((len, from)) = server.recv_from(&mut buf).await {
                if len < 8 {
                    continue;
                }
                let packet = server_hello_reply(&buf[..len]);
                let _ = server.send_to(&packet, from).await;
            }
        });

        let mut plan = settings(3, 500, vec![]);
        plan.alpn = BurstAlpn::H3;
        plan.launch_gap = Duration::from_millis(0);
        let report =
            burst_profile(&addr, "example.com", TlsFingerprint::Chrome146, &plan, &Arc::new(AppConfig::default()))
                .await;
        answering.abort();

        assert_eq!(report.attempts.len(), 3);
        assert_eq!(report.answered(), 3, "{:?}", report.attempts);
        assert!(
            report.attempts.iter().all(|a| a.status == DpiStatus::QuicOk),
            "{:?}",
            report.attempts
        );
        assert_eq!(report.attempts[0].detail, Detail::QuicServerHello);
    }

    /// An endpoint that answers only a repeated flight is a working endpoint. The
    /// burst runs the column's ladder inside the operator's window, so the repeat
    /// goes out at the first PTO — measured on `clients6.google.com`, where the
    /// first flight of `chrome116`, `chrome123` and `tor145` is met with silence
    /// and the repeat is answered. With the ladder's count at zero the round read
    /// that host as `TIMEOUT` while the column beside it read the same profile as
    /// `OK`: a verdict about our own probe, not about the middlebox.
    #[tokio::test]
    async fn a_peer_that_answers_only_the_repeat_is_still_answered() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("a local socket");
        let addr = server.local_addr().expect("an address");
        let answering = tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            let mut firsts: Vec<std::net::SocketAddr> = Vec::new();
            while let Ok((len, from)) = server.recv_from(&mut buf).await {
                if len < 8 {
                    continue;
                }
                // One client socket per attempt, so a source address seen once is
                // that attempt's first flight: drop it, answer the repeat.
                if !firsts.contains(&from) {
                    firsts.push(from);
                    continue;
                }
                let packet = server_hello_reply(&buf[..len]);
                let _ = server.send_to(&packet, from).await;
            }
        });

        let mut plan = settings(3, 2000, vec![]);
        plan.alpn = BurstAlpn::H3;
        plan.launch_gap = Duration::from_millis(0);
        let report =
            burst_profile(&addr, "example.com", TlsFingerprint::Chrome146, &plan, &Arc::new(AppConfig::default()))
                .await;
        answering.abort();

        assert_eq!(report.attempts.len(), 3);
        assert_eq!(report.answered(), 3, "{:?}", report.attempts);
        assert!(
            report.attempts.iter().all(|a| a.status == DpiStatus::QuicOk),
            "{:?}",
            report.attempts
        );
    }

    /// The silence that means "nothing came back" is the QUIC column's `TIMEOUT`,
    /// not a TCP one: the round reports the transport that actually ran.
    #[tokio::test]
    async fn a_silent_quic_peer_reads_as_the_quic_timeout() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("a local socket");
        let addr = silent.local_addr().expect("an address");

        let mut plan = settings(2, 300, vec![]);
        plan.alpn = BurstAlpn::H3;
        let report =
            burst_profile(&addr, "example.com", TlsFingerprint::Chrome146, &plan, &Arc::new(AppConfig::default()))
                .await;
        drop(silent);

        assert_eq!(report.attempts.len(), 2);
        assert_eq!(report.answered(), 0);
        assert_eq!(report.lost(), 2);
        assert!(
            report
                .attempts
                .iter()
                .all(|a| a.status == DpiStatus::QuicDrop && a.detail == Detail::QuicTimeout),
            "{:?}",
            report.attempts
        );
    }

    /// Grouping is by status, not by the detail behind it, and the order is by
    /// count with ties in the order the statuses first appeared.
    #[test]
    fn failure_counts_group_by_status_and_order_by_count() {
        let report = BurstProfileReport {
            fingerprint: TlsFingerprint::Chrome107,
            attempts: vec![
                BurstAttempt { status: DpiStatus::Ok, detail: Detail::None, ms: 10 },
                BurstAttempt { status: DpiStatus::TlsRst, detail: Detail::RstHello, ms: 11 },
                BurstAttempt { status: DpiStatus::SynDropped, detail: Detail::None, ms: 900 },
                // Same status, another detail: one group, not two.
                BurstAttempt {
                    status: DpiStatus::TlsRst,
                    detail: Detail::TlsHandshakeTimeout,
                    ms: 12,
                },
                BurstAttempt { status: DpiStatus::TcpRst, detail: Detail::RstHello, ms: 13 },
            ],
        };
        assert_eq!(report.answered(), 1);
        assert_eq!(report.lost(), 4);
        assert_eq!(
            report.failure_counts(),
            vec![(DpiStatus::TlsRst, 2), (DpiStatus::SynDropped, 1), (DpiStatus::TcpRst, 1)]
        );

        let clean = BurstProfileReport {
            fingerprint: TlsFingerprint::Firefox133,
            attempts: vec![BurstAttempt { status: DpiStatus::Ok, detail: Detail::None, ms: 10 }],
        };
        assert!(clean.failure_counts().is_empty());
        let report = BurstReport {
            domain: "example.com".into(),
            resolved: None,
            profiles: vec![clean],
        };
        assert!(!report.has_losses());
        assert!(report.failure_counts().is_empty());
    }

    /// A host that lost its handshakes to more than one middlebox shows every
    /// group, not just the loudest one.
    #[test]
    fn report_failure_counts_span_profiles_and_keep_every_group() {
        let profile = |fingerprint, statuses: Vec<DpiStatus>| BurstProfileReport {
            fingerprint,
            attempts: statuses
                .into_iter()
                .map(|status| BurstAttempt {
                    status,
                    detail: Detail::Other(status.display_label().to_string()),
                    ms: 1,
                })
                .collect(),
        };
        let report = BurstReport {
            domain: "example.com".into(),
            resolved: None,
            profiles: vec![
                profile(TlsFingerprint::Rustls, vec![DpiStatus::TlsDropped, DpiStatus::TlsDropped]),
                profile(
                    TlsFingerprint::Chrome107,
                    vec![DpiStatus::TlsRst, DpiStatus::TlsDropped, DpiStatus::Ok],
                ),
            ],
        };
        assert!(report.has_losses());
        assert_eq!(report.answered(), 1);
        assert_eq!(report.total(), 5);
        assert_eq!(
            report.failure_counts(),
            vec![(DpiStatus::TlsDropped, 3), (DpiStatus::TlsRst, 1)]
        );
    }

    /// Attempts must be collected in launch order even when a later attempt
    /// finishes first, and a hand-built `attempts == 0` must still fire
    /// `BURST_MIN_ATTEMPTS` rather than returning an empty report.
    #[tokio::test]
    async fn run_round_preserves_launch_order_and_min_attempts() {
        let addr: SocketAddr = "127.0.0.1:443".parse().expect("addr");
        let mut plan = settings(2, 1000, vec![]);
        plan.launch_gap = Duration::ZERO;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let mut tx = Some(tx);
        let mut rx = Some(rx);
        let mut idx = 0usize;

        let report = run_round(addr, "example.com", TlsFingerprint::Rustls, &plan, |_| {
            let my_idx = idx;
            idx += 1;
            let my_tx = if my_idx == 1 { tx.take() } else { None };
            let my_rx = if my_idx == 0 { rx.take() } else { None };
            async move {
                if let Some(rx) = my_rx {
                    let _ = rx.await;
                    BurstAttempt { status: DpiStatus::Ok, detail: Detail::None, ms: 10 }
                } else {
                    if let Some(tx) = my_tx {
                        let _ = tx.send(());
                    }
                    BurstAttempt { status: DpiStatus::TlsRst, detail: Detail::RstHello, ms: 20 }
                }
            }
        })
        .await;

        assert_eq!(report.attempts.len(), 2);
        assert_eq!(report.attempts[0].status, DpiStatus::Ok);
        assert_eq!(report.attempts[0].ms, 10);
        assert_eq!(report.attempts[1].status, DpiStatus::TlsRst);
        assert_eq!(report.attempts[1].ms, 20);

        let mut zero = settings(0, 1000, vec![]);
        zero.launch_gap = Duration::ZERO;
        let zero_report = run_round(addr, "example.com", TlsFingerprint::Rustls, &zero, |_| async {
            BurstAttempt { status: DpiStatus::Ok, detail: Detail::None, ms: 1 }
        })
        .await;
        assert_eq!(zero_report.attempts.len(), BURST_MIN_ATTEMPTS);
    }
}
