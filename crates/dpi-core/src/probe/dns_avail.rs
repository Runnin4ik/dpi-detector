//! Test 1: DNS availability + hijack detection.
//!
//! Three probe blocks run concurrently over disjoint server lists: UDP, the
//! DoH `doh_wire` endpoints and DoT. UDP is what is being judged; the two
//! encrypted transports measure the same forbidden domains over TLS to supply
//! the truth its answers are compared against.
//!
//! Two-phase UDP scheme: phase A probes trusted domains (liveness + ping),
//! phase B probes forbidden domains only on live servers and compares UDP
//! answers against the DoH/DoT truth. Silence on a forbidden domain counts
//! as substitution, not unavailability — one datagram is sent per query, so
//! the query is retried once on a timeout — and the report prints the counts
//! split by what came back instead (`STUB`, `NXDOMAIN`, `EMPTY`, `TIMEOUT`).
//! Egress resolvers are fingerprinted via `whoami.akamai.net` + Team Cymru
//! org names.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};

use crate::classify::{
    classify_connect_error_full, classify_tls_error, ConnectionStage, Detail, DpiStatus, ProbeStage,
};
use crate::dns::doh::DohSession;
use crate::dns::dot::DotSession;
use crate::dns::socks::SocksProxyConfig;
use crate::dns::types::DnsError;
use crate::config::{AppConfig, DnsAvailServerKind};
use crate::{PhaseProgress, ProgressBlock};
use crate::dns::cymru::fetch_ip_cymru;
use crate::probe::domains::fake_ip_type;

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Window for the DoH warmup query. Its result is thrown away — it only opens
/// the HTTP/2 stream — while on a server that answers nothing a full-budget
/// warmup would spend half the probe cap before the first real query.
const DOH_WARMUP: Duration = Duration::from_millis(1500);

/// Whether a query that starts now, with `window` ahead of it, still fits in
/// the probe's `budget` (seconds).
fn fits_in_budget(elapsed: Duration, window: Duration, budget_secs: f64) -> bool {
    elapsed.as_secs_f64() + window.as_secs_f64() <= budget_secs
}

/// Outer cap for a sequential DoH/DoT server probe: at least `2×timeout + 3 s`,
/// scaling upward with the domain list so healthy servers probing a longer list
/// are not truncated mid-list while silent servers stay bounded.
fn encrypted_probe_cap(timeout_dur: Duration, domains: usize) -> Duration {
    let t = timeout_dur.as_secs_f64();
    let secs = (t * 2.0 + 3.0).max(t + (domains.max(1) as f64) * 2.0 + 3.0);
    Duration::from_secs_f64(secs)
}

/// Parses a UDP server address into a `SocketAddr`, using `SocketAddr::new`
/// so bare IPv6 literals are handled properly instead of failing an unbracketed
/// `format!("{ip}:{port}")`.
fn parse_udp_server_addr(addr: &str, port: u16) -> SocketAddr {
    let trimmed = addr.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return SocketAddr::new(ip, port);
    }
    trimmed
        .parse::<SocketAddr>()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], port)))
}

pub fn brand(name: &str) -> String {
    name.split(" (").next().unwrap_or(name).trim().to_string()
}


/// Provider sort key: popular → others (alpha) → Russian last.
pub fn dns_name_sort_key(name: &str) -> (u8, usize, String) {
    const POPULAR: &[&str] = &["google", "cloudflare", "quad9", "adguard"];
    const RU: &[&str] = &["xbox", "comss", "yandex", "geohide", "msk", "нсди"];
    let low = name.to_lowercase();
    for (i, p) in POPULAR.iter().enumerate() {
        if low.starts_with(p) {
            return (0, i, low);
        }
    }
    for (i, p) in RU.iter().enumerate() {
        if low.starts_with(p) {
            return (2, i, low);
        }
    }
    (1, 0, low)
}

pub fn known_resolver(org_or_name: &str, known: &[String]) -> bool {
    let low = org_or_name.to_lowercase();
    known.iter().any(|tok| low.contains(&tok.to_lowercase()))
}

pub fn net24(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}", s[0], s[1], s[2])
        }
    }
}

pub fn org_label(org: &str) -> String {
    org.split(" - ").next().unwrap_or(org).trim().to_string()
}

/// Why an endpoint failed: the classified status plus the detail behind it.
///
/// The status is what a table cell shows (`label`, Rule 4 canonical Latin); the
/// detail is what `--json` reports beside it (`Detail::code`), so a token in a
/// report can be traced back to the branch that produced it — `no_ca_bundle`
/// arrives from a TLS chain that did not reach a bundled root, and no amount of
/// looking at the table tells the two apart otherwise.
#[derive(Debug, Clone, PartialEq)]
pub struct FailReason {
    pub status: DpiStatus,
    pub detail: Detail,
}

impl FailReason {
    /// The cell token for this failure.
    pub fn label(&self) -> &'static str {
        self.status.display_label()
    }

    /// A failure with no classification of its own: the probe ran out of its
    /// window before the transport said anything.
    pub fn timeout() -> Self {
        Self { status: DpiStatus::Timeout, detail: Detail::TimeoutWord }
    }
}

/// Maps a session/query error to the failure it represents: a staged transport
/// error keeps the classification it earned (SYN DROP / TLS DROP / NO CA
/// BUNDLE, …), a resolve failure reads DNS FAIL, and a failure the classifier
/// cannot place reads UNKNOWN — its status never claims a timeout it did not
/// measure, while its detail carries the original message, because the table
/// only has room for the token and a report is read by whoever has to act on it.
pub fn connect_fail(err: &DnsError) -> FailReason {
    match err {
        DnsError::Timeout => FailReason::timeout(),
        DnsError::ConnectFault { stage, detail, code, kind } => {
            // `resolve` is the one stage the classifier does not have — an
            // endpoint's name lookup is a DNS verdict, not a transport one — and
            // the only one `of_fault_stage` answers `None` for. No word can fall
            // through any more: the stage is a variant, so a stage this arm does
            // not know is a compile error rather than an `UNKNOWN` verdict.
            let Some(stage) = ProbeStage::of_fault_stage(*stage) else {
                return FailReason { status: DpiStatus::DnsFail, detail: Detail::DnsError };
            };
            // The same classifier the domain test calls, with the same facts:
            // the producer now keeps the OS code and error kind instead of
            // reducing them to a message, which is what let a localized reset
            // read as `UNKNOWN` here and as `TLS RST` there.
            let (status, classified) = if stage == ProbeStage::TlsHandshake {
                // `is_timeout` stays `false`: the classifier reads the code, the
                // kind and the text itself, and its answer is the one the domain
                // test gets from the same failure (`tls_handshake_timeout`), not
                // a second spelling of it.
                classify_tls_error(
                    ConnectionStage::TlsClientHelloSent,
                    0,
                    0,
                    detail,
                    false,
                    *code,
                    *kind,
                )
            } else {
                classify_connect_error_full(detail, *code, *kind, 0, stage)
            };
            FailReason { status, detail: classified }
        }
        // An answer, not a fault: the resolver said the name does not exist.
        // `DpiStatus::NxDomain` is the vocabulary's own word for that (test 2
        // badges a domain with it), and it keeps the endpoint out of the failure
        // list, where `UNKNOWN` said the tool had no idea what happened. `3` is
        // the same rcode the UDP path reads as an `NXDOMAIN` answer.
        DnsError::NxDomain | DnsError::ServerFailure(3) => FailReason {
            status: DpiStatus::NxDomain,
            detail: Detail::Other(err.to_string()),
        },
        // Non-staged errors (bad URL/SNI/length; HTTP status is handled by
        // callers): the message says which, the resolve markers are the only
        // ones that name a transport verdict of their own.
        // A message with no stage and no code behind it: the classifier decides,
        // the same one the other arms use. The local word list that used to live
        // here (`"resolve"`, `"invalid"`, `"bad "`) guessed a `DNS FAIL` from our
        // own phrasing — a config error read as a network verdict — and guessed
        // `UNKNOWN` for every localized transport message.
        DnsError::Io(msg) => {
            let (status, detail) =
                classify_connect_error_full(msg, None, None, 0, ProbeStage::TcpConnect);
            FailReason { status, detail }
        }
        // Malformed packets, a server rcode, an HTTP status: none of them is a
        // transport verdict, so the status says so and the message identifies
        // the failure in a report.
        other => FailReason { status: DpiStatus::Unknown, detail: Detail::Other(other.to_string()) },
    }
}

/// First error wins: the earliest failure reason recorded for a key is kept,
/// later ones for the same key are dropped.
fn record_fail(report: &mut DnsAvailReport, key: &ProbeKey, reason: FailReason) {
    report.fail_reasons.entry(key.clone()).or_insert(reason);
}

pub fn is_fake_ip(ip: &IpAddr) -> bool {
    matches!(fake_ip_type(ip), crate::probe::domains::FakeIpType::FakeIp)
}

// ─── Probe data model ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeKind {
    Udp,
    DohWire,
    Dot,
}

impl ProbeKind {
    /// The wire token for this transport: `udp`, `doh_wire`, `dot`. `--json`
    /// carries it, and it never changes with `--lang`.
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeKind::Udp => "udp",
            ProbeKind::DohWire => "doh_wire",
            ProbeKind::Dot => "dot",
        }
    }

    /// The port this transport listens on, for a `DNS_AVAILABILITY_SERVERS` row
    /// that names none. This is the table's only owner: the config vocabulary
    /// and the endpoint tables in the report both read it from here, so a
    /// transport cannot be loaded with one default and displayed against another.
    pub fn default_port(self) -> u16 {
        match self {
            ProbeKind::Udp => 53,
            ProbeKind::DohWire => 443,
            ProbeKind::Dot => 853,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProbeKey {
    pub kind: ProbeKind,
    pub addr: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub enum DnsAnswer {
    Ips(Vec<IpAddr>),
    NxDomain,
}

/// Every substituted answer of a run, split by what the server gave instead.
///
/// `total` is what the report prints as one number; the split is what turns
/// that number into a diagnosis — a resolver that denies the name, one that
/// answers `NOERROR` with no address, one that returns a stub address and one
/// that says nothing are four different behaviours.
#[derive(Debug, Clone, Copy, Default)]
pub struct SubstKinds {
    /// Answers that carried addresses, none of which the truth names.
    pub stub: usize,
    /// `NXDOMAIN` for a name the encrypted resolvers resolve.
    pub nxdomain: usize,
    /// `NOERROR` with no address record at all.
    pub empty: usize,
    /// No usable answer within the window: a lost packet or a garbled reply.
    pub timeout: usize,
}

impl SubstKinds {
    pub fn total(self) -> usize {
        self.stub + self.nxdomain + self.empty + self.timeout
    }
}

#[derive(Debug, Clone, Default)]
pub struct DnsAvailStats {
    pub doh_ok: usize,
    pub doh_total: usize,
    pub dot_ok: usize,
    pub dot_total: usize,
    pub udp_ok: usize,
    pub udp_total: usize,
    /// Endpoints left out of `doh_total`/`dot_total` because their certificate
    /// chain did not reach a bundled root (`NO CA BUNDLE`): a local trust
    /// mismatch is a property of this machine, not a measurement of the
    /// resolver, so counting such an endpoint as unavailable would report the
    /// trust store as the network's verdict. Counted here instead, so the
    /// skipped endpoints stay visible rather than silently shrinking the
    /// denominator.
    pub no_ca_bundle: usize,
    pub hijacked_brands: Vec<String>,
    pub resolvers_total: usize,
    /// UDP servers with at least one substituted answer, of any kind.
    pub subst_sub: usize,
    /// UDP servers with at least one forbidden domain to judge.
    pub subst_total: usize,
    /// Every substituted query, split by what the server answered instead.
    /// Counted per query, not per server: one resolver can lose three domains
    /// to three different behaviours.
    pub subst_kinds: SubstKinds,
    /// The part of `subst_sub` that came back inside the fake-ip range: a proxy
    /// or VPN answering instead of the resolver.
    pub fakeip_sub: usize,
    pub top_stub: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DnsAvailReport {
    pub allowed: Vec<String>,
    pub forbidden: Vec<String>,
    pub timeout_secs: f64,
    pub udp_servers: Vec<(String, String, u16)>,
    pub doh_servers: Vec<(String, String, u16)>,
    pub dot_servers: Vec<(String, String, u16)>,
    /// (kind, addr, name) → domain → latency ms (None = fail)
    pub raw: HashMap<ProbeKey, HashMap<String, Option<f64>>>,
    /// (kind, addr, name) → why the endpoint's first failure happened
    pub fail_reasons: HashMap<ProbeKey, FailReason>,
    /// (kind, addr, name, domain) → parsed answer
    pub udp_answers: HashMap<(ProbeKey, String), DnsAnswer>,
    pub doh_answers: HashMap<(ProbeKey, String), DnsAnswer>,
    pub dot_answers: HashMap<(ProbeKey, String), DnsAnswer>,
    /// (addr, name) → egress IP from whoami.akamai.net
    pub egress: HashMap<(String, String), Option<IpAddr>>,
    /// egress IP string → org label
    pub org_names: HashMap<String, String>,
    /// Configured truth IPs (`DNS_TRUTH_FALLBACK`), used only for domains the
    /// live DoH/DoT probes could not answer.
    pub truth_fallback: HashMap<String, Vec<IpAddr>>,
    /// True when at least one domain fell back to the configured IPs, so the
    /// rendered report can say the reference was not measured here.
    pub truth_fallback_used: bool,
    pub all_names: Vec<String>,
    pub non_socks_proxy_warn: bool,
    pub stats: DnsAvailStats,
    pub skipped_no_servers: bool,
}

/// One endpoint that did not answer every domain it was asked, with the reason
/// its first failure carried.
///
/// The table shows the same token in the endpoint's cell, one line per address;
/// this is the same finding as data, so a run can be diagnosed from `--json`
/// without a person reading the table — an endpoint that shows `NO CA BUNDLE`
/// for all its domains is a different problem from one that answers some.
#[derive(Debug, Clone, PartialEq)]
pub struct EndpointFailure {
    pub kind: ProbeKind,
    pub provider: String,
    pub endpoint: String,
    pub ok: usize,
    /// Domains the endpoint was asked: `forbidden` for DoH/DoT, `allowed` for
    /// UDP, the same denominators the table colours its cells by.
    pub total: usize,
    pub reason: Option<FailReason>,
}

impl DnsAvailReport {
    /// Every endpoint that was not clean, ordered by transport, provider and
    /// endpoint so two runs produce the same list.
    pub fn endpoint_failures(&self) -> Vec<EndpointFailure> {
        let mut out: Vec<EndpointFailure> = self
            .raw
            .iter()
            .filter_map(|(key, lat)| {
                let total = match key.kind {
                    ProbeKind::Udp => self.allowed.len(),
                    ProbeKind::DohWire | ProbeKind::Dot => self.forbidden.len(),
                };
                let ok = lat.values().filter(|v| v.is_some()).count();
                let reason = self.fail_reasons.get(key).cloned();
                (ok < total || reason.is_some()).then(|| EndpointFailure {
                    kind: key.kind,
                    provider: key.name.clone(),
                    endpoint: key.addr.clone(),
                    ok,
                    total,
                    reason,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            (a.kind.as_str(), &a.provider, &a.endpoint)
                .cmp(&(b.kind.as_str(), &b.provider, &b.endpoint))
        });
        out
    }
}

// ─── Engine ───────────────────────────────────────────────────────────────────

fn answer_of(res: Result<(Vec<IpAddr>, f64), DnsError>) -> (Option<f64>, Option<DnsAnswer>) {
    match res {
        Ok((ips, lat)) => (Some(lat), Some(DnsAnswer::Ips(ips))),
        Err(DnsError::NxDomain) | Err(DnsError::ServerFailure(3)) => (None, Some(DnsAnswer::NxDomain)),
        Err(_) => (None, None),
    }
}

/// Outcome of one UDP query task: the domain and its probe result.
type UdpQueryResult = (String, Result<(Vec<IpAddr>, f64), DnsError>);

/// Spawns one UDP query task per domain, bounded by the server's query gate.
/// With `tx` (phase A) each result is streamed to the caller, which reacts to
/// the first answer; without it (phase B) the result comes back through the
/// handle. Either way the result is moved, never copied.
fn spawn_udp_queries(
    server: SocketAddr,
    domains: &[String],
    timeout_dur: Duration,
    gate: &Arc<Semaphore>,
    socks_proxy: Option<&SocksProxyConfig>,
    tx: Option<mpsc::Sender<UdpQueryResult>>,
) -> Vec<tokio::task::JoinHandle<Option<UdpQueryResult>>> {
    let mut handles = Vec::with_capacity(domains.len());
    for d in domains {
        let d = d.clone();
        let gate = Arc::clone(gate);
        let socks_proxy = socks_proxy.cloned();
        let tx = tx.clone();
        handles.push(tokio::spawn(async move {
            let _p = crate::probe::permit(&gate).await;
            let mut r =
                crate::dns::udp::probe_udp_dns(server, &d, timeout_dur, socks_proxy.as_ref()).await;
            // One retry, and only on the transport's own timeout:
            // `probe_udp_dns` sends a single datagram, so one lost packet is
            // indistinguishable from a resolver that says nothing — and the
            // substitution count would read that loss as an answer that was
            // replaced. A refusal (`NXDOMAIN`, a server failure) *is* an answer
            // and is never retried; a silent resolver costs two windows.
            if matches!(r, Err(DnsError::Timeout)) {
                r = crate::dns::udp::probe_udp_dns(server, &d, timeout_dur, socks_proxy.as_ref())
                    .await;
            }
            match tx {
                Some(tx) => {
                    let _ = tx.send((d, r)).await;
                    None
                }
                None => Some((d, r)),
            }
        }));
    }
    handles
}

/// Resolver egress fingerprint (`whoami.akamai.net`), one retry. The first
/// attempt uses a short window — the retry exists for a single lost packet, not
/// for slow resolvers — while the retry keeps the full budget, so no answer
/// that would have been captured is lost. A silent resolver therefore costs
/// `2s + 0.2s + timeout` instead of `2*timeout`.
async fn probe_egress(
    server: SocketAddr,
    timeout_dur: Duration,
    socks_proxy: Option<&SocksProxyConfig>,
) -> Option<IpAddr> {
    const FIRST_ATTEMPT: Duration = Duration::from_secs(2);
    let mut egress_ip = None;
    for attempt in 0..2 {
        let window = if attempt == 0 { timeout_dur.min(FIRST_ATTEMPT) } else { timeout_dur };
        match crate::dns::udp::probe_udp_dns(server, "whoami.akamai.net", window, socks_proxy).await {
            Ok((ips, _)) => {
                if let Some(ip) = ips.first() {
                    egress_ip = Some(*ip);
                    break;
                }
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    egress_ip
}

/// Downscales a configured concurrency gate to what the local CPU can
/// sustain in parallel TLS handshakes (the provider has no MIPS assembly —
/// `ring` falls back to its generic C path there — and the ARM cores these
/// routers use are slow whatever they run). Downscale-only: never raises
/// explicit values, strong machines keep their configured limits.
/// Proven: 20-wide gates starve a 2-core MIPS box into 5s tail timeouts
/// (DoT TIMEOUTs that vanish at 6-wide); x86 is unaffected in verdicts.
fn auto_gate(configured: usize) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    gate_for(configured, cpus)
}

/// Hardware threads from which the CPU stops being the bottleneck: at or above
/// this the configured value is honored exactly, so a desktop is never silently
/// cut down. Below it one weak core starves on many concurrent handshakes and
/// reports its own starvation as censorship, so the value is capped at
/// `cores × 2` (floor 4, the measured MIPS-safe width). Weak-hardware
/// protection stays where it was proven to matter — routers, phones, old
/// laptops — without second-guessing a desktop.
///
/// The threshold is deliberately not tuned on a desktop: interleaved runs on a
/// 12-thread box (24 vs 50 vs 100) could not separate the settings from the
/// network's own flakiness (DoT swung 7/34..33/34 at every width), so the CPU
/// term stays a weak-device protection rather than a measured x86 gain.
const AUTO_GATE_MIN_CPUS: usize = 8;

fn gate_for(configured: usize, cpus: usize) -> usize {
    if cpus >= AUTO_GATE_MIN_CPUS {
        configured.max(1)
    } else {
        configured.min((cpus * 2).max(4)).max(1)
    }
}

/// `concurrency` is the run-wide limit (TUI "Concurrency" / `--concurrency` /
/// `MAX_CONCURRENT`) shared with the other tests: every probe in flight holds
/// one slot of it, so at no point do more requests — TLS handshakes included —
/// run in parallel than that value allows.
pub async fn check_dns_availability(
    cfg: &AppConfig,
    phases: Option<PhaseProgress>,
    concurrency: usize,
) -> DnsAvailReport {
    let servers = cfg.availability_servers();
    let allowed = if cfg.dns_availability_domains.is_empty() {
        vec!["vk.ru".to_string(), "gosuslugi.ru".to_string()]
    } else {
        cfg.dns_availability_domains.clone()
    };
    let forbidden = cfg.dns_check_domains.clone();
    let timeout_dur = Duration::from_secs_f64(cfg.dns_availability_timeout);

    let mut udp_servers = Vec::new();
    let mut doh_servers = Vec::new();
    let mut dot_servers = Vec::new();
    for s in servers {
        // Exhaustive over the config vocabulary: the wildcard this replaces let
        // a kind the parser did not know fall out of all three lists, so the
        // server ran nowhere and the report never said so.
        match s.kind {
            DnsAvailServerKind::Udp => udp_servers.push((s.addr, s.name, s.port)),
            DnsAvailServerKind::DohJson | DnsAvailServerKind::DohWire => {
                doh_servers.push((s.addr, s.name, s.port))
            }
            DnsAvailServerKind::Dot => dot_servers.push((s.addr, s.name, s.port)),
        }
    }

    // Every field is spelled out: this report is what the TUI and `--json`
    // render, so adding a measurement field must be a compile error here rather
    // than a silent default that asserts a value the run never measured.
    let mut report = DnsAvailReport {
        allowed: allowed.clone(),
        forbidden: forbidden.clone(),
        timeout_secs: cfg.dns_availability_timeout,
        udp_servers: udp_servers.clone(),
        doh_servers: doh_servers.clone(),
        dot_servers: dot_servers.clone(),
        raw: HashMap::new(),
        fail_reasons: HashMap::new(),
        udp_answers: HashMap::new(),
        doh_answers: HashMap::new(),
        dot_answers: HashMap::new(),
        egress: HashMap::new(),
        org_names: HashMap::new(),
        truth_fallback: HashMap::new(),
        truth_fallback_used: false,
        all_names: Vec::new(),
        non_socks_proxy_warn: false,
        stats: DnsAvailStats::default(),
        skipped_no_servers: false,
    };

    if udp_servers.is_empty() && doh_servers.is_empty() && dot_servers.is_empty() {
        report.skipped_no_servers = true;
        return report;
    }
    // Test 1 runs its four blocks concurrently (they share one gate), so the
    // live line reports all of them at once — a single sequential counter would
    // misrepresent the run and freeze whenever one unit is slow.
    let block_tick = phases.as_ref().map(|p| {
        let mut blocks: Vec<(ProgressBlock, usize)> = Vec::new();
        if !udp_servers.is_empty() {
            blocks.push((ProgressBlock::Udp, udp_servers.len()));
            blocks.push((ProgressBlock::Egress, udp_servers.len()));
        }
        if !doh_servers.is_empty() {
            blocks.push((ProgressBlock::Doh, doh_servers.len()));
        }
        if !dot_servers.is_empty() {
            blocks.push((ProgressBlock::Dot, dot_servers.len()));
        }
        (p.on_blocks)(crate::PhaseId::DnsAvailability, &blocks)
    });

    // Proxy: only SOCKS5 supports UDP relay
    let proxy_raw = cfg.effective_proxy().map(|s| s.to_string());
    let mut socks_proxy: Option<SocksProxyConfig> = None;
    if let Some(p) = &proxy_raw {
        match crate::dns::socks::parse_socks_proxy(p) {
            Ok(c) => socks_proxy = Some(c),
            Err(_) => report.non_socks_proxy_warn = true,
        }
    }

    // Shared, not copied: the domain lists and the SOCKS config are constant
    // for the whole run, so each of the 122 spawned servers takes one `Arc`
    // refcount bump instead of a deep copy (~700 String clones otherwise).
    let allowed: Arc<[String]> = allowed.into();
    let forbidden: Arc<[String]> = forbidden.into();
    let socks_proxy = socks_proxy.map(Arc::new);


    // One budget for every probe in flight: UDP, DoH, DoT and the Cymru ASN
    // lookups all spend it, so the run never has more requests (and therefore
    // TLS handshakes) in flight than the user's concurrency setting allows.
    // `auto_gate` still downscales it on weak CPUs, never raises it.
    let dns_gate = auto_gate(concurrency.max(1));
    let probe_gate = Arc::new(Semaphore::new(dns_gate));
    let egress_sem = Arc::new(Semaphore::new(auto_gate(cfg.dns_egress_concurrency.max(1))));

    // ── Spawn all three probe blocks before the first await ──
    // UDP, DoH and DoT are mutually independent — they fill disjoint maps and
    // are compared only later, in `truth_ips` — so spawning them together
    // keeps the shared gate busy on block tails instead of idling them.
    let udp_handles = {
        let mut handles = Vec::new();
        for (addr, name, port) in &udp_servers {
            let (addr, name, port) = (addr.clone(), name.clone(), *port);
            let allowed = Arc::clone(&allowed);
            let forbidden = Arc::clone(&forbidden);
            let gate = Arc::clone(&probe_gate);
            let egress_sem = Arc::clone(&egress_sem);
            let socks_proxy = socks_proxy.clone();
            // Per-server query gate: one server's queries never queue behind
            // another server's probes.
            let udp_gate = Arc::new(Semaphore::new(dns_gate));
            let block_tick = block_tick.clone();
            handles.push(tokio::spawn(async move {
                let server = parse_udp_server_addr(&addr, port);
                // `addr` and `name` are dead after this point, so they move into
                // the key instead of being cloned a second time per server.
                let key = ProbeKey { kind: ProbeKind::Udp, addr, name };

                // Egress fingerprint runs concurrently with phases A/B under its
                // own gate: a silent resolver must not hold a probe slot for its
                // whoami retries.
                let egress_task = {
                    let socks_proxy = socks_proxy.clone();
                    let egress_sem = Arc::clone(&egress_sem);
                    let tick = block_tick.clone();
                    tokio::spawn(async move {
                        let _e = crate::probe::permit(&egress_sem).await;
                        let ip = probe_egress(server, timeout_dur, socks_proxy.as_deref()).await;
                        if let Some(t) = &tick {
                            t(ProgressBlock::Egress);
                        }
                        ip
                    })
                };

                let mut lat: HashMap<String, Option<f64>> = HashMap::new();
                let mut answers: Vec<((ProbeKey, String), DnsAnswer)> = Vec::new();
                {
                    let _g = crate::probe::permit(&gate).await;

                    // Outer cap, the same backstop the DoH and DoT probes carry:
                    // the caller awaits this block unconditionally, so a query
                    // task that never returns would freeze test 1. One UDP query
                    // costs at most two windows — the SOCKS5 association, then
                    // the answer wait — and the phases run in gate-wide waves,
                    // so the legitimate worst case is `waves × 2 × timeout_dur`;
                    // two more waves of slack cover scheduling and the egress
                    // fingerprint. The body borrows `lat`/`answers` rather than
                    // owning them, so reaching the cap keeps the answers already
                    // collected instead of discarding them.
                    let waves = allowed.len().div_ceil(dns_gate) + forbidden.len().div_ceil(dns_gate);
                    let cap = Duration::from_secs_f64(
                        timeout_dur.as_secs_f64() * 2.0 * (waves + 2) as f64 + 3.0,
                    );
                    let mut a_handles = Vec::new();
                    let mut b_handles = Vec::new();
                    let probe = async {
                        // Phase A: trusted domains, fanned out per server. Phase B
                        // fires as soon as ANY trusted domain answers — liveness is
                        // `any(l.is_some())`, so waiting for a silent sibling only
                        // delays the substitution phase. Late phase-A results are
                        // still collected for the latency table.
                        let (a_tx, mut a_rx) = mpsc::channel::<UdpQueryResult>(allowed.len().max(1));
                        a_handles = spawn_udp_queries(
                            server,
                            &allowed,
                            timeout_dur,
                            &udp_gate,
                            socks_proxy.as_deref(),
                            Some(a_tx),
                        );

                        let mut alive = false;
                        for _ in 0..allowed.len() {
                            let Some((d, r)) = a_rx.recv().await else { break };
                            let (l, a) = answer_of(r);
                            if l.is_some() {
                                alive = true;
                            }
                            if let Some(ans) = a {
                                answers.push(((key.clone(), d.clone()), ans));
                            }
                            lat.insert(d, l);
                            // Phase B: forbidden domains on live servers only.
                            if alive && b_handles.is_empty() && !forbidden.is_empty() {
                                b_handles = spawn_udp_queries(
                                    server,
                                    &forbidden,
                                    timeout_dur,
                                    &udp_gate,
                                    socks_proxy.as_deref(),
                                    None,
                                );
                            }
                        }
                        for h in &mut b_handles {
                            if let Ok(Some((d, r))) = h.await {
                                let (l, a) = answer_of(r);
                                if let Some(ans) = a {
                                    answers.push(((key.clone(), d.clone()), ans));
                                }
                                lat.insert(d, l);
                            }
                        }
                    };
                    if tokio::time::timeout(cap, probe).await.is_err() {
                        for h in &a_handles {
                            h.abort();
                        }
                        for h in &b_handles {
                            h.abort();
                        }
                    }
                }

                // The server's own probes are done here (and its gate slot is
                // released); the egress fingerprint keeps running on its own
                // budget and advances the EGRESS counter by itself.
                if let Some(t) = &block_tick {
                    t(ProgressBlock::Udp);
                }

                let egress_ip = egress_task.await.unwrap_or(None);
                (key, lat, answers, egress_ip)
            }));
        }
        handles
    };

    // ── DoH wire probes (truth), one connection per server, sequential ──
    let doh_handles = {
        let mut handles = Vec::new();
        for (addr, name, port) in &doh_servers {
            let (addr, name, _port) = (addr.clone(), name.clone(), *port);
            let forbidden = Arc::clone(&forbidden);
            let gate = Arc::clone(&probe_gate);
            let block_tick = block_tick.clone();
            handles.push(tokio::spawn(async move {
                let _g = crate::probe::permit(&gate).await;
                // `name` is dead after this point, so it moves into the key;
                // `addr` is still needed for the connection below.
                let key = ProbeKey { kind: ProbeKind::DohWire, addr: addr.clone(), name };
                let cap = encrypted_probe_cap(timeout_dur, forbidden.len());
                let cap_secs = cap.as_secs_f64();
                let min_window = timeout_dur.min(Duration::from_millis(500));
                let mut lat = HashMap::new();
                let mut answers = Vec::new();
                let mut first_fail: Option<FailReason> = None;
                let probe = async {
                    let started = Instant::now();
                    let mut session = match DohSession::connect(&addr, timeout_dur).await {
                        Ok(s) => s,
                        Err(e) => {
                            first_fail = Some(connect_fail(&e));
                            return;
                        }
                    };
                    // Warmup is non-critical for DoH (it only warms up the HTTP/2
                    // stream) and its answer is discarded, so on HTTP/2 it gets a
                    // short window of its own. On HTTP/1.1 the full window stays:
                    // dropping a request there kills the whole connection, so a
                    // cut-short warmup would take every answer after it down.
                    let warmup = forbidden.first().cloned().unwrap_or_else(|| "google.com".to_string());
                    let warmup_window = if session.is_h2() { timeout_dur.min(DOH_WARMUP) } else { timeout_dur };
                    let _ = session.query(&warmup, warmup_window).await;

                    // Once the transport is gone, no further request can be
                    // answered: hyper tears down an HTTP/1.1 connection whose
                    // response future was dropped, and reports it through
                    // `is_closed`. Retrying there only burns the jitter sleep,
                    // so the remaining domains are recorded as failures.
                    let mut dead = false;
                    for d in forbidden.iter() {
                        if dead {
                            lat.insert(d.clone(), None);
                            continue;
                        }
                        let elapsed = started.elapsed();
                        // Clamp each query to the remaining budget instead of
                        // requiring a full `timeout_dur` so healthy servers
                        // keep finishing the list while budget remains.
                        if !fits_in_budget(elapsed, min_window, cap_secs) {
                            lat.insert(d.clone(), None);
                            continue;
                        }
                        let query_window = timeout_dur.min(cap.saturating_sub(elapsed));
                        // One retry after a jittered 0.3–1.0 s pause, unless the
                        // connection is closed or not enough budget remains.
                        let mut res = session.query(d, query_window).await;
                        if res.is_err() && !session.is_closed() {
                            let jitter = Duration::from_secs_f64(
                                0.3 + (rand::random::<u8>() as f64) / 255.0 * 0.7,
                            );
                            if fits_in_budget(started.elapsed() + jitter, min_window, cap_secs) {
                                tokio::time::sleep(jitter).await;
                                let retry_window =
                                    timeout_dur.min(cap.saturating_sub(started.elapsed()));
                                if !retry_window.is_zero() {
                                    res = session.query(d, retry_window).await;
                                }
                            }
                        }
                        // First connection-class error wins; later ones do not
                        // overwrite it.
                        if first_fail.is_none()
                            && let Err(e) = &res
                            && matches!(e, DnsError::Timeout | DnsError::Io(_) | DnsError::ConnectFault { .. })
                        {
                            first_fail = Some(connect_fail(e));
                        }
                        let (l, a) = answer_of(res);
                        if let Some(ans) = a {
                            answers.push(((key.clone(), d.clone()), ans));
                        }
                        lat.insert(d.clone(), l);
                        dead = session.is_closed();
                    }
                };
                if tokio::time::timeout(cap, probe).await.is_err() {
                    for d in forbidden.iter() {
                        lat.entry(d.clone()).or_insert(None);
                    }
                    first_fail.get_or_insert_with(FailReason::timeout);
                }
                if let Some(t) = &block_tick {
                    t(ProgressBlock::Doh);
                }
                (key, lat, answers, first_fail)
            }));
        }
        handles
    };

    // ── DoT probes ──
    let dot_handles = {
        let mut handles = Vec::new();
        for (addr, name, port) in &dot_servers {
            let (addr, name, port) = (addr.clone(), name.clone(), *port);
            let forbidden = Arc::clone(&forbidden);
            let gate = Arc::clone(&probe_gate);
            let block_tick = block_tick.clone();
            handles.push(tokio::spawn(async move {
                let _g = crate::probe::permit(&gate).await;
                // `name` is dead after this point, so it moves into the key;
                // `addr` is still needed for the endpoint split below.
                let key = ProbeKey { kind: ProbeKind::Dot, addr: addr.clone(), name };
                let cap = encrypted_probe_cap(timeout_dur, forbidden.len());
                let cap_secs = cap.as_secs_f64();
                let min_window = timeout_dur.min(Duration::from_millis(500));
                let mut lat = HashMap::new();
                let mut answers = Vec::new();
                let mut first_fail: Option<FailReason> = None;
                let probe = async {
                    // Same backstop as the DoH probe: borrow `lat`/`answers` so
                    // answers already collected survive if the cap is reached.
                    let started = Instant::now();
                    let (host, mut ep_port) = crate::dns::dot::split_dot_endpoint(&addr);
                    if port != 853 {
                        ep_port = port;
                    }
                    let mut session = match DotSession::connect(&host, ep_port, timeout_dur).await {
                        Ok(s) => s,
                        Err(e) => {
                            first_fail = Some(connect_fail(&e));
                            return;
                        }
                    };
                    // Warmup is fatal — its error aborts the whole server with
                    // that error recorded — so it keeps the full window:
                    // shortening it would turn a slow server into a dead one.
                    let warmup = forbidden.first().cloned().unwrap_or_else(|| "google.com".to_string());
                    if let Err(e) = session.query(&warmup).await {
                        first_fail = Some(connect_fail(&e));
                        return;
                    }

                    // A stream-level I/O error is terminal: the peer is gone,
                    // so the remaining domains can only fail.
                    let mut dead = false;
                    for d in forbidden.iter() {
                        if dead {
                            lat.insert(d.clone(), None);
                            continue;
                        }
                        let elapsed = started.elapsed();
                        if !fits_in_budget(elapsed, min_window, cap_secs) {
                            lat.insert(d.clone(), None);
                            continue;
                        }
                        let remaining = cap.saturating_sub(elapsed);
                        let res = match tokio::time::timeout(remaining, session.query(d)).await {
                            Ok(r) => r,
                            Err(_) => {
                                // Remaining budget expired mid-query; the TLS stream
                                // may hold an unread reply, so do not reuse it.
                                dead = true;
                                Err(DnsError::Timeout)
                            }
                        };
                        if matches!(&res, Err(DnsError::Io(_))) {
                            dead = true;
                        }
                        // First connection-class error wins; later ones do not
                        // overwrite it (matching DoH).
                        if first_fail.is_none()
                            && let Err(e) = &res
                            && matches!(e, DnsError::Timeout | DnsError::Io(_) | DnsError::ConnectFault { .. })
                        {
                            first_fail = Some(connect_fail(e));
                        }
                        let (l, a) = answer_of(res);
                        if let Some(ans) = a {
                            answers.push(((key.clone(), d.clone()), ans));
                        }
                        lat.insert(d.clone(), l);
                    }
                };
                if tokio::time::timeout(cap, probe).await.is_err() {
                    for d in forbidden.iter() {
                        lat.entry(d.clone()).or_insert(None);
                    }
                    first_fail.get_or_insert_with(FailReason::timeout);
                }
                if let Some(t) = &block_tick {
                    t(ProgressBlock::Dot);
                }
                (key, lat, answers, first_fail)
            }));
        }
        handles
    };

    // ── UDP results (phase A/B finished) ──
    for h in udp_handles {
        if let Ok((key, lat, answers, egress_ip)) = h.await {
            report.egress.insert((key.addr.clone(), key.name.clone()), egress_ip);
            for (k, a) in answers {
                report.udp_answers.insert(k, a);
            }
            report.raw.insert(key, lat);
        }
    }

    // ── Org names for egress IPs (Team Cymru over DoH) ──
    // Spawned as soon as the UDP block knows the egress IPs, so the lookups
    // overlap with the DoH/DoT probes. They are TLS requests like the probes,
    // so they spend the same gate; `DNS_ASN_CONCURRENCY` only tightens them.
    let org_handles: Vec<_> = {
        let unique: HashSet<IpAddr> = report.egress.values().filter_map(|v| *v).collect();
        let asn_sem = Arc::new(Semaphore::new(auto_gate(cfg.dns_asn_concurrency.max(1))));
        // Shared, not copied: the Cymru server list is constant for the whole
        // run, so each lookup task takes one `Arc` refcount bump instead of a
        // deep copy of the list.
        let cymru: Arc<[String]> = cfg.cymru_doh_servers.clone().into();
        unique
            .into_iter()
            .map(|ip| {
                let asn_sem = Arc::clone(&asn_sem);
                let budget = Arc::clone(&probe_gate);
                let cymru = Arc::clone(&cymru);
                tokio::spawn(async move {
                    let _p = crate::probe::permit(&asn_sem).await;
                    let _b = crate::probe::permit(&budget).await;
                    let info = fetch_ip_cymru(&ip, &cymru, Duration::from_secs(5)).await;
                    (ip, info.and_then(|i| i.org).unwrap_or_default())
                })
            })
            .collect()
    };

    // ── DoH results ──
    for h in doh_handles {
        if let Ok((key, lat, answers, fail)) = h.await {
            if let Some(f) = fail {
                record_fail(&mut report, &key, f);
            }
            for (k, a) in answers {
                report.doh_answers.insert(k, a);
            }
            report.raw.insert(key, lat);
        }
    }

    // ── DoT results ──
    for h in dot_handles {
        if let Ok((key, lat, answers, fail)) = h.await {
            if let Some(f) = fail {
                record_fail(&mut report, &key, f);
            }
            for (k, a) in answers {
                report.dot_answers.insert(k, a);
            }
            report.raw.insert(key, lat);
        }
    }

    // ── Org names for egress IPs (Team Cymru over DoH): lookups already ran
    // in the background during the DoH/DoT probes. ──
    for h in org_handles {
        if let Ok((ip, org)) = h.await
            && !org.is_empty()
        {
            report.org_names.insert(ip.to_string(), org);
        }
    }

    // ── Provider order + stats ──
    let mut names: Vec<String> = {
        let mut seen = HashSet::new();
        let mut v = Vec::new();
        for (a, n, _) in doh_servers.iter().chain(udp_servers.iter()).chain(dot_servers.iter()) {
            let _ = a;
            if seen.insert(n.clone()) {
                v.push(n.clone());
            }
        }
        v
    };
    names.sort_by_key(|a| dns_name_sort_key(a));
    report.all_names = names;

    // Configured reference, used only where the network could not provide one:
    // on a fully blocked path (no encrypted DNS at all) the comparison would
    // otherwise have nothing to compare against.
    report.truth_fallback = cfg
        .dns_truth_fallback
        .iter()
        .map(|(domain, ips)| {
            let parsed: Vec<IpAddr> = ips.iter().filter_map(|s| s.parse().ok()).collect();
            (domain.clone(), parsed)
        })
        .filter(|(_, ips): &(String, Vec<IpAddr>)| !ips.is_empty())
        .collect();
    let live = live_truth(&report);
    report.truth_fallback_used = report
        .truth_fallback
        .keys()
        .any(|d| live.get(d).is_none_or(|s| s.is_empty()));

    report.stats = compute_stats(&report, cfg);
    report
}

/// Truth measured on this network: what the DoH/DoT probes answered.
fn live_truth(report: &DnsAvailReport) -> HashMap<String, HashSet<IpAddr>> {
    let mut truth: HashMap<String, HashSet<IpAddr>> = HashMap::new();
    for ((key, domain), ans) in report.doh_answers.iter().chain(report.dot_answers.iter()) {
        if key.kind != ProbeKind::DohWire && key.kind != ProbeKind::Dot {
            continue;
        }
        if let DnsAnswer::Ips(ips) = ans {
            let real: Vec<IpAddr> = ips.iter().copied().filter(|ip| !is_fake_ip(ip)).collect();
            if !real.is_empty() {
                truth.entry(domain.clone()).or_default().extend(real);
            }
        }
    }
    truth
}

/// Reference used for the substitution comparison: the measured truth, plus
/// the configured fallback for domains that nothing measured. The fallback
/// never extends a measured set — mixing a stale IP into a live one would
/// weaken the comparison instead of filling a gap.
fn truth_ips(report: &DnsAvailReport) -> HashMap<String, HashSet<IpAddr>> {
    let mut truth = live_truth(report);
    for (domain, ips) in &report.truth_fallback {
        let slot = truth.entry(domain.clone()).or_default();
        if slot.is_empty() {
            slot.extend(ips.iter().copied());
        }
    }
    truth
}

fn udp_alive(report: &DnsAvailReport, addr: &str, name: &str) -> bool {
    let key = ProbeKey { kind: ProbeKind::Udp, addr: addr.to_string(), name: name.to_string() };
    match report.raw.get(&key) {
        Some(dm) => report.allowed.iter().any(|d| dm.get(d).copied().flatten().is_some()),
        None => false,
    }
}

fn udp_ips(report: &DnsAvailReport, addr: &str, name: &str, domain: &str) -> HashSet<IpAddr> {
    let key = ProbeKey { kind: ProbeKind::Udp, addr: addr.to_string(), name: name.to_string() };
    match report.udp_answers.get(&(key, domain.to_string())) {
        Some(DnsAnswer::Ips(ips)) => ips.iter().copied().collect(),
        _ => HashSet::new(),
    }
}

/// (judged, substituted) per UDP server. Public entry point for renderers:
/// rebuilds the truth map on every call.
pub fn subst_counts(report: &DnsAvailReport, addr: &str, name: &str) -> (usize, usize) {
    if !udp_alive(report, addr, name) {
        return (0, 0);
    }
    let truth = truth_ips(report);
    let key = ProbeKey { kind: ProbeKind::Udp, addr: addr.to_string(), name: name.to_string() };
    let mut judged = 0;
    let mut sub = 0;
    for d in &report.forbidden {
        let ans = report.udp_answers.get(&(key.clone(), d.clone()));
        match verdict_of_answer(truth.get(d), ans) {
            Some(verdict) => {
                judged += 1;
                if verdict.substituted() {
                    sub += 1;
                }
            }
            // No truth for this domain on this network: nothing to compare,
            // so the query is outside the judgement rather than a miss.
            None => continue,
        }
    }
    (judged, sub)
}

/// What one UDP query for a forbidden domain came back with, against the
/// measured truth. Every kind but `Matched` is a substitution: the server
/// answered something that is not the measured answer, or answered nothing at
/// all. The kinds exist so the report can say *what* the interception looks
/// like — a resolver that denies the name, one that answers `NOERROR` with no
/// address, one that hands out a stub address and one that stays silent are
/// four different behaviours, and one number hides which one is in front of
/// the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Matched,
    Stub,
    NxDomain,
    Empty,
    Timeout,
}

impl Verdict {
    /// Everything but a matching answer counts as a replaced answer.
    pub fn substituted(self) -> bool {
        !matches!(self, Verdict::Matched)
    }
}

/// The verdict for one UDP answer against the measured truth set for that
/// domain, `None` when the network measured no truth for that domain.
fn verdict_of_answer(truth: Option<&HashSet<IpAddr>>, ans: Option<&DnsAnswer>) -> Option<Verdict> {
    let t = match truth {
        Some(t) if !t.is_empty() => t,
        _ => return None,
    };
    Some(match ans {
        // `NOERROR` with no address: the name exists but its answer was taken
        // away, which is what a DNS filter does instead of denying it.
        Some(DnsAnswer::Ips(ips)) if ips.is_empty() => Verdict::Empty,
        Some(DnsAnswer::Ips(ips)) => {
            if ips.iter().any(|ip| t.contains(ip)) {
                Verdict::Matched
            } else {
                Verdict::Stub
            }
        }
        Some(DnsAnswer::NxDomain) => Verdict::NxDomain,
        // No stored answer: the query timed out, or the reply did not parse.
        // Both are "nothing usable came back", and the report names that
        // TIMEOUT — the counts treat a lost packet and a garbled reply alike.
        None => Verdict::Timeout,
    })
}

/// How many of a server's answers for the forbidden domains came back inside
/// the fake-ip range (`198.18.0.0/15`): a proxy or VPN answering in the
/// resolver's place. Public because the table draws it as its own colour, and
/// a second spelling of the range test at the call site is the bug that made
/// this one necessary.
pub fn fakeip_sub(report: &DnsAvailReport, addr: &str, name: &str) -> usize {
    let mut n = 0;
    for d in &report.forbidden {
        let ips = udp_ips(report, addr, name, d);
        if !ips.is_empty() && ips.iter().any(is_fake_ip) {
            n += 1;
        }
    }
    n
}

/// Counts `(ok, unmeasured_no_ca)` for one encrypted transport in a single pass.
///
/// An endpoint whose certificate chain did not reach a bundled root
/// (`NO CA BUNDLE`) and answered nothing is left out of its transport's
/// denominator and counted in `no_ca_bundle` instead, so a local trust mismatch
/// is never reported as resolver unavailability.
fn count_encrypted(
    report: &DnsAvailReport,
    kind: ProbeKind,
    servers: &[(String, String, u16)],
) -> (usize, usize) {
    let mut ok = 0;
    let mut no_ca = 0;
    for (addr, name, _) in servers {
        let key = ProbeKey { kind, addr: addr.clone(), name: name.clone() };
        let has_answer = report
            .raw
            .get(&key)
            .is_some_and(|dm| dm.values().any(|v| v.is_some()));
        if has_answer {
            ok += 1;
        } else if report
            .fail_reasons
            .get(&key)
            .is_some_and(|reason| reason.status == DpiStatus::NoCa)
        {
            no_ca += 1;
        }
    }
    (ok, no_ca)
}

fn compute_stats(report: &DnsAvailReport, cfg: &AppConfig) -> DnsAvailStats {
    let (doh_ok, doh_no_ca) = count_encrypted(report, ProbeKind::DohWire, &report.doh_servers);
    let udp_ok = report.udp_servers.iter().filter(|(a, n, _)| udp_alive(report, a, n)).count();
    let (dot_ok, dot_no_ca) = count_encrypted(report, ProbeKind::Dot, &report.dot_servers);

    // Hijacked brands: egress /24 shared by ≥2 brands, unknown org, non-domestic
    let mut net_brands: HashMap<String, HashSet<String>> = HashMap::new();
    for ((eaddr, ename), eip) in &report.egress {
        let ip = match eip {
            Some(ip) => ip,
            None => continue,
        };
        if *ip == IpAddr::from([0, 0, 0, 0]) || is_fake_ip(ip) {
            continue;
        }
        net_brands.entry(net24(ip)).or_default().insert(brand(ename));
        let _ = eaddr;
    }
    let is_hijacked = |ip: &IpAddr| net_brands.get(&net24(ip)).map(|s| s.len() >= 2).unwrap_or(false);

    // Built once and walked below: the map is derived from
    // `report.udp_servers`, which cannot change inside this function.
    let by_name = udp_by_name(report);

    let mut hi = HashSet::new();
    for (name, addrs) in &by_name {
        // MSK-IX and НСДИ are the stand-in itself: the /24 a run meets them on
        // is the host other brands' answers come back from, which is what the
        // check below notices — but they are the ones doing the answering, not
        // brands whose answers were replaced. The list is config data
        // (`DNS_HIJACK_EXEMPT_RESOLVERS`), so it changes without a rebuild.
        if known_resolver(&brand(name), &cfg.dns_hijack_exempt_resolvers) {
            continue;
        }
        for a in addrs {
            let eip = report.egress.get(&(a.clone(), name.clone())).copied().flatten();
            if let Some(eip) = eip {
                let org = report.org_names.get(&eip.to_string()).cloned().unwrap_or_default();
                if is_hijacked(&eip)
                    && !known_resolver(&org_label(&org), &cfg.dns_known_resolver_names)
                {
                    hi.insert(brand(name));
                }
            }
        }
    }

    let resolvers_total = by_name.keys().map(|n| brand(n)).collect::<HashSet<_>>().len();

    // One pass over each live UDP server's forbidden domains fills the
    // substitution, fake-IP and distinct-server stub-IP tallies; the truth map
    // is built once instead of per server.
    let truth = truth_ips(report);
    let mut subst_sub = 0;
    let mut subst_total = 0;
    let mut fakeip_count = 0;
    let mut kinds = SubstKinds::default();
    let mut stub_counts: HashMap<IpAddr, usize> = HashMap::new();
    for (name, addrs) in &by_name {
        for a in addrs {
            if !udp_alive(report, a, name) {
                continue;
            }
            let key = ProbeKey { kind: ProbeKind::Udp, addr: a.clone(), name: name.clone() };
            let mut judged = 0usize;
            let mut sub = 0usize;
            let mut has_fakeip = false;
            let mut server_stubs: HashSet<IpAddr> = HashSet::new();
            for d in &report.forbidden {
                let ans = report.udp_answers.get(&(key.clone(), d.clone()));
                if let Some(DnsAnswer::Ips(ips)) = ans
                    && ips.iter().any(is_fake_ip)
                {
                    has_fakeip = true;
                }
                let Some(verdict) = verdict_of_answer(truth.get(d), ans) else {
                    continue;
                };
                judged += 1;
                if verdict.substituted() {
                    sub += 1;
                }
                // `-v` carries the comparison itself: a count says a row went
                // red, only these two sets say what came back instead.
                tracing::debug!(
                    "UDP {name} {a} {d}: {:?} vs truth {:?}: {verdict:?}",
                    ans,
                    truth.get(d)
                );
                match verdict {
                    Verdict::Matched => {}
                    Verdict::Stub => {
                        kinds.stub += 1;
                        if let Some(DnsAnswer::Ips(ips)) = ans {
                            server_stubs.extend(ips.iter().copied());
                        }
                    }
                    Verdict::NxDomain => kinds.nxdomain += 1,
                    Verdict::Empty => kinds.empty += 1,
                    Verdict::Timeout => kinds.timeout += 1,
                }
            }
            if judged == 0 {
                continue;
            }
            subst_total += 1;
            if sub > 0 {
                subst_sub += 1;
            }
            if has_fakeip {
                fakeip_count += 1;
            }
            for ip in server_stubs {
                *stub_counts.entry(ip).or_insert(0) += 1;
            }
        }
    }
    // Stub IPs are addresses that at least `dns_stub_threshold` distinct
    // resolvers hand out in place of the truth; only the most frequent one is
    // reported.
    let stub_min = cfg.dns_stub_threshold.max(1) as usize;
    let top_stub = stub_counts
        .into_iter()
        .filter(|(_, c)| *c >= stub_min)
        .max_by(|(ip_a, c_a), (ip_b, c_b)| c_a.cmp(c_b).then_with(|| ip_b.cmp(ip_a)))
        .map(|(ip, _)| ip.to_string());

    DnsAvailStats {
        doh_ok,
        doh_total: report.doh_servers.len() - doh_no_ca,
        dot_ok,
        dot_total: report.dot_servers.len() - dot_no_ca,
        udp_ok,
        udp_total: report.udp_servers.len(),
        no_ca_bundle: doh_no_ca + dot_no_ca,
        hijacked_brands: {
            let mut v: Vec<String> = hi.into_iter().collect();
            v.sort();
            v
        },
        resolvers_total,
        subst_sub,
        subst_total,
        subst_kinds: kinds,
        fakeip_sub: fakeip_count,
        top_stub,
    }
}

fn udp_by_name(report: &DnsAvailReport) -> HashMap<String, Vec<String>> {
    let mut m: HashMap<String, Vec<String>> = HashMap::new();
    for (a, n, _) in &report.udp_servers {
        m.entry(n.clone()).or_default().push(a.clone());
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    /// auto_gate is downscale-only and portable: never exceeds the
    /// configured value, never stalls to zero, regardless of CPU count.
    #[test]
    fn test_auto_gate_bounds() {
        assert!(auto_gate(20) <= 20);
        assert!(auto_gate(100) <= 100);
        assert!(auto_gate(1) >= 1);
        assert!(auto_gate(20) >= 1);
        // Explicit low values pass through untouched: `auto_gate` only ever
        // shrinks, and its CPU term never drops below 4.
        assert_eq!(auto_gate(1), 1);
        assert_eq!(auto_gate(2), 2);
    }

    /// The gate protects weak CPUs only. A desktop must get exactly what the
    /// user asked for, or a configured 50 would silently become 24.
    #[test]
    fn test_gate_honors_configured_on_strong_cpus() {
        assert_eq!(gate_for(50, 12), 50);
        assert_eq!(gate_for(100, 8), 100);
        assert_eq!(gate_for(1, 16), 1);
        // Below the threshold the proven formula stays: `cores × 2`, floor 4.
        assert_eq!(gate_for(100, 4), 8);
        assert_eq!(gate_for(100, 2), 4);
        assert_eq!(gate_for(100, 1), 4);
        assert_eq!(gate_for(3, 2), 3);
        assert_eq!(gate_for(0, 12), 1);
        assert_eq!(gate_for(0, 2), 1);
    }

    /// The configured fallback exists for networks where every encrypted
    /// resolver is blocked. It fills a missing measurement and never extends a
    /// measured one: a stale configured IP inside a live set would weaken the
    /// comparison instead of helping it.
    #[test]
    fn test_fallback_truth_only_fills_gaps() {
        let key = |addr: &str| ProbeKey {
            kind: ProbeKind::DohWire,
            addr: addr.to_string(),
            name: "Server".to_string(),
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut report = DnsAvailReport::default();
        report.doh_answers.insert(
            (key("https://a/dns-query"), "measured.example".to_string()),
            DnsAnswer::Ips(vec![ip("203.0.113.5")]),
        );
        report.truth_fallback.insert("measured.example".to_string(), vec![ip("198.51.100.9")]);
        report.truth_fallback.insert("blind.example".to_string(), vec![ip("198.51.100.7")]);

        let truth = truth_ips(&report);
        assert_eq!(truth["measured.example"], HashSet::from([ip("203.0.113.5")]));
        assert_eq!(truth["blind.example"], HashSet::from([ip("198.51.100.7")]));
    }

    /// Every answer that is not the measured one counts as a substitution,
    /// and the run's own counts split by kind: a resolver that hands out a
    /// stub address, one that denies the name, one that answers `NOERROR` with
    /// no address and one that says nothing are four behaviours, and one
    /// number hides which one is in front of the user.
    #[test]
    fn the_run_counts_each_kind_of_substitution() {
        let addr = "192.0.2.53";
        let name = "Quad9 (S)";
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let truth_ip = ip("203.0.113.7");
        let udp_key = ProbeKey {
            kind: ProbeKind::Udp,
            addr: addr.to_string(),
            name: name.to_string(),
        };
        let mut report = DnsAvailReport {
            allowed: vec!["trusted.example".to_string()],
            forbidden: vec![
                "stub.example".to_string(),
                "nx.example".to_string(),
                "empty.example".to_string(),
                "silent.example".to_string(),
                "good.example".to_string(),
            ],
            udp_servers: vec![(addr.to_string(), name.to_string(), 53)],
            ..DnsAvailReport::default()
        };
        // Alive: one trusted domain answered, which is what phase B waits for.
        report
            .raw
            .insert(udp_key.clone(), HashMap::from([("trusted.example".to_string(), Some(1.0))]));
        for domain in &report.forbidden {
            report.doh_answers.insert(
                (
                    ProbeKey {
                        kind: ProbeKind::DohWire,
                        addr: "https://doh.example/dns-query".to_string(),
                        name: "DoH".to_string(),
                    },
                    domain.clone(),
                ),
                DnsAnswer::Ips(vec![truth_ip]),
            );
        }
        report.udp_answers.insert(
            (udp_key.clone(), "stub.example".to_string()),
            DnsAnswer::Ips(vec![ip("198.51.100.9")]),
        );
        report
            .udp_answers
            .insert((udp_key.clone(), "nx.example".to_string()), DnsAnswer::NxDomain);
        report
            .udp_answers
            .insert((udp_key.clone(), "empty.example".to_string()), DnsAnswer::Ips(Vec::new()));
        report
            .udp_answers
            .insert((udp_key, "good.example".to_string()), DnsAnswer::Ips(vec![truth_ip]));
        // `silent.example` has no entry at all: the query timed out.

        let stats = compute_stats(&report, &AppConfig::default());
        assert_eq!((stats.subst_sub, stats.subst_total), (1, 1), "the server answered wrong");
        assert_eq!(
            (
                stats.subst_kinds.stub,
                stats.subst_kinds.nxdomain,
                stats.subst_kinds.empty,
                stats.subst_kinds.timeout,
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(stats.subst_kinds.total(), 4);
        assert_eq!(subst_counts(&report, addr, name), (5, 4));
    }

    /// The two consumers of the classifier read the same failure the same way.
    ///
    /// They used to disagree because the DNS side reduced an `io::Error` to its
    /// message: a localized reset therefore read `UNKNOWN` on a DoT endpoint and
    /// `TLS RST` on a domain. The producer now keeps the code and the kind, so
    /// this table is the pin — every row is classified through test 2's entry
    /// point and through test 1's, with the same inputs, and the verdicts must
    /// be identical.
    #[test]
    fn a_dns_endpoint_and_a_domain_read_the_same_failure_alike() {
        use crate::classify::{classify_tls_error, ConnectStage};
        use ConnectionStage::TlsClientHelloSent;

        let cases: [(&str, Option<i32>, Option<std::io::ErrorKind>); 6] = [
            ("tls handshake eof", None, None),
            // What `curl` reports as `Recv failure: Connection was reset`.
            (
                "Удаленный хост принудительно разорвал существующее подключение. (os error 10054)",
                Some(10054),
                Some(std::io::ErrorKind::ConnectionReset),
            ),
            (
                "Удаленный хост принудительно разорвал существующее подключение.",
                Some(10054),
                None,
            ),
            ("received fatal alert: IllegalParameter", None, None),
            ("handshake timed out", None, None),
            ("an unrecognised transport failure", None, None),
        ];

        for (msg, code, kind) in cases {
            let domain = classify_tls_error(TlsClientHelloSent, 0, 0, msg, false, code, kind);
            let dns = connect_fail(&DnsError::ConnectFault {
                stage: ConnectStage::TlsHandshake,
                detail: msg.to_string(),
                code,
                kind,
            });
            assert_eq!(
                (dns.status, dns.detail.code().into_owned()),
                (domain.0, domain.1.code().into_owned()),
                "{msg}"
            );
        }
    }

    /// A DoH/DoT handshake is a TLS event, so the report must read it with the
    /// TLS classifier: the transport one alone left these at `UNKNOWN` with the
    /// raw text. Each verdict here is one the vocabulary already has.
    #[test]
    fn a_handshake_fault_is_read_with_the_tls_vocabulary() {
        use crate::classify::ConnectStage;
        let fault = |detail: &str| {
            connect_fail(&DnsError::connect_fault_text(ConnectStage::TlsHandshake, detail))
        };
        let eof = fault("tls handshake eof");
        assert_eq!(
            (eof.status, eof.detail.code().as_ref()),
            (DpiStatus::TlsRst, "tcp_rst_on_client_hello")
        );

        // A reset Windows words in the system language, with the code std appends.
        let reset = fault(
            "Удаленный хост принудительно разорвал существующее подключение. (os error 10054)",
        );
        assert_eq!(
            (reset.status, reset.detail.code().as_ref()),
            (DpiStatus::TlsRst, "tls_rst_after_client_hello")
        );

        let alert = fault("received fatal alert: IllegalParameter");
        assert_eq!(
            (alert.status, alert.detail.code().as_ref()),
            (DpiStatus::TlsAlert, "alert_illegal_parameter")
        );

        // The producers spell their own timeout; it is not a `TlsRst`.
        let slow = fault("handshake timed out");
        assert_eq!(slow.status, DpiStatus::TlsDropped);
    }

    /// A message nothing recognises is kept whole: the report quotes it back,
    /// and the old 40-character cap cut it mid-word.
    #[test]
    fn an_unrecognised_message_is_kept_whole() {
        use crate::classify::ConnectStage;
        let message = "some transport failure no classifier has a needle for, long enough to be cut";
        let reason =
            connect_fail(&DnsError::connect_fault_text(ConnectStage::TlsHandshake, message));
        assert_eq!(reason.status, DpiStatus::Unknown);
        assert!(
            matches!(&reason.detail, Detail::Other(text) if text.ends_with(message)),
            "the whole sentence survives, not its first 40 characters: {:?}",
            reason.detail
        );
    }

    /// A resolver that answers `NXDOMAIN` answered: the endpoint is up and the
    /// name is denied. `UNKNOWN` said neither — it said the tool did not know.
    #[test]
    fn an_nxdomain_answer_is_neither_unknown_nor_a_transport_failure() {
        for err in [DnsError::NxDomain, DnsError::ServerFailure(3)] {
            let reason = connect_fail(&err);
            assert_eq!(reason.status, DpiStatus::NxDomain, "{err}");
            assert_eq!(reason.status.display_label(), "NXDOMAIN");
        }
    }

    #[test]
    fn test_brand_sort() {
        assert_eq!(brand("AdGuard (F)"), "AdGuard");
        let mut v = ["Yandex".to_string(), "Google".to_string(), "Other".to_string()];
        v.sort_by_key(|a| dns_name_sort_key(a));
        assert_eq!(v[0], "Google");
        assert_eq!(v[2], "Yandex");
    }

    #[test]
    fn test_net24() {
        assert_eq!(net24(&"1.2.3.4".parse().unwrap()), "1.2.3");
    }

    /// The probe cap cancels the future instead of truncating it, so everything
    /// collected up to that moment is lost. This check is what keeps it, and its
    /// boundary decides whether the last query is allowed to start.
    #[test]
    fn test_fits_in_budget_boundary() {
        let budget = 23.0; // 2×10 + 3, the DoH/DoT cap
        let window = Duration::from_secs(10);
        // Exactly one more full window fits.
        assert!(fits_in_budget(Duration::from_secs(13), window, budget));
        // One millisecond less does not: starting would be cancelled mid-flight.
        assert!(!fits_in_budget(
            Duration::from_secs(13) + Duration::from_millis(1),
            window,
            budget
        ));
        assert!(!fits_in_budget(Duration::from_secs(23), window, budget));
        assert!(fits_in_budget(Duration::ZERO, window, budget));
    }

    /// Each staged fault surfaces as the classifier's label for that stage, and
    /// the failure carries the detail `--json` reports beside it.
    #[test]
    fn test_connect_fail_stage_and_detail() {
        use crate::classify::ConnectStage;
        use crate::dns::types::DnsError;
        let fault =
            |stage: ConnectStage, detail: &str| DnsError::connect_fault_text(stage, detail);
        let label = |e: &DnsError| connect_fail(e).label().to_string();
        assert_eq!(label(&DnsError::Timeout), "TIMEOUT");
        assert_eq!(label(&fault(ConnectStage::Resolve, "lookup failed")), "DNS FAIL");
        assert_eq!(label(&fault(ConnectStage::TcpConnect, "connect timed out")), "SYN DROP");
        assert_eq!(
            label(&fault(ConnectStage::TcpConnect, "connection reset by peer (os error 104)")),
            "TCP RST"
        );
        assert_eq!(
            label(&fault(ConnectStage::TcpConnect, "network is unreachable (os error 101)")),
            "NET UNREACH"
        );
        assert_eq!(
            label(&fault(ConnectStage::TlsHandshake, "handshake timed out")),
            "TLS DROP"
        );
        assert_eq!(
            label(&fault(ConnectStage::TlsHandshake, "connection reset by peer")),
            "TLS RST"
        );
        assert_eq!(
            label(&fault(ConnectStage::TlsHandshake, "tls alert handshake failure")),
            "TLS ALERT"
        );
        assert_eq!(label(&fault(ConnectStage::Connected, "timeout")), "TIMEOUT");
        assert_eq!(label(&fault(ConnectStage::Connected, "connection reset")), "TLS RST");
        assert_eq!(
            label(&DnsError::Io("DoH resolve failed: dns error".to_string())),
            "DNS FAIL"
        );
        assert_eq!(
            label(&fault(ConnectStage::TlsHandshake, "certificate verify failed: self-signed")),
            "TLS ERR"
        );
        assert_eq!(
            label(&fault(ConnectStage::TlsHandshake, "invalid peer certificate: UnknownIssuer")),
            "NO CA BUNDLE"
        );

        // The pair a report is read from: the token in the cell and the code
        // `--json` carries, for the outcomes that are the point of the DNS test.
        let code = |e: &DnsError| connect_fail(e).detail.code().into_owned();
        let status = |e: &DnsError| connect_fail(e).status.as_str();
        let no_ca = fault(
            ConnectStage::TlsHandshake,
            "invalid peer certificate: UnknownIssuer",
        );
        assert_eq!((status(&no_ca), code(&no_ca).as_str()), ("no_ca_bundle", "no_root_certificates"));
        assert_eq!(code(&DnsError::Timeout), "timeout");
        assert_eq!(
            code(&fault(ConnectStage::Resolve, "lookup failed")),
            "dns_error"
        );
        assert_eq!(
            code(&fault(ConnectStage::TlsHandshake, "certificate verify failed: self-signed")),
            "self_signed_cert"
        );
        // A fault the classifier cannot place keeps its message rather than
        // claiming a timeout it never measured.
        let unplaced = DnsError::DohHttp(403);
        assert_eq!((status(&unplaced), code(&unplaced).as_str()), ("unknown", "DoH HTTP error: status 403"));
    }

    /// `endpoint_failures` is the per-endpoint data `--json` reports: whatever
    /// answered every domain stays out, a partial endpoint and an endpoint whose
    /// connect aborted are both listed with their own reason, and the order does
    /// not depend on hash iteration.
    #[test]
    fn endpoint_failures_lists_only_what_failed() {
        use crate::classify::ConnectStage;
        use crate::dns::types::DnsError;
        let key = |kind, addr: &str| ProbeKey { kind, addr: addr.to_string(), name: "P".to_string() };
        let lat = |pairs: [(&str, Option<f64>); 2]| {
            pairs.into_iter().map(|(d, l)| (d.to_string(), l)).collect()
        };
        let mut report = DnsAvailReport {
            allowed: vec!["a.com".to_string()],
            forbidden: vec!["x.com".to_string(), "y.com".to_string()],
            ..DnsAvailReport::default()
        };
        report.raw.insert(key(ProbeKind::DohWire, "clean"), lat([("x.com", Some(1.0)), ("y.com", Some(2.0))]));
        report.raw.insert(key(ProbeKind::DohWire, "partial"), lat([("x.com", Some(1.0)), ("y.com", None)]));
        report.raw.insert(key(ProbeKind::Dot, "aborted"), HashMap::new());
        report.fail_reasons.insert(
            key(ProbeKind::Dot, "aborted"),
            connect_fail(&DnsError::connect_fault_text(
                ConnectStage::TlsHandshake,
                "invalid peer certificate: UnknownIssuer",
            )),
        );

        let failures = report.endpoint_failures();
        assert_eq!(failures.len(), 2);
        assert_eq!(failures[0].endpoint, "partial");
        assert_eq!((failures[0].kind.as_str(), failures[0].ok, failures[0].total), ("doh_wire", 1, 2));
        assert!(failures[0].reason.is_none());
        assert_eq!(failures[1].endpoint, "aborted");
        assert_eq!((failures[1].kind.as_str(), failures[1].ok, failures[1].total), ("dot", 0, 2));
        assert_eq!(
            failures[1].reason.as_ref().map(|r| (r.label(), r.detail.code().into_owned())),
            Some(("NO CA BUNDLE", "no_root_certificates".to_string()))
        );
    }

    /// The summary names brands whose answers were replaced, not the host that
    /// replaced them: a resolver on `DNS_HIJACK_EXEMPT_RESOLVERS` stays out of
    /// the list even when the /24 it exits through is shared with another brand,
    /// which is exactly the shape the check reads as a stand-in.
    #[test]
    fn an_exempt_resolver_is_not_reported_as_hijacked() {
        let cfg = AppConfig::default();
        let mut report = DnsAvailReport {
            udp_servers: vec![
                ("192.0.2.10".to_string(), "MSK-IX".to_string(), 53),
                ("192.0.2.11".to_string(), "Watchdog".to_string(), 53),
                ("192.0.2.12".to_string(), "НСДИ".to_string(), 53),
            ],
            ..DnsAvailReport::default()
        };
        // Two brands exiting through one /24: the hijack check fires for both.
        for (addr, name, egress) in [
            ("192.0.2.10", "MSK-IX", "198.51.100.7"),
            ("192.0.2.11", "Watchdog", "198.51.100.8"),
        ] {
            report.egress.insert(
                (addr.to_string(), name.to_string()),
                Some(egress.parse().unwrap()),
            );
        }
        assert_eq!(
            compute_stats(&report, &cfg).hijacked_brands,
            vec!["Watchdog".to_string()],
            "only the brand that is not the stand-in"
        );
    }

    /// A chain that does not reach a bundled root is this machine's trust
    /// boundary, not the resolver's availability: such an endpoint is out of
    /// its transport's denominator and counted in `no_ca_bundle`, while an
    /// endpoint that answered nothing for an ordinary reason (here a timeout)
    /// stays in it. Without the exclusion every intercepted DoH/DoT row reads
    /// as a dead resolver, and the ratio says the network is at fault.
    #[test]
    fn compute_stats_leaves_no_ca_endpoints_out_of_the_ratio() {
        use crate::classify::ConnectStage;
        use crate::dns::types::DnsError;
        let key = |kind, addr: &str| ProbeKey { kind, addr: addr.to_string(), name: "P".to_string() };
        let no_ca = connect_fail(&DnsError::connect_fault_text(
            ConnectStage::TlsHandshake,
            "invalid peer certificate: UnknownIssuer",
        ));
        let mut report = DnsAvailReport {
            forbidden: vec!["x.com".to_string()],
            doh_servers: vec![
                ("https://ok/dns-query".to_string(), "P".to_string(), 443),
                ("https://dead/dns-query".to_string(), "P".to_string(), 443),
                ("https://no-ca/dns-query".to_string(), "P".to_string(), 443),
            ],
            dot_servers: vec![
                ("dot-ok.example".to_string(), "P".to_string(), 853),
                ("dot-no-ca.example".to_string(), "P".to_string(), 853),
            ],
            ..DnsAvailReport::default()
        };
        let measured = HashMap::from([("x.com".to_string(), Some(4.0))]);
        let unmeasured = HashMap::from([("x.com".to_string(), None)]);
        report.raw.insert(key(ProbeKind::DohWire, "https://ok/dns-query"), measured.clone());
        report.raw.insert(key(ProbeKind::DohWire, "https://dead/dns-query"), unmeasured);
        // The probe aborts a session whose chain fails before asking anything,
        // so the endpoint has no row to measure at all.
        report.raw.insert(key(ProbeKind::DohWire, "https://no-ca/dns-query"), HashMap::new());
        report.raw.insert(key(ProbeKind::Dot, "dot-ok.example"), measured);
        report.raw.insert(key(ProbeKind::Dot, "dot-no-ca.example"), HashMap::new());
        report.fail_reasons.insert(key(ProbeKind::DohWire, "https://dead/dns-query"), FailReason::timeout());
        report.fail_reasons.insert(key(ProbeKind::DohWire, "https://no-ca/dns-query"), no_ca.clone());
        report.fail_reasons.insert(key(ProbeKind::Dot, "dot-no-ca.example"), no_ca);

        let stats = compute_stats(&report, &AppConfig::default());
        assert_eq!(
            (stats.doh_ok, stats.doh_total),
            (1, 2),
            "the NO CA BUNDLE DoH endpoint leaves the denominator, the dead one stays"
        );
        assert_eq!((stats.dot_ok, stats.dot_total), (1, 1), "the same for DoT");
        assert_eq!(stats.no_ca_bundle, 2, "the skipped endpoints are counted, not dropped");
    }

    /// Bare IPv6 UDP servers previously failed `format!("{addr}:{port}").parse()`
    /// and silently fell back to `0.0.0.0:port`.
    #[test]
    fn parse_udp_server_addr_accepts_ipv6_literals() {
        assert_eq!(
            parse_udp_server_addr("2001:db8::53", 53),
            "[2001:db8::53]:53".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_udp_server_addr("[2001:db8::53]", 5353),
            "[2001:db8::53]:5353".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_udp_server_addr("192.0.2.53", 53),
            "192.0.2.53:53".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_udp_server_addr("not-an-ip", 53),
            SocketAddr::from(([0, 0, 0, 0], 53))
        );
    }

    /// `top_stub` counts distinct resolvers returning a stub IP, not total
    /// domain hits on a single server. Regression: one server returning the
    /// same stub IP across 3 domains satisfied `dns_stub_threshold = 2` on its
    /// own.
    #[test]
    fn stub_counts_counts_distinct_servers_not_domain_hits() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let truth_ip = ip("203.0.113.7");
        let stub_ip = ip("198.51.100.9");
        let domains = vec![
            "a.example".to_string(),
            "b.example".to_string(),
            "c.example".to_string(),
        ];
        let s1 = ProbeKey {
            kind: ProbeKind::Udp,
            addr: "192.0.2.1".to_string(),
            name: "One".to_string(),
        };
        let mut report = DnsAvailReport {
            allowed: vec!["ok.example".to_string()],
            forbidden: domains.clone(),
            udp_servers: vec![("192.0.2.1".to_string(), "One".to_string(), 53)],
            ..DnsAvailReport::default()
        };
        report
            .raw
            .insert(s1.clone(), HashMap::from([("ok.example".to_string(), Some(1.0))]));
        for d in &domains {
            report.doh_answers.insert(
                (
                    ProbeKey {
                        kind: ProbeKind::DohWire,
                        addr: "https://doh.example/dns-query".to_string(),
                        name: "DoH".to_string(),
                    },
                    d.clone(),
                ),
                DnsAnswer::Ips(vec![truth_ip]),
            );
            report
                .udp_answers
                .insert((s1.clone(), d.clone()), DnsAnswer::Ips(vec![stub_ip]));
        }

        let cfg = AppConfig { dns_stub_threshold: 2, ..AppConfig::default() };
        let stats_one = compute_stats(&report, &cfg);
        assert_eq!(stats_one.subst_kinds.stub, 3, "per-query stub count stays 3");
        assert_eq!(
            stats_one.top_stub, None,
            "one server returning the same stub for 3 domains must not meet threshold 2"
        );

        // Once a second distinct server also returns the stub IP, it qualifies.
        let s2 = ProbeKey {
            kind: ProbeKind::Udp,
            addr: "192.0.2.2".to_string(),
            name: "Two".to_string(),
        };
        report
            .udp_servers
            .push(("192.0.2.2".to_string(), "Two".to_string(), 53));
        report
            .raw
            .insert(s2.clone(), HashMap::from([("ok.example".to_string(), Some(1.0))]));
        report
            .udp_answers
            .insert((s2, "a.example".to_string()), DnsAnswer::Ips(vec![stub_ip]));
        let stats_two = compute_stats(&report, &cfg);
        assert_eq!(stats_two.top_stub.as_deref(), Some("198.51.100.9"));
    }

    /// A longer forbidden-domain list scales the encrypted probe cap upward so
    /// healthy servers are not cut off mid-list.
    #[test]
    fn encrypted_probe_cap_scales_with_domain_list() {
        let t = Duration::from_secs(10);
        assert_eq!(encrypted_probe_cap(t, 5), Duration::from_secs(23));
        assert!(encrypted_probe_cap(t, 15) > Duration::from_secs(23));
    }
}
