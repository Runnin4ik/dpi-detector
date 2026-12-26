//! Test 2: domain availability — DNS resolve + TLS 1.3 + TLS 1.2 + HTTP + QUIC.
//!
//! One task per domain. It resolves first (with the IPv6 fallback that tells
//! "no IPv6" from "no such host"), and the moment its own lookup returns it
//! starts that row's probes: the QUIC Initial goes out beside the TCP chain, and
//! TLS 1.3, TLS 1.2 and plain HTTP follow one another against the resolved
//! address with SNI pinned to it. Every probe takes a permit from the run's own
//! gate, so the columns advance together instead of one after another, and a step
//! that hangs costs one permit rather than the rest of its column
//! ([`check_domains`]). Result rows are (domain, http, tls1.2, tls1.3, quic,
//! details).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::BodyExt;
use hyper::body::Bytes;
use hyper::header::HOST;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::classify::{
    classify_ssl_error, classify_tls_error, ConnectionStage, Detail, DpiStatus, ProbeStage, StackKind,
};
use crate::config::AppConfig;
use crate::dns::resolve_host;
use crate::PhaseProgress;
use crate::ProgressTick;
use crate::net::connector::RustlsConnector;
use crate::net::fingerprint::{http_identity, TlsFingerprint};
use crate::net::http::{
    check_http, classify_redirect, fat_read_verdict, inner_hyper, parse_host, request_headers, BODY_CAP,
};
use crate::net::connector::DpiTlsConnector;
use crate::net::tcp::dial_tcp;
use crate::net::tls::TlsProfile;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub fn from_config(ip_version: &str) -> Self {
        if ip_version == "ipv6" {
            Self::V6
        } else {
            Self::V4
        }
    }
}

/// Resolves a domain to one IP of the requested family: up to 2 attempts
/// (200 ms apart, 10 s timeout each), returning the first address of that family.
pub async fn resolve_ip(domain: &str, family: IpFamily) -> Option<IpAddr> {
    // System resolver first, UDP bootstrap fallback (Android has no resolv.conf).
    const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
    let want_v6 = family == IpFamily::V6;
    for attempt in 0..2 {
        if attempt == 1 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if let Ok(addrs) = resolve_host(domain, 443, RESOLVE_TIMEOUT).await {
            for addr in addrs {
                let is_v6 = addr.ip().is_ipv6();
                if is_v6 == want_v6 {
                    return Some(addr.ip());
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpType {
    FakeIp,
    Isp,
    Local,
    Clean,
}

/// Classifies a resolved address: 198.18.0.0/15 → fakeip, 100.64.0.0/10 → isp,
/// loopback/private/link-local/unspecified → local.
pub fn fake_ip_type(ip: &IpAddr) -> FakeIpType {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 198.18.0.0/15 (Fake-IP)
            if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
                return FakeIpType::FakeIp;
            }
            // 100.64.0.0/10 (CGNAT / ISP stubs)
            if o[0] == 100 && (o[1] & 0xc0) == 0x40 {
                return FakeIpType::Isp;
            }
            if v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() {
                return FakeIpType::Local;
            }
            FakeIpType::Clean
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            if v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xffc0) == 0xfe80
                || (seg0 & 0xfe00) == 0xfc00
                || v6.to_ipv4_mapped().map(|v4| v4.is_private()).unwrap_or(false)
            {
                return FakeIpType::Local;
            }
            FakeIpType::Clean
        }
    }
}

pub fn is_local_or_relay_ip(ip: &IpAddr) -> bool {
    !matches!(fake_ip_type(ip), FakeIpType::Clean)
}

#[derive(Debug, Clone)]
pub struct TlsCheck {
    pub status: DpiStatus,
    pub detail: Detail,
    /// What the bundled roots say about the chain this leg was shown, judged
    /// after the handshake ([`crate::net::tls::verify_peer_chain`]): a certificate
    /// detail (`FakeCert`, `CertExpired`, `SelfSigned`, `HostnameMismatch`,
    /// `NoRootCa`) when they reject it, `Detail::None` when they accept it, when
    /// the handshake carried no chain, or when the handshake never completed.
    ///
    /// A mark, never a verdict: the leg's `status` is the same with and without
    /// it, so a spoofed certificate on a site that still answers is a row reading
    /// `OK` and a detail line saying the chain is not the host's.
    pub cert: Detail,
    pub elapsed: f64,
}

#[derive(Debug, Clone)]
pub struct HttpCheck {
    pub status: DpiStatus,
    pub detail: Detail,
    /// Seconds the leg took. Stamped by `check_http_injection`, which owns the
    /// clock: the verdicts the leg builds on the way out carry a zero until then.
    pub elapsed: f64,
}

impl HttpCheck {
    /// One verdict of the leg while it is being built.
    fn at(status: DpiStatus, detail: Detail) -> Self {
        Self { status, detail, elapsed: 0.0 }
    }
}

/// Which question one TLS leg asks.
///
/// The `TLS1.2` column offers 1.2 alone. The `TLS1.3` column offers what a
/// browser offers — 1.3 and 1.2 — and re-asks with 1.3 alone when the peer
/// chooses 1.2: one answer cannot say whether the host *has* no 1.3 or the offer
/// was interfered with, and the re-ask is what separates the two
/// (`tls13_pair_verdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsLeg {
    /// Offer TLS 1.2 only — the `TLS1.2` column.
    Tls12,
    /// Offer what a browser offers, TLS 1.3 and 1.2 — the `TLS1.3` column.
    Browser,
    /// Offer TLS 1.3 only: the `TLS1.3` column's re-ask.
    Tls13Pinned,
}

impl TlsLeg {
    /// The shape this leg presents: a pinned hello, or the browser's own.
    fn profile(self, fingerprint: TlsFingerprint) -> TlsProfile {
        match self {
            Self::Tls12 => TlsProfile::insecure(fingerprint).tls12(),
            Self::Browser => TlsProfile::insecure(fingerprint),
            Self::Tls13Pinned => TlsProfile::insecure(fingerprint).tls13(),
        }
    }

    /// True when the hello named TLS 1.2, which is what decides how a
    /// version-naming answer is read ([`resolve_peer_version_mismatch`]).
    fn offers_tls12(self) -> bool {
        matches!(self, Self::Tls12 | Self::Browser)
    }
}

/// Single TLS check against `target` with SNI/host = `domain`: TCP connect, the
/// handshake `leg` asks for, then GET `/` reading up to 64 KB of body.
///
/// The `TLS1.3` leg runs twice when the peer answers its browser-shaped hello
/// with 1.2, and reports the pair rather than the landing — see
/// `tls13_pair_verdict`. A leg also runs a second time when the shape it sent
/// advertises a code point this stack cannot run and the peer picks it: that is
/// the offer's own limitation rather than the peer's answer, so the leg re-asks
/// with the baseline hello and reports the pair — see `suite_reask_verdict`.
pub async fn check_domain_tls(
    domain: &str,
    target: IpAddr,
    leg: TlsLeg,
    fingerprint: TlsFingerprint,
    cfg: &AppConfig,
) -> TlsCheck {
    let start = Instant::now();
    let total_timeout = Duration::from_secs_f64(cfg.timeout * 2.0);
    let stage = Arc::new(Mutex::new(ProbeStage::TcpConnect));

    match timeout(
        total_timeout,
        check_domain_tls_inner(domain, target, leg, fingerprint, cfg, &stage),
    )
    .await
    {
        Ok((status, detail, cert)) => TlsCheck {
            status,
            detail,
            cert,
            elapsed: start.elapsed().as_secs_f64(),
        },
        Err(_) => {
            // An outer timeout is a failure of whatever stage the check had
            // reached, read the same way the classifier reads it: the two dial
            // stages have verdicts of their own, and everything past the
            // handshake is the read that never finished. `ProbeStage` is `Copy`,
            // so the guard is held only for the read.
            let (status, detail) = match *stage.lock() {
                ProbeStage::TlsHandshake => (DpiStatus::TlsDropped, Detail::TlsHandshakeTimeout),
                ProbeStage::TcpConnect => (DpiStatus::SynDropped, Detail::TcpSynTimeout),
                ProbeStage::TlsConnected | ProbeStage::SendingData | ProbeStage::ReadingData => {
                    (DpiStatus::ReadTimeout, Detail::ReadTimeoutWord)
                }
            };
            TlsCheck { status, detail, cert: Detail::None, elapsed: start.elapsed().as_secs_f64() }
        }
    }
}

/// Inner leg runner sharing `stage` across recursive re-asks so an outer
/// timeout classifies against the re-ask's live stage rather than the first
/// leg's stale stage.
async fn check_domain_tls_inner(
    domain: &str,
    target: IpAddr,
    leg: TlsLeg,
    fingerprint: TlsFingerprint,
    cfg: &AppConfig,
    stage: &Arc<Mutex<ProbeStage>>,
) -> (DpiStatus, Detail, Detail) {
    *stage.lock() = ProbeStage::TcpConnect;
    let addr = SocketAddr::new(target, 443);

    let tcp = match dial_tcp(&addr, Duration::from_secs_f64(cfg.timeout)).await {
        Ok(stream) => stream,
        Err(e) => {
            let (status, detail) = e.verdict();
            return (status, detail, Detail::None);
        }
    };

    // TLS handshake (the shape the leg asks for)
    *stage.lock() = ProbeStage::TlsHandshake;
    let profile = leg.profile(fingerprint);
    let rustls_conn = RustlsConnector::from(profile);
    let server_name = match crate::net::tls::server_name(domain) {
        Ok(n) => n,
        Err(e) => {
            return (DpiStatus::Err, Detail::Other(format!("bad SNI: {}", e)), Detail::None);
        }
    };
    let tracker = crate::classify::DpiProbeTracker::new();
    tracker.set_stage(ConnectionStage::TcpConnected);
    let probe_stream = crate::classify::DpiProbeStream::new(tcp, tracker.clone());
    let tls_stream = match timeout(
        Duration::from_secs_f64(cfg.timeout),
        rustls_conn.connect(server_name, probe_stream),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            // The tracker reads the stream as it arrives and can name a
            // verdict the connect error cannot; the classifier below reads
            // the stack's own sentence. Either way the *kind* of a stack
            // failure survives only in the raw text, which is what `-v`
            // prints.
            let (tracked, conn_stage, bytes_sent, bytes_recv) = {
                let st = tracker.state.lock();
                (
                    st.last_status
                        .map(|status| (status, st.last_error_msg.clone().unwrap_or(Detail::RstHello))),
                    st.stage,
                    st.bytes_sent,
                    st.bytes_recv,
                )
            };
            let msg = e.to_string();
            tracing::debug!("TLS handshake failed for {domain}: {msg}");
            let (status, detail) = match tracked {
                Some(verdict) => verdict,
                None => {
                    // The one entry point both tests use: the same function,
                    // the same inputs (message, OS code, error kind), so a
                    // handshake that fails the same way reads the same word
                    // here and on a DNS endpoint.
                    let (status, detail) = classify_tls_error(
                        conn_stage,
                        bytes_sent,
                        bytes_recv,
                        &msg,
                        false,
                        e.raw_os_error(),
                        Some(e.kind()),
                    );
                    resolve_peer_version_mismatch(status, detail, leg.offers_tls12())
                }
            };

            // A profile advertises code points this stack cannot run — that
            // is part of looking like the client it imitates — and a server
            // may pick one. rustls words that as `PeerMisbehaved`, which reads
            // as a peer that broke the protocol, while it is the offer's own
            // limitation. Re-ask with the baseline hello, whose list this
            // stack can complete, and report what the host answers.
            if let Detail::StackFailure(kind) = &detail
                && kind.is_our_offer()
                && fingerprint != TlsFingerprint::Rustls
            {
                let kind = *kind;
                tracing::debug!(
                    "re-asking {domain} with the baseline hello: {msg} is the offer's limit"
                );
                let (reask_status, reask_detail, reask_cert) = Box::pin(check_domain_tls_inner(
                    domain,
                    target,
                    leg,
                    TlsFingerprint::Rustls,
                    cfg,
                    stage,
                ))
                .await;
                let reask = TlsCheck {
                    status: reask_status,
                    detail: reask_detail,
                    cert: reask_cert.clone(),
                    elapsed: 0.0,
                };
                let (status, detail) = suite_reask_verdict(&reask, kind);
                return (status, detail, reask_cert);
            }
            return (status, detail, Detail::None);
        }
        Err(_) => {
            return (DpiStatus::TlsDropped, Detail::TlsHandshakeTimeout, Detail::None);
        }
    };

    *stage.lock() = ProbeStage::TlsConnected;
    // A browser-shaped hello that landed below 1.3 says nothing about 1.3 on
    // its own: the peer may have no 1.3 at all, or something may have taken
    // 1.3 out of the offer. The pinned re-ask separates the two, and the pair
    // reports the re-ask's certificate mark — the browser-shaped handshake's
    // own chain is what the `TLS1.2` column carries a moment later.
    if leg == TlsLeg::Browser
        && tls_stream.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
    {
        let (pinned_status, pinned_detail, pinned_cert) = Box::pin(check_domain_tls_inner(
            domain,
            target,
            TlsLeg::Tls13Pinned,
            fingerprint,
            cfg,
            stage,
        ))
        .await;
        let pinned = TlsCheck {
            status: pinned_status,
            detail: pinned_detail,
            cert: pinned_cert.clone(),
            elapsed: 0.0,
        };
        let (status, detail) = tls13_pair_verdict(&pinned);
        return (status, detail, pinned_cert);
    }
    // The chain this leg was shown, judged *after* the handshake: the probe
    // hands rustls an insecure profile on purpose (the certificate is
    // evidence here, not a gate), so this is the only place the row can learn
    // that the answer came from a chain that is not the host's.
    let cert = peer_cert_mark(tls_stream.get_ref().1, domain);
    // Test 2 counts the bytes a connection carries before it is cut, so it
    // never negotiates a Content-Encoding.
    let (status, detail, _bytes) =
        check_http(tls_stream, domain, cfg, fingerprint, stage, true).await;
    (status, detail, cert)
}

/// The certificate mark of one completed TLS leg: a certificate detail
/// (`FakeCert`, `CertExpired`, `SelfSigned`, `NoRootCa`, `HostnameMismatch`) when
/// the bundled Mozilla roots reject the chain the leg was shown, `Detail::None`
/// when they accept it or when the handshake carried no chain at all.
///
/// The classifier the TLS legs already use for a certificate failure names it, so
/// the mark is the same word a *verifying* leg would have produced — the probes
/// only add it after the fact instead of aborting on it
/// ([`crate::net::tls::verify_peer_chain`]).
fn peer_cert_mark(conn: &rustls::ClientConnection, domain: &str) -> Detail {
    let Some(chain) = conn.peer_certificates() else {
        return Detail::None;
    };
    let Ok(name) = crate::net::tls::server_name(domain) else {
        return Detail::None;
    };
    match crate::net::tls::verify_peer_chain(chain, &name) {
        Ok(()) => Detail::None,
        Err(e) => {
            // A chain the bundled roots reject because it is rooted in Russia's
            // own CA is named as such. The generic `NoRootCa` told the reader the
            // mechanism ("no root for this chain") where the reason is what they
            // need: a browser draws no padlock for these sites, and that is not
            // censorship. A mark, not a verdict — the status beside it is
            // unchanged.
            if crate::net::tls::is_russian_trusted_ca(chain) {
                Detail::RuTrustedCa
            } else {
                classify_ssl_error(&e.to_string(), 0, ConnectionStage::TlsHandshakeDone).1
            }
        }
    }
}

/// Reads a version-naming `PeerIncompatible` answer against the offer that met it.
///
/// rustls raises `PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig` both
/// when a peer picks a version *above* our offer and when it picks one *below*
/// it, and the message names neither (`vendor/rustls/src/error.rs` renders the
/// variant's Debug name). The offer does: a hello that named TLS 1.2 — the
/// `TLS1.2` column, and the browser-shaped hello the `TLS1.3` column sends first
/// — can only have been answered above it, with **1.3**, an answer this host
/// never gave, which is the spoofed answer `TLS SPOOF` names. A hello that named
/// 1.3 alone answered with 1.2 met a host without TLS 1.3 (or a box that
/// downgraded it), and that leg keeps its own `NO TLS1.3`.
///
/// Every other verdict passes through untouched, the record-level
/// "wrong version number" included: that one is a spoof on either offer.
fn resolve_peer_version_mismatch(
    status: DpiStatus,
    detail: Detail,
    offers_tls12: bool,
) -> (DpiStatus, Detail) {
    if detail != Detail::PeerVersionMismatch {
        return (status, detail);
    }
    if offers_tls12 {
        (DpiStatus::TlsSpoof, Detail::WrongVersion)
    } else {
        (DpiStatus::NoTls13, Detail::NoTls13)
    }
}

/// The `TLS1.3` column's verdict when its browser-shaped hello landed below 1.3.
///
/// One answer cannot say whether the peer *has* no TLS 1.3 or something took 1.3
/// out of the offer, so the column re-asks with 1.3 alone and reads the pair:
///
/// * the re-ask refused with `protocol_version` or `handshake_failure` — the peer
///   answered 1.2 a moment ago and refuses 1.3 now, which is what a host without
///   TLS 1.3 says: `NO TLS1.3`, the badge that means "the server does not support
///   TLS 1.3", never a block. `protocol_version` is the alert RFC 8446 names for
///   "no version in common"; `handshake_failure` is what the rest of the field
///   answers instead, and what keeps either one honest is the pair itself — the
///   browser-shaped hello answered 1.2 and completed, so the path carries real
///   TLS to this host. Measured 2026-10-15: `ukdevilz.com` and `yummyani.me`
///   answer `protocol_version`; `online.sberbank.ru`, `rzd.ru` and `pochta.ru`
///   answer `handshake_failure` while the browser-shaped hello completes TLS 1.2
///   against them (159 ms) and `curl --impersonate safari260` reaches them (302),
///   and an outside scan (`api.ssllabs.com`) shows the first two serving TLS 1.2
///   alone — the tap in front of `online.sberbank.ru` shows its ServerHello
///   carrying no `supported_versions`, so it chose 1.2 over an offer that named
///   1.3, and the alert was the host's own answer, not a filter's. A box that
///   forges either alert *and* rewrites 1.3 out of the browser-shaped hello
///   answers this pair byte for byte, so from here it cannot be told apart from a
///   host without 1.3: the hole is narrow — a box that drops the 1.3-only hello
///   reads `TLS DROP`, one that refuses the browser-shaped hello too reads `TLS
///   BLOCK` — but it is real, and only a second vantage closes it. The
///   `handshake_failure` arm makes that hole wider rather than narrower, that
///   being the alert a censor is most often blamed for (`classify::alert`), and
///   the trade is taken deliberately: the badge has to name what the *host* does,
///   and the alert it answered with is a capability answer the pair has already
///   checked against a handshake that completed. `PROXY_URL` is not one:
///   it reaches the DNS layer alone (`dns::socks`), so these legs always dial from
///   this machine's own route;
/// * the re-ask answered 1.2 — a peer that ignores `supported_versions`, or a box
///   that rewrote the offer: `NO TLS1.3`, the read
///   [`resolve_peer_version_mismatch`] already gives that answer on this leg;
/// * the re-ask answered **1.3** — one peer gave two offers different versions,
///   where a server that has 1.3 answers the hello that offers it (test 6 reads a
///   1.2 landing on its both-versions offer as the anomaly, `burst::answered`), so
///   the browser-shaped hello was very likely rewritten on the way: `TLS BLOCK`
///   with the version anomaly named. A server is free to prefer 1.2 when both are
///   offered, so this arm can also be a server's own quirk — its false-positive
///   side, and the reason the badge stays the shared `TLS BLOCK` rather than a
///   downgrade one of its own;
/// * the re-ask died where the browser-shaped hello did not — a drop or a reset
///   aimed at the offer's own shape: the re-ask's verdict stands.
fn tls13_pair_verdict(pinned: &TlsCheck) -> (DpiStatus, Detail) {
    match (pinned.status, &pinned.detail) {
        // Refused 1.3 while it had just answered 1.2: the host has no 1.3. Both
        // codes a server without a version in common may send are read here —
        // `protocol_version`, the one RFC 8446 names, and `handshake_failure`,
        // which the rest of the field answers instead.
        (DpiStatus::TlsBlock, Detail::ProtocolVersionAlert)
        | (DpiStatus::TlsAlert, Detail::TlsAlertHandshakeFailure) => (DpiStatus::NoTls13, Detail::NoTls13),
        // 1.2 to a 1.3-only offer: the leg already read this, the pair keeps it.
        (DpiStatus::NoTls13, _) => (DpiStatus::NoTls13, Detail::NoTls13),
        // 1.3 to the pinned offer, 1.2 to the browser-shaped one: the two offers
        // disagree, so the browser-shaped hello was very likely rewritten on the
        // way. Named apart from `PeerVersionMismatch`: there no answer was a
        // version we never offered, here our own two offers disagree.
        (DpiStatus::Ok, _) => (DpiStatus::TlsBlock, Detail::OfferVersionDisagreement),
        // Anything else is the re-ask's own failure — a drop, a reset, an alert of
        // its own — and the column keeps it.
        _ => (pinned.status, pinned.detail.clone()),
    }
}

/// The verdict a leg reports after re-asking with the baseline hello.
///
/// The shape that failed advertised a code point this stack cannot run — a
/// cipher suite, a key-exchange group or a compression method — and the peer
/// picked it. rustls words that as `PeerMisbehaved`, which would read as a peer
/// that broke the protocol; it is the offer's own limitation. The baseline hello
/// asks the same question without the code points this stack cannot complete, so
/// its answer is the host's own — and the row keeps the named kind as its reason:
/// the badge says what the host does, the detail says why the profile could not
/// ask it.
///
/// A baseline that hit a limitation of its own is left as the re-ask read it:
/// the baseline advertises nothing this stack cannot run, so that would be a
/// report about the stack rather than about the offer.
fn suite_reask_verdict(reask: &TlsCheck, kind: StackKind) -> (DpiStatus, Detail) {
    match &reask.detail {
        Detail::StackFailure(other) if other.is_our_offer() => (reask.status, reask.detail.clone()),
        _ => (reask.status, Detail::StackFailure(kind)),
    }
}

/// Plain-HTTP injection check: GET to `port` of the resolved IP with
/// Host = domain; a known provider stub IP short-circuits to `IspPage`.
///
/// The request is a GET rather than a HEAD because the answer differs: a censor
/// that intercepts plain HTTP answers a HEAD with a synthetic "go to https"
/// bounce on the same host — a normal redirect by every rule this tool has —
/// while the same GET gets the blockpage, on a foreign host. Measured against a
/// live lawfilter: HEAD `301 → https://<site>/`, GET
/// `307 → http://lawfilter.example.ru/`.
///
/// The port is a parameter because test 2 checks 80 and a test cannot bind it.
pub async fn check_http_injection(
    domain: &str,
    target: Option<IpAddr>,
    cfg: &AppConfig,
    stub_ips: &HashSet<IpAddr>,
    port: u16,
) -> HttpCheck {
    let started = Instant::now();
    if let Some(ip) = target
        && stub_ips.contains(&ip)
    {
        return HttpCheck {
            status: DpiStatus::IspPage,
            detail: Detail::IspBlockpage { arrow: false, ip: ip.to_string() },
            elapsed: started.elapsed().as_secs_f64(),
        };
    }
    let total_timeout = Duration::from_secs_f64(cfg.timeout * 2.0);
    let domain_owned = domain.to_string();

    let fut = async {
        let host_ip = match target {
            Some(ip) => ip,
            None => match resolve_ip(&parse_host(&domain_owned), IpFamily::from_config(&cfg.ip_version)).await {
                Some(ip) => ip,
                None => {
                    return HttpCheck::at(DpiStatus::DnsFail, Detail::DomainNotFound);
                }
            },
        };
        let addr = SocketAddr::new(host_ip, port);
        let tcp = match dial_tcp(&addr, Duration::from_secs_f64(cfg.timeout)).await {
            Ok(stream) => stream,
            Err(e) => {
                let (status, detail) = e.verdict();
                return HttpCheck::at(status, detail);
            }
        };

        let io = TokioIo::new(tcp);
        let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
            Ok(v) => v,
            Err(e) => {
                let (status, detail) = inner_hyper(&e, ProbeStage::TcpConnect, 0, cfg.tcp_block_min_kb, cfg.tcp_block_max_kb);
                return HttpCheck::at(status, detail);
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // Plain HTTP (port 80) fallback: the same identity the TLS probes send,
        // with `Connection: close` so the response ends with an EOF.
        let identity = http_identity(TlsFingerprint::from_config(cfg));
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri("/")
            .header(HOST, domain_owned.as_str());
        for (name, value) in request_headers(
            &identity,
            TlsFingerprint::user_agent_for(cfg, TlsFingerprint::from_config(cfg)),
            [("Connection", "close".into())],
            true,
        ) {
            builder = builder.header(name, value.as_ref());
        }
        // The header list carries the profile's identity and the configured
        // `USER_AGENT`, and `http` refuses a value holding a control byte (a
        // `USER_AGENT: |` block scalar ends in a newline); the URI comes from a
        // domain that is only trimmed, never validated. `panic = "abort"` would
        // take the whole run down, so report the failure instead.
        let req = match builder.body(http_body_util::Full::new(Bytes::new())) {
            Ok(req) => req,
            Err(e) => {
                return HttpCheck::at(
                    DpiStatus::Err,
                    Detail::Other(format!("bad request: {}", e)),
                );
            }
        };

        let resp = match timeout(Duration::from_secs_f64(cfg.timeout), sender.send_request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let msg = e.to_string().to_ascii_lowercase();
                if e.is_timeout() || msg.contains("timed out") {
                    let kind = if msg.contains("write") {
                        DpiStatus::SendTimeout
                    } else if msg.contains("pool") {
                        DpiStatus::PoolTimeout
                    } else {
                        DpiStatus::ReadTimeout
                    };
                    return HttpCheck::at(
                        kind,
                        if kind == DpiStatus::SendTimeout {
                            Detail::at_kb(Detail::WriteTimeoutWord, 0.0)
                        } else {
                            Detail::at_kb(Detail::ReadTimeoutWord, 0.0)
                        },
                    );
                }
                let (status, detail) = inner_hyper(&e, ProbeStage::ReadingData, 0, cfg.tcp_block_min_kb, cfg.tcp_block_max_kb);
                return HttpCheck::at(status, detail);
            }
            Err(_) => {
                return HttpCheck::at(
                    DpiStatus::ReadTimeout,
                    Detail::at_kb(Detail::ReadTimeoutWord, 0.0),
                );
            }
        };

        let status = resp.status().as_u16();
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        // The verdict below turns on this pair and nothing else, and the detail
        // it produces names only the host: a `REDIR` that no independent client
        // can reproduce is undebuggable without the raw answer.
        tracing::debug!("HTTP {domain_owned}: status {status}, location {location:?}");

        // The body is read for the reason test 3 reads one: a DPI that cuts a
        // transfer cuts it inside a window of the stream, and where it died is
        // the verdict. A redirect carries a line of HTML, so on every other
        // answer this costs a frame or two, and a body that is not cut ends at
        // EOF or at the shared cap.
        let mut body = resp.into_body();
        let mut bytes_read: usize = 0;
        loop {
            match timeout(Duration::from_secs_f64(cfg.timeout), body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        bytes_read += data.len();
                        if bytes_read >= BODY_CAP {
                            break;
                        }
                    }
                }
                Ok(Some(Err(e))) => {
                    let (status, detail) =
                        inner_hyper(&e, ProbeStage::ReadingData, bytes_read, cfg.tcp_block_min_kb, cfg.tcp_block_max_kb);
                    return HttpCheck::at(status, detail);
                }
                Ok(None) => break,
                Err(_) => {
                    let (status, detail) = fat_read_verdict(bytes_read, cfg.tcp_block_min_kb, cfg.tcp_block_max_kb);
                    return HttpCheck::at(status, detail);
                }
            }
        }

        if status == 451 {
            return HttpCheck::at(DpiStatus::Blocked, Detail::HttpStatus(451));
        }
        if !location.is_empty() && (300..400).contains(&status) {
            let (status, detail) = classify_redirect(&domain_owned, &format!("http://{}", domain_owned), status, &location, true);
            return HttpCheck::at(status, detail);
        }
        if (300..400).contains(&status) {
            return HttpCheck::at(DpiStatus::Ok, Detail::HttpStatus(status));
        }
        HttpCheck::at(DpiStatus::Ok, Detail::HttpStatus(status))
    };

    let mut check = match timeout(total_timeout, fut).await {
        Ok(r) => r,
        Err(_) => HttpCheck::at(
            DpiStatus::ReadTimeout,
            Detail::at_kb(Detail::ReadTimeoutWord, 0.0),
        ),
    };
    check.elapsed = started.elapsed().as_secs_f64();
    check
}

#[derive(Debug, Clone)]
pub struct DomainEntry {
    pub domain: String,
    pub resolved: Option<IpAddr>,
    /// None = DNS FAIL, Some(true) = stub/fake, Some(false) = clean
    pub dns_fake: Option<bool>,
    pub t13: TlsCheck,
    pub t12: TlsCheck,
    pub http: HttpCheck,
    /// The QUIC column (test 2's fourth protocol, UDP 443).
    pub quic: crate::probe::quic::QuicCheck,
}

impl DomainEntry {
    fn pending(domain: String, resolved: Option<IpAddr>, dns_fake: Option<bool>) -> Self {
        let dash = TlsCheck { status: DpiStatus::Unknown, detail: Detail::None, cert: Detail::None, elapsed: 0.0 };
        Self {
            domain,
            resolved,
            dns_fake,
            t13: dash.clone(),
            t12: dash,
            http: HttpCheck::at(DpiStatus::Unknown, Detail::None),
            quic: crate::probe::quic::QuicCheck::pending(),
        }
    }

    /// The certificate mark of the row: what the bundled roots said about the
    /// chain the row's TLS legs were shown. TLS 1.3 is asked first because it is
    /// the leg that completes on a modern endpoint, and a leg that never
    /// handshook carries `Detail::None` anyway.
    ///
    /// `--json` writes this as `cert_detail`; the table draws the same detail as
    /// a line of its own ([`build_domain_row`]).
    pub fn cert_mark(&self) -> Detail {
        if self.t13.cert != Detail::None {
            self.t13.cert.clone()
        } else {
            self.t12.cert.clone()
        }
    }
}

/// Whether the QUIC column probes this host at all: a host listed in
/// `quic_unsupported.txt` serves no HTTP/3, so its cell is a dash and the column
/// counts it nowhere. The list holds hosts, the row may hold a URL path
/// (`domains.txt` does for `x.com`), and DNS names are case-insensitive.
pub fn quic_applicable(domain: &str, unsupported: &[String]) -> bool {
    let host = parse_host(domain);
    !unsupported.iter().any(|h| h.eq_ignore_ascii_case(&host))
}

/// The QUIC cell of a row whose probe never ran because the DNS phase already
/// decided the row: a DNS failure (NXDOMAIN or v6-unsupported), an ISP stub
/// answer, or a local/relay address.
///
/// It carries the same status and the same detail as the row's TLS and HTTP
/// cells. `Unknown`, which is what the row held before, is not a verdict: the
/// TUI paints it red (`dpi-detector`'s `widgets::status_color`) and `--json`
/// writes `"unknown"` beside a `"dns_fail"` that describes the whole row.
/// `build_domain_row` groups lines by detail, so reusing the sibling detail
/// also keeps one reason on one line instead of adding a second `QUIC` line.
///
/// A row that is resolved cleanly does not come through here: it keeps
/// [`QuicCheck::pending`](crate::probe::quic::QuicCheck::pending) until the row's
/// own pipeline walks up to the QUIC step (`check_domains`).
fn skipped_quic(status: DpiStatus, detail: Detail) -> crate::probe::quic::QuicCheck {
    crate::probe::quic::QuicCheck { status, detail, elapsed: 0.0 }
}

/// The row as DNS leaves it: the address, the fake-IP class, and — for a row no
/// protocol probe can run against — the verdict all four protocol columns carry.
///
/// `v4_fallback` is whether a second lookup over IPv4 answered a host IPv6 could
/// not resolve: that reads "no IPv6 here", not "no such host", so the four
/// columns carry [`DpiStatus::NoIpv6`] — a capability miss, counted in no
/// column's ratio — rather than the `DpiStatus::DnsFail` a name nothing answered
/// gets. An ISP stub-IP or a local/relay address is `Some(true)`, a clean answer
/// `Some(false)`, and no answer at all `None`.
fn entry_for(
    domain: &str,
    resolved: Option<IpAddr>,
    v4_fallback: bool,
    stub_ips: &HashSet<IpAddr>,
) -> DomainEntry {
    let Some(ip) = resolved else {
        let mut e = DomainEntry::pending(domain.to_string(), None, None);
        // A v6-mode row whose name IPv4 answered was not measured at all: the
        // family this run probes is missing, so it wears `NoIpv6` — its own
        // badge, out of `dns_fail` and out of every column's ratio — instead of
        // reading as a domain failure. Only a name nothing resolved is `DnsFail`.
        let (status, detail) = if v4_fallback {
            (DpiStatus::NoIpv6, Detail::Ipv6Unsupported)
        } else {
            (DpiStatus::DnsFail, Detail::DomainNotFound)
        };
        e.t13 = TlsCheck { status, detail: detail.clone(), cert: Detail::None, elapsed: 0.0 };
        e.t12 = e.t13.clone();
        e.http = HttpCheck::at(status, detail);
        e.quic = skipped_quic(status, e.http.detail.clone());
        return e;
    };
    let mut ftype = fake_ip_type(&ip);
    if ftype != FakeIpType::FakeIp && stub_ips.contains(&ip) {
        ftype = FakeIpType::Isp;
    }
    match ftype {
        FakeIpType::Isp => {
            let mut e = DomainEntry::pending(domain.to_string(), Some(ip), Some(true));
            let detail = Detail::IspBlockpage { arrow: true, ip: ip.to_string() };
            e.t13 = TlsCheck { status: DpiStatus::DnsFake, detail: detail.clone(), cert: Detail::None, elapsed: 0.0 };
            e.t12 = e.t13.clone();
            e.http = HttpCheck::at(DpiStatus::DnsFake, detail);
            e.quic = skipped_quic(DpiStatus::DnsFake, e.http.detail.clone());
            e
        }
        FakeIpType::Local => {
            let mut e = DomainEntry::pending(domain.to_string(), Some(ip), Some(true));
            let detail = Detail::LocalIp { ip: ip.to_string() };
            e.t13 = TlsCheck { status: DpiStatus::LocalIp, detail: detail.clone(), cert: Detail::None, elapsed: 0.0 };
            e.t12 = e.t13.clone();
            e.http = HttpCheck::at(DpiStatus::LocalIp, detail);
            e.quic = skipped_quic(DpiStatus::LocalIp, e.http.detail.clone());
            e
        }
        _ => DomainEntry::pending(domain.to_string(), Some(ip), Some(false)),
    }
}

/// The five column counters of one run, all declared before the first probe goes
/// out: the columns no longer run one after another, so there is no "its stage
/// started" moment to declare one at.
#[derive(Clone)]
struct Ticks {
    dns: Option<ProgressTick>,
    t13: Option<ProgressTick>,
    t12: Option<ProgressTick>,
    http: Option<ProgressTick>,
    quic: Option<ProgressTick>,
}

impl Ticks {
    /// `total` is every row; `quic_total` is the rows whose endpoint serves
    /// HTTP/3 at all — the QUIC column is the one counter that does not run over
    /// the whole list, because a host that serves no HTTP/3 cannot move it.
    fn declare(phases: Option<&PhaseProgress>, total: usize, quic_total: usize) -> Self {
        let Some(p) = phases else {
            return Self { dns: None, t13: None, t12: None, http: None, quic: None };
        };
        Self {
            dns: Some((p.on_phase)(crate::PhaseId::DomainDns, total)),
            t13: Some((p.on_phase)(crate::PhaseId::DomainTls13, total)),
            t12: Some((p.on_phase)(crate::PhaseId::DomainTls12, total)),
            http: Some((p.on_phase)(crate::PhaseId::DomainHttp, total)),
            quic: Some((p.on_phase)(crate::PhaseId::DomainQuic, quic_total)),
        }
    }

    /// One tick, if this run is drawing a live line at all.
    fn fire(&self, tick: &Option<ProgressTick>) {
        if let Some(t) = tick.as_ref() {
            t();
        }
    }
}

/// Test 2's whole run — resolve, TLS 1.3, TLS 1.2, HTTP, QUIC — pipelined per
/// domain instead of one barrier per column.
///
/// One task walks one domain from its own resolve to its last verdict. The
/// resolve comes first because every other step needs the address it returns;
/// from there the row's QUIC Initial runs beside its TCP chain, and the chain's
/// three steps — TLS 1.3, TLS 1.2, HTTP — follow one another, each holding one
/// permit for as long as the probe takes. The tasks themselves run at once and
/// every probe takes a permit from the same gate, so a domain that hangs in one
/// step holds one permit rather than the column: the permits it and its
/// neighbours release are picked up by whichever probe needs one next. The gate
/// therefore stays as full as the work allows, and no column waits for the
/// slowest probe of the column before it.
///
/// Every column counts `domains.len()` except QUIC, which counts the rows whose
/// endpoint serves HTTP/3 at all (`quic_unsupported.txt` is what says so): a row
/// DNS already settled (NXDOMAIN, an ISP stub, a local address) is decided by
/// that verdict, and the columns it never reached are decided by it too.
/// `--json` and the table still carry the per-row detail, which is where "this
/// row was never probed" is readable.
///
/// The rows come back sorted by domain, the order the table prints them in.
pub async fn check_domains(
    domains: &[String],
    family: IpFamily,
    cfg: &AppConfig,
    stub_ips: &HashSet<IpAddr>,
    unsupported: &[String],
    sem: &Arc<Semaphore>,
    phases: Option<PhaseProgress>,
) -> Vec<DomainEntry> {
    // One config and one stub set for every task: each clone carries the whole
    // DNS server list, and the clones pile up while the tasks wait on the gate
    // (`probe/whitelist.rs` shares them the same way).
    let cfg = Arc::new(cfg.clone());
    let stub_ips = Arc::new(stub_ips.clone());
    let unsupported = Arc::new(unsupported.to_vec());
    let quic_total = domains.iter().filter(|d| quic_applicable(d, &unsupported)).count();
    let ticks = Ticks::declare(phases.as_ref(), domains.len(), quic_total);
    let mut handles = Vec::new();
    for domain in domains {
        let domain = domain.clone();
        let cfg = Arc::clone(&cfg);
        let stub_ips = Arc::clone(&stub_ips);
        let unsupported = Arc::clone(&unsupported);
        let sem = Arc::clone(sem);
        let ticks = ticks.clone();
        handles.push(tokio::spawn(async move {
            probe_domain(domain, family, &cfg, &stub_ips, &unsupported, &sem, &ticks).await
        }));
    }
    let mut out = Vec::new();
    for h in handles {
        if let Ok(e) = h.await {
            out.push(e);
        }
    }
    out.sort_by(|a, b| a.domain.cmp(&b.domain));
    out
}

/// One domain's walk down the five columns, one permit per probe.
async fn probe_domain(
    domain: String,
    family: IpFamily,
    cfg: &Arc<AppConfig>,
    stub_ips: &Arc<HashSet<IpAddr>>,
    unsupported: &Arc<Vec<String>>,
    sem: &Arc<Semaphore>,
    ticks: &Ticks,
) -> DomainEntry {
    let applicable = quic_applicable(&domain, unsupported);
    let mut entry = {
        let _permit = crate::probe::permit(sem).await;
        let clean_domain = parse_host(&domain);
        let resolved = resolve_ip(&clean_domain, family).await;
        // IPv6 mode: an IPv4 fallback tells "IPv6 unsupported" from "not found".
        let v4_fallback = if resolved.is_none() && family == IpFamily::V6 {
            resolve_ip(&clean_domain, IpFamily::V4).await.is_some()
        } else {
            false
        };
        entry_for(&domain, resolved, v4_fallback, stub_ips)
    };
    ticks.fire(&ticks.dns);
    let target = match (entry.dns_fake, entry.resolved) {
        (Some(false), Some(ip)) => ip,
        // A row DNS already settled has no peer to probe: `entry_for` wrote the
        // verdict its four protocol columns carry, and they are decided by it.
        _ => {
            for tick in [&ticks.t13, &ticks.t12, &ticks.http] {
                ticks.fire(tick);
            }
            // The QUIC cell carries the DNS verdict, and whether that is a tick
            // of the QUIC column is the column's own total to decide: a host that
            // serves no HTTP/3 is outside it.
            if applicable {
                ticks.fire(&ticks.quic);
            }
            return entry;
        }
    };
    // The QUIC Initial does not wait for the TCP columns: it needs the resolved
    // address and nothing else, so it goes out with its row's TLS probes instead
    // of after them. A host that drops the TCP side spends one timeout per TCP
    // step in series; the UDP probe spends its own window alongside them, and the
    // column ticks from inside the task (`Ticks`).
    let quic = start_quic(&domain, target, applicable, cfg, sem, ticks, &mut entry);
    entry.t13 = {
        let _permit = crate::probe::permit(sem).await;
        check_domain_tls(
            &domain,
            target,
            TlsLeg::Browser,
            TlsFingerprint::from_config(cfg),
            cfg,
        )
        .await
    };
    ticks.fire(&ticks.t13);
    entry.t12 = {
        let _permit = crate::probe::permit(sem).await;
        check_domain_tls(&domain, target, TlsLeg::Tls12, TlsFingerprint::from_config(cfg), cfg).await
    };
    ticks.fire(&ticks.t12);
    entry.http = {
        let _permit = crate::probe::permit(sem).await;
        check_http_injection(&domain, Some(target), cfg, stub_ips, 80).await
    };
    ticks.fire(&ticks.http);
    // A join error (panic or a shut-down runtime) leaves the cell `Unknown`, the
    // same state a row no probe reached is drawn in.
    if let Some(handle) = quic {
        entry.quic = handle.await.unwrap_or_else(|_| crate::probe::quic::QuicCheck::pending());
    }
    entry
}

/// The row's QUIC step: an Initial beside the row's TCP probes when the column
/// counts the row, the dash when the endpoint serves no HTTP/3.
///
/// The tick belongs to the counted rows alone, which is why the decision lives
/// in one place: the column's total is the applicable rows, and a dashed row
/// that moved the counter is what made a 35-domain run print `QUIC 35/21`.
fn start_quic(
    domain: &str,
    target: IpAddr,
    applicable: bool,
    cfg: &Arc<AppConfig>,
    sem: &Arc<Semaphore>,
    ticks: &Ticks,
    entry: &mut DomainEntry,
) -> Option<tokio::task::JoinHandle<crate::probe::quic::QuicCheck>> {
    if !applicable {
        entry.quic = crate::probe::quic::QuicCheck::unsupported();
        return None;
    }
    Some(tokio::spawn({
        let domain = domain.to_string();
        let cfg = Arc::clone(cfg);
        let sem = Arc::clone(sem);
        let ticks = ticks.clone();
        async move {
            let _permit = crate::probe::permit(&sem).await;
            let check = crate::probe::quic::check_domain_quic(&domain, target, &cfg).await;
            ticks.fire(&ticks.quic);
            check
        }
    }))
}

/// Parses a DNS server address into a `SocketAddr`, bracketing bare IPv6
/// literals via `SocketAddr::new` instead of `format!("{ip}:{port}")`.
fn parse_dns_socket_addr(addr: &str, default_port: u16) -> Option<SocketAddr> {
    let trimmed = addr.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    trimmed.parse::<SocketAddr>().ok()
}

/// Silently collects provider stub IPs: queries the configured UDP resolvers (2 s
/// timeout each, stopping at the first that answers) and keeps the IPs returned
/// for at least `max(dns_stub_threshold, 2)` distinct domains.
pub async fn collect_stub_ips(
    cfg: &AppConfig,
) -> HashSet<IpAddr> {
    let check_domains = &cfg.dns_check_domains;
    let timeout_dur = Duration::from_secs(2);
    let mut ip_counts: HashMap<IpAddr, usize> = HashMap::new();

    for entry in &cfg.dns_udp_servers {
        if entry.is_empty() {
            continue;
        }
        let Some(server_addr) = parse_dns_socket_addr(&entry[0], 53) else {
            continue;
        };

        let mut answered = false;
        for domain in check_domains {
            if let Ok((ips, _)) = crate::dns::udp::probe_udp_dns(server_addr, domain, timeout_dur, None).await
                && !ips.is_empty()
            {
                answered = true;
                for ip in ips {
                    *ip_counts.entry(ip).or_insert(0) += 1;
                }
            }
        }
        if answered {
            break;
        }
    }

    let threshold = (cfg.dns_stub_threshold as usize).max(2);
    ip_counts
        .into_iter()
        .filter(|(_, count)| *count >= threshold)
        .map(|(ip, _)| ip)
        .collect()
}

fn col_ok(status: DpiStatus) -> bool {
    status.is_ok_status()
}

fn col_ok_t12(status: DpiStatus) -> bool {
    matches!(status, DpiStatus::Ok | DpiStatus::NoTls13 | DpiStatus::RuCa)
}

/// A TLS cell's badge: a leg that answered reads `RU CA` instead of a green `OK`
/// when the chain it was shown is rooted in Russia's own CA.
///
/// The mark is the certificate detail the leg already carries, so nothing new is
/// read here. A leg that failed for another reason keeps its own status and the
/// certificate line still names the chain beside that failure — which is the
/// second half of the rule: the reason is never swallowed by the mark.
fn ru_ca_or(status: DpiStatus, cert: &Detail) -> DpiStatus {
    if status == DpiStatus::Ok && *cert == Detail::RuTrustedCa {
        DpiStatus::RuCa
    } else {
        status
    }
}

#[derive(Debug, Clone, Default)]
pub struct DomainStats {
    pub total: usize,
    /// The rows the HTTP and TLS columns apply to at all: `total` minus the rows
    /// whose address family this run could not reach (`DpiStatus::NoIpv6`, the
    /// IPv6-mode fallback). The three columns' own denominator — a row that was
    /// never measured is not a failure and must not sit in a ratio. They share
    /// one denominator because all three run on the same resolved address; QUIC
    /// keeps its own, because HTTP/3 applicability is a per-host property.
    pub measured_total: usize,
    pub ok: usize,
    pub timeout: usize,
    /// Real domain failures only: the name did not resolve at all. A row that
    /// was not measured (`DpiStatus::NoIpv6`) is not one of them.
    pub dns_fail: usize,
    pub blocked: usize,
    pub http_ok: usize,
    pub t12_ok: usize,
    pub t13_ok: usize,
    /// The rows whose QUIC Initial got an answer (`QuicOk`): a closed or silent
    /// endpoint is a verdict, not a pass, and `is_ok_status` knows only `Ok`.
    pub quic_ok: usize,
    /// The rows the QUIC column applies to at all: `total` minus the hosts whose
    /// endpoint serves no HTTP/3 (`quic_unsupported.txt`). The column's own
    /// denominator — a dash is not a failure and must not sit in a ratio.
    pub quic_total: usize,
}

fn is_timeout_status(s: DpiStatus) -> bool {
    matches!(
        s,
        DpiStatus::Timeout | DpiStatus::ReadTimeout | DpiStatus::SendTimeout | DpiStatus::PoolTimeout
    )
}

/// Whether the run measured this row at all. The IPv6 fallback is the one row
/// whose address family this run could not reach: `entry_for` writes
/// `DpiStatus::NoIpv6` into all four of its cells, and that row belongs in no
/// column's ratio — the same "not applicable" the QUIC column gives a
/// `QuicUnsupported` dash.
///
/// A row DNS settled for a reason about the domain itself — NXDOMAIN, an ISP
/// stub IP, a local address — is measured: it failed, and a failure is what a
/// ratio counts.
fn measured(e: &DomainEntry) -> bool {
    !matches!(e.t13.status, DpiStatus::NoIpv6)
}

pub fn domain_stats(entries: &[DomainEntry]) -> DomainStats {
    let is_ok_t13 = |e: &DomainEntry| col_ok(e.t13.status) || e.t13.status == DpiStatus::NoTls13;
    let is_ok_t12 = |e: &DomainEntry| col_ok(e.t12.status) || e.t12.status == DpiStatus::NoTls13;
    DomainStats {
        total: entries.len(),
        measured_total: entries.iter().filter(|e| measured(e)).count(),
        ok: entries.iter().filter(|e| col_ok(e.t13.status) || col_ok(e.t12.status)).count(),
        timeout: entries
            .iter()
            .filter(|e| is_timeout_status(e.t13.status) || is_timeout_status(e.t12.status))
            .count(),
        dns_fail: entries.iter().filter(|e| e.t13.status == DpiStatus::DnsFail).count(),
        blocked: entries
            .iter()
            .filter(|e| {
                e.http.status.is_blocked() || e.t12.status.is_blocked() || e.t13.status.is_blocked()
            })
            .count(),
        http_ok: entries.iter().filter(|e| col_ok(e.http.status)).count(),
        t12_ok: entries.iter().filter(|e| is_ok_t12(e)).count(),
        t13_ok: entries.iter().filter(|e| is_ok_t13(e)).count(),
        quic_ok: entries.iter().filter(|e| e.quic.status == DpiStatus::QuicOk).count(),
        quic_total: entries
            .iter()
            // The dash is not a unit of the column, and neither is a row that
            // was never measured: both are rows the column has no question for.
            .filter(|e| measured(e) && e.quic.status != DpiStatus::QuicUnsupported)
            .count(),
    }
}

/// One line of a domain row's detail cell.
#[derive(Debug, Clone, PartialEq)]
pub enum DetailLine {
    /// The protocols that share this reason, in the order the table prints them
    /// (Latin in every language, Rule 4), and the detail itself.
    ///
    /// Empty means the line needs no name: it is the only reason on the row, so
    /// the badges beside the cell already say which columns are not OK and
    /// naming them again would be the same fact twice. A *pass* line — the best
    /// TLS time — always names its protocol, because nothing else on the row
    /// would say whose time it is.
    Tagged(Vec<&'static str>, Detail),
    /// Every protocol of the row passed: the four stage timings, in the order
    /// the columns are printed — HTTP, TLS 1.2, TLS 1.3, QUIC.
    Timings([f64; 4]),
}

/// Details that describe "nothing came back in time" rather than a verdict: they
/// are dropped from a row's detail cell (the badge already says `TIMEOUT`).
///
/// The QUIC Initial's own timeout is one of them: its badge is `TIMEOUT` too
/// (`DpiStatus::QuicDrop`), so naming the timeout again in the details says
/// nothing the cell does not already carry.
fn is_timeout_detail(detail: &Detail) -> bool {
    matches!(
        detail,
        Detail::TimeoutWord
            | Detail::ReadTimeoutWord
            | Detail::TimeoutStage { .. }
            | Detail::AtKb { .. }
            | Detail::QuicTimeout
    )
}

/// Builds the (http, t12, t13, quic, details) cells: each failing protocol
/// contributes a detail (timeouts dropped, the badge says `TIMEOUT`), one line
/// per *reason* — the legs that failed alike share theirs and are named together
/// (`HTTP,TLS13`), a row with a single reason carries no name at all — and two
/// passing TLS columns collapse to the best time.
///
/// The QUIC column joins them on the same terms as the others: a verdict that is
/// not `OK` names its reason — a timed-out Initial excepted, since its badge
/// carries it — and only a row where every protocol passed collapses to the
/// elapsed time.
pub fn build_domain_row(e: &DomainEntry) -> (DpiStatus, DpiStatus, DpiStatus, DpiStatus, Vec<DetailLine>) {
    let http_ok = col_ok(e.http.status);
    let t12_ok = col_ok_t12(e.t12.status);
    let t13_ok = col_ok_t12(e.t13.status);
    // `Unknown` is "not measured" and `QuicUnsupported` is "not applicable":
    // neither is a failure, so a row whose QUIC probe did not run must not hide
    // the elapsed time of the columns that did.
    let quic_failed = !matches!(
        e.quic.status,
        DpiStatus::Unknown | DpiStatus::QuicOk | DpiStatus::QuicUnsupported
    );

    // Every failing leg names itself and its reason, in the order the columns are
    // printed; the grouping below turns these into lines, and the names are what
    // tells two lines apart when a row has more than one reason.
    let mut failures: Vec<(&'static str, Detail)> = Vec::new();
    if !http_ok
        && !e.http.detail.is_none()
        && !is_timeout_detail(&e.http.detail)
        && !is_timeout_status(e.http.status)
    {
        failures.push(("HTTP", e.http.detail.clone()));
    }
    // TLS 1.2 and 1.3 are one stage while they agree — one `TLS` line says it
    // once — and two stages the moment they disagree: a reader looking at
    // `TLS RST` beside `TLS DROP` has to know which version did what, so each
    // leg then carries its own version.
    // A leg whose profile could not ask — it advertised a code point this stack
    // cannot run and the peer picked it — keeps its reason even though the re-ask
    // answered: the badge says what the host does, this line says why the shape
    // could not ask it (see `suite_reask_verdict`).
    let caveat =
        |detail: &Detail| matches!(detail, Detail::StackFailure(kind) if kind.is_our_offer());
    let tls_agree = e.t12.status == e.t13.status && e.t12.detail == e.t13.detail;
    if tls_agree {
        if (!t12_ok || caveat(&e.t12.detail))
            && e.t12.detail != Detail::None
            && !is_timeout_detail(&e.t12.detail)
        {
            failures.push(("TLS", e.t12.detail.clone()));
        }
    } else {
        if (!t12_ok || caveat(&e.t12.detail))
            && e.t12.detail != Detail::None
            && !is_timeout_detail(&e.t12.detail)
        {
            failures.push(("TLS12", e.t12.detail.clone()));
        }
        if (!t13_ok || caveat(&e.t13.detail))
            && e.t13.detail != Detail::None
            && !is_timeout_detail(&e.t13.detail)
        {
            failures.push(("TLS13", e.t13.detail.clone()));
        }
    }
    // A QUIC Initial that timed out carries no line: its badge is `TIMEOUT` and
    // the timeout is the whole finding — the same terms the TLS legs are read
    // on. Every other QUIC verdict does keep its line here, because no badge
    // says *which* reply came back.
    if quic_failed && e.quic.detail != Detail::None && !is_timeout_detail(&e.quic.detail) {
        failures.push(("QUIC", e.quic.detail.clone()));
    }

    // The certificate the row's TLS legs were shown, when the bundled roots
    // reject it (see `TlsCheck::cert`). It is a mark rather than a verdict, so it
    // draws no badge and the line always names the protocol it came from: a row
    // whose only line is the mark would otherwise read "Certificate spoofing"
    // with no subject. The two legs share their name (`TLS`) exactly when they
    // share the mark, like the failure lines above.
    let mut cert_lines: Vec<DetailLine> = Vec::new();
    match (&e.t12.cert, &e.t13.cert) {
        (Detail::None, Detail::None) => {}
        (Detail::None, mark) => cert_lines.push(DetailLine::Tagged(vec!["TLS13"], mark.clone())),
        (mark, Detail::None) => cert_lines.push(DetailLine::Tagged(vec!["TLS12"], mark.clone())),
        (t12, t13) if t12 == t13 => {
            cert_lines.push(DetailLine::Tagged(vec!["TLS"], t12.clone()));
        }
        (t12, t13) => {
            cert_lines.push(DetailLine::Tagged(vec!["TLS12"], t12.clone()));
            cert_lines.push(DetailLine::Tagged(vec!["TLS13"], t13.clone()));
        }
    }

    // One reason, one line: legs that failed for the same reason share theirs and
    // are named together (`HTTP,TLS13`), instead of one line per protocol saying
    // the same thing twice. A row with a single reason names nothing at all —
    // the badges already say which columns are not OK — unless a certificate mark
    // is on the row too, and then the names are what tells the two lines apart.
    let mut grouped: Vec<(Detail, Vec<&'static str>)> = Vec::new();
    for (proto, detail) in &failures {
        match grouped.iter_mut().find(|(known, _)| known == detail) {
            Some((_, protos)) => protos.push(proto),
            None => grouped.push((detail.clone(), vec![proto])),
        }
    }
    let only_reason = grouped.len() == 1 && cert_lines.is_empty();
    let mut details: Vec<DetailLine> = grouped
        .into_iter()
        .map(|(detail, protos)| DetailLine::Tagged(if only_reason { Vec::new() } else { protos }, detail))
        .collect();

    // Everything passed: the cell is the four stage timings and nothing else,
    // one per column in the order the table prints them. `Unknown` is not a pass
    // — a QUIC probe that never ran leaves the row without a timing line rather
    // than with a zero in it.
    if http_ok && t12_ok && t13_ok && e.quic.status == DpiStatus::QuicOk {
        details.clear();
        details.push(DetailLine::Timings([e.http.elapsed, e.t12.elapsed, e.t13.elapsed, e.quic.elapsed]));
    } else if t12_ok && t13_ok && !quic_failed && details.is_empty() {
        // One protocol is missing its pass but TLS is not it, and nothing else
        // has a line of its own: the best TLS time stands alone, as it did before
        // the four-timing line. A reason already there — a foreign redirect on
        // the HTTP column, a profile that could not ask — is not thrown away to
        // make room for a timing.
        let mut times: Vec<f64> = Vec::new();
        if e.t12.elapsed > 0.0 {
            times.push(e.t12.elapsed);
        }
        if e.t13.elapsed > 0.0 {
            times.push(e.t13.elapsed);
        }
        if let Some(min) = times.iter().cloned().reduce(f64::min) {
            details.clear();
            details.push(DetailLine::Tagged(vec!["TLS"], Detail::Elapsed(min)));
        }
    }

    // Last, so that the timing branches above cannot swallow it: a site whose
    // certificate is not its own and which still answers 200 is exactly the row
    // where the mark is the only thing to see.
    details.extend(cert_lines);

    (e.http.status, ru_ca_or(e.t12.status, &e.t12.cert), ru_ca_or(e.t13.status, &e.t13.cert), e.quic.status, details)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A leg that answered while its chain is rooted in Russia's own CA reads
    /// `RU CA`, not a green `OK`, and the row still counts as available: the
    /// probe reached the site, so calling it blocked would be the lie this tool
    /// exists to avoid. The certificate line names the chain either way.
    #[test]
    fn a_russian_rooted_chain_reads_ru_ca_and_stays_available() {
        let mut entry = DomainEntry::pending("sberbank.ru".to_string(), None, None);
        entry.http = HttpCheck::at(DpiStatus::Ok, Detail::HttpStatus(200));
        entry.t12 = TlsCheck {
            status: DpiStatus::Ok,
            detail: Detail::None,
            cert: Detail::RuTrustedCa,
            elapsed: 0.3,
        };
        entry.t13 = entry.t12.clone();

        let (http, t12, t13, _quic, details) = build_domain_row(&entry);
        assert_eq!(http, DpiStatus::Ok);
        assert_eq!(t12, DpiStatus::RuCa);
        assert_eq!(t13, DpiStatus::RuCa);
        assert_eq!(t12.display_label(), "RU CA");
        assert!(
            details.iter().any(|line| matches!(line, DetailLine::Tagged(_, Detail::RuTrustedCa))),
            "the chain is named beside the badge: {details:?}"
        );
        assert!(col_ok_t12(t12) && col_ok_t12(t13), "available, not blocked");

        // A leg that failed for another reason keeps its own badge, and the mark
        // becomes a second line rather than replacing the reason.
        entry.t13 = TlsCheck {
            status: DpiStatus::TlsBlock,
            detail: Detail::ProtocolVersionAlert,
            cert: Detail::RuTrustedCa,
            elapsed: 0.4,
        };
        let (_http, t12, t13, _quic, details) = build_domain_row(&entry);
        assert_eq!(t12, DpiStatus::RuCa);
        assert_eq!(t13, DpiStatus::TlsBlock, "the failure is never swallowed");
        assert!(
            details.iter().any(|line| matches!(line, DetailLine::Tagged(_, Detail::RuTrustedCa))),
            "and the chain is still named: {details:?}"
        );
    }

    #[test]
    fn test_fake_ip_type() {
        assert_eq!(fake_ip_type(&"198.18.5.4".parse().unwrap()), FakeIpType::FakeIp);
        assert_eq!(fake_ip_type(&"100.64.0.5".parse().unwrap()), FakeIpType::Isp);
        assert_eq!(fake_ip_type(&"192.168.1.1".parse().unwrap()), FakeIpType::Local);
        assert_eq!(fake_ip_type(&"8.8.8.8".parse().unwrap()), FakeIpType::Clean);
    }

    /// A row the QUIC column dashes is not one of its units: the column's total
    /// is the rows whose endpoint serves HTTP/3, so a tick fired for a dashed row
    /// is what made a 35-domain run print `QUIC 35/21`. Regression: the dashed
    /// branch ticked, and the counter ran past its total by the number of
    /// `quic_unsupported.txt` rows in the list.
    #[test]
    fn the_dashed_row_does_not_move_the_quic_counter() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let ticked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&ticked);
        let phases = PhaseProgress {
            on_phase: Arc::new(move |phase: crate::PhaseId, _total: usize| {
                let counter = Arc::clone(&counter);
                Arc::new(move || {
                    if phase == crate::PhaseId::DomainQuic {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                })
            }),
            on_blocks: Arc::new(|_, _| Arc::new(|_| {})),
        };
        // The whole run is this one row, and the column counts none of it.
        let ticks = Ticks::declare(Some(&phases), 1, 0);
        let mut entry = entry_for(
            "www.canva.com",
            Some("203.0.113.7".parse().unwrap()),
            false,
            &HashSet::new(),
        );
        let cfg = Arc::new(AppConfig::default());
        let sem = Arc::new(Semaphore::new(1));

        let started = start_quic(
            "www.canva.com",
            "203.0.113.7".parse().unwrap(),
            false,
            &cfg,
            &sem,
            &ticks,
            &mut entry,
        );

        assert!(started.is_none(), "a dashed row starts no Initial");
        assert_eq!(entry.quic.status, DpiStatus::QuicUnsupported);
        assert_eq!(
            ticked.load(Ordering::Relaxed),
            0,
            "the dash is not a unit of the QUIC column"
        );
    }

    /// The dash is decided before any probe goes out: the list holds hosts, a row
    /// may hold a URL path (`domains.txt` does for `x.com`), and DNS names are
    /// case-insensitive.
    #[test]
    fn test_quic_applicable_matches_the_host_part() {
        let list = vec!["www.canva.com".to_string(), "www.dw.com".to_string()];
        assert!(!quic_applicable("www.canva.com", &list));
        assert!(!quic_applicable("WWW.Canva.COM", &list));
        assert!(!quic_applicable("www.canva.com/some/path", &list));
        assert!(!quic_applicable("x.com/i/api/1.1/graphql/user_flow.json", &["x.com".to_string()]));
        assert!(quic_applicable("danbooru.donmai.us", &list));
        // A host is matched whole: a lookalike is a different host.
        assert!(quic_applicable("www.canva.com.evil.example", &list));
        assert!(quic_applicable("www.canva.com", &[]));
    }

    /// The dash is neither a pass nor a failure: it stays out of the column's
    /// ratio and out of the details cell, while a row that answered still counts.
    #[test]
    fn test_quic_unsupported_stays_out_of_the_column() {
        let answered = |domain: &str| {
            let mut e = entry_for(
                domain,
                Some("203.0.113.7".parse().unwrap()),
                false,
                &HashSet::new(),
            );
            e.http = HttpCheck::at(DpiStatus::Ok, Detail::HttpStatus(200));
            e.t13 = TlsCheck { status: DpiStatus::Ok, detail: Detail::None, cert: Detail::None, elapsed: 0.31 };
            e.t12 = TlsCheck { status: DpiStatus::Ok, detail: Detail::None, cert: Detail::None, elapsed: 0.32 };
            e
        };

        let mut dashed = answered("www.canva.com");
        dashed.quic = crate::probe::quic::QuicCheck::unsupported();
        let (_, _, _, quic, details) = build_domain_row(&dashed);
        assert_eq!(quic, DpiStatus::QuicUnsupported);
        // No `QUIC` problem line and no four-timing line with a zero in the QUIC
        // slot: the best TLS time stands alone, as it does for a missing pass.
        assert_eq!(details, vec![DetailLine::Tagged(vec!["TLS"], Detail::Elapsed(0.31))]);

        let mut ok = answered("danbooru.donmai.us");
        ok.quic.status = DpiStatus::QuicOk;
        ok.quic.detail = Detail::QuicServerHello;
        ok.quic.elapsed = 0.54;

        let stats = domain_stats(&[dashed, ok]);
        assert_eq!(stats.total, 2);
        assert_eq!(stats.quic_ok, 1);
        assert_eq!(stats.quic_total, 1, "the dash is not a row the QUIC column can answer");
    }

    /// The row DNS hands to the pipeline, and the one rule the pipeline reads off
    /// it: `Some(false)` is the only class with a peer of its own to probe.
    ///
    /// The other three are decided before a probe could run, and every protocol
    /// column carries the verdict that decided them — `Unknown` there would
    /// paint the row red and write `"unknown"` into `--json` beside the
    /// `dns_fail` (or the `no_ipv6` of the IPv6 fallback) that describes the
    /// whole row.
    #[test]
    fn test_entry_for_decides_every_row_dns_can_settle() {
        let none: HashSet<IpAddr> = HashSet::new();

        // No answer at all: the four columns carry the DNS failure.
        let miss = entry_for("gone.example", None, false, &none);
        assert_eq!(miss.dns_fake, None);
        assert_eq!(miss.resolved, None);
        assert_eq!(miss.t13.status, DpiStatus::DnsFail);
        assert_eq!(miss.t12.status, DpiStatus::DnsFail);
        assert_eq!(miss.http.status, DpiStatus::DnsFail);
        assert_eq!(miss.quic.status, DpiStatus::DnsFail);
        assert_eq!(miss.http.detail, Detail::DomainNotFound);
        assert_eq!(miss.quic.detail, miss.http.detail);

        // The IPv4 fallback answered: "no IPv6 here", not "no such host" — so the
        // row carries the family's own badge, not the DNS failure the name that
        // nothing resolved gets, while the reason travels in the detail.
        let v6 = entry_for("v6.example", None, true, &none);
        assert_eq!(v6.t13.status, DpiStatus::NoIpv6);
        assert_eq!(v6.t12.status, DpiStatus::NoIpv6);
        assert_eq!(v6.http.status, DpiStatus::NoIpv6);
        assert_eq!(v6.quic.status, DpiStatus::NoIpv6);
        assert_eq!(v6.http.detail, Detail::Ipv6Unsupported);
        assert_eq!(v6.quic.detail, v6.http.detail);

        // An ISP stub address (CGNAT), and a clean-class address the resolver
        // handed out for many domains — the stub set overrides the class.
        let stub = entry_for("stub.example", Some("100.64.0.5".parse().unwrap()), false, &none);
        assert_eq!(stub.dns_fake, Some(true));
        assert_eq!(stub.t13.status, DpiStatus::DnsFake);
        assert_eq!(stub.quic.status, DpiStatus::DnsFake);
        assert_eq!(stub.quic.detail, stub.http.detail);
        let counted: HashSet<IpAddr> = ["203.0.113.7".parse().unwrap()].into_iter().collect();
        let shared = entry_for("shared.example", Some("203.0.113.7".parse().unwrap()), false, &counted);
        assert_eq!(shared.dns_fake, Some(true));
        assert_eq!(shared.t13.status, DpiStatus::DnsFake);

        // A local or relay address: the reply is our own box, not the site.
        let local = entry_for("local.example", Some("192.168.1.1".parse().unwrap()), false, &none);
        assert_eq!(local.dns_fake, Some(true));
        assert_eq!(local.t13.status, DpiStatus::LocalIp);
        assert_eq!(local.http.detail, Detail::LocalIp { ip: "192.168.1.1".to_string() });

        // A real address: nothing settled, every column waits for its probe.
        let real = entry_for("real.example", Some("203.0.113.7".parse().unwrap()), false, &none);
        assert_eq!(real.dns_fake, Some(false));
        assert_eq!(real.t13.status, DpiStatus::Unknown);
        assert_eq!(real.t12.status, DpiStatus::Unknown);
        assert_eq!(real.http.status, DpiStatus::Unknown);
        assert_eq!(real.quic.status, DpiStatus::Unknown);
    }

    /// The IPv6 fallback is a capability miss, not a domain failure: the row is
    /// out of `dns_fail`, out of the HTTP/TLS denominators and out of the QUIC
    /// column's own total — the same "not applicable" its dash-shaped neighbour
    /// (`QuicUnsupported`) gets — while a real NXDOMAIN still counts on all of
    /// them. Regression: the fallback row wore `DNS FAIL` in all four columns,
    /// landed in `dns_fail` and pulled the pass ratios down with it.
    #[test]
    fn the_ipv6_fallback_is_not_a_dns_failure() {
        let none: HashSet<IpAddr> = HashSet::new();
        let fallback = entry_for("v6.example", None, true, &none);
        let missing = entry_for("gone.example", None, false, &none);

        let stats = domain_stats(&[fallback, missing]);
        assert_eq!(stats.total, 2);
        assert_eq!(stats.dns_fail, 1, "only the name that really did not resolve");
        assert_eq!(stats.measured_total, 1, "the fallback row was never measured");
        assert_eq!(stats.quic_total, 1, "so no Initial was sent for it either");
        assert_eq!(stats.blocked, 0, "a missing family is not a block");
        assert_eq!(stats.timeout, 0);
        assert_eq!(stats.ok, 0);
        assert_eq!(stats.http_ok, 0);
        assert_eq!(stats.t13_ok, 0);
    }

    #[test]
    fn test_build_domain_row_http_timeout_tls_ok_shows_time() {
        let mut entry = DomainEntry::pending("browserleaks.com".to_string(), None, None);
        entry.http = HttpCheck::at(DpiStatus::ReadTimeout, Detail::TimeoutWord);
        entry.t12 = TlsCheck { status: DpiStatus::Ok, detail: Detail::None, cert: Detail::None, elapsed: 0.35 };
        entry.t13 = TlsCheck { status: DpiStatus::Ok, detail: Detail::None, cert: Detail::None, elapsed: 0.28 };

        let (http, tls12, tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!(http, DpiStatus::ReadTimeout);
        assert_eq!(http.display_label(), "TIMEOUT");
        assert_eq!(tls12, DpiStatus::Ok);
        assert_eq!(tls13, DpiStatus::Ok);
        // The HTTP leg failed, so the cell is the failing reason — not timings.
        assert_eq!(details, vec![DetailLine::Tagged(vec!["TLS"], Detail::Elapsed(0.28))]);
    }

    /// The re-ask reports the host's own answer and keeps the kind as the reason:
    /// the badge is the host's, the line is the offer's limitation.
    #[test]
    fn test_suite_reask_verdict_keeps_the_kind_beside_the_hosts_answer() {
        let mut answered = TlsCheck {
            status: DpiStatus::Ok,
            detail: Detail::None,
            cert: Detail::None,
            elapsed: 0.2,
        };
        assert_eq!(
            suite_reask_verdict(&answered, StackKind::SelectedUnofferedCipherSuite),
            (DpiStatus::Ok, Detail::StackFailure(StackKind::SelectedUnofferedCipherSuite))
        );
        answered.status = DpiStatus::NoTls13;
        answered.detail = Detail::NoTls13;
        assert_eq!(
            suite_reask_verdict(&answered, StackKind::SelectedUnofferedKxGroup),
            (DpiStatus::NoTls13, Detail::StackFailure(StackKind::SelectedUnofferedKxGroup))
        );
    }

    /// A profile that could not ask — the peer picked a code point this stack
    /// cannot run — keeps its reason even though the re-ask answered: the badge
    /// says what the host does, the line says why the shape could not ask.
    #[test]
    fn test_build_domain_row_keeps_the_reask_reason_beside_the_pass() {
        let mut entry = DomainEntry::pending("megafon.ru".to_string(), None, None);
        entry.http = HttpCheck::at(DpiStatus::Ok, Detail::UpgradeHttps { status: Some(301) });
        entry.t12 = TlsCheck {
            status: DpiStatus::Ok,
            detail: Detail::StackFailure(StackKind::SelectedUnofferedCipherSuite),
            cert: Detail::None,
            elapsed: 0.31,
        };
        entry.t13 = TlsCheck {
            status: DpiStatus::NoTls13,
            detail: Detail::StackFailure(StackKind::SelectedUnofferedCipherSuite),
            cert: Detail::None,
            elapsed: 0.42,
        };

        let (_, tls12, tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!(tls12, DpiStatus::Ok, "the baseline hello answered");
        assert_eq!(tls13, DpiStatus::NoTls13, "and the host has no TLS 1.3");
        // One reason for the row, so it names no protocol: the badges already say
        // which columns are not OK.
        assert_eq!(
            details,
            vec![DetailLine::Tagged(
                Vec::new(),
                Detail::StackFailure(StackKind::SelectedUnofferedCipherSuite)
            )],
            "the reason the profile could not ask stays in the row"
        );
    }

    /// Every protocol passed: the cell is the four stage timings, in the columns'
    /// order (HTTP, TLS 1.2, TLS 1.3, QUIC) and with nothing else in it.
    #[test]
    fn test_build_domain_row_all_ok_shows_the_four_stage_timings() {
        let mut entry = DomainEntry::pending("www.google.com".to_string(), None, None);
        entry.http = HttpCheck { status: DpiStatus::Ok, detail: Detail::HttpStatus(200), elapsed: 0.21 };
        entry.t12 = TlsCheck { status: DpiStatus::Ok, detail: Detail::None, cert: Detail::None, elapsed: 0.32 };
        entry.t13 = TlsCheck { status: DpiStatus::Ok, detail: Detail::None, cert: Detail::None, elapsed: 0.43 };
        entry.quic = crate::probe::quic::QuicCheck {
            status: DpiStatus::QuicOk,
            detail: Detail::QuicServerHello,
            elapsed: 0.54,
        };

        let (_http, _tls12, _tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!(details, vec![DetailLine::Timings([0.21, 0.32, 0.43, 0.54])]);

        // A QUIC endpoint that answered with a close is not a pass: the row keeps
        // its per-protocol lines instead of a timing line.
        entry.quic.status = DpiStatus::QuicClosed;
        let (_http, _tls12, _tls13, _quic, details) = build_domain_row(&entry);
        assert!(
            details.iter().all(|line| matches!(line, DetailLine::Tagged(..))),
            "{details:?}"
        );
    }

    #[test]
    fn test_build_domain_row_http_timeout_tls_rst_omits_http_timeout() {
        let mut entry = DomainEntry::pending("danbooru.donmai.us".to_string(), None, None);
        entry.http = HttpCheck::at(DpiStatus::ReadTimeout, Detail::TimeoutWord);
        entry.t12 = TlsCheck { status: DpiStatus::TlsRst, detail: Detail::RstHello, cert: Detail::None, elapsed: 0.1 };
        entry.t13 = TlsCheck { status: DpiStatus::TlsRst, detail: Detail::RstHello, cert: Detail::None, elapsed: 0.1 };

        let (http, tls12, tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!(http, DpiStatus::ReadTimeout);
        assert_eq!(http.display_label(), "TIMEOUT");
        assert_eq!(tls12, DpiStatus::TlsRst);
        assert_eq!(tls13, DpiStatus::TlsRst);
        // Only TLS RST is shown, NO "HTTP:Timeout" — and with one reason on the
        // row the line needs no name to tell it apart from anything.
        assert_eq!(details, vec![DetailLine::Tagged(vec![], Detail::RstHello)]);
    }

    #[test]
    fn test_build_domain_row_tls_drop_omits_http_timeout() {
        let mut entry = DomainEntry::pending("discord.com".to_string(), None, None);
        entry.http = HttpCheck::at(DpiStatus::ReadTimeout, Detail::TimeoutWord);
        entry.t12 = TlsCheck { status: DpiStatus::TlsDropped, detail: Detail::TlsHandshakeTimeout, cert: Detail::None, elapsed: 5.0 };
        entry.t13 = TlsCheck { status: DpiStatus::TlsDropped, detail: Detail::TlsHandshakeTimeout, cert: Detail::None, elapsed: 5.0 };

        let (http, tls12, tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!(http, DpiStatus::ReadTimeout);
        assert_eq!(http.display_label(), "TIMEOUT");
        assert_eq!(tls12, DpiStatus::TlsDropped);
        assert_eq!(tls13, DpiStatus::TlsDropped);
        // Only TLS Handshake timeout is shown, NO "HTTP:Timeout" — the two
        // versions agree, so it is one line, and it is the row's only reason, so
        // the line carries no name.
        assert_eq!(details, vec![DetailLine::Tagged(vec![], Detail::TlsHandshakeTimeout)]);
    }

    /// The certificate a row's TLS legs were shown is a line of its own, and it
    /// always names the protocol it came from: the mark draws no badge, so a row
    /// reading `TLS:Response spoofing` beside `TLS:→ m.megafonpro.ru` would leave
    /// the reader hunting for which of the two came from where. The badges are
    /// untouched — a mark is not a verdict.
    #[test]
    fn test_build_domain_row_certificate_mark_is_a_named_line() {
        let redirect = Detail::Redirect { host: "m.megafonpro.ru".into() };
        let mut entry = DomainEntry::pending("m.megafonpro.ru".to_string(), None, None);
        entry.http = HttpCheck { status: DpiStatus::Ok, detail: Detail::HttpStatus(200), elapsed: 0.3 };
        entry.t12 = TlsCheck {
            status: DpiStatus::RedirSuspect,
            detail: redirect.clone(),
            cert: Detail::FakeCert,
            elapsed: 0.2,
        };
        entry.t13 = TlsCheck {
            status: DpiStatus::RedirSuspect,
            detail: redirect.clone(),
            cert: Detail::FakeCert,
            elapsed: 0.3,
        };

        let (_http, tls12, tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!((tls12, tls13), (DpiStatus::RedirSuspect, DpiStatus::RedirSuspect));
        assert_eq!(
            details,
            vec![
                DetailLine::Tagged(vec!["TLS"], redirect),
                DetailLine::Tagged(vec!["TLS"], Detail::FakeCert),
            ]
        );

        // One leg marked and the other not is not agreement: the failure keeps
        // its own name beside the mark, so a reader knows TLS 1.2 was the leg
        // that handshook and TLS 1.3 the one that never got that far.
        entry.t12 = TlsCheck {
            status: DpiStatus::TlsRst,
            detail: Detail::RstHello,
            cert: Detail::None,
            elapsed: 0.1,
        };
        entry.t13 = TlsCheck {
            status: DpiStatus::Ok,
            detail: Detail::None,
            cert: Detail::SelfSigned,
            elapsed: 0.3,
        };
        let (_http, _tls12, _tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!(
            details,
            vec![
                DetailLine::Tagged(vec!["TLS12"], Detail::RstHello),
                DetailLine::Tagged(vec!["TLS13"], Detail::SelfSigned),
            ]
        );
    }

    /// A certificate mark survives the branches that reduce the cell to a
    /// timing: a site whose chain is not its own and which still answers `200` is
    /// exactly the row where the mark is the only thing to see.
    #[test]
    fn test_build_domain_row_certificate_mark_outlives_the_timings() {
        let mut entry = DomainEntry::pending("spoofed.example".to_string(), None, None);
        entry.http = HttpCheck { status: DpiStatus::Ok, detail: Detail::HttpStatus(200), elapsed: 0.2 };
        entry.t12 = TlsCheck {
            status: DpiStatus::Ok,
            detail: Detail::None,
            cert: Detail::CertExpired,
            elapsed: 0.3,
        };
        entry.t13 = TlsCheck {
            status: DpiStatus::Ok,
            detail: Detail::None,
            cert: Detail::CertExpired,
            elapsed: 0.4,
        };

        let (_http, _tls12, _tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!(
            details,
            vec![
                DetailLine::Tagged(vec!["TLS"], Detail::Elapsed(0.3)),
                DetailLine::Tagged(vec!["TLS"], Detail::CertExpired),
            ]
        );

        // A chain the bundled roots accept leaves nothing behind.
        entry.t12.cert = Detail::None;
        entry.t13.cert = Detail::None;
        let (_http, _tls12, _tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!(details, vec![DetailLine::Tagged(vec!["TLS"], Detail::Elapsed(0.3))]);
    }

    /// The version-naming answer, read against the offer that met it. rustls's
    /// message names no version, and the two offers resolve it in opposite
    /// directions — a hello that named 1.2 (the browser-shaped one included) can
    /// only have been answered above it, with 1.3, an answer the host never gave;
    /// a hello that named 1.3 alone met a host without 1.3. Everything else
    /// passes through untouched.
    #[test]
    fn test_peer_version_mismatch_resolves_against_the_offer() {
        assert_eq!(
            resolve_peer_version_mismatch(DpiStatus::Unknown, Detail::PeerVersionMismatch, true),
            (DpiStatus::TlsSpoof, Detail::WrongVersion)
        );
        assert_eq!(
            resolve_peer_version_mismatch(DpiStatus::Unknown, Detail::PeerVersionMismatch, false),
            (DpiStatus::NoTls13, Detail::NoTls13)
        );

        // A verdict that is not the version-naming one keeps its pair on the
        // 1.3-only offer too: the record-level wrong version number is a spoof
        // whichever offer reads it.
        for offers_tls12 in [true, false] {
            assert_eq!(
                resolve_peer_version_mismatch(DpiStatus::TlsSpoof, Detail::WrongVersion, offers_tls12),
                (DpiStatus::TlsSpoof, Detail::WrongVersion)
            );
            assert_eq!(
                resolve_peer_version_mismatch(DpiStatus::TlsErr, Detail::PeerIncompatible, offers_tls12),
                (DpiStatus::TlsErr, Detail::PeerIncompatible)
            );
        }
    }

    /// The `TLS1.3` column's pair: a browser-shaped hello that landed on 1.2 is
    /// re-asked with 1.3 alone, and the two answers together decide the badge.
    ///
    /// The failure this pins is the one measured on 2026-10-15: `ukdevilz.com`
    /// and `yummyani.me` refuse 1.3 with a `protocol_version` alert while serving
    /// 1.2 without trouble, and wore `TLS BLOCK` — which reads as censorship —
    /// where `NO TLS1.3` is the truth. The re-ask is what tells that apart from a
    /// filter, so each of its four answers has its own verdict.
    #[test]
    fn test_tls13_pair_reads_the_re_ask() {
        let leg = |status, detail| TlsCheck { status, detail, cert: Detail::None, elapsed: 0.2 };

        // Refused 1.3 after answering 1.2 a moment ago: the host has no 1.3.
        assert_eq!(
            tls13_pair_verdict(&leg(DpiStatus::TlsBlock, Detail::ProtocolVersionAlert)),
            (DpiStatus::NoTls13, Detail::NoTls13)
        );
        // The same refusal spelled the other way: a server without a version in
        // common may answer `handshake_failure` instead of `protocol_version` —
        // `online.sberbank.ru`, `rzd.ru` and `pochta.ru` all do — and the pair
        // reads it the same, because the browser-shaped hello that just answered
        // 1.2 is what makes it a capability answer rather than a filter's.
        assert_eq!(
            tls13_pair_verdict(&leg(DpiStatus::TlsAlert, Detail::TlsAlertHandshakeFailure)),
            (DpiStatus::NoTls13, Detail::NoTls13)
        );
        // Any other alert on the re-ask keeps its own verdict: an
        // `unrecognized_name` there is SNI filtering, not a capability answer.
        assert_eq!(
            tls13_pair_verdict(&leg(DpiStatus::TlsAlert, Detail::SniBlockUnrecognizedName)),
            (DpiStatus::TlsAlert, Detail::SniBlockUnrecognizedName)
        );
        // 1.2 to the 1.3-only offer: the leg already read this, the pair keeps it.
        assert_eq!(
            tls13_pair_verdict(&leg(DpiStatus::NoTls13, Detail::NoTls13)),
            (DpiStatus::NoTls13, Detail::NoTls13)
        );
        // 1.3 to the 1.3-only offer while the browser-shaped one got 1.2: one peer
        // gave two offers different versions, so the browser-shaped hello was
        // rewritten on the way.
        assert_eq!(
            tls13_pair_verdict(&leg(DpiStatus::Ok, Detail::None)),
            (DpiStatus::TlsBlock, Detail::OfferVersionDisagreement)
        );
        // A re-ask that died where the browser-shaped hello did not keeps its own
        // verdict: a drop aimed at the offer's shape is not a capability answer.
        assert_eq!(
            tls13_pair_verdict(&leg(DpiStatus::TlsDropped, Detail::TlsHandshakeTimeout)),
            (DpiStatus::TlsDropped, Detail::TlsHandshakeTimeout)
        );
        assert_eq!(
            tls13_pair_verdict(&leg(DpiStatus::TlsRst, Detail::RstHello)),
            (DpiStatus::TlsRst, Detail::RstHello)
        );
    }

    /// A row whose only failure is the QUIC Initial that never got an answer:
    /// the column reads `TIMEOUT` (the badge every other timed-out window
    /// wears) and the details cell stays **empty** — the badge names the column
    /// and the cause, so a `QUIC:` line repeating the timeout says less than
    /// the badge does. Regression: the row printed a timeout line beside a
    /// badge that read `DROP`, which is why the two looked like two findings.
    #[test]
    fn test_build_domain_row_quic_timeout_carries_no_detail_line() {
        let mut entry = DomainEntry::pending("silent.example".to_string(), None, None);
        entry.http = HttpCheck { status: DpiStatus::Ok, detail: Detail::HttpStatus(200), elapsed: 0.2 };
        entry.t12 = TlsCheck { status: DpiStatus::Ok, detail: Detail::None, cert: Detail::None, elapsed: 0.3 };
        entry.t13 = TlsCheck { status: DpiStatus::Ok, detail: Detail::None, cert: Detail::None, elapsed: 0.4 };
        entry.quic = crate::probe::quic::QuicCheck {
            status: DpiStatus::QuicDrop,
            detail: Detail::QuicTimeout,
            elapsed: 6.2,
        };

        let (_http, _tls12, _tls13, quic, details) = build_domain_row(&entry);
        assert_eq!(quic.display_label(), "TIMEOUT");
        assert!(details.is_empty(), "{details:?}");

        // The timeout is the *only* QUIC verdict that loses its line: an
        // endpoint's own answer has no badge that says which reply came back.
        entry.quic = crate::probe::quic::QuicCheck {
            status: DpiStatus::QuicClosed,
            detail: Detail::QuicReset,
            elapsed: 0.4,
        };
        let (_http, _tls12, _tls13, _quic, details) = build_domain_row(&entry);
        assert_eq!(details, vec![DetailLine::Tagged(vec![], Detail::QuicReset)]);
    }

    /// A line belongs to a *reason*, not to a protocol: the redirect that HTTP
    /// and TLS 1.3 both answered is one line, named `HTTP,TLS13` in the table's
    /// own column order, while TLS 1.2's different failure keeps a line of its
    /// own. Measured input: a lawfilter that answers its own host on HTTP and on
    /// TLS 1.3 while TLS 1.2 ends in a reset.
    #[test]
    fn test_build_domain_row_names_the_legs_that_share_a_reason() {
        let mut entry = DomainEntry::pending("blocked.example".to_string(), None, None);
        let redirect = Detail::Redirect { host: "m.megafonpro.ru".to_string() };
        entry.http = HttpCheck { status: DpiStatus::RedirSuspect, detail: redirect.clone(), elapsed: 0.1 };
        entry.t12 = TlsCheck { status: DpiStatus::TlsRst, detail: Detail::RstHello, cert: Detail::None, elapsed: 0.2 };
        entry.t13 = TlsCheck { status: DpiStatus::RedirSuspect, detail: redirect.clone(), cert: Detail::None, elapsed: 0.3 };

        let (_http, _t12, _t13, _quic, details) = build_domain_row(&entry);
        assert_eq!(
            details,
            vec![
                DetailLine::Tagged(vec!["HTTP", "TLS13"], redirect),
                DetailLine::Tagged(vec!["TLS12"], Detail::RstHello),
            ]
        );
    }

    /// The same rule at its simplest: every failing leg of the row failed for one
    /// reason, so the line carries no name — the badges beside the cell already
    /// say which columns are not OK — and the reader sees `→ m.megafonpro.ru`
    /// once. Regression: the cell printed the same sentence twice, once under
    /// `TLS:` and once without.
    #[test]
    fn test_build_domain_row_drops_the_names_when_one_reason_is_the_whole_row() {
        let mut entry = DomainEntry::pending("blocked.example".to_string(), None, None);
        let redirect = Detail::Redirect { host: "m.megafonpro.ru".to_string() };
        entry.http = HttpCheck { status: DpiStatus::RedirSuspect, detail: redirect.clone(), elapsed: 0.1 };
        entry.t12 = TlsCheck { status: DpiStatus::RedirSuspect, detail: redirect.clone(), cert: Detail::None, elapsed: 0.2 };
        entry.t13 = TlsCheck { status: DpiStatus::RedirSuspect, detail: redirect.clone(), cert: Detail::None, elapsed: 0.3 };

        let (_http, _t12, _t13, _quic, details) = build_domain_row(&entry);
        assert_eq!(details, vec![DetailLine::Tagged(vec![], redirect)]);
    }

    /// A row DNS settled for the whole row is that case with four columns: three
    /// of them carry the verdict that decided the row (the QUIC cell reuses the
    /// sibling detail), so the cell is one line and no name.
    #[test]
    fn test_build_domain_row_dns_settled_row_is_one_unnamed_line() {
        let none: HashSet<IpAddr> = HashSet::new();
        let miss = entry_for("gone.example", None, false, &none);

        let (_http, _t12, _t13, quic, details) = build_domain_row(&miss);
        assert_eq!(quic, DpiStatus::DnsFail);
        assert_eq!(details, vec![DetailLine::Tagged(vec![], Detail::DomainNotFound)]);
    }

    #[test]
    fn test_tls_versions_that_disagree_keep_their_own_tags() {
        // The other half of the rule: with the versions apart, one shared line
        // would hide which one failed — the columns say `TLS RST` beside `TLS
        // DROP`, and two reasons get two lines, each naming its own version.
        let mut entry = DomainEntry::pending("example.test".to_string(), None, None);
        entry.http = HttpCheck::at(DpiStatus::Ok, Detail::None);
        entry.t12 = TlsCheck { status: DpiStatus::TlsRst, detail: Detail::RstHello, cert: Detail::None, elapsed: 0.1 };
        entry.t13 = TlsCheck { status: DpiStatus::TlsDropped, detail: Detail::TlsHandshakeTimeout, cert: Detail::None, elapsed: 5.0 };

        let (_http, _t12, _t13, _quic, details) = build_domain_row(&entry);
        assert_eq!(
            details,
            vec![
                DetailLine::Tagged(vec!["TLS12"], Detail::RstHello),
                DetailLine::Tagged(vec!["TLS13"], Detail::TlsHandshakeTimeout),
            ]
        );
    }

    #[test]
    fn test_classify_redirect_same_https() {
        let (s, d) = classify_redirect("example.com", "https://example.com", 301, "https://example.com/", false);
        assert_eq!(s, DpiStatus::Ok);
        assert_eq!(d, Detail::UpgradeHttps { status: None });
    }

    #[test]
    fn test_classify_redirect_foreign() {
        let (s, d) = classify_redirect("example.com", "https://example.com", 302, "https://evil.com/block", false);
        assert_eq!(s, DpiStatus::RedirSuspect);
        assert_eq!(d, Detail::Redirect { host: "evil.com".to_string() });
    }

    #[test]
    fn test_classify_redirect_http_phase() {
        let (s, d) = classify_redirect("example.com", "http://example.com", 301, "https://example.com/", true);
        assert_eq!(s, DpiStatus::Ok);
        assert_eq!(d, Detail::UpgradeHttps { status: Some(301) });
    }

    /// The rule the table reads by: a redirect that stays inside one site family
    /// is a normal `OK`, whatever the direction — a subdomain spelling out the
    /// main domain (`www.holod.media` → `holod.media`) and the main domain
    /// naming a subdomain (`holod.media` → `cdn.holod.media`) are both the site
    /// itself. Only a name outside the family is a red `REDIR`.
    #[test]
    fn test_a_subdomain_redirect_inside_the_same_site_is_ok() {
        let cases: &[(&str, &str, DpiStatus, &str)] = &[
            // (requested domain, Location, expected status, expected redirect host when foreign)
            ("www.holod.media", "https://holod.media/x", DpiStatus::Ok, ""),
            ("holod.media", "https://www.holod.media/x", DpiStatus::Ok, ""),
            ("holod.media", "https://cdn.holod.media/x", DpiStatus::Ok, ""),
            ("m.holod.media", "https://holod.media/x", DpiStatus::Ok, ""),
            ("www.holod.media", "http://holod.media/x", DpiStatus::Ok, ""),
            // Two subdomains of one site are that site, not a redirect away.
            ("m.youtube.com", "https://www.youtube.com/x", DpiStatus::Ok, ""),
            ("www.youtube.com", "https://m.youtube.com/x", DpiStatus::Ok, ""),
            ("a.example.co.uk", "https://b.example.co.uk/x", DpiStatus::Ok, ""),
            // A two-label host has no parent site: its "parent" is a TLD, and
            // reading `com` as the site would make every `.com` host one site.
            ("youtube.com", "https://example.com/x", DpiStatus::RedirSuspect, "example.com"),
            ("m.youtube.com", "https://www.google.com/x", DpiStatus::RedirSuspect, "www.google.com"),
            // A different registrable domain is not the same site, however it
            // reads, and a declared exception does not make one: the pairs in
            // `REDIRECT_EXCEPTIONS` are exact, not families.
            ("www.instagram.com", "https://www.messenger.com/x", DpiStatus::RedirSuspect, "www.messenger.com"),
            ("holod.media", "https://not-holod.media/x", DpiStatus::RedirSuspect, "not-holod.media"),
            ("holod.media", "https://holod.media.evil.com/x", DpiStatus::RedirSuspect, "holod.media.evil.com"),
        ];
        for (domain, location, want, foreign) in cases {
            let (s, d) = classify_redirect(domain, &format!("https://{domain}"), 301, location, false);
            assert_eq!(s, *want, "{domain} + {location} -> {}", d.code());
            if *want == DpiStatus::RedirSuspect {
                assert_eq!(d, Detail::Redirect { host: (*foreign).to_string() }, "{domain} + {location}");
            }
        }
    }

    /// The exception list is a pair list, not a family: the Meta sign-in hop
    /// (`www.messenger.com` → `www.facebook.com`, `www.instagram.com` →
    /// `www.facebook.com`) is a redirect the sites themselves make and reads
    /// `OK`, while the same hop the other way round, a hop from either of them
    /// somewhere else, and a host that merely looks like one of them all keep
    /// the default `REDIR`.
    #[test]
    fn test_a_declared_exception_reads_ok_and_only_that_pair_does() {
        let cases: &[(&str, &str, bool, DpiStatus)] = &[
            // (requested domain, Location, http phase, expected status)
            ("www.messenger.com", "https://www.facebook.com/", false, DpiStatus::Ok),
            ("www.messenger.com", "https://www.facebook.com/", true, DpiStatus::Ok),
            ("messenger.com", "https://www.facebook.com/x", false, DpiStatus::Ok),
            ("www.instagram.com", "https://www.facebook.com/", false, DpiStatus::Ok),
            ("www.instagram.com", "https://www.facebook.com/", true, DpiStatus::Ok),
            ("instagram.com", "https://www.facebook.com/x", false, DpiStatus::Ok),
            // The pair is directional, and it names two hosts, not two sites.
            ("www.facebook.com", "https://www.messenger.com/", false, DpiStatus::RedirSuspect),
            ("www.facebook.com", "https://www.instagram.com/", false, DpiStatus::RedirSuspect),
            ("www.messenger.com", "https://www.instagram.com/", false, DpiStatus::RedirSuspect),
            ("www.instagram.com", "https://www.messenger.com/", false, DpiStatus::RedirSuspect),
            ("www.messenger.com", "https://www.google.com/", false, DpiStatus::RedirSuspect),
            ("www.messenger.com", "https://www.facebook.com.evil.com/", false, DpiStatus::RedirSuspect),
            ("notmessenger.com", "https://www.facebook.com/", false, DpiStatus::RedirSuspect),
        ];
        for (domain, location, http_phase, want) in cases {
            let base = format!("http{}://{domain}", if *http_phase { "" } else { "s" });
            let (s, d) = classify_redirect(domain, &base, 301, location, *http_phase);
            assert_eq!(s, *want, "{domain} + {location} (http_phase {http_phase}) -> {}", d.code());
        }
        // The exception still reports where the browser was sent.
        let (s, d) = classify_redirect("www.messenger.com", "https://www.messenger.com/", 301, "https://www.facebook.com/", false);
        assert_eq!(s, DpiStatus::Ok);
        assert_eq!(d, Detail::Redirect { host: "www.facebook.com".to_string() });
    }

    /// Same-host-or-subdomain redirects read as a plain `OK`, a redirect to
    /// another domain is a red `REDIR` (`RedirSuspect`, not counted as ok), and
    /// a protocol-relative `Location` belongs to the host it names - it is not a
    /// path on the base host. Host comparison is case-insensitive and ignores a
    /// leading `www.` on both sides.
    #[test]
    fn test_classify_redirect_matrix() {
        // (base, status, location, expected status, expected detail)
        let cases: &[(&str, u16, &str, DpiStatus, Detail)] = &[
            ("https://holod.media", 301, "https://holod.media/", DpiStatus::Ok, Detail::UpgradeHttps { status: None }),
            ("https://holod.media", 301, "/en/", DpiStatus::Ok, Detail::UpgradeHttps { status: None }),
            ("https://holod.media", 301, "index.html", DpiStatus::Ok, Detail::UpgradeHttps { status: None }),
            ("https://holod.media", 301, "?q=1", DpiStatus::Ok, Detail::UpgradeHttps { status: None }),
            ("https://holod.media", 301, "https://sub.holod.media/x", DpiStatus::Ok, Detail::UpgradeHttps { status: None }),
            ("https://holod.media", 302, "http://holod.media/x", DpiStatus::Ok, Detail::Redirect { host: "holod.media".into() }),
            ("http://holod.media", 301, "https://holod.media/", DpiStatus::Ok, Detail::UpgradeHttps { status: Some(301) }),
            ("http://holod.media", 301, "https://sub.holod.media/x", DpiStatus::Ok, Detail::UpgradeHttps { status: Some(301) }),
            ("http://holod.media", 301, "http://holod.media/x", DpiStatus::Ok, Detail::HttpStatus(301)),
            ("http://holod.media", 301, "/en/", DpiStatus::Ok, Detail::HttpStatus(301)),
            ("http://holod.media", 301, "index.html", DpiStatus::Ok, Detail::HttpStatus(301)),
            ("http://holod.media", 301, "?q=1", DpiStatus::Ok, Detail::HttpStatus(301)),
            ("https://holod.media", 302, "//evil.com/block", DpiStatus::RedirSuspect, Detail::Redirect { host: "evil.com".into() }),
            ("http://holod.media", 302, "//evil.com/block", DpiStatus::RedirSuspect, Detail::Redirect { host: "evil.com".into() }),
            ("https://holod.media", 302, "https://evil.com/block", DpiStatus::RedirSuspect, Detail::Redirect { host: "evil.com".into() }),
            // A Location that names no host is not a host to name: the row prints
            // the raw value, which is the whole evidence of the rewrite.
            ("http://holod.media", 307, "https:///", DpiStatus::RedirSuspect, Detail::Redirect { host: "https:///".into() }),
            ("https://holod.media", 302, "https://not-holod.media/", DpiStatus::RedirSuspect, Detail::Redirect { host: "not-holod.media".into() }),
            ("https://holod.media", 302, "https://holod.media.evil.com/", DpiStatus::RedirSuspect, Detail::Redirect { host: "holod.media.evil.com".into() }),
        ];
        for (base, status, location, want, detail) in cases {
            let http_phase = base.starts_with("http:");
            let (s, d) = classify_redirect("holod.media", base, *status, location, http_phase);
            assert_eq!(s, *want, "{base} + {location} -> {}", d.code());
            assert_eq!(&d, detail, "{base} + {location}");
            // A legitimate redirect counts as success, a foreign one does not.
            assert_eq!(s.is_ok_status(), *want != DpiStatus::RedirSuspect, "{base} + {location}");
        }
    }

    /// A local plain-HTTP server answering one request, for the leg's tests.
    ///
    /// Port 80 is not a port a test may bind, which is why the leg takes its
    /// port: this stands in for the far end, censor or site.
    async fn serve_once(
        head: &'static [u8],
        body: Option<(usize, Duration)>,
    ) -> (SocketAddr, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a listener");
        let addr = listener.local_addr().expect("its address");
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("one connection");
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.expect("a request");
            let seen = String::from_utf8_lossy(&buf[..n]).to_string();
            sock.write_all(head).await.expect("the response head");
            if let Some((len, stall)) = body {
                sock.write_all(&vec![b'x'; len]).await.expect("the body");
                sock.flush().await.expect("a flush");
                tokio::time::sleep(stall).await;
            }
            seen
        });
        (addr, handle)
    }

    /// The window and the timeouts the leg reads from the config, short enough
    /// that a stalling server does not hold the suite.
    fn test_cfg(timeout: f64) -> AppConfig {
        AppConfig::from_yaml_str(&format!(
            "TIMEOUT: {timeout}\nTCP_BLOCK_MIN_KB: 12\nTCP_BLOCK_MAX_KB: 36\n"
        ))
    }

    #[tokio::test]
    async fn test_the_plain_http_leg_asks_with_get_and_a_complete_body_is_ok() {
        // The failure this pins: the leg sent a HEAD, and a censor answers a
        // HEAD with a synthetic "go to https" bounce instead of its blockpage.
        // The server here records what arrived, so a return to HEAD fails the
        // test rather than quietly changing what the far end answers.
        let (addr, seen) = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", Some((2, Duration::ZERO))).await;
        let cfg = test_cfg(2.0);
        let check = check_http_injection("example.test", Some(addr.ip()), &cfg, &HashSet::new(), addr.port()).await;
        assert_eq!(check.status, DpiStatus::Ok);
        assert_eq!(check.detail.code(), "http_200");
        let request = seen.await.expect("the server saw a request");
        assert!(request.starts_with("GET / HTTP/1.1\r\n"), "{request}");
        assert!(request.to_ascii_lowercase().contains("host: example.test"), "{request}");
    }

    #[tokio::test]
    async fn test_a_transfer_cut_inside_the_window_is_the_16kb_badge() {
        // The failure this pins: a DPI that lets the headers through and then
        // cuts the body — the block test 3 measures on its own stream — was
        // invisible to test 2, which read no body at all and called the answer
        // OK. The server sends 20 KB of the 40 KB it promised, then goes quiet.
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n";
        let (addr, _seen) = serve_once(head, Some((20 * 1024, Duration::from_secs(30)))).await;
        let cfg = test_cfg(0.3);
        let check = check_http_injection("example.test", Some(addr.ip()), &cfg, &HashSet::new(), addr.port()).await;
        assert_eq!(check.status, DpiStatus::Tcp16Range);
        assert_eq!(check.status.display_label(), "16KB DROP");
        assert_eq!(check.detail.code(), "read_timeout_word_at_20kb");
    }

    #[tokio::test]
    async fn test_a_foreign_redirect_over_plain_http_is_a_suspect() {
        // What the fix is for: the blockpage a censor serves to a GET is a
        // redirect to a host that is not the site, and that must read as REDIR
        // rather than OK. This is the shape the live lawfilter answers with.
        let response =
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://lawfilter.example.ru/\r\nContent-Length: 0\r\n\r\n";
        let (addr, _seen) = serve_once(response, None).await;
        let cfg = test_cfg(2.0);
        let check = check_http_injection("example.test", Some(addr.ip()), &cfg, &HashSet::new(), addr.port()).await;
        assert_eq!(check.status, DpiStatus::RedirSuspect);
        assert_eq!(check.detail.code(), "redirect_to_host");
        assert!(!check.status.is_ok_status(), "a foreign redirect is not an OK");
    }

    /// Bare IPv6 resolver addresses failed `format!("{ip}:53").parse()` and
    /// were silently skipped by `collect_stub_ips`; `SocketAddr::new` handles
    /// both address families cleanly.
    #[test]
    fn test_parse_dns_socket_addr_accepts_ipv6_literals() {
        assert_eq!(
            parse_dns_socket_addr("192.0.2.53", 53),
            Some("192.0.2.53:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_socket_addr("2001:db8::53", 53),
            Some("[2001:db8::53]:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_socket_addr("[2001:db8::53]", 53),
            Some("[2001:db8::53]:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_socket_addr("[2001:db8::53]:5353", 53),
            Some("[2001:db8::53]:5353".parse().unwrap())
        );
        assert_eq!(
            parse_dns_socket_addr("192.0.2.53:5353", 53),
            Some("192.0.2.53:5353".parse().unwrap())
        );
        assert_eq!(parse_dns_socket_addr("not-an-ip", 53), None);
    }
}
