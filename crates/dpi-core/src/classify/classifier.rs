use std::io;
use super::alert;
use super::detail::{AlertKind, Detail};
use super::stack;
use super::types::{ConnectionStage, DpiStatus, IcmpCode, ProbeStage};

/// The message a report keeps for an event nothing classified.
///
/// Capped, because a report is read at a glance and an OS message can run to a
/// paragraph — but capped far past a sentence: at 40 characters the Windows
/// wording of a connection reset ("Удаленный хост принудительно разорвал
/// существующее подключение") was cut mid-word, and the one line a person would
/// quote back to prove the diagnosis was unreadable. Table cells wrap, so the
/// wider cap costs layout nothing.
fn short_detail(msg: &str) -> String {
    let mut s: String = msg.chars().take(120).collect();
    s = s.replace(['\n', '\r'], " ");
    s.trim().to_string()
}

fn is_tls_stage(stage: ConnectionStage) -> bool {
    matches!(
        stage,
        ConnectionStage::TlsClientHelloSent | ConnectionStage::TlsHandshakeDone
    )
}

/// Messages about a protocol element our own TLS stack does not implement are
/// not evidence about the network. rustls words these with "certificate" (`got
/// CompressedCertificate when expecting Certificate`,
/// `UnknownCertificateExtension`), so without this they read as a certificate
/// interception — and, since rustls reports them the same way it reports a peer
/// that broke the protocol, they would also take a stack failure's name. Real
/// interference still lands in the alert, record and EOF branches.
fn is_unimplemented_element(msg_lower: &str) -> bool {
    [
        "unsupportedextension",
        "unsupported extension",
        "unknowncertificateextension",
        "unknown certificate extension",
        "compressedcertificate",
        "compressed certificate",
    ]
    .iter()
    .any(|m| msg_lower.contains(m))
}

/// The detail for a message nothing else classified: a named TLS-stack failure
/// carries the rustls name it was classified by, anything else keeps its own
/// words.
fn unclassified_detail(msg_lower: &str, raw: &str) -> Detail {
    if is_unimplemented_element(msg_lower) {
        return Detail::Other(short_detail(raw));
    }
    // hyper's parse failures say the bytes that came back are not HTTP at all.
    // The wording is ours, because the reader is reading a censorship report and
    // not a hyper log line; the status stays unclassified, exactly as it does for
    // a TLS-stack failure (see `stack`), so this names the case without claiming
    // it is interception.
    if msg_lower.contains("invalid http version") || msg_lower.contains("invalid http status") {
        return Detail::NotHttpResponse;
    }
    match stack::from_message(msg_lower) {
        Some(kind) => stack::detail_for(kind),
        None => Detail::Other(short_detail(raw)),
    }
}

/// The verdict for a message that reports a peer alert: the description it names
/// decides the detail.
///
/// `protocol_version` is the exception — a peer that refuses the version is
/// answering about the offer itself, so it reports as a block rather than as an
/// alert (see [`crate::classify::detail::AlertKind`]). A message that names no
/// description leaves `None` to the caller, which then reports the generic
/// alert.
fn alert_verdict(msg_lower: &str) -> Option<(DpiStatus, Detail)> {
    let kind = alert::from_message(msg_lower)?;
    let status = if kind == AlertKind::ProtocolVersion {
        DpiStatus::TlsBlock
    } else {
        DpiStatus::TlsAlert
    };
    Some((status, alert::detail_for(kind)))
}

/// Classifies an SSL/TLS error message into a status plus detail string: a
/// handshake reset, a spoofed or garbled record, a fatal alert, a certificate
/// failure, a premature EOF or a missing TLS 1.3. Anything unrecognised stays
/// `Unknown` with the error text shortened.
pub fn classify_ssl_error(
    err_msg: &str,
    bytes_read: usize,
    stage: ConnectionStage,
) -> (DpiStatus, Detail) {
    let msg = err_msg.to_ascii_lowercase();

    if msg.contains("wrong version number") {
        return (DpiStatus::TlsSpoof, Detail::WrongVersion);
    }
    if ["record overflow", "oversized", "decode error", "decoding error", "illegal parameter", "bad record", "invalid record"]
        .iter()
        .any(|m| msg.contains(m))
    {
        // A description the peer named is the peer's own report, and the alert
        // table reads it whole — it drops separators, so the spaced spelling an
        // OpenSSL-shaped message uses (`ssl alert record overflow`) names
        // `RecordOverflow` where the needle above only saw the two words. The
        // four needles that overlap the table (`record overflow`, `illegal
        // parameter`, `decode error`, `bad record`) are exactly the four
        // descriptions that used to read as spoofed garbage here while rustls's
        // own spelling of the same event read as `alert_*` a branch below.
        if let Some(verdict) = alert_verdict(&msg) {
            return verdict;
        }
        return (DpiStatus::TlsSpoof, Detail::GarbageData);
    }

    if msg.contains("unrecognized_name") || msg.contains("unrecognized name") {
        return (DpiStatus::TlsAlert, Detail::SniBlockUnrecognizedName);
    }
    if msg.contains("alert(") || msg.contains("fatal alert") || msg.contains("received alert") {
        if let Some(verdict) = alert_verdict(&msg) {
            return verdict;
        }
        return (DpiStatus::TlsAlert, Detail::FakeTlsAlert);
    }

    if msg.contains("protocol_version") || msg.contains("protocol version") {
        return (DpiStatus::TlsBlock, Detail::ProtocolVersionAlert);
    }
    if msg.contains("alert") && (msg.contains("handshake") || msg.contains("ssl") || msg.contains("tls") || msg.contains("certificate")) {
        if let Some(verdict) = alert_verdict(&msg) {
            return verdict;
        }
        return (DpiStatus::TlsAlert, Detail::FakeTlsAlert);
    }
    // A message about a protocol element our own TLS stack does not implement is
    // not evidence about the network (see `is_unimplemented_element`). Real
    // interference still lands in the branches above: a censor's spoofed
    // ServerHello arrives as a version/record/alert error.
    if is_unimplemented_element(&msg) {
        return (DpiStatus::Unknown, Detail::Other(short_detail(err_msg)));
    }

    if msg.contains("certificate") || msg.contains("unknown ca") || msg.contains("self-signed") || msg.contains("self signed") {
        if msg.contains("unknownissuer") {
            return (DpiStatus::NoCa, Detail::NoRootCa);
        }
        if msg.contains("expired") {
            return (DpiStatus::TlsErr, Detail::CertExpired);
        }
        if msg.contains("self-signed") || msg.contains("self signed") {
            return (DpiStatus::TlsErr, Detail::SelfSigned);
        }
        if msg.contains("hostname") || msg.contains("not valid for") || msg.contains("name mismatch") {
            return (DpiStatus::TlsErr, Detail::HostnameMismatch);
        }
        return (DpiStatus::TlsErr, Detail::FakeCert);
    }

    if ["eof", "unexpected eof", "eof occurred", "connection closed", "closed connection", "incomplete"]
        .iter()
        .any(|m| msg.contains(m))
    {
        // RST masked by OS as EOF during handshake in 99% of cases
        if bytes_read == 0 || stage == ConnectionStage::TlsClientHelloSent {
            return (DpiStatus::TlsRst, Detail::RstHello);
        }
        return (DpiStatus::TlsEof, Detail::TransferEof);
    }

    // rustls spells one wording — `peer is incompatible: …` — for twenty-one
    // different `PeerIncompatible` variants (`vendor/rustls/src/error.rs`), and
    // the whole family used to read as `NO TLS1.3`, which said the opposite of
    // what happened in the field: measured on `aliexpress.ru`, whose TLS 1.2
    // column read `no_tls13` while the answer was a ServerHello for a version the
    // leg never offered. Only one variant is about a version, and its message
    // names none: `ServerTlsVersionIsDisabledByOurConfig` is raised both when the
    // peer picks a version *above* our offer and when it picks one *below* it
    // (`client/hs.rs`), so the classifier cannot name the direction — the leg can,
    // and does (`probe::domains::check_domain_tls`). Everything else in the
    // family is a capability mismatch, never a version claim.
    if msg.contains("peer is incompatible") {
        if msg.contains("servertlsversion") {
            return (DpiStatus::Unknown, Detail::PeerVersionMismatch);
        }
        if msg.contains("serverdoesnotsupporttls12or13") {
            return (DpiStatus::NoTls13, Detail::NoTls13);
        }
        return (DpiStatus::TlsErr, Detail::PeerIncompatible);
    }

    if msg.contains("no tls 1.3")
        || msg.contains("no tls1.3")
        || msg.contains("server has no tls 1.3")
    {
        return (DpiStatus::NoTls13, Detail::NoTls13);
    }

    (DpiStatus::Unknown, unclassified_detail(&msg, err_msg))
}

fn dns_failure_text(msg: &str) -> bool {
    // Specific resolver-error phrases only: bare "dns" or "resolve" would
    // match hostnames/URLs such as `dns.google` or `resolver.example` and
    // override explicit transport errors (connection refused, reset, timeout).
    const MARKERS: &[&str] = &[
        "failed to lookup",
        "name resolution",
        "nodename nor servname",
        "name or service not known",
        "no such host",
        "host not found",
        "getaddrinfo",
        "dns error",
        "dns fail",
        "dns lookup",
        "dns resolution",
        "dns timeout",
        "failed to resolve",
        "could not resolve",
        "cannot resolve",
        "unable to resolve",
        "resolve failed",
        "nxdomain",
    ];
    MARKERS.iter().any(|m| msg.contains(m))
}

/// True when `needle` appears in `haystack` as an isolated numeric token
/// (not adjacent to an ASCII alphanumeric), so `"104"` matches `"os error 104)"`
/// or `"errno 104"` without matching `"1040"` or `"port 10443"`.
fn contains_errno_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle.len();
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// The verdict for a timeout at `stage`.
///
/// Both the message-text path and the OS-code path land here: a `WSAETIMEDOUT`
/// (10060) on a reading stage is the same drop as one whose text said "timed
/// out", and while the two branches were written separately the code path had
/// lost the `sending_data` / `reading_data` arms, so the same condition was
/// reported as a bare `Timeout` on one path and as `SendTimeout`/`ReadTimeout`
/// on the other.
///
/// The stage is a [`ProbeStage`] and not a string because this match is where
/// the two vocabularies disagreed: `tls_connected` had an arm in the reset path
/// and none here, so a handshake that completed and then went quiet fell to the
/// wildcard, which read a stage name that the vocabulary did not have. As a type
/// every stage is now answered once.
fn timeout_at_stage(stage: ProbeStage, bytes_read: usize) -> (DpiStatus, Detail) {
    // The data phases carry the offset with them: `READ TIMEOUT at N KB` is the
    // same sentence in every test, and a read that never got a byte says `at 0KB`
    // instead of switching to a second wording for the same thing.
    let kb = bytes_read as f64 / 1024.0;
    match stage {
        ProbeStage::TlsHandshake => (DpiStatus::TlsDropped, Detail::TlsHandshakeTimeout),
        ProbeStage::TcpConnect => (DpiStatus::SynDropped, Detail::TcpSynTimeout),
        ProbeStage::SendingData => (
            DpiStatus::SendTimeout,
            Detail::at_kb(Detail::WriteTimeoutWord, kb),
        ),
        ProbeStage::ReadingData => (
            DpiStatus::ReadTimeout,
            Detail::at_kb(Detail::ReadTimeoutWord, kb),
        ),
        // The handshake is done and the answer never came. Nothing short of a
        // reset or an alert says which side went quiet, so this keeps the bare
        // `TIMEOUT` badge and names the stage only in the detail — the same
        // `timeout_tls_connected` token the wildcard arm emitted before this
        // arm existed, which `--json` must keep reading.
        ProbeStage::TlsConnected => (
            DpiStatus::Timeout,
            Detail::TimeoutStage { stage: stage.as_str().to_string() },
        ),
    }
}

// Platform socket errno values, taken from the target rather than hardcoded.
//
// The numbers are not portable and must not be written down by hand: Linux
// keeps its own table for MIPS (`ECONNREFUSED` = 146, `ECONNRESET` = 131,
// `ECONNABORTED` = 130, `ETIMEDOUT` = 145, `EHOSTUNREACH` = 148,
// `ENETUNREACH` = 128), SPARC, PA-RISC and Alpha, while x86_64/arm64 share
// the generic one; macOS has its own (61/54/53/60/65/51). `libc` knows the
// target's table, so the Unix side asks it. Windows is the exception: a socket
// error there is a `WSA*` code, which `libc` does not carry — it has the CRT's
// `errno` values, a different number space — so those stay written out. All of
// them live in one `cfg_select!` block so the two halves cannot drift apart:
// `cfg_select!` takes no doc comment, hence the plain `//` above.
cfg_select! {
    windows => {
        const CONN_REFUSED: i32 = 10061; // WSAECONNREFUSED
        const CONN_RESET: i32 = 10054; // WSAECONNRESET
        const CONN_ABORTED: i32 = 10053; // WSAECONNABORTED
        const TIMED_OUT: i32 = 10060; // WSAETIMEDOUT
        const NET_UNREACH: i32 = 10051; // WSAENETUNREACH
        const HOST_UNREACH: i32 = 10065; // WSAEHOSTUNREACH
        const NET_DOWN: i32 = 10050; // WSAENETDOWN
        const HOST_DOWN: i32 = 10064; // WSAEHOSTDOWN
        const MSG_TOO_LONG: i32 = 10040; // WSAEMSGSIZE
    }
    _ => {
        const CONN_REFUSED: i32 = libc::ECONNREFUSED;
        const CONN_RESET: i32 = libc::ECONNRESET;
        const CONN_ABORTED: i32 = libc::ECONNABORTED;
        const TIMED_OUT: i32 = libc::ETIMEDOUT;
        const NET_UNREACH: i32 = libc::ENETUNREACH;
        const HOST_UNREACH: i32 = libc::EHOSTUNREACH;
        const NET_DOWN: i32 = libc::ENETDOWN;
        const HOST_DOWN: i32 = libc::EHOSTDOWN;
        const MSG_TOO_LONG: i32 = libc::EMSGSIZE;
    }
}

// WinSock equivalents kept alongside the native constants so synthetic WinSock
// error codes passed in cross-platform callers/tests classify identically on
// Unix (where POSIX errnos are all < 1000 and never collide with 10053..=10061).
const WSA_CONN_REFUSED: i32 = 10061;
const WSA_CONN_RESET: i32 = 10054;
const WSA_CONN_ABORTED: i32 = 10053;
const WSA_TIMED_OUT: i32 = 10060;

fn is_os_code(raw: Option<i32>, native: i32, wsa: i32) -> bool {
    raw.is_some_and(|c| c == native || c == wsa)
}

/// `WSAENETRESET`: what a *connected* socket on Windows reports for an ICMP that
/// is not a destination-unreachable verdict — a time exceeded among them. There
/// is no queued message to read on that platform (the watcher in `net::icmp_err`
/// is Linux-only), so this number is the whole signature there. Measured: a
/// local `nfqws2` QUIC desync whose fake carried `ip_ttl` produced it, because
/// the fake borrows the client's 5-tuple and the ICMP for it comes back to the
/// probe's own socket; the column read `OS ERR / OS errno 10052` until this arm
/// existed.
#[cfg(windows)]
const WSA_NET_RESET: i32 = 10052;

/// Classifies a TCP connection error: pool exhaustion, timeouts, DNS failures,
/// TLS alerts surfacing inside connect errors, refusals, resets, aborts and
/// unreachable hosts/routes.
/// `stage` is where the connection was when it failed (see [`ProbeStage`]) and
/// picks the stage-specific verdict.
pub fn classify_connect_error_full(
    err_msg: &str,
    raw_os_error: Option<i32>,
    kind: Option<io::ErrorKind>,
    bytes_read: usize,
    stage: ProbeStage,
) -> (DpiStatus, Detail) {
    let full = err_msg.to_ascii_lowercase();

    if full.contains("pool timeout") || full.contains("pool exhausted") || full.contains("connection pool") {
        return (DpiStatus::PoolTimeout, Detail::PoolTimeout);
    }

    // DNS resolution failures (socket.gaierror equivalent). Checked before the
    // generic timeout branch so a DNS lookup timeout reports `DnsFail` with
    // `DnsTimeoutUnavailable` instead of a generic TCP/TLS timeout.
    if dns_failure_text(&full) {
        if full.contains("no such host") || full.contains("not found") || full.contains("noname") || full.contains("nxdomain") {
            return (DpiStatus::DnsFail, Detail::DomainNotFound);
        }
        if full.contains("again") || full.contains("timeout") || full.contains("timed out") || full.contains("unavailable") {
            return (DpiStatus::DnsFail, Detail::DnsTimeoutUnavailable);
        }
        return (DpiStatus::DnsFail, Detail::DnsError);
    }

    if full.contains("connect timeout") || full.contains("connection timed out") || full.contains("timed out") || full.contains("timeout") {
        return timeout_at_stage(stage, bytes_read);
    }

    // TLS alerts surfacing inside connect errors (DPI). The last arm is rustls's
    // own wording — `received fatal alert: InternalError` — which says "alert"
    // without saying handshake, and used to fall through to `UNKNOWN` while the
    // alert table already knew the description.
    if full.contains("sslv3_alert")
        || full.contains("ssl alert")
        || (full.contains("alert") && full.contains("handshake"))
        || (full.contains("alert") && alert::from_message(&full).is_some())
    {
        if let Some(verdict) = alert_verdict(&full) {
            return verdict;
        }
        return (DpiStatus::TlsAlert, Detail::FakeTlsAlert);
    }
    if full.contains("certificate") || full.contains("unknown ca") {
        let (s, d) = classify_ssl_error(err_msg, bytes_read, ConnectionStage::TlsClientHelloSent);
        if s != DpiStatus::Unknown {
            return (s, d);
        }
    }

    let refused = kind == Some(io::ErrorKind::ConnectionRefused)
        || is_os_code(raw_os_error, CONN_REFUSED, WSA_CONN_REFUSED)
        || full.contains("refused")
        || full.contains("all connection attempts failed");
    if refused {
        return (DpiStatus::Refused, Detail::ConnRefused);
    }

    let reset = kind == Some(io::ErrorKind::ConnectionReset)
        || is_os_code(raw_os_error, CONN_RESET, WSA_CONN_RESET)
        || full.contains("connection reset")
        || full.contains("reset by peer")
        || full.contains("broken pipe")
        || full.contains("brokenpipe");
    if reset {
        return match stage {
            ProbeStage::TlsHandshake => (DpiStatus::TlsRst, Detail::RstHello),
            ProbeStage::TlsConnected => (DpiStatus::TlsRst, Detail::RstAfterHandshake),
            ProbeStage::TcpConnect | ProbeStage::SendingData | ProbeStage::ReadingData => {
                (DpiStatus::TcpRst, Detail::ConnReset)
            }
        };
    }

    let aborted = kind == Some(io::ErrorKind::ConnectionAborted)
        || is_os_code(raw_os_error, CONN_ABORTED, WSA_CONN_ABORTED)
        || full.contains("connection aborted")
        || full.contains("software caused connection abort");
    if aborted {
        return match stage {
            ProbeStage::TlsHandshake | ProbeStage::TlsConnected => {
                (DpiStatus::TlsAbort, Detail::Aborted)
            }
            ProbeStage::TcpConnect | ProbeStage::SendingData | ProbeStage::ReadingData => {
                (DpiStatus::TcpAbort, Detail::TcpAborted)
            }
        };
    }

    let timed_out = kind == Some(io::ErrorKind::TimedOut)
        || is_os_code(raw_os_error, TIMED_OUT, WSA_TIMED_OUT)
        || full.contains("timed out");
    if timed_out {
        return timeout_at_stage(stage, bytes_read);
    }

    // A connection that ended before the message it announced: the peer — or
    // something on the path — closed it mid-message. The vocabulary names that an
    // EOF at whichever layer it happened, and a close inside the handshake that
    // read nothing is the reset it usually is. rustls reports a missing
    // `close_notify` as `UnexpectedEof` with "closed connection" (word order
    // reversed from hyper's "connection closed").
    if kind == Some(io::ErrorKind::UnexpectedEof)
        || full.contains("connection closed before message complete")
        || full.contains("incomplete message")
        || full.contains("connection closed")
        || full.contains("closed connection")
        || full.contains("early eof")
        || full.contains("premature eof")
        || full.contains("unexpected eof")
    {
        if bytes_read == 0 && stage == ProbeStage::TlsHandshake {
            return (DpiStatus::TlsRst, Detail::RstHello);
        }
        return match stage {
            ProbeStage::TlsHandshake => (DpiStatus::TlsEof, Detail::HandshakeEof),
            ProbeStage::TcpConnect
            | ProbeStage::TlsConnected
            | ProbeStage::SendingData
            | ProbeStage::ReadingData => (DpiStatus::TlsEof, Detail::TransferEof),
        };
    }

    if matches!(raw_os_error, Some(NET_UNREACH) | Some(NET_DOWN)) || full.contains("network is unreachable") || full.contains("network is down") {
        return (DpiStatus::NetUnreach, Detail::NetUnreach);
    }
    if matches!(raw_os_error, Some(HOST_UNREACH) | Some(HOST_DOWN)) || full.contains("no route to host") || full.contains("host is down") {
        return (DpiStatus::HostUnreach, Detail::HostUnreach);
    }
    // The ICMP the socket was handed, when the platform says so by errno alone.
    // The same event reads `EHOSTUNREACH` on unix, where the watcher names it.
    #[cfg(windows)]
    if matches!(raw_os_error, Some(WSA_NET_RESET)) {
        return (DpiStatus::HostUnreach, Detail::IcmpTimeExceeded);
    }
    // A datagram the path will not carry: the kernel reports the ICMP
    // fragmentation-needed as this errno on both platforms, and the QUIC probe
    // sends 1200 bytes by construction, so this is the signature of a path
    // narrower than the protocol's own minimum.
    if matches!(raw_os_error, Some(MSG_TOO_LONG)) || full.contains("message too long") {
        return (DpiStatus::OsErr, Detail::IcmpFragNeeded);
    }

    if let Some(code) = raw_os_error {
        return (DpiStatus::OsErr, Detail::Other(format!("OS errno {}", code)));
    }

    (DpiStatus::Unknown, unclassified_detail(&full, err_msg))
}

/// Classifies a connect failure, refining the unreachable family with the ICMP
/// message the kernel queued for it.
///
/// `EHOSTUNREACH` is one errno for a whole family of ICMP verdicts: "host
/// unreachable", "host administratively prohibited" — what a provider's filter
/// answers with — and the rest of the destination-unreachable codes all arrive
/// as the same number. A caller that has the queued message passes it in; a
/// caller that does not gets the errno's own verdict.
pub fn classify_connect_error_icmp(
    err: &io::Error,
    icmp: Option<IcmpCode>,
    bytes_read: usize,
    stage: ProbeStage,
) -> (DpiStatus, Detail) {
    let (mut status, mut detail) = classify_connect_error_full(
        &err.to_string(),
        err.raw_os_error(),
        Some(err.kind()),
        bytes_read,
        stage,
    );
    // The path named the reason itself, and the errno cannot: `EHOSTUNREACH`
    // covers the whole destination-unreachable family, `EMSGSIZE` a datagram the
    // path will not carry, `EPROTO` a header a router refused. The message is
    // what says which one it was.
    if let Some(code) = icmp {
        if code.icmp_type == IcmpCode::TIME_EXCEEDED.icmp_type {
            // The unreachable family is where a datagram the path could not
            // deliver belongs, and this event reaches the socket as
            // `EHOSTUNREACH` on unix but `WSAENETRESET` on Windows, so the pair
            // is set rather than only refined.
            status = DpiStatus::HostUnreach;
            detail = Detail::IcmpTimeExceeded;
        } else if code == IcmpCode::FRAG_NEEDED {
            detail = Detail::IcmpFragNeeded;
        } else if code.icmp_type == IcmpCode::PARAMETER_PROBLEM.icmp_type {
            detail = Detail::IcmpParameterProblem;
        } else if code.is_admin_prohibited()
            && matches!(status, DpiStatus::HostUnreach | DpiStatus::NetUnreach)
        {
            detail = Detail::IcmpAdminProhibited;
        }
    }
    (status, detail)
}

/// Legacy io::Error-based entry point (stage unknown → tcp_connect).
pub fn classify_connect_error(err: Option<&io::Error>, is_timeout: bool) -> (DpiStatus, Detail) {
    if is_timeout {
        return (DpiStatus::SynDropped, Detail::TcpSynTimeout);
    }
    match err {
        Some(e) => {
            let msg = e.to_string();
            classify_connect_error_full(&msg, e.raw_os_error(), Some(e.kind()), 0, ProbeStage::TcpConnect)
        }
        None => (DpiStatus::Unknown, Detail::UnknownConnectionFailure),
    }
}

/// Classifies a TLS / L7 error using the connection stage and byte counters.
///
/// The single entry point for both consumers: test 2's probe stream and test 1's
/// DNS endpoints. `raw_os_error`/`kind` are the OS-level facts the message may
/// not carry — Windows localizes it, and `WSAECONNRESET` reads
/// "Удаленный хост принудительно разорвал …" — so a caller that has the
/// `io::Error` passes them, and one that does not passes `None` rather than
/// guessing from the text. They reach [`classify_connect_error_full`], which is
/// the only place that keys on them.
pub fn classify_tls_error(
    stage: ConnectionStage,
    bytes_sent: usize,
    bytes_recv: usize,
    err_msg: &str,
    is_timeout: bool,
    raw_os_error: Option<i32>,
    kind: Option<io::ErrorKind>,
) -> (DpiStatus, Detail) {
    if is_timeout {
        if stage == ConnectionStage::TlsClientHelloSent || (bytes_sent > 0 && bytes_recv == 0) {
            return (
                DpiStatus::TlsDropped,
                Detail::TlsDropHandshake,
            );
        }
        return (DpiStatus::Timeout, Detail::TimeoutConn);
    }

    // The tracker counts bytes between its own six stages; this is where they
    // are read as failure sites. A handshake that is done and a payload that has
    // started are the same place for the classifier — `tls_connected` — which is
    // the stage the timeout path used to miss.
    let stage_name = if is_tls_stage(stage) || stage == ConnectionStage::TcpConnected {
        if stage == ConnectionStage::TlsHandshakeDone {
            ProbeStage::TlsConnected
        } else {
            ProbeStage::TlsHandshake
        }
    } else if stage == ConnectionStage::HttpPayload {
        ProbeStage::TlsConnected
    } else {
        ProbeStage::TcpConnect
    };

    // First try SSL-specific classification for alert/cert/spoof texts
    let (ssl_status, ssl_detail) = classify_ssl_error(err_msg, bytes_recv, stage);
    // `Unknown` from the SSL pass is usually an absence — the connect pass
    // below still has a word for what it did not place — except for named
    // unclassified details (`PeerVersionMismatch`, `NotHttpResponse`,
    // `StackFailure`), which are `Unknown` on purpose:
    // - `PeerVersionMismatch` leaves direction resolution to the leg
    //   (`probe::domains::resolve_peer_version_mismatch`, measured on
    //   `megafon.ru` and `rzd.ru`).
    // - `NotHttpResponse` and `StackFailure` already name the parser/TLS-stack
    //   failure and must not be overwritten by the generic fallback below (nor
    //   re-matched through `stack::from_message`).
    if ssl_status != DpiStatus::Unknown
        || matches!(
            ssl_detail,
            Detail::PeerVersionMismatch | Detail::NotHttpResponse | Detail::StackFailure(_)
        )
    {
        return (ssl_status, ssl_detail);
    }

    let (status, detail) =
        classify_connect_error_full(err_msg, raw_os_error, kind, bytes_recv, stage_name);

    // A reset/EOF after ClientHello with zero bytes back is a DPI SNI RST,
    // even when the OS masks it as a generic error.
    if status == DpiStatus::Unknown {
        let lower = err_msg.to_ascii_lowercase();
        if (stage == ConnectionStage::TlsClientHelloSent || (bytes_sent > 0 && bytes_recv == 0))
            && (lower.contains("reset")
                || lower.contains("eof")
                || lower.contains("closed")
                || lower.contains("abort")
                || lower.contains("broken pipe")
                || contains_errno_token(&lower, "10054")
                || contains_errno_token(&lower, "104"))
        {
            return (
                DpiStatus::TlsRst,
                Detail::TlsRstHello,
            );
        }

        // Named stack/HTTP details already returned above; anything still
        // unclassified keeps its own words under the TLS label.
        return (DpiStatus::Unknown, Detail::Other(format!("TLS error: {}", short_detail(err_msg))));
    }
    (status, detail)
}

/// Classifies an HTTP-layer read failure, i.e. one raised while reading the
/// response body ([`ProbeStage::ReadingData`]). `raw_os_error`/`kind` come from the `io::Error`
/// at the end of the hyper error chain: Windows localizes that message
/// ("Удаленный хост принудительно разорвал существующее подключение" is
/// WSAECONNRESET), so the numeric code is the signal classification can trust.
pub fn classify_read_error(
    err_msg: &str,
    raw_os_error: Option<i32>,
    kind: Option<io::ErrorKind>,
    bytes_read: usize,
) -> (DpiStatus, Detail) {
    classify_connect_error_full(err_msg, raw_os_error, kind, bytes_read, ProbeStage::ReadingData)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The OS message for WSAECONNRESET is localized ("Удаленный хост
    /// принудительно разорвал существующее подключение" on a Russian Windows),
    /// so the numeric code and the `ErrorKind` from the error chain - not the
    /// text - are what identify a reset. Dropping them, as the hyper wrappers
    /// used to, turned a plain RST into `UNKNOWN` plus the raw system text.
    #[test]
    fn test_reset_classified_from_os_code_not_text() {
        let localized =
            "connection error | Удаленный хост принудительно разорвал существующее подключение";
        let (s, d) =
            classify_read_error(localized, Some(10054), Some(io::ErrorKind::ConnectionReset), 0);
        assert_eq!(s, DpiStatus::TcpRst);
        assert_eq!(d, Detail::ConnReset);

        let (s, _) = classify_read_error(localized, None, None, 0);
        assert_eq!(s, DpiStatus::Unknown, "the localized text alone is unrecognisable");
    }

    /// Two messages a real test-3 run reported as `UNKNOWN`: rustls's own wording
    /// for an alert it received, and hyper's for a body the peer closed before
    /// finishing. Both name events the vocabulary already has.
    #[test]
    fn test_alert_and_incomplete_message_are_not_unknown() {
        let (s, d) = classify_connect_error_full(
            "received fatal alert: InternalError",
            None,
            None,
            0,
            ProbeStage::TlsHandshake,
        );
        assert_eq!(s, DpiStatus::TlsAlert);
        assert_eq!(d, Detail::Alert(AlertKind::InternalError));

        let (s, d) = classify_connect_error_full(
            "connection closed before message complete",
            None,
            None,
            0,
            ProbeStage::ReadingData,
        );
        assert_eq!(s, DpiStatus::TlsEof);
        assert_eq!(d, Detail::TransferEof);

        // The same close inside the handshake, having read nothing, is still the
        // reset it usually is — the rule `classify_ssl_error` already applies.
        let (s, d) = classify_connect_error_full(
            "connection closed before message complete",
            None,
            None,
            0,
            ProbeStage::TlsHandshake,
        );
        assert_eq!(s, DpiStatus::TlsRst);
        assert_eq!(d, Detail::RstHello);

        // A certificate failure must stay a certificate verdict: `UnknownCa` and
        // `UnknownIssuer` are both in the alert table's vocabulary, and the alert
        // branch may only take a message that actually says "alert".
        let (s, _) = classify_connect_error_full(
            "invalid peer certificate: UnknownIssuer",
            None,
            None,
            0,
            ProbeStage::TlsHandshake,
        );
        assert_eq!(s, DpiStatus::NoCa);
    }

    /// rustls reports a missing `close_notify` as `ErrorKind::UnexpectedEof`
    /// with "peer closed connection without sending TLS close_notify: ...".
    /// `classify_read_error` (called by test 3) bypasses `classify_ssl_error`
    /// and previously missed both `UnexpectedEof` and the reversed word order
    /// "closed connection", rendering `UNKNOWN` with the truncated docs URL.
    #[test]
    fn test_missing_close_notify_is_tls_eof_not_unknown() {
        let msg = "connection error | peer closed connection without sending TLS close_notify: \
https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof";

        let (s, d) = classify_read_error(msg, None, Some(io::ErrorKind::UnexpectedEof), 0);
        assert_eq!(s, DpiStatus::TlsEof);
        assert_eq!(d, Detail::TransferEof);

        // Text alone (without ErrorKind) must still match the reversed wording.
        let (s, d) = classify_read_error(msg, None, None, 0);
        assert_eq!(s, DpiStatus::TlsEof);
        assert_eq!(d, Detail::TransferEof);

        // ErrorKind::UnexpectedEof alone classifies even with a generic message.
        let (s, d) = classify_connect_error_full(
            "connection error",
            None,
            Some(io::ErrorKind::UnexpectedEof),
            0,
            ProbeStage::TlsHandshake,
        );
        assert_eq!(s, DpiStatus::TlsRst);
        assert_eq!(d, Detail::RstHello);
    }

    #[test]
    fn test_classify_connect_error() {
        let err = io::Error::from_raw_os_error(CONN_REFUSED);
        let (s, _) = classify_connect_error(Some(&err), false);
        assert_eq!(s, DpiStatus::Refused);

        let (s, _) = classify_connect_error(None, true);
        assert_eq!(s, DpiStatus::SynDropped);
    }

    /// A description names itself whichever way the library spells it.
    ///
    /// The failure this pins: `record overflow` is a needle of the spoof
    /// branch and `recordoverflow` is a needle of the alert table, so the same
    /// wire event read as `response_spoofing_garbage_data` from an
    /// OpenSSL-shaped message and as `alert_record_overflow` from rustls's own
    /// — two frozen `--json` codes for one alert. The four descriptions the two
    /// needle sets share are the ones checked here.
    #[test]
    fn a_spaced_alert_description_names_itself_too() {
        for (spaced, underscore, want) in [
            ("ssl alert record overflow", "received fatal alert: RecordOverflow", "alert_record_overflow"),
            ("tls alert illegal parameter", "received fatal alert: IllegalParameter", "alert_illegal_parameter"),
            ("alert decode error", "received fatal alert: DecodeError", "alert_decode_error"),
            ("tls alert bad record mac", "received fatal alert: BadRecordMac", "alert_bad_record_mac"),
        ] {
            let (spaced_status, spaced_detail) =
                classify_ssl_error(spaced, 0, ConnectionStage::TlsClientHelloSent);
            let (underscored_status, underscored_detail) =
                classify_ssl_error(underscore, 0, ConnectionStage::TlsClientHelloSent);
            assert_eq!(spaced_detail.code(), want, "spaced: {spaced}");
            assert_eq!(underscored_detail.code(), want, "underscore: {underscore}");
            assert_eq!(spaced_status, underscored_status, "{spaced} vs {underscore}");
            assert_eq!(spaced_status, DpiStatus::TlsAlert, "{spaced}");
        }
    }

    #[test]
    fn test_classify_ssl_error() {
        let (s, _) = classify_ssl_error(
            "tls: server returned wrong version number",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!(s, DpiStatus::TlsSpoof);

        let (s, _) = classify_ssl_error(
            "ssl alert handshake failure",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!(s, DpiStatus::TlsAlert);

        let (s, _) = classify_ssl_error(
            "certificate verify failed: self-signed",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!(s, DpiStatus::TlsErr);

        let (s, _) = classify_ssl_error(
            "invalid peer certificate: UnknownIssuer",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!(s, DpiStatus::NoCa);

        // rustls spells one wording for twenty-one `PeerIncompatible` variants,
        // and the whole family used to read as `NO TLS1.3` — which told the
        // reader the opposite of what a version-shaped answer means (measured on
        // `aliexpress.ru`, TLS 1.2 column). Only the variant that names a version
        // is about a version at all, and its message names none: it covers a peer
        // picking a version above our offer and one picking below it, so the
        // classifier leaves the direction to the pin (`probe::domains`).
        let (s, d) = classify_ssl_error(
            "peer is incompatible: ServerTlsVersionIsDisabledByOurConfig",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!((s, d), (DpiStatus::Unknown, Detail::PeerVersionMismatch));

        // The rest of the family says nothing about a version: the two sides
        // share no cipher suite, group or signature scheme. `NO TLS1.3` only
        // survives where rustls says exactly that.
        let (s, d) = classify_ssl_error(
            "peer is incompatible: NoKxGroupsInCommon",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!((s, d), (DpiStatus::TlsErr, Detail::PeerIncompatible));

        let (s, d) = classify_ssl_error(
            "peer is incompatible: ServerDoesNotSupportTls12Or13",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!((s, d), (DpiStatus::NoTls13, Detail::NoTls13));

        let (s, _) = classify_ssl_error(
            "unexpected EOF",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!(s, DpiStatus::TlsRst);
    }

    /// The version-naming answer is `Unknown` on purpose, and the connect pass
    /// it runs through next must not swallow it: the direction is the leg's to
    /// read (`probe::domains::resolve_peer_version_mismatch`), and losing the
    /// detail here left the leg nothing to resolve. Measured on `megafon.ru` and
    /// `rzd.ru`, whose TLS 1.3 column read `UNKNOWN` with the raw rustls
    /// sentence — `TLS error: peer is incompatible: ServerTlsVersionIsDisabledByOurConfig`
    /// — instead of the `NO TLS1.3` their 1.3-only re-ask earned.
    #[test]
    fn a_version_naming_answer_survives_the_connect_pass() {
        let (s, d) = classify_tls_error(
            ConnectionStage::TlsClientHelloSent,
            0,
            0,
            "peer is incompatible: ServerTlsVersionIsDisabledByOurConfig",
            false,
            None,
            None,
        );
        assert_eq!((s, d), (DpiStatus::Unknown, Detail::PeerVersionMismatch));
    }

    /// The HTTP half of "the bytes that came back are not a response": hyper's
    /// own parse failures get our wording, and the status stays unclassified —
    /// a parser that cannot read an answer is not by itself evidence of
    /// interception, the same reading a TLS-stack failure gets. Measured on
    /// `aliexpress.ru`, whose HTTP cell read `unknown`,
    /// `invalid HTTP version parsed` — hyper's sentence, in a censorship report.
    #[test]
    fn a_reply_that_is_not_http_is_named() {
        let (s, d) = classify_ssl_error(
            "invalid HTTP version parsed",
            0,
            ConnectionStage::TlsHandshakeDone,
        );
        assert_eq!((s, d), (DpiStatus::Unknown, Detail::NotHttpResponse));

        // The wrapped form `hyper_err_info` builds when an io error is in the
        // chain still names the case. The plain one is what the field shows:
        // a parse failure has no io error behind it.
        let (s, d) = classify_ssl_error(
            "invalid HTTP status parsed | unexpected end of file",
            0,
            ConnectionStage::TlsHandshakeDone,
        );
        assert_eq!((s, d), (DpiStatus::Unknown, Detail::NotHttpResponse));

        // Anything else keeps its own words.
        let (_, d) = classify_ssl_error("hyper: some other message", 0, ConnectionStage::TlsHandshakeDone);
        assert_ne!(d, Detail::NotHttpResponse);
    }

    #[test]
    fn test_a_named_alert_carries_its_description() {
        let (s, d) = classify_ssl_error(
            "connection error | received fatal alert: UnexpectedMessage",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!((s, d.code().as_ref()), (DpiStatus::TlsAlert, "alert_unexpected_message"));

        let (s, d) = classify_ssl_error(
            "received fatal alert: IllegalParameter",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!((s, d.code().as_ref()), (DpiStatus::TlsAlert, "alert_illegal_parameter"));

        // A peer that refuses the version is answering about the offer itself,
        // so that description stays a block rather than an alert.
        let (s, d) = classify_ssl_error(
            "received fatal alert: ProtocolVersion",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!((s, d.code().as_ref()), (DpiStatus::TlsBlock, "protocol_version_alert"));

        // A named description reached through the connect-error path takes the
        // same detail as through the ssl error one.
        let (s, d) = classify_connect_error_full(
            "sslv3 alert bad certificate",
            None,
            None,
            0,
            ProbeStage::TlsHandshake,
        );
        assert_eq!((s, d.code().as_ref()), (DpiStatus::TlsAlert, "alert_bad_certificate"));

        // An alert whose description the peer did not name keeps the generic one.
        let (s, d) =
            classify_ssl_error("fatal alert received", 0, ConnectionStage::TlsClientHelloSent);
        assert_eq!((s, d.code().as_ref()), (DpiStatus::TlsAlert, "fake_tls_alert"));
    }

    #[test]
    fn test_engine_protocol_errors_are_not_interception() {
        // rustls words its own unimplemented-element errors with "certificate"
        // (`got CompressedCertificate when expecting Certificate`,
        // `UnknownCertificateExtension`). Those must stay unclassified instead of
        // being reported as a certificate error, while real certificate failures
        // keep their verdict (covered above).
        for msg in [
            "received unexpected handshake message: got CompressedCertificate when expecting Certificate or CertificateRequest",
            "received corrupt message of type UnknownCertificateExtension",
        ] {
            let (s, d) = classify_ssl_error(msg, 0, ConnectionStage::TlsClientHelloSent);
            assert_eq!(s, DpiStatus::Unknown, "{msg} -> {}", d.code());
            // Our stack lacking a feature is not a peer failure: the message
            // keeps its own words instead of taking a stack failure's name.
            assert!(matches!(d, Detail::Other(_)), "{msg} -> {}", d.code());
        }

        // A peer that broke the protocol is a stack failure the reader can name,
        // but still not evidence of interception: the status stays Unknown.
        let (s, d) = classify_ssl_error(
            "peer misbehaved: UnsolicitedServerHelloExtension",
            0,
            ConnectionStage::TlsClientHelloSent,
        );
        assert_eq!((s, d.code().as_ref()), (DpiStatus::Unknown, "tls_peer_misbehaved"));
    }

    /// A record that will not decrypt is the signature of an injected or
    /// rewritten record, and it used to reach the table as the rustls sentence
    /// in English. It now carries the stack failure's name; the status stays
    /// Unknown because a buggy server produces the same message.
    #[test]
    fn test_a_stack_failure_is_named_not_quoted() {
        let observed = "connection error | cannot decrypt peer's message";
        let (s, d) = classify_read_error(observed, None, None, 0);
        assert_eq!((s, d.code().as_ref()), (DpiStatus::Unknown, "tls_decrypt_error"));

        // The same wording through the TLS path keeps the same detail.
        let (s, d) = classify_tls_error(
            ConnectionStage::TlsClientHelloSent,
            100,
            0,
            observed,
            false,
            None,
            None,
        );
        assert_eq!((s, d.code().as_ref()), (DpiStatus::Unknown, "tls_decrypt_error"));

        // A message naming nothing known keeps its own words.
        let (s, d) = classify_read_error("connection error | oops", None, None, 0);
        assert_eq!(s, DpiStatus::Unknown);
        assert_eq!(d.code().as_ref(), "connection error | oops");
    }

    #[test]
    fn test_stage_aware_reset() {
        let (s, _) = classify_connect_error_full(
            "Connection reset by peer (os error 104)",
            Some(CONN_RESET),
            None,
            0,
            ProbeStage::TlsHandshake,
        );
        assert_eq!(s, DpiStatus::TlsRst);

        let (s, _) = classify_connect_error_full(
            "Connection reset by peer (os error 104)",
            Some(CONN_RESET),
            None,
            0,
            ProbeStage::TcpConnect,
        );
        assert_eq!(s, DpiStatus::TcpRst);
    }

    /// An OS timeout carries no "timeout" in its text on Windows (WSAETIMEDOUT
    /// is "A connection attempt failed because the connected party did not
    /// properly respond…"), so the OS-code path has to reach the same verdict as
    /// the text path — including the send/read stages, which the second branch
    /// used to collapse into a bare `Timeout`.
    #[test]
    fn test_os_timeout_keeps_the_stage() {
        let (s, _) = classify_connect_error_full(
            "connection error",
            Some(10060),
            None,
            0,
            ProbeStage::ReadingData,
        );
        assert_eq!(s, DpiStatus::ReadTimeout);

        let (s, _) = classify_connect_error_full(
            "connection error",
            Some(TIMED_OUT),
            Some(io::ErrorKind::TimedOut),
            0,
            ProbeStage::SendingData,
        );
        assert_eq!(s, DpiStatus::SendTimeout);

        let (s, _) = classify_connect_error_full(
            "connection error",
            Some(10060),
            None,
            0,
            ProbeStage::TlsHandshake,
        );
        assert_eq!(s, DpiStatus::TlsDropped);
    }

    /// The fifth stage the classifier names. `tls_connected` had an arm in the
    /// reset path and none in the timeout path, so a handshake that completed
    /// and then went quiet fell through the wildcard and lost its stage. The
    /// badge stays the bare `TIMEOUT` — a timeout says nothing about which side
    /// went quiet — and the detail keeps the token the wildcard already emitted,
    /// which `--json` reads as `timeout_tls_connected`.
    #[test]
    fn a_timeout_after_the_handshake_names_its_stage() {
        for (msg, os_code, kind) in [
            ("connect timed out", None, None),
            ("connection error", Some(10060), Some(io::ErrorKind::TimedOut)),
        ] {
            let (s, d) = classify_connect_error_full(msg, os_code, kind, 0, ProbeStage::TlsConnected);
            assert_eq!(s, DpiStatus::Timeout, "{msg}");
            assert_eq!(d.code().as_ref(), "timeout_tls_connected", "{msg}");
        }
    }

    #[test]
    fn test_dns_fail() {
        let (s, _) = classify_connect_error_full(
            "failed to lookup address information",
            None,
            None,
            0,
            ProbeStage::TcpConnect,
        );
        assert_eq!(s, DpiStatus::DnsFail);
    }

    /// The unreachable family is decided by the errno alone: Rust has no stable
    /// `ErrorKind` for either case, so a bare code with no message must still
    /// reach the status instead of falling through to `OsErr`.
    #[test]
    fn unreachable_errnos_classify_without_a_message() {
        let (s, d) = classify_connect_error_full("", Some(NET_UNREACH), None, 0, ProbeStage::TcpConnect);
        assert_eq!((s, d), (DpiStatus::NetUnreach, Detail::NetUnreach));
        let (s, d) = classify_connect_error_full("", Some(HOST_UNREACH), None, 0, ProbeStage::TcpConnect);
        assert_eq!((s, d), (DpiStatus::HostUnreach, Detail::HostUnreach));
    }

    /// "Down" is the same family as "unreachable" — the network or the host is
    /// not there at all. A router with a flapping uplink meets `ENETDOWN`, and
    /// reading it as an anonymous OS error hides the one thing a reader needs.
    #[test]
    fn down_and_unreachable_share_a_status() {
        let (s, d) = classify_connect_error_full("", Some(NET_DOWN), None, 0, ProbeStage::TcpConnect);
        assert_eq!((s, d), (DpiStatus::NetUnreach, Detail::NetUnreach));
        let (s, d) = classify_connect_error_full("", Some(HOST_DOWN), None, 0, ProbeStage::TcpConnect);
        assert_eq!((s, d), (DpiStatus::HostUnreach, Detail::HostUnreach));
        let (s, _) = classify_connect_error_full("Network is down (os error 100)", None, None, 0, ProbeStage::TcpConnect);
        assert_eq!(s, DpiStatus::NetUnreach);
    }

    /// `EHOSTUNREACH` on its own cannot say whether the route or a filter
    /// refused the flow; the queued ICMP message can, and only the
    /// administratively prohibited code earns its own detail.
    #[test]
    fn the_queued_icmp_message_refines_an_unreachable_host() {
        let err = io::Error::from_raw_os_error(HOST_UNREACH);

        let (s, d) =
            classify_connect_error_icmp(&err, Some(IcmpCode::ADMIN_PROHIBITED), 0, ProbeStage::TcpConnect);
        assert_eq!((s, d), (DpiStatus::HostUnreach, Detail::IcmpAdminProhibited));

        let host_unreachable = IcmpCode { icmp_type: 3, icmp_code: 1 };
        let (s, d) = classify_connect_error_icmp(&err, Some(host_unreachable), 0, ProbeStage::TcpConnect);
        assert_eq!((s, d), (DpiStatus::HostUnreach, Detail::HostUnreach));

        let (s, d) = classify_connect_error_icmp(&err, None, 0, ProbeStage::TcpConnect);
        assert_eq!((s, d), (DpiStatus::HostUnreach, Detail::HostUnreach));
    }

    /// The ICMP a path answers with is named rather than left as an errno: a
    /// time-exceeded (a local desync's TTL-carrying fake puts one on the probe's
    /// own socket), a datagram the path will not carry, and a header a router
    /// refused. Measured for the first: with `ip_ttl` on the desync's fake the
    /// QUIC column read `OS ERR / OS errno 10052` until this arm existed.
    #[test]
    fn the_path_s_own_icmp_is_named_not_left_as_an_errno() {
        // Windows reports the time-exceeded class by errno alone (no watcher
        // there); unix reads the message, and both must land on one pair.
        let (s, d) = classify_connect_error_icmp(
            &io::Error::from_raw_os_error(10052),
            None,
            0,
            ProbeStage::TcpConnect,
        );
        #[cfg(windows)]
        assert_eq!((s, d), (DpiStatus::HostUnreach, Detail::IcmpTimeExceeded));
        // On unix `10052` is not `WSAENETRESET` and no message was read, so the
        // errno stands alone — the platform difference this test exists to pin,
        // and the reason the pair cannot be asserted once for both.
        #[cfg(not(windows))]
        assert_eq!((s, d), (DpiStatus::OsErr, Detail::Other("OS errno 10052".to_string())));
        let (s, d) = classify_connect_error_icmp(
            &io::Error::from_raw_os_error(HOST_UNREACH),
            Some(IcmpCode::TIME_EXCEEDED),
            0,
            ProbeStage::TcpConnect,
        );
        assert_eq!((s, d), (DpiStatus::HostUnreach, Detail::IcmpTimeExceeded));

        // A datagram the path will not carry reaches the socket as
        // `EMSGSIZE`/`WSAEMSGSIZE` on both platforms, and as type 3 code 4 when
        // the message is read.
        let (s, d) = classify_connect_error_full("", Some(MSG_TOO_LONG), None, 0, ProbeStage::TcpConnect);
        assert_eq!((s, d), (DpiStatus::OsErr, Detail::IcmpFragNeeded));
        let (s, d) = classify_connect_error_icmp(
            &io::Error::from_raw_os_error(MSG_TOO_LONG),
            Some(IcmpCode::FRAG_NEEDED),
            0,
            ProbeStage::TcpConnect,
        );
        assert_eq!((s, d), (DpiStatus::OsErr, Detail::IcmpFragNeeded));

        // A parameter problem is rare and is named when the watcher sees it.
        let (s, d) = classify_connect_error_icmp(
            &io::Error::from_raw_os_error(HOST_UNREACH),
            Some(IcmpCode::PARAMETER_PROBLEM),
            0,
            ProbeStage::TcpConnect,
        );
        assert_eq!((s, d), (DpiStatus::HostUnreach, Detail::IcmpParameterProblem));

        // The filter's verdict is the whole administratively-prohibited family,
        // not just the code a provider was measured to send: RFC 1812 §4.3.3.1
        // groups 9, 10 and 13, and the three arrive as the same errno.
        for icmp_code in [9, 10, 13] {
            let code = IcmpCode { icmp_type: 3, icmp_code };
            let (s, d) = classify_connect_error_icmp(
                &io::Error::from_raw_os_error(HOST_UNREACH),
                Some(code),
                0,
                ProbeStage::TcpConnect,
            );
            assert_eq!((s, d), (DpiStatus::HostUnreach, Detail::IcmpAdminProhibited), "code {icmp_code}");
        }
    }

    /// The message refines an unreachable verdict and nothing else: a reset that
    /// happens to carry an ICMP message is still a reset.
    #[test]
    fn a_queued_message_does_not_override_another_verdict() {
        let err = io::Error::from_raw_os_error(CONN_RESET);
        let (s, d) =
            classify_connect_error_icmp(&err, Some(IcmpCode::ADMIN_PROHIBITED), 0, ProbeStage::TcpConnect);
        assert_eq!((s, d), (DpiStatus::TcpRst, Detail::ConnReset));
    }

    /// A DNS lookup timeout must report `DnsFail` / `DnsTimeoutUnavailable`,
    /// not a generic TCP/TLS timeout: previously the generic `timeout` check
    /// ran before `dns_failure_text`, making the `"timeout"` branch inside the
    /// DNS block unreachable.
    #[test]
    fn dns_lookup_timeout_is_dns_fail_not_generic_timeout() {
        for msg in [
            "failed to lookup address information: timed out",
            "dns lookup timeout",
            "name resolution timed out",
        ] {
            let (s, d) = classify_connect_error_full(msg, None, None, 0, ProbeStage::TcpConnect);
            assert_eq!((s, d), (DpiStatus::DnsFail, Detail::DnsTimeoutUnavailable), "{msg}");
        }
    }

    /// Bare `"dns"` or `"resolve"` substrings in hostnames/URLs must not
    /// override explicit transport errors (refused, reset, timeout).
    #[test]
    fn transport_errors_mentioning_dns_or_resolve_are_not_dns_fail() {
        let (s, _) = classify_connect_error_full(
            "https://dns.google/dns-query: connection refused",
            None,
            None,
            0,
            ProbeStage::TcpConnect,
        );
        assert_eq!(s, DpiStatus::Refused);

        let (s, _) = classify_connect_error_full(
            "resolver.example.com: connection reset by peer",
            None,
            None,
            0,
            ProbeStage::TcpConnect,
        );
        assert_eq!(s, DpiStatus::TcpRst);

        let (s, _) = classify_connect_error_full(
            "dns.google: connect timed out",
            None,
            None,
            0,
            ProbeStage::TcpConnect,
        );
        assert_eq!(s, DpiStatus::SynDropped);
    }

    /// `Detail::NotHttpResponse` and `Detail::StackFailure` are intentionally
    /// `DpiStatus::Unknown` with a named detail; `classify_tls_error` must
    /// preserve them instead of overwriting with `Detail::Other("TLS error: …")`.
    #[test]
    fn not_http_response_and_stack_failure_survive_classify_tls_error() {
        let (s, d) = classify_tls_error(
            ConnectionStage::TlsHandshakeDone,
            100,
            0,
            "invalid HTTP version parsed",
            false,
            None,
            None,
        );
        assert_eq!((s, d), (DpiStatus::Unknown, Detail::NotHttpResponse));

        let (s, d) = classify_tls_error(
            ConnectionStage::TlsClientHelloSent,
            100,
            0,
            "peer misbehaved: UnsolicitedServerHelloExtension",
            false,
            None,
            None,
        );
        assert_eq!((s, d.code().as_ref()), (DpiStatus::Unknown, "tls_peer_misbehaved"));
    }

    /// Loose `" 104"` substring matching misclassified unrelated numbers like
    /// `"1040"` or `"10443"` as `TlsRst`; only an isolated `104` token may
    /// trigger the reset heuristic.
    #[test]
    fn loose_104_substring_does_not_false_match_tls_rst() {
        for msg in ["tls error 1040", "port 10443 failed", "code 1048"] {
            let (s, _) = classify_tls_error(
                ConnectionStage::TlsClientHelloSent,
                100,
                0,
                msg,
                false,
                None,
                None,
            );
            assert_eq!(s, DpiStatus::Unknown, "{msg}");
        }

        for msg in ["os error 104)", "errno 104"] {
            let (s, d) = classify_tls_error(
                ConnectionStage::TlsClientHelloSent,
                100,
                0,
                msg,
                false,
                None,
                None,
            );
            assert_eq!((s, d), (DpiStatus::TlsRst, Detail::TlsRstHello), "{msg}");
        }
    }

    /// The routers are MIPS, where the numbers are 148 and 128 and not the 113
    /// and 101 of the generic table. Asserted against `libc` rather than
    /// hardcoded, so this also checks that the constants come from the target.
    #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
    #[test]
    fn the_mips_table_is_the_one_the_routers_use() {
        assert_eq!(libc::EHOSTUNREACH, 148);
        assert_eq!(libc::ENETUNREACH, 128);
        let (s, _) = classify_connect_error_full("", Some(148), None, 0, ProbeStage::TcpConnect);
        assert_eq!(s, DpiStatus::HostUnreach);
        let (s, _) = classify_connect_error_full("", Some(128), None, 0, ProbeStage::TcpConnect);
        assert_eq!(s, DpiStatus::NetUnreach);
    }
}

