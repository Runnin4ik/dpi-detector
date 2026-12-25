//! Test 3: FAT-header TCP probe.
//!
//! Opens one keep-alive connection per target and sends `fat_chunks_count`
//! HEAD requests with a growing `X-Pad` header (`fat_chunk_size` bytes per
//! step, 10 × 4 KB = 40 KB total). A break inside the DPI window
//! (`tcp_block_min_kb`..`tcp_block_max_kb`) is reported as DETECTED.

use std::borrow::Cow;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::Method;
use parking_lot::RwLock;
use rustls::pki_types::ServerName;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::classify::{
    classify_connect_error_full, classify_read_error, Detail, DpiProbeStream, DpiProbeTracker,
    DpiStatus, ProbeStage,
};
use crate::config::AppConfig;
use crate::net::fingerprint::{http_identity, TlsFingerprint};
use crate::net::http::{
    http_err_info, negotiated_h2, request_headers, BODY_CAP, HttpRequest, HttpSender,
};
use crate::net::tcp::dial_tcp;
use crate::net::tls::{create_tls_config, TlsProfile};

/// The X-Pad bytes. Seeded from the OS once per run: a constant seed made
/// every probe of every user pad with the same 4 KB header, which is a
/// signature a censor can match to block the tool itself rather than the
/// traffic it measures.
fn random_pool(size: usize) -> Vec<u8> {
    // xorshift64* — deterministic PRNG, no extra deps, ASCII alphanumerics
    let mut rng = crate::net::prng::Xorshift64Star::new(rand::random());
    let mut out = Vec::with_capacity(size);
    while out.len() < size {
        let v = rng.next_u64();
        for b in v.to_le_bytes() {
            out.push(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[(b % 62) as usize]);
            if out.len() >= size {
                break;
            }
        }
    }
    out
}

/// One pool per process, not one per probe: 100 KB instead of 100 KB ×
/// concurrency (5 MB at the shipped 50). Held behind a `RwLock<Bytes>` rather
/// than a `OnceLock` so a small first request (e.g. a smaller configured pool or
/// a unit test) cannot freeze the pool below a later caller's `chunk_size` and
/// panic on slice bounds; growing appends to the existing prefix so slices for
/// earlier sizes stay identical.
static PAD_POOL: RwLock<Bytes> = RwLock::new(Bytes::new());

fn pad_pool(size: usize) -> Bytes {
    {
        let pool = PAD_POOL.read();
        if pool.len() >= size {
            return pool.slice(..size);
        }
    }
    let mut pool = PAD_POOL.write();
    if pool.len() < size {
        let mut buf = Vec::with_capacity(size);
        buf.extend_from_slice(&pool);
        buf.extend_from_slice(&random_pool(size - pool.len()));
        *pool = Bytes::from(buf);
    }
    pool.slice(..size)
}

/// Which connection is being padded. A target keeps its bytes for the run, and
/// two targets do not pad alike, so the same slice does not travel to every
/// destination from every user.
fn conn_key(ip: IpAddr, port: u16, sni: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ip.hash(&mut h);
    port.hash(&mut h);
    sni.hash(&mut h);
    h.finish()
}

/// Where in the pool a chunk's padding starts. Within one connection every
/// chunk must take a different slice: HTTP/2 compresses headers, so an
/// identical value is HPACK-indexed after its first use and stops reaching the
/// wire, and the probe would upload far less than its chunk count claims while
/// still reporting the window it thinks it crossed. The step and the pool size
/// are coprime (7919 is prime and does not divide 96000), so rotating the
/// start by connection keeps the slices of one connection distinct.
fn pad_offset(max_start: usize, chunk: usize, conn: u64) -> usize {
    if max_start == 0 {
        return 0;
    }
    (conn as usize).wrapping_add(chunk.wrapping_mul(7919)) % max_start
}

async fn connect_fat_target(
    addr: SocketAddr,
    target_ip: IpAddr,
    sni: &str,
    use_tls: bool,
    cfg: &AppConfig,
) -> Result<HttpSender, (DpiStatus, Detail)> {
    let connect_timeout = Duration::from_secs_f64(cfg.fat_connect_timeout);
    let tcp = match dial_tcp(&addr, connect_timeout).await {
        Ok(s) => s,
        Err(e) => return Err(e.verdict()),
    };

    if use_tls {
        let server_name = if sni.is_empty() {
            ServerName::IpAddress(rustls::pki_types::IpAddr::from(target_ip))
        } else {
            match ServerName::try_from(sni.to_string()) {
                Ok(n) => n,
                Err(_) => ServerName::IpAddress(rustls::pki_types::IpAddr::from(target_ip)),
            }
        };
        let profile = TlsProfile::insecure(TlsFingerprint::from_config(cfg));
        let tracker = DpiProbeTracker::new();
        let probe_stream = DpiProbeStream::new(tcp, tracker.clone());
        let tls_stream = match timeout(
            connect_timeout,
            TlsConnector::from(create_tls_config(&profile)).connect(server_name, probe_stream),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let (tracked, bytes_recv) = {
                    let st = tracker.state.lock();
                    (
                        st.last_status.map(|status| {
                            (status, st.last_error_msg.clone().unwrap_or(Detail::RstHello))
                        }),
                        st.bytes_recv,
                    )
                };
                if let Some(verdict) = tracked {
                    return Err(verdict);
                }
                let msg = e.to_string();
                let (s, d) = classify_connect_error_full(
                    &msg,
                    e.raw_os_error(),
                    Some(e.kind()),
                    bytes_recv,
                    ProbeStage::TlsHandshake,
                );
                return Err((s, d));
            }
            Err(_) => {
                return Err((DpiStatus::TlsDropped, Detail::TlsHandshakeTimeout));
            }
        };
        let alpn_h2 = negotiated_h2(&tls_stream);
        match timeout(
            connect_timeout,
            HttpSender::handshake(tls_stream, alpn_h2, TlsFingerprint::from_config(cfg)),
        )
        .await
        {
            Ok(Ok(sender)) => Ok(sender),
            Ok(Err(e)) => {
                let (msg, os_code, os_kind) = http_err_info(&e);
                let (s, d) = classify_connect_error_full(
                    &msg,
                    os_code,
                    os_kind,
                    0,
                    ProbeStage::TlsConnected,
                );
                Err((s, d))
            }
            Err(_) => Err((
                DpiStatus::Timeout,
                Detail::TimeoutStage { stage: ProbeStage::TlsConnected.as_str().to_string() },
            )),
        }
    } else {
        // No TLS, so no ALPN: HTTP/1.1 is the only protocol on the wire here.
        match timeout(
            connect_timeout,
            HttpSender::handshake(tcp, false, TlsFingerprint::from_config(cfg)),
        )
        .await
        {
            Ok(Ok(sender)) => Ok(sender),
            Ok(Err(e)) => {
                let (msg, os_code, os_kind) = http_err_info(&e);
                let (s, d) = classify_connect_error_full(
                    &msg,
                    os_code,
                    os_kind,
                    0,
                    ProbeStage::TcpConnect,
                );
                Err((s, d))
            }
            Err(_) => Err((
                DpiStatus::Timeout,
                Detail::TimeoutStage { stage: ProbeStage::TcpConnect.as_str().to_string() },
            )),
        }
    }
}

/// One row of test 3's report: the machine-readable shape `--json` carries and
/// the table renders. It lives here, beside the probe, so a column added for the
/// table is a change to a contract with a `SCHEMA_VERSION` behind it rather than
/// a view edit that moves the schema silently.
#[derive(Clone, serde::Serialize)]
pub struct Tcp16Row {
    pub id: String,
    pub asn: String,
    pub provider: String,
    pub status: DpiStatus,
    pub detail: Detail,
}

/// KB actually handed to the socket before the failing chunk, rounded up: the
/// detail reports the chunk the drop happened in, and cutting the remainder
/// (`i * chunk_size / 1024`) made a 16 KB mark read as `15KB` on the default
/// 4000-byte chunks.
fn kb_sent(chunks_sent: usize, chunk_size: usize) -> usize {
    (chunks_sent * chunk_size).div_ceil(1024)
}

/// Whether a canceled/closed chunk error should trigger a reconnect and single
/// retry. Before `min_detect_chunk`, a keep-alive server closing between requests
/// is benign; once inside the DPI detection window (`chunk_idx >= min_detect_chunk`),
/// a cancel/close is the cut under test — reconnecting would reset the middlebox's
/// per-connection byte counter and hide a 16–20 KB block.
fn should_retry_closed_chunk(
    chunk_idx: usize,
    min_detect_chunk: usize,
    canceled_or_closed: bool,
) -> bool {
    chunk_idx < min_detect_chunk && canceled_or_closed
}

/// Raw FAT probe. Returns (status, detail, rtt_secs).
pub async fn probe_tcp_16_20(
    ip: &str,
    port: u16,
    sni: &str,
    cfg: &AppConfig,
    hint_rtt: Option<f64>,
) -> (DpiStatus, Detail, Option<f64>) {
    let target_ip: IpAddr = match ip.parse() {
        Ok(a) => a,
        Err(_) => {
            return (DpiStatus::Err, Detail::Other(format!("bad IP: {}", ip)), None);
        }
    };
    let addr = SocketAddr::new(target_ip, port);
    let use_tls = port != 80;

    let chunks = cfg.fat_chunks_count.max(1);
    let chunk_size = cfg.fat_chunk_size.max(1);
    let min_detect_chunk =
        (cfg.tcp_block_min_kb * 1024).div_ceil(chunk_size as u64).max(1) as usize;

    // Dynamic read timeout: 3 × RTT clamped to 1.5 s..fat_read_timeout, seeded by the
    // hint or, when there is none, by the slowest of the first two measured RTTs.
    let mut dynamic_timeout = hint_rtt.map(|r| (r * 3.0).max(1.5).min(cfg.fat_read_timeout));
    let mut measured_rtt = hint_rtt;
    let mut rtt_samples: Vec<f64> = Vec::new();

    let pool = pad_pool(cfg.fat_random_pool_size.max(chunk_size + 1));
    let conn = conn_key(target_ip, port, sni);

    let host_val = if !sni.is_empty() {
        sni.to_string()
    } else if port == 80 || port == 443 {
        target_ip.to_string()
    } else {
        format!("{}:{}", target_ip, port)
    };

    // Read once per target instead of once per chunk (and again on the retry):
    // the identity is a `Copy` view of a static table, and the user agent comes
    // from the config.
    let identity = http_identity(TlsFingerprint::from_config(cfg));
    let user_agent = TlsFingerprint::user_agent_for(cfg, TlsFingerprint::from_config(cfg));

    let mut sender = match connect_fat_target(addr, target_ip, sni, use_tls, cfg).await {
        Ok(s) => s,
        Err((s, d)) => return (s, d, measured_rtt),
    };


    for i in 0..chunks {
        // If keep-alive connection was closed by peer or previous response, reconnect
        if sender.is_closed() {
            sender = match connect_fat_target(addr, target_ip, sni, use_tls, cfg).await {
                Ok(s) => s,
                Err((_s, d)) => {
                    if i < min_detect_chunk {
                        return (DpiStatus::Timeout, d, measured_rtt);
                    } else {
                        return (
                            DpiStatus::Tcp16Detected,
                            Detail::at_kb(d, kb_sent(i, chunk_size) as f64),
                            measured_rtt,
                        );
                    }
                }
            };
        }

        let pad_str = if i > 0 {
            let max_start = pool.len().saturating_sub(chunk_size);
            let start_idx = pad_offset(max_start, i, conn);
            // Borrowed directly from the pool via `Cow::Borrowed`: the pool is
            // ASCII alphanumerics by construction (`random_pool`, pinned by
            // `test_random_pool_ascii`), so the slice is already valid UTF-8.
            std::str::from_utf8(&pool[start_idx..start_idx + chunk_size]).ok()
        } else {
            None
        };

        let make_req = || {
            let mut extras = vec![("Connection", Cow::Borrowed("keep-alive"))];
            if let Some(p) = pad_str {
                extras.push(("X-Pad", Cow::Borrowed(p)));
            }
            HttpRequest {
                method: Method::HEAD,
                host: &host_val,
                path: "/",
                headers: request_headers(&identity, user_agent, extras, true),
                priority_on_h1: identity.priority_on_h1,
            }
        };

        let req = make_req();
        let read_timeout = dynamic_timeout.unwrap_or(cfg.fat_read_timeout);
        let t0 = Instant::now();

        let mut res = timeout(Duration::from_secs_f64(read_timeout), sender.send(req)).await;

        // If connection was closed concurrently between requests before the DPI
        // window opens, reconnect and retry this chunk once. Once `i >= min_detect_chunk`,
        // respect cancellation/close directly instead of resetting the TCP byte counter.
        if let Ok(Err(ref e)) = res {
            let (emsg, _, _) = http_err_info(e);
            let canceled_or_closed =
                e.is_canceled() || emsg.contains("canceled") || sender.is_closed();
            if should_retry_closed_chunk(i, min_detect_chunk, canceled_or_closed)
                && let Ok(new_sender) = connect_fat_target(addr, target_ip, sni, use_tls, cfg).await
            {
                sender = new_sender;
                let retry_req = make_req();
                res = timeout(Duration::from_secs_f64(read_timeout), sender.send(retry_req)).await;
            }
        }

        match res {
            Ok(Ok(resp)) => {
                // The body is dropped, but the await is not free: hyper answers
                // a HEAD over h1 with an empty body, while over h2 the stream
                // ends only on END_STREAM, so a peer that sends headers and then
                // goes quiet would leave this pending for good — `runner.rs` has
                // no outer cap on the fat probe, so that would hang the phase.
                // The deadline is the read timeout the request itself used.
                let _ = timeout(
                    Duration::from_secs_f64(read_timeout),
                    Limited::new(resp.into_body(), BODY_CAP).collect(),
                )
                .await;
                let elapsed = t0.elapsed().as_secs_f64();
                if i == 0 && measured_rtt.is_none() {
                    measured_rtt = Some(elapsed);
                }
                if hint_rtt.is_none() && i < 2 {
                    rtt_samples.push(elapsed);
                    if rtt_samples.len() == 2 {
                        let base = rtt_samples.iter().cloned().reduce(f64::max).unwrap_or(elapsed);
                        dynamic_timeout = Some((base * 3.0).max(1.5).min(cfg.fat_read_timeout));
                    }
                }
                if cfg.fat_chunk_delay > 0.0 {
                    tokio::time::sleep(Duration::from_secs_f64(cfg.fat_chunk_delay)).await;
                }
            }
            Ok(Err(e)) => {
                let (msg, os_code, os_kind) = http_err_info(&e);
                let lower = msg.to_ascii_lowercase();
                let is_read_timeout = e.is_timeout() || lower.contains("timed out");
                if is_read_timeout {
                    let err_type = if lower.contains("write") {
                        Detail::WriteTimeoutWord
                    } else {
                        Detail::ReadTimeoutWord
                    };
                    if i == 0 {
                        return (DpiStatus::ReadTimeout, Detail::at_kb(err_type, 0.0), measured_rtt);
                    }
                    // Before the window opens the verdict is a plain timeout, but
                    // the offset it died at is still the useful part of it.
                    if i < min_detect_chunk {
                        return (
                            DpiStatus::Timeout,
                            Detail::at_kb(err_type, kb_sent(i, chunk_size) as f64),
                            measured_rtt,
                        );
                    }
                    return (
                        DpiStatus::Tcp16Detected,
                        Detail::at_kb(err_type, kb_sent(i, chunk_size) as f64),
                        measured_rtt,
                    );
                }
                let (s, d) = classify_read_error(&msg, os_code, os_kind, 0);
                if i == 0 {
                    return (s, d, measured_rtt);
                }
                if i < min_detect_chunk {
                    return (
                        DpiStatus::Timeout,
                        Detail::at_kb(d, kb_sent(i, chunk_size) as f64),
                        measured_rtt,
                    );
                }
                return (
                    DpiStatus::Tcp16Detected,
                    Detail::at_kb(d, kb_sent(i, chunk_size) as f64),
                    measured_rtt,
                );
            }
            Err(_) => {
                if i == 0 {
                    return (DpiStatus::ReadTimeout, Detail::at_kb(Detail::ReadTimeoutWord, 0.0), measured_rtt);
                }
                if i < min_detect_chunk {
                    return (
                        DpiStatus::Timeout,
                        Detail::at_kb(Detail::ReadTimeoutWord, kb_sent(i, chunk_size) as f64),
                        measured_rtt,
                    );
                }
                return (
                    DpiStatus::Tcp16Detected,
                    Detail::at_kb(Detail::ReadTimeoutWord, kb_sent(i, chunk_size) as f64),
                    measured_rtt,
                );
            }
        }
    }

    (DpiStatus::Ok, Detail::None, measured_rtt)
}

/// Semaphore-gated wrapper: takes one permit per probe, then runs `probe_tcp_16_20`.
pub async fn check_tcp_16_20(
    ip: &str,
    port: u16,
    sni: &str,
    cfg: &AppConfig,
    sem: &Semaphore,
    hint_rtt: Option<f64>,
) -> (DpiStatus, Detail, Option<f64>) {
    let _permit = crate::probe::permit(sem).await;
    probe_tcp_16_20(ip, port, sni, cfg, hint_rtt).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_pool_ascii() {
        let pool = random_pool(1000);
        assert_eq!(pool.len(), 1000);
        assert!(pool.iter().all(|b| b.is_ascii_alphanumeric()));
    }

    /// The pool is seeded per run, so two pools must not come out alike: a
    /// constant seed is what put the same 4 KB header on the wire for every
    /// user, every target and every run.
    #[test]
    fn pool_bytes_differ_between_pools() {
        assert_ne!(random_pool(64), random_pool(64));
    }

    /// One pool per process: rebuilding it per probe is what made 50
    /// concurrent probes hold 5 MB of identical padding.
    #[test]
    fn pad_pool_is_built_once() {
        assert_eq!(pad_pool(4_000), pad_pool(4_000));
    }

    /// A small first request must not freeze the shared pool below a larger
    /// later `chunk_size`: `OnceLock` locked the pool to the first caller's
    /// size, so a subsequent call with a larger chunk panicked on slice bounds.
    #[test]
    fn pad_pool_grows_for_larger_chunk_size_without_panicking() {
        let small = pad_pool(64);
        assert_eq!(small.len(), 64);
        let large = pad_pool(16_384);
        assert_eq!(large.len(), 16_384);
        assert_eq!(&large[..64], &small[..]);
        assert!(large.iter().all(|b| b.is_ascii_alphanumeric()));

        // Slicing a chunk from the grown pool must stay in bounds.
        let chunk_size = 8_192;
        let max_start = large.len().saturating_sub(chunk_size);
        let start = pad_offset(max_start, 1, conn_key("192.0.2.1".parse().unwrap(), 443, "example.com"));
        assert_eq!(large[start..start + chunk_size].len(), chunk_size);
    }

    /// Inside the DPI detection window (`i >= min_detect_chunk`), a canceled or
    /// closed connection must not trigger a silent reconnect that resets the
    /// connection's byte counter and hides a 16–20 KB block.
    #[test]
    fn cancel_inside_detect_window_does_not_retry() {
        assert!(should_retry_closed_chunk(1, 4, true));
        assert!(should_retry_closed_chunk(3, 4, true));
        assert!(!should_retry_closed_chunk(4, 4, true));
        assert!(!should_retry_closed_chunk(5, 4, true));
        assert!(!should_retry_closed_chunk(1, 4, false));
    }

    /// Every chunk of one connection must take its own slice: HTTP/2 indexes a
    /// repeated header value after its first use, so an identical pad stops
    /// reaching the wire and the probe under-uploads what it counts.
    #[test]
    fn chunks_of_one_connection_use_distinct_slices() {
        let (pool_len, chunk) = (100_000usize, 4_000usize);
        let max_start = pool_len - chunk;
        let conn = conn_key("192.0.2.1".parse().unwrap(), 443, "example.com");
        let mut seen: Vec<usize> = Vec::new();
        for i in 1..10 {
            let off = pad_offset(max_start, i, conn);
            assert!(off + chunk <= pool_len, "смещение {off} вышло за пул");
            assert!(!seen.contains(&off), "чанк {i} повторил смещение {off}");
            seen.push(off);
        }
    }

    /// Targets must not pad alike, or one captured connection describes every
    /// connection the tool makes.
    #[test]
    fn different_targets_spread_over_the_pool() {
        let max_start = 96_000;
        let mut offsets = std::collections::HashSet::new();
        for n in 1..=64u8 {
            let key = conn_key(IpAddr::from([192, 0, 2, n]), 443, "example.com");
            offsets.insert(pad_offset(max_start, 1, key));
        }
        // A collision or two over 96000 slots is possible; one shared slice is
        // not.
        assert!(offsets.len() >= 60, "смещений всего {}", offsets.len());
    }

    #[test]
    fn test_min_detect_chunk_math() {
        // 12 KB / 4 KB = chunk 3
        let chunk_size = 4000usize;
        let min_detect = (12u64 * 1024).div_ceil(chunk_size as u64).max(1) as usize;
        assert_eq!(min_detect, 4); // chunks are 0-based: the detect range starts at i>=4
    }

    /// The offset in the detail is the mark the drop happened at, not the last
    /// whole KB below it: 4 chunks of 4000 B are 16 KB (15.6 rounded down read
    /// as "15KB" and made the 16 KB test look off by one).
    #[test]
    fn test_kb_sent_rounds_up_to_the_mark() {
        assert_eq!(kb_sent(4, 4000), 16);
        assert_eq!(kb_sent(5, 4000), 20);
        assert_eq!(kb_sent(3, 4000), 12);
        assert_eq!(kb_sent(3, 1024), 3);
        assert_eq!(kb_sent(0, 4000), 0);
    }
}
