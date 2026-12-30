//! Team Cymru reverse-DNS lookups over DoH: ASN, subnet, country code and
//! org name of an IP, used for the AS/Org column of test 0 and for the
//! egress resolvers of test 1.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::time::timeout;
use tracing::debug;

use crate::dns::doh::DohSession;
use crate::dns::resolve_host;
use crate::net::ggc::GgcNodeFacts;

/// Maximum share of the chain budget a single DoH server may spend when
/// backups exist, so one `TLS DROP` server (e.g. Cloudflare where blocked)
/// cannot exhaust the whole deadline before the remaining servers are tried.
const PER_SERVER_MAX: Duration = Duration::from_millis(1500);

fn cymru_server_window(remaining: Duration, server_count: usize) -> Duration {
    if server_count <= 1 {
        remaining
    } else {
        remaining.min(PER_SERVER_MAX)
    }
}

#[derive(Debug, Clone, Default)]
pub struct IpCymruInfo {
    pub asn: String,
    /// None = answer missing (renders red "timeout").
    pub subnet: Option<String>,
    pub country: Option<String>,
    pub org: Option<String>,
}

/// Resolves IP ASN, subnet, country code, and Org name via Team Cymru reverse-DNS TXT query over DoH.
pub async fn fetch_ip_cymru(
    ip: &IpAddr,
    doh_servers: &[String],
    timeout_dur: Duration,
) -> Option<IpCymruInfo> {
    // The timeout bounds the whole server chain, and each server additionally
    // gets a bounded slice (`cymru_server_window`) so one stalled DoH endpoint
    // cannot consume the entire deadline (test 0 caps the panel fetch at 10 s,
    // test 1 uses 5 s per unique egress IP).
    match timeout(timeout_dur, fetch_ip_cymru_chain(ip, doh_servers, timeout_dur)).await {
        Ok(res) => res,
        Err(_) => {
            debug!("Cymru lookup for {ip}: whole chain timed out after {timeout_dur:?}");
            None
        }
    }
}

async fn fetch_ip_cymru_chain(
    ip: &IpAddr,
    doh_servers: &[String],
    timeout_dur: Duration,
) -> Option<IpCymruInfo> {
    // Walk the configured Cymru DoH servers until one returns an org name;
    // Cloudflare is the fallback when no servers are configured.
    let fallbacks = ["https://cloudflare-dns.com/dns-query".to_string()];
    let servers: Vec<&str> = if doh_servers.is_empty() {
        fallbacks.iter().map(|s| s.as_str()).collect()
    } else {
        doh_servers.iter().map(|s| s.as_str()).collect()
    };
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut partial: Option<IpCymruInfo> = None;
    for doh in &servers {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            debug!("Cymru lookup for {ip}: chain budget exhausted before {doh}");
            break;
        }
        let window = cymru_server_window(remaining, servers.len());
        if let Some(info) = fetch_ip_cymru_one(ip, doh, window).await {
            if info.org.as_deref().is_some_and(|o| !o.is_empty()) {
                return Some(info);
            }
            // Keep ASN/subnet/country if every remaining server also fails,
            // but keep trying backups for a complete org name.
            if partial.is_none() {
                partial = Some(info);
            }
        }
    }
    partial
}
fn split_txt_fields(txt: &str) -> Vec<&str> {
    txt.trim_matches('"').split('|').map(|s| s.trim()).collect()
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Cymru origin answer ("AS | subnet | CC | ...") -> (asn, subnet, cc).
fn parse_cymru_origin(txt: &str) -> (String, Option<String>, Option<String>) {
    let parts = split_txt_fields(txt);
    let asn = parts.first().unwrap_or(&"").split_whitespace().next().unwrap_or("").to_string();
    let mut subnet: Option<String> = None;
    let mut cc: Option<String> = None;
    for f in parts.iter().skip(1) {
        if f.contains('/') {
            subnet = Some((*f).to_string());
        } else if f.len() == 2 && f.bytes().all(|b| b.is_ascii_uppercase()) {
            cc = Some((*f).to_string());
        }
    }
    (asn, subnet, cc)
}
/// AS-name query TXT -> org name with the allocation-date guard.
fn parse_cymru_as_name(txt: &str) -> String {
    let fields = split_txt_fields(txt);
    let name = if fields.len() >= 3 { fields.last().copied().unwrap_or("") } else { fields.first().copied().unwrap_or("") };
    let org = collapse_ws(name);
    if org.is_empty() || is_cymru_date(&org) {
        String::new()
    } else {
        org
    }
}

/// Allocation-date stub ("2024-01-31") means "no org name".
fn is_cymru_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(|c| c.is_ascii_digit())
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[8..].iter().all(|c| c.is_ascii_digit())
}

async fn fetch_ip_cymru_one(
    ip: &IpAddr,
    doh: &str,
    timeout_dur: Duration,
) -> Option<IpCymruInfo> {

    let origin_query = match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            format!("{}.{}.{}.{}.origin.asn.cymru.com", octets[3], octets[2], octets[1], octets[0])
        }
        IpAddr::V6(v6) => {
            let mut nibbles = Vec::new();
            for seg in v6.segments() {
                for i in (0..4).rev() {
                    let nibble = (seg >> (i * 4)) & 0x0f;
                    nibbles.push(format!("{:x}", nibble));
                }
            }
            nibbles.reverse();
            format!("{}.origin6.asn.cymru.com", nibbles.join("."))
        }
    };

    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut session = match DohSession::connect(doh, timeout_dur).await {
        Ok(s) => s,
        Err(e) => {
            debug!("Cymru {ip} via {doh}: connect failed ({e})");
            return None;
        }
    };

    let origin_remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if origin_remaining.is_zero() {
        debug!("Cymru {ip} via {doh}: budget exhausted after connect");
        return None;
    }
    let txt_records = match session.query_txt(&origin_query, origin_remaining).await {
        Ok(r) => r,
        Err(e) => {
            debug!("Cymru {ip} via {doh}: origin query {origin_query} failed ({e})");
            return None;
        }
    };
    let Some(first_txt) = txt_records.first() else {
        debug!("Cymru {ip} via {doh}: empty origin TXT for {origin_query}");
        return None;
    };
    let (asn, subnet, country) = parse_cymru_origin(first_txt);
    if asn.is_empty() {
        debug!("Cymru {ip} via {doh}: empty ASN in origin TXT {first_txt:?}");
        return None;
    }

    let as_query = format!("AS{}.asn.cymru.com", asn);
    let as_remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let org = if as_remaining.is_zero() {
        debug!("Cymru {ip} via {doh}: budget exhausted before {as_query}");
        None
    } else if session.is_closed() {
        debug!("Cymru {ip} via {doh}: connection closed before {as_query}");
        None
    } else {
        match session.query_txt(&as_query, as_remaining).await {
            Ok(as_txts) => match as_txts.first() {
                Some(as_first) => {
                    let parsed = parse_cymru_as_name(as_first);
                    if parsed.is_empty() {
                        debug!("Cymru {ip} via {doh}: empty org in {as_query} TXT {as_first:?}");
                    }
                    Some(parsed)
                }
                None => {
                    debug!("Cymru {ip} via {doh}: empty TXT for {as_query}");
                    None
                }
            },
            Err(e) => {
                debug!("Cymru {ip} via {doh}: {as_query} failed ({e})");
                None
            }
        }
    };

    Some(IpCymruInfo {
        asn,
        subnet,
        country,
        org,
    })
}

/// Resolves a GGC node `host` and looks its address up in Team Cymru, all
/// inside `timeout_dur` — the caller's whole budget for the one node.
///
/// The address looked up is the IPv4 one when the name has both: the measured
/// pairs are A records, and a node's AAAA is as likely to be Google's own
/// network while its A sits inside the operator's prefix — the very distinction
/// [`crate::net::ggc::placement`] reads. Nothing here fails: a name that does
/// not resolve, an address Cymru does not know and a deadline that runs out
/// before the answers do all come back as the same facts with the unfilled
/// fields absent, which the `GGC:` line reads as a node it cannot place rather
/// than as an error.
pub async fn gather_node_facts(
    host: &str,
    doh_servers: &[String],
    timeout_dur: Duration,
) -> GgcNodeFacts {
    let mut facts = GgcNodeFacts {
        host: host.to_string(),
        address: None,
        asn: None,
        org: None,
    };
    let gathered = timeout(timeout_dur, async {
        let addrs = resolve_host(host, 443, timeout_dur).await.ok()?;
        let address = addrs
            .iter()
            .map(SocketAddr::ip)
            .find(IpAddr::is_ipv4)
            .or_else(|| addrs.first().map(SocketAddr::ip))?;
        Some((address, fetch_ip_cymru(&address, doh_servers, timeout_dur).await))
    })
    .await;
    // Nothing answered inside the budget: the facts stay empty and the host is
    // named in the log, because the line has no room for a second diagnostic.
    let Ok(Some((address, cymru))) = gathered else {
        debug!("GGC node {host}: no address inside the budget");
        return facts;
    };
    facts.address = Some(address);
    let Some(info) = cymru else {
        debug!("GGC node {host}: address {address} without a Cymru answer");
        return facts;
    };
    if !info.asn.is_empty() {
        facts.asn = Some(info.asn);
    }
    facts.org = info.org.filter(|org| !org.is_empty());
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cymru_origin() {
        let (asn, sub, cc) = parse_cymru_origin("\"100 | 10.0.0.0/8 | US | EXAMPLE |\"");
        assert_eq!((asn.as_str(), sub.as_deref(), cc.as_deref()), ("100", Some("10.0.0.0/8"), Some("US")));
        let (asn, sub, cc) = parse_cymru_origin("\"200 |  |  |\"");
        assert_eq!(asn, "200");
        assert_eq!((sub, cc), (None, None));
        // the last field of each kind wins
        let (_, sub, cc) = parse_cymru_origin("\"300 | 1.0.0.0/8 | XY | 2.0.0.0/8 | ZZ |\"");
        assert_eq!((sub.as_deref(), cc.as_deref()), (Some("2.0.0.0/8"), Some("ZZ")));
    }

    #[test]
    fn test_parse_cymru_as_name() {
        assert_eq!(parse_cymru_as_name("\"65001 | US | ARIN | 2000-01-01 | EXAMPLE ORG\""), "EXAMPLE ORG");
        assert_eq!(parse_cymru_as_name("\"100 | AS100 | 2024-01-31\""), "");
        assert_eq!(parse_cymru_as_name("\"LONELY\""), "LONELY");
        assert!(is_cymru_date("2024-01-31"));
        assert!(!is_cymru_date("EXAMPLE"));
    }

    /// The gatherer's contract: it has no failure mode. A name that cannot
    /// resolve comes back as facts with nothing filled in — the `GGC:` line then
    /// has no placement to print and says so, instead of the run ending on a
    /// lookup that did not answer.
    #[tokio::test]
    async fn test_gather_leaves_facts_empty_rather_than_failing() {
        let facts = gather_node_facts(
            "no-such-node.invalid",
            &["https://cloudflare-dns.com/dns-query".to_string()],
            Duration::from_millis(300),
        )
        .await;
        assert_eq!(facts.host, "no-such-node.invalid");
        assert!(!facts.answered());
        assert_eq!((facts.address, facts.asn, facts.org), (None, None, None));
    }

    /// With multiple Cymru DoH backups configured, a single stalled server
    /// must not consume the whole chain budget; a single-server list keeps the
    /// full remaining duration.
    #[test]
    fn test_cymru_server_window_caps_multi_server_chain() {
        let five = Duration::from_secs(5);
        assert_eq!(cymru_server_window(five, 1), five);
        assert_eq!(cymru_server_window(five, 5), PER_SERVER_MAX);
        assert_eq!(
            cymru_server_window(Duration::from_millis(400), 5),
            Duration::from_millis(400)
        );
    }
}
