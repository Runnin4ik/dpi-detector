//! Test 1: DNS availability - endpoints, per-domain latency, egress and answer
//! substitution.

use comfy_table::{Cell, Color, ContentArrangement, Table};
use dpi_core::classify::DpiStatus;
use dpi_core::config::AppConfig;
use crate::i18n::{Messages, detail_text, format_bidi, sanitize_peer_text};
use dpi_core::probe::dns_avail::{
    DnsAvailReport, ProbeKind, fakeip_sub, known_resolver, net24, org_label, subst_counts,
};
use std::net::IpAddr;

use crate::tui::widgets::{asc, cell_color, join_cell_colored, status_color, table_preset, warn_mark};

pub(crate) fn render_dns_endpoints(report: &DnsAvailReport, msg: &Messages) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\n{}  DoH: {} | DoT: {} | UDP: {} | {}: {} | {}: {} | {}: {}s\n\n",
        msg.dns_check_title,
        report.doh_servers.len(),
        report.dot_servers.len(),
        report.udp_servers.len(),
        msg.blocked,
        report.forbidden.len(),
        msg.available,
        report.allowed.len(),
        msg.timeout_label,
        report.timeout_secs,
    ));
    out.push_str(&format!(
        "{} {}\n{} {}\n{}",
        msg.blocked_domains_label,
        report.forbidden.join(", "),
        msg.unblocked_domains_label,
        report.allowed.join(", "),
        msg.dns_independent_warn,
    ));
    if report.non_socks_proxy_warn {
        out.push_str(msg.non_socks_proxy_warn);
    }

    // Endpoint tables per kind
    for (title, servers, kind) in [
        (msg.doh_endpoints, &report.doh_servers, ProbeKind::DohWire),
        (msg.dot_endpoints, &report.dot_servers, ProbeKind::Dot),
        (msg.udp_endpoints, &report.udp_servers, ProbeKind::Udp),
    ] {
        if servers.is_empty() {
            continue;
        }
        let mut table = Table::new();
        table
            .load_preset(table_preset())
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_header(vec![
                Cell::new(format_bidi(msg.provider, msg.lang)),
                Cell::new(format_bidi(title, msg.lang)),
            ]);
        // Group by provider name preserving order
        let (order, by_name) = super::group_in_order(servers.iter().map(|(addr, name, port)| {
            // The probe vocabulary owns the table; this view only decides how to
            // print a port that is not the kind's default.
            let default_port = kind.default_port();
            let disp = if *port != default_port {
                format!("{}:{}", addr, port)
            } else {
                addr.clone()
            };
            (name.clone(), disp)
        }));
        for name in order {
            let eps = &by_name[&name];
            let cell = if eps.len() > 1 {
                eps.iter().enumerate().map(|(i, e)| format!("{} #{}", e, i + 1)).collect::<Vec<_>>().join("\n")
            } else {
                eps[0].clone()
            };
            table.add_row(vec![Cell::new(cell_color(&name, Color::Cyan)), Cell::new(cell)]);
        }
        out.push_str(&format!("\n{}\n\n", table));
    }
    out
}

/// The console label of a transport: `DoH`, `DoT`, `UDP`. `--json` carries the
/// machine tokens (`doh_wire`, `dot`, `udp`) and a table heads its columns with
/// these, so the mapping lives here once — a second copy would let a bullet list
/// and the column it belongs to name the same endpoint differently.
fn proto_label(kind: ProbeKind) -> &'static str {
    match kind {
        ProbeKind::DohWire => "DoH",
        ProbeKind::Dot => "DoT",
        ProbeKind::Udp => "UDP",
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PartialDnsEndpoint {
    pub provider: String,
    pub protocol: &'static str,
    pub endpoint: String,
    pub ok: usize,
    pub total: usize,
    pub min_ms: f64,
}

/// Groups `(addr, name, port)` server tuples by provider name, preserving each
/// provider's endpoint insertion order.
fn group_addrs_by_name(
    servers: &[(String, String, u16)],
) -> std::collections::HashMap<&str, Vec<&str>> {
    let mut by_name: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
    for (addr, name, _) in servers {
        by_name.entry(name.as_str()).or_default().push(addr.as_str());
    }
    by_name
}

/// One latency line per endpoint: per-domain minimum in green (or yellow on partial
/// packet loss), per-addr fail label, or a dim dash when the provider has no
/// endpoints of this kind. Partial endpoints are recorded for post-table listing.
fn dns_latency_lines(
    report: &DnsAvailReport,
    kind: ProbeKind,
    name: &str,
    addrs: &[&str],
    partial: &mut Vec<PartialDnsEndpoint>,
    ms_unit: &str,
) -> Vec<(String, Color)> {
    if addrs.is_empty() {
        return vec![("—".to_string(), Color::DarkGrey)];
    }
    let udp = kind == ProbeKind::Udp;
    let domains = if udp { &report.allowed } else { &report.forbidden };
    let mut lines = Vec::new();
    for &a in addrs {
        let key = dpi_core::probe::dns_avail::ProbeKey {
            kind,
            addr: a.to_string(),
            name: name.to_string(),
        };
        let dm = report.raw.get(&key);
        let vals: Vec<f64> = domains
            .iter()
            .filter_map(|d| dm.and_then(|m| m.get(d)).copied().flatten())
            .collect();
        if vals.is_empty() {
            // A UDP miss reads TIMEOUT; DoH/DoT show the recorded fail token.
            // The token is the verdict's own badge and the color is the
            // verdict's, so the two cannot drift apart.
            let status = if udp {
                DpiStatus::Timeout
            } else {
                report.fail_reasons.get(&key).map_or(DpiStatus::Timeout, |reason| reason.status)
            };
            lines.push((status.display_label().to_string(), status_color(status)));
            continue;
        }
        let min = vals.iter().cloned().reduce(f64::min).unwrap_or(0.0);
        let text = format!("{:.1}{}", min, ms_unit);
        let color = if vals.len() == domains.len() {
            Color::Green
        } else {
            let proto = proto_label(kind);
            partial.push(PartialDnsEndpoint {
                provider: name.to_string(),
                protocol: proto,
                endpoint: a.to_string(),
                ok: vals.len(),
                total: domains.len(),
                min_ms: min,
            });
            Color::Yellow
        };
        lines.push((text, color));
    }
    lines
}

/// The failures the table cannot explain by its own tokens, printed under it.
///
/// Two badges say nothing about what happened and both are read wrong without
/// their reason: `UNKNOWN` is the classifier declining to place the error — its
/// [`dpi_core::classify::Detail`] holds the transport's own words, the only
/// thing that identifies it — and `NO CA BUNDLE` is a chain that stopped short
/// of a bundled root, which is a local trust mismatch rather than proof of
/// blocking (the TLS classification notes in AGENTS.md). `--json` has carried
/// `detail` beside `status` for both all along; the console showed the token
/// and stopped there.
///
/// Nothing is printed when neither occurs, so a clean run grows no block. The
/// list is `DnsAvailReport::endpoint_failures`, the same source the JSON
/// `failures` array is built from, so the two cannot disagree about which
/// endpoint failed.
fn render_dns_failure_details(report: &DnsAvailReport, msg: &Messages) -> String {
    let mut out = String::new();
    for f in report.endpoint_failures() {
        let Some(reason) = f.reason.as_ref() else { continue };
        if !matches!(reason.status, DpiStatus::Unknown | DpiStatus::NoCa) {
            continue;
        }
        if out.is_empty() {
            out.push_str(&format!("\n{}\n", msg.dns_failure_details_title));
        }
        out.push_str(&format!(
            "  \x1b[33m{}\x1b[0m \x1b[1m{}\x1b[0m [{}] \x1b[2m{}\x1b[0m — {}: {}\n",
            asc("•"),
            f.provider,
            proto_label(f.kind),
            f.endpoint,
            cell_color(reason.label(), status_color(reason.status)),
            detail_text(&reason.detail, msg.lang),
        ));
    }
    out
}

pub(crate) fn render_dns_availability(report: &DnsAvailReport, cfg: &AppConfig, msg: &Messages) -> String {
    let mut out = String::new();
    let has_dot = !report.dot_servers.is_empty();

    let mut table = Table::new();
    table.load_preset(table_preset()).set_content_arrangement(ContentArrangement::Dynamic);
    let mut header = vec![
        Cell::new(format_bidi(msg.provider, msg.lang)),
        Cell::new(format_bidi(msg.doh_min, msg.lang)),
    ];
    if has_dot {
        header.push(Cell::new(format_bidi(msg.dot_min, msg.lang)));
    }
    header.extend([
        Cell::new(format_bidi(msg.udp_min, msg.lang)),
        Cell::new(format_bidi(msg.real_udp_resolver, msg.lang)),
        Cell::new(format_bidi(msg.spoofing, msg.lang)),
    ]);
    table.set_header(header);
    // by-name endpoint grouping
    let udp_by_name = group_addrs_by_name(&report.udp_servers);
    let doh_by_name = group_addrs_by_name(&report.doh_servers);
    let dot_by_name = group_addrs_by_name(&report.dot_servers);

    let mut partial_endpoints = Vec::new();
    let ms_unit = msg.ms_unit.trim();

    for name in &report.all_names {
        // DoH cell: one line per endpoint.
        let doh_addrs: &[&str] = doh_by_name.get(name.as_str()).map_or(&[], Vec::as_slice);
        let doh_lines = dns_latency_lines(
            report, ProbeKind::DohWire, name, doh_addrs, &mut partial_endpoints, ms_unit,
        );

        // DoT cell: one line per endpoint.
        let dot_lines = if has_dot {
            let dot_addrs: &[&str] = dot_by_name.get(name.as_str()).map_or(&[], Vec::as_slice);
            dns_latency_lines(
                report, ProbeKind::Dot, name, dot_addrs, &mut partial_endpoints, ms_unit,
            )
        } else {
            Vec::new()
        };

        // UDP cell (trusted-domain ping): one line per endpoint.
        let udp_addrs: &[&str] = udp_by_name.get(name.as_str()).map_or(&[], Vec::as_slice);
        let udp_lines = dns_latency_lines(
            report, ProbeKind::Udp, name, udp_addrs, &mut partial_endpoints, ms_unit,
        );
        // Egress cell
        let mut egress_lines: Vec<(String, Option<Color>)> = Vec::new();
        for &a in udp_addrs {
            let key = dpi_core::probe::dns_avail::ProbeKey { kind: ProbeKind::Udp, addr: a.to_string(), name: name.clone() };
            let alive = report.raw.get(&key).map(|dm| {
                report.allowed.iter().any(|d| dm.get(d).copied().flatten().is_some())
            }).unwrap_or(false);
            let eip = report.egress.get(&(a.to_string(), name.clone())).copied().flatten();
            match (alive, eip) {
                (false, _) => egress_lines.push((format!("{}: {}", a, msg.timeout_label), Some(Color::DarkGrey))),
                (true, None) => egress_lines.push((format!("{}: {}", a, msg.egress_na), Some(Color::DarkGrey))),
                (true, Some(ip)) if ip == IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED) => {
                    egress_lines.push((format!("{}: {}", a, msg.egress_na), Some(Color::DarkGrey)));
                }
                (true, Some(ip)) => {
                    if dpi_core::probe::domains::fake_ip_type(&ip) == dpi_core::probe::domains::FakeIpType::FakeIp {
                        egress_lines.push((format!("{}→FakeIP", a), Some(Color::Magenta)));
                    } else {
                        match report.org_names.get(&ip.to_string()) {
                            // The colour is about the network the query left
                            // through: a known one is green, an unknown one red.
                            Some(org) => {
                                let clean_org = sanitize_peer_text(org);
                                let label = org_label(&clean_org);
                                let color = if known_resolver(&label, &cfg.dns_known_resolver_names) {
                                    Color::Green
                                } else {
                                    Color::Red
                                };
                                egress_lines.push((format!("{}→{}", a, label), Some(color)));
                            }
                            // The lookup did not answer, so the label is the
                            // address itself: that is not evidence of anything,
                            // and red would read as a finding. White.
                            None => egress_lines.push((format!("{}→{}", a, ip), Some(Color::White))),
                        }
                    }
                }
            }
        }
        let egress_text = egress_lines
            .iter()
            .map(|(t, c)| match c {
                Some(col) => cell_color(t, *col),
                None => t.clone(),
            })
            .collect::<Vec<_>>()
            .join("\n");

        // Substitution cell
        let mut subst_lines: Vec<(String, Color)> = Vec::new();
        if !udp_addrs.is_empty() && !report.forbidden.is_empty() {
            for &a in udp_addrs {
                let (judged, sub) = subst_counts(report, a, name);
                if judged == 0 {
                    // Nothing came back for any forbidden domain: no answer and
                    // no substitute. The latency column already says the server
                    // is alive, so this cell stays blank rather than red.
                    subst_lines.push(("—".to_string(), Color::DarkGrey));
                    continue;
                }
                let fake_n = fakeip_sub(report, a, name);
                // `judged`, not the configured domain count: a domain the server
                // never answered is not part of the fraction. Printing `sub/5`
                // for three answered domains read as though two more answers
                // had been replaced.
                let frac = format!("{}/{}", sub, judged);
                if fake_n > 0 {
                    subst_lines.push((frac, Color::Magenta));
                } else if sub == judged {
                    subst_lines.push((frac, Color::Red));
                } else if sub == 0 {
                    subst_lines.push((frac, Color::Green));
                } else {
                    subst_lines.push((frac, Color::Yellow));
                }
            }
        } else {
            subst_lines.push(("—".to_string(), Color::DarkGrey));
        }
        // Name column spans the tallest cell ("Google", "Google #2", ...).
        let n_rows = doh_lines
            .len()
            .max(dot_lines.len())
            .max(udp_lines.len())
            .max(egress_lines.len())
            .max(subst_lines.len())
            .max(1);
        let doh_text = join_cell_colored(doh_lines);
        let dot_text = join_cell_colored(dot_lines);
        let udp_text = join_cell_colored(udp_lines);
        let subst_text = join_cell_colored(subst_lines);
        let name_text = (0..n_rows)
            .map(|i| if i == 0 { name.clone() } else { format!("{} #{}", name, i + 1) })
            .collect::<Vec<_>>()
            .join("\n");
        let mut row = vec![
            Cell::new(cell_color(&name_text, Color::Cyan)),
            Cell::new(doh_text),
        ];
        if has_dot {
            row.push(Cell::new(dot_text));
        }
        row.push(Cell::new(udp_text));
        row.push(Cell::new(egress_text));
        row.push(Cell::new(subst_text));
        table.add_row(row);
    }

    out.push_str(&format!("{}\n", table));
    out.push_str(&render_dns_failure_details(report, msg));

    // The rows above carry a `NO CA BUNDLE` badge, but they are not failures:
    // the chain stopped at this machine's trust store, so the endpoint was never
    // measured and `stats.doh_total`/`dot_total` leave it out. A reader
    // comparing the table with the summary has to know why the numbers differ;
    // the count is the same one `--json` reports as `no_ca_bundle`.
    if report.stats.no_ca_bundle > 0 {
        out.push('\n');
        out.push_str(&format!(
            "\x1b[1;33m[{}] {}\x1b[0m\n",
            warn_mark(),
            msg.dns_no_ca_bundle_note.replace("{}", &report.stats.no_ca_bundle.to_string())
        ));
    }

    // The reference was not measured on this network, so a stale configured IP
    // must never look like a measurement.
    if report.truth_fallback_used {
        out.push('\n');
        out.push_str(&format!(
            "\x1b[1;33m[{}] {}\x1b[0m\n",
            warn_mark(),
            msg.dns_truth_fallback_note
        ));
    }

    if !partial_endpoints.is_empty() {
        out.push('\n');
        let warn = warn_mark();
        out.push_str(&format!(
            "\x1b[1;33m[{}] {}\x1b[0m\n",
            warn, msg.partial_dns_warn
        ));
        for p in &partial_endpoints {
            let bullet = asc("•");
            out.push_str(&format!(
                "  \x1b[33m{}\x1b[0m \x1b[1m{}\x1b[0m [{}] \x1b[2m{}\x1b[0m — \x1b[1;33m{}/{}\x1b[0m {} ({:.1}{})\n",
                bullet, p.provider, p.protocol, p.endpoint, p.ok, p.total, msg.replies_label, p.min_ms, msg.ms_unit
            ));
        }
    }

    // Hijack warning block
    let st = &report.stats;
    if st.subst_sub > 0 {
        out.push('\n');
        match st.top_stub.as_deref() {
            Some(top) if top.parse::<std::net::IpAddr>().map(|ip| dpi_core::probe::domains::fake_ip_type(&ip) == dpi_core::probe::domains::FakeIpType::FakeIp).unwrap_or(false) => {
                out.push_str(msg.dns_fakeip_warn);
                out.push('\n');
                out.push_str(&subst_breakdown(st.subst_kinds, msg));
            }
            _ => {
                out.push_str(msg.dns_intercept_warn);
                out.push('\n');
                out.push_str(&subst_breakdown(st.subst_kinds, msg));
                if let Some(top) = st.top_stub.as_deref() {
                    out.push_str(&format!("{}\n", msg.dns_stub_ip_label.replace("{}", top)));
                }
                out.push_str(msg.doh_recommendation);
                out.push('\n');
            }
        }
    }
    // /24 sharing info (brand → net) is computed in stats.hijacked_brands (summary row)
    let _ = net24;
    out
}

/// The substitution counts under the table: one total, then the kinds that
/// made it.
///
/// One number says how much was replaced, the split says how: a resolver that
/// denies the name (`NXDOMAIN`), one that answers `NOERROR` with no address
/// (`EMPTY`), one that hands out a stub address (`STUB`) and one that says
/// nothing (`TIMEOUT`) are four different behaviours, and only the split says
/// which one is in front of the user. A kind with no count is left out, so the
/// lines always add up to the total; the tokens are Latin and stay untranslated
/// (Rule 4).
fn subst_breakdown(kinds: dpi_core::probe::dns_avail::SubstKinds, msg: &Messages) -> String {
    let mut out = format!("{}\n", msg.dns_subst_total.replace("{}", &kinds.total().to_string()));
    let bullet = asc("•");
    for (label, count) in [
        ("STUB", kinds.stub),
        ("NXDOMAIN", kinds.nxdomain),
        ("EMPTY", kinds.empty),
        ("TIMEOUT", kinds.timeout),
    ] {
        if count == 0 {
            continue;
        }
        out.push_str(&format!("  {bullet} \x1b[1m{count}\x1b[0m {label}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The breakdown belongs under the table and must carry the same numbers
    /// the rows carry: a resolver that denies the name, one that answers
    /// `NOERROR` with no address and one that says nothing produce one red
    /// column and three different lines here, which is the diagnosis.
    #[test]
    fn the_substitution_breakdown_sits_under_the_table() {
        use dpi_core::probe::dns_avail::{DnsAnswer, DnsAvailReport, DnsAvailStats, ProbeKey, ProbeKind, SubstKinds};
        use std::collections::HashMap;

        let addr = "192.0.2.53";
        let name = "Quad9 (S)";
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let key = ProbeKey { kind: ProbeKind::Udp, addr: addr.to_string(), name: name.to_string() };
        let mut report = DnsAvailReport {
            allowed: vec!["vk.ru".to_string()],
            forbidden: vec![
                "nx.example".to_string(),
                "empty.example".to_string(),
                "silent.example".to_string(),
            ],
            udp_servers: vec![(addr.to_string(), name.to_string(), 53)],
            ..Default::default()
        };
        report
            .raw
            .insert(key.clone(), HashMap::from([("vk.ru".to_string(), Some(10.0))]));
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
                DnsAnswer::Ips(vec![ip("203.0.113.7")]),
            );
        }
        report
            .udp_answers
            .insert((key.clone(), "nx.example".to_string()), DnsAnswer::NxDomain);
        report
            .udp_answers
            .insert((key, "empty.example".to_string()), DnsAnswer::Ips(Vec::new()));
        report.stats = DnsAvailStats {
            subst_sub: 1,
            subst_total: 1,
            subst_kinds: SubstKinds { stub: 0, nxdomain: 1, empty: 1, timeout: 1 },
            ..Default::default()
        };

        let out = crate::tui::backend::strip_ansi(&render_dns_availability(
            &report,
            &AppConfig::default(),
            &crate::i18n::get_messages(crate::i18n::Language::Ru),
        ));
        let table = out.find("Domain Availability Check").or_else(|| out.find('│'));
        let block = out.find("Суммарно подменено 3 UDP запросов:");
        assert!(block.is_some(), "the breakdown is printed: {out}");
        assert!(table < block, "and it sits under the table: {out}");
        for line in ["1 NXDOMAIN", "1 EMPTY", "1 TIMEOUT"] {
            assert!(out.contains(line), "missing {line}: {out}");
        }
    }


    /// The breakdown under the table is read as a diagnosis, so its lines must
    /// add up to the total it prints and a kind that never happened must not
    /// appear as a zero: the reader is looking for *what* came back instead of
    /// the measured answer, not for a fixed form.
    #[test]
    fn the_substitution_breakdown_lists_only_the_kinds_that_happened() {
        use dpi_core::probe::dns_avail::SubstKinds;
        let msg = crate::i18n::get_messages(crate::i18n::Language::Ru);
        let kinds = SubstKinds { stub: 0, nxdomain: 30, empty: 20, timeout: 10 };
        let text = crate::tui::backend::strip_ansi(&subst_breakdown(kinds, &msg));
        assert!(text.starts_with("Суммарно подменено 60 UDP запросов:"), "{text}");
        assert!(!text.contains("STUB"), "a kind with no count is left out: {text}");
        for line in ["30 NXDOMAIN", "20 EMPTY", "10 TIMEOUT"] {
            assert!(text.contains(line), "missing {line}: {text}");
        }
        assert!(
            !subst_breakdown(SubstKinds::default(), &msg).contains("NXDOMAIN"),
            "a run with nothing substituted prints no kinds"
        );
    }
    /// The endpoint table prints a port only when it is not the kind's default,
    /// and that default comes from the probe vocabulary — the same table the
    /// loader fills an absent port from. A copy of the table living here again
    /// would print `host:853` for every DoT endpoint the probes reach on 853, or
    /// `host` for one dialled on 8853.
    #[test]
    fn endpoint_table_hides_only_the_kinds_own_default_port() {
        let report = DnsAvailReport {
            udp_servers: vec![
                ("9.9.9.9".to_string(), "UDP default".to_string(), 53),
                ("9.9.9.10".to_string(), "UDP custom".to_string(), 5353),
            ],
            doh_servers: vec![
                ("https://dns.google/dns-query".to_string(), "DoH default".to_string(), 443),
                ("https://doh.example/dns-query".to_string(), "DoH custom".to_string(), 8443),
            ],
            dot_servers: vec![
                ("dns.google".to_string(), "DoT default".to_string(), 853),
                ("doh.example".to_string(), "DoT custom".to_string(), 8853),
            ],
            ..Default::default()
        };
        let out = render_dns_endpoints(&report, &crate::i18n::get_messages(crate::i18n::Language::Ru));
        for (bare, named) in [
            ("9.9.9.9", "9.9.9.10:5353"),
            ("https://dns.google/dns-query", "https://doh.example/dns-query:8443"),
            ("dns.google", "doh.example:8853"),
        ] {
            assert!(out.contains(bare), "{bare} prints without its default port: {out}");
            assert!(out.contains(named), "{named} keeps a port that is not the default: {out}");
        }
        for hidden in ["9.9.9.9:53", "https://dns.google/dns-query:443", "dns.google:853"] {
            assert!(!out.contains(hidden), "{hidden} is this kind's default, so it is not printed: {out}");
        }
    }

    /// Regression: latency cells aggregated addr counts against domain counts
    /// ("40.0мс 1/5"). Cells must carry one line per endpoint, with
    /// the name column spanning ("Google", "Google #2").
    #[test]
    fn dns_table_cells_are_per_endpoint() {
        use dpi_core::probe::dns_avail::{DnsAnswer, DnsAvailReport, ProbeKey, ProbeKind};
        use std::collections::HashMap;

        let mut report = DnsAvailReport {
            allowed: vec!["vk.ru".to_string(), "gosuslugi.ru".to_string()],
            forbidden: vec!["rutor.info".to_string()],
            udp_servers: vec![
                ("8.8.4.4".to_string(), "Google".to_string(), 53),
                ("8.8.8.8".to_string(), "Google".to_string(), 53),
            ],
            doh_servers: vec![(
                "https://dns.google/dns-query".to_string(),
                "Google".to_string(),
                443,
            )],
            all_names: vec!["Google".to_string()],
            ..Default::default()
        };
        for a in ["8.8.4.4", "8.8.8.8"] {
            let key = ProbeKey { kind: ProbeKind::Udp, addr: a.to_string(), name: "Google".to_string() };
            let mut dm = HashMap::new();
            dm.insert("vk.ru".to_string(), Some(10.0));
            dm.insert("gosuslugi.ru".to_string(), Some(12.0));
            dm.insert("rutor.info".to_string(), Some(11.0));
            report.raw.insert(key.clone(), dm);
            report.egress.insert(
                (a.to_string(), "Google".to_string()),
                Some("8.8.4.4".parse().unwrap()),
            );
            report.udp_answers.insert(
                (key, "rutor.info".to_string()),
                DnsAnswer::Ips(vec!["1.2.3.4".parse().unwrap()]),
            );
        }
        let dkey = ProbeKey {
            kind: ProbeKind::DohWire,
            addr: "https://dns.google/dns-query".to_string(),
            name: "Google".to_string(),
        };
        let mut ddm = HashMap::new();
        ddm.insert("rutor.info".to_string(), Some(30.0));
        report.raw.insert(dkey.clone(), ddm);
        report.doh_answers.insert(
            (dkey, "rutor.info".to_string()),
            DnsAnswer::Ips(vec!["5.6.7.8".parse().unwrap()]),
        );
        report.org_names.insert("8.8.4.4".to_string(), "GOOGLE - Google LLC".to_string());
        let cfg = AppConfig::default();
        let out = render_dns_availability(&report, &cfg, &crate::i18n::get_messages(crate::i18n::Language::Ru));
        // One line per endpoint, full success shows no fraction.
        assert!(out.contains("Google #2"), "name spans tallest cell");
        assert!(!out.contains("1/5"), "no addr/domain count mix-up");
        assert!(!out.contains("1/2"), "no addr/domain count mix-up");
        assert!(out.contains("8.8.4.4"), "per-addr egress lines");
        assert!(out.contains("8.8.8.8"), "per-addr egress lines");
    }

    /// The egress colour is about the network the query left through, not the
    /// brand it asked for: two addresses of one brand are coloured apart when
    /// they leave by different networks, and an org the lookup never answered for
    /// leaves the label as the address itself — that is not evidence of
    /// anything, so it is white, not red.
    #[test]
    fn egress_colour_follows_the_network_not_the_brand() {
        use dpi_core::probe::dns_avail::{DnsAvailReport, ProbeKey, ProbeKind};
        use std::collections::HashMap;

        let mut report = DnsAvailReport {
            allowed: vec!["vk.ru".to_string()],
            udp_servers: vec![
                ("198.51.100.1".to_string(), "Example".to_string(), 53),
                ("198.51.100.2".to_string(), "Example".to_string(), 53),
                ("198.51.100.3".to_string(), "Example".to_string(), 53),
            ],
            all_names: vec!["Example".to_string()],
            ..Default::default()
        };
        for (addr, egress, org) in [
            ("198.51.100.1", "203.0.113.1", Some("GOOGLE - Google LLC")),
            ("198.51.100.2", "203.0.113.2", Some("SOMEBODY-ELSE - Other LLC")),
            ("198.51.100.3", "203.0.113.3", None),
        ] {
            let key = ProbeKey {
                kind: ProbeKind::Udp,
                addr: addr.to_string(),
                name: "Example".to_string(),
            };
            let mut dm = HashMap::new();
            dm.insert("vk.ru".to_string(), Some(10.0));
            report.raw.insert(key, dm);
            report.egress.insert(
                (addr.to_string(), "Example".to_string()),
                Some(egress.parse().unwrap()),
            );
            if let Some(org) = org {
                report.org_names.insert(egress.to_string(), org.to_string());
            }
        }
        let cfg = AppConfig::default();
        let out =
            render_dns_availability(&report, &cfg, &crate::i18n::get_messages(crate::i18n::Language::Ru));
        assert!(
            out.contains("\x1b[32m198.51.100.1→GOOGLE"),
            "a whitelisted network is green: {out}"
        );
        assert!(
            out.contains("\x1b[31m198.51.100.2→SOMEBODY-ELSE"),
            "an unknown one is red: {out}"
        );
        assert!(
            out.contains("\x1b[37m198.51.100.3→203.0.113.3"),
            "no org answer is white, not red: {out}"
        );
    }

    /// The networks our own resolvers answer through are on the shipped list, so
    /// their egress reads green: a row the config asks for must not look like a
    /// substitution. The list is what decides this, so the test reads `config.yml`
    /// itself — a token dropped from it turns a configured resolver red again.
    #[test]
    fn the_shipped_list_whitelists_our_resolvers_egress() {
        use dpi_core::probe::dns_avail::{DnsAvailReport, ProbeKey, ProbeKind};
        use std::collections::HashMap;

        let cfg = AppConfig::from_yaml_str(include_str!("../../../../data/config.yml"));
        let names = [("DNS Watch", "198.51.100.1"), ("Level 3", "198.51.100.2")];
        let mut report = DnsAvailReport {
            allowed: vec!["vk.ru".to_string()],
            udp_servers: names
                .iter()
                .map(|(name, addr)| (addr.to_string(), name.to_string(), 53))
                .collect(),
            all_names: names.iter().map(|(name, _)| name.to_string()).collect(),
            ..Default::default()
        };
        for (name, addr, egress, org) in [
            ("DNS Watch", "198.51.100.1", "203.0.113.1", "DE-FIRSTCOLO"),
            ("Level 3", "198.51.100.2", "203.0.113.2", "LEVEL3"),
        ] {
            let key = ProbeKey {
                kind: ProbeKind::Udp,
                addr: addr.to_string(),
                name: name.to_string(),
            };
            let mut dm = HashMap::new();
            dm.insert("vk.ru".to_string(), Some(10.0));
            report.raw.insert(key, dm);
            report.egress.insert(
                (addr.to_string(), name.to_string()),
                Some(egress.parse().unwrap()),
            );
            report.org_names.insert(egress.to_string(), org.to_string());
        }
        let out =
            render_dns_availability(&report, &cfg, &crate::i18n::get_messages(crate::i18n::Language::Ru));
        assert!(
            out.contains("\x1b[32m198.51.100.1→DE-FIRSTCOLO"),
            "DNS Watch answers through First Colo, and that is green: {out}"
        );
        assert!(
            out.contains("\x1b[32m198.51.100.2→LEVEL3"),
            "Level 3 answers through its own network, and that is green: {out}"
        );
    }

    /// `UNKNOWN` and `NO CA BUNDLE` name a failure the table cannot explain, so
    /// the block under it must spell out the reason — and only for those two.
    ///
    /// The failure mode: a report whose DoH endpoint was cut off by a cert chain
    /// that never reached a bundled root shows the badge and nothing else, which
    /// is what `--json` was needed for; a run whose failures are ordinary
    /// timeouts or a censor's reset grows a block for every row if the filter is
    /// written the other way round.
    #[test]
    fn unknown_and_no_ca_failures_are_spelled_out_under_the_table() {
        use dpi_core::classify::{Detail, DpiStatus};
        use dpi_core::probe::dns_avail::{DnsAvailReport, FailReason, ProbeKey, ProbeKind};
        use std::collections::HashMap;

        /// One DoH endpoint that answered none of the forbidden domains, with
        /// `reason` as its first failure.
        fn report_with(reason: FailReason) -> DnsAvailReport {
            let mut report = DnsAvailReport {
                forbidden: vec!["rutor.info".to_string()],
                doh_servers: vec![(
                    "https://dns.google/dns-query".to_string(),
                    "Google".to_string(),
                    443,
                )],
                all_names: vec!["Google".to_string()],
                ..Default::default()
            };
            let key = ProbeKey {
                kind: ProbeKind::DohWire,
                addr: "https://dns.google/dns-query".to_string(),
                name: "Google".to_string(),
            };
            let mut dm = HashMap::new();
            dm.insert("rutor.info".to_string(), None);
            report.raw.insert(key.clone(), dm);
            report.fail_reasons.insert(key, reason);
            report
        }

        let ru = crate::i18n::get_messages(crate::i18n::Language::Ru);
        let cfg = AppConfig::default();
        let no_ca = report_with(FailReason {
            status: DpiStatus::NoCa,
            detail: Detail::NoRootCa,
        });
        let out = render_dns_availability(&no_ca, &cfg, &ru);
        let heading = out
            .find(ru.dns_failure_details_title)
            .unwrap_or_else(|| panic!("the reason of a NO CA BUNDLE endpoint is not printed: {out}"));
        assert!(
            heading > out.find(ru.doh_min).unwrap_or(0),
            "the block belongs under the table, not above it: {out}"
        );
        assert!(
            out.contains("NO CA BUNDLE") && out.contains(&detail_text(&Detail::NoRootCa, ru.lang)),
            "the line names the endpoint's verdict and its localized reason: {out}"
        );
        assert!(
            out.contains("Google") && out.contains("[DoH]"),
            "the line identifies which endpoint failed: {out}"
        );

        let en = crate::i18n::get_messages(crate::i18n::Language::En);
        assert!(
            render_dns_availability(&no_ca, &cfg, &en).contains(en.dns_failure_details_title),
            "the heading follows --lang: {}",
            render_dns_availability(&no_ca, &cfg, &en)
        );

        for reason in [
            // An ordinary miss and a censor's reset: both tokens say what
            // happened, so neither belongs in the block.
            FailReason::timeout(),
            FailReason { status: DpiStatus::TlsRst, detail: Detail::RstHello },
            FailReason { status: DpiStatus::DnsFail, detail: Detail::DomainNotFound },
        ] {
            let other = report_with(reason.clone());
            let out = render_dns_availability(&other, &cfg, &ru);
            assert!(
                !out.contains(ru.dns_failure_details_title),
                "{:?} is not an UNKNOWN / NO CA BUNDLE failure, so it gets no block: {out}",
                reason.status
            );
        }
    }

    /// A `NO CA BUNDLE` endpoint is out of the availability denominators, so the
    /// footer under the table has to say so: the badge stays (the row did fail),
    /// but a reader comparing the rows with the summary's `N/M DoH` must see why
    /// one row is not in that count. The number is `stats.no_ca_bundle` — the
    /// same one `--json` carries — and a run that skipped nothing grows no note.
    #[test]
    fn a_skipped_no_ca_endpoint_is_named_under_the_table() {
        use dpi_core::probe::dns_avail::DnsAvailStats;

        let cfg = AppConfig::default();
        let ru = crate::i18n::get_messages(crate::i18n::Language::Ru);
        let report = DnsAvailReport {
            stats: DnsAvailStats { no_ca_bundle: 2, ..Default::default() },
            ..Default::default()
        };
        let out = render_dns_availability(&report, &cfg, &ru);
        assert!(
            out.contains(&ru.dns_no_ca_bundle_note.replace("{}", "2")),
            "the skipped endpoints and their count are named: {out}"
        );
        let clean = render_dns_availability(&DnsAvailReport::default(), &cfg, &ru);
        assert!(
            !clean.contains(&ru.dns_no_ca_bundle_note.replace("{}", "0")),
            "a run that skipped nothing gets no note: {clean}"
        );
    }

    /// Team Cymru egress org strings arrive from remote DNS TXT records: any
    /// terminal escape sequence inside them must be stripped before reaching
    /// the DNS availability table.
    #[test]
    fn egress_cymru_org_loses_peer_escapes() {
        use dpi_core::probe::dns_avail::{DnsAvailReport, ProbeKey, ProbeKind};
        use std::collections::HashMap;

        let mut report = DnsAvailReport {
            allowed: vec!["vk.ru".to_string()],
            udp_servers: vec![("198.51.100.1".to_string(), "Example".to_string(), 53)],
            all_names: vec!["Example".to_string()],
            ..Default::default()
        };
        let key = ProbeKey {
            kind: ProbeKind::Udp,
            addr: "198.51.100.1".to_string(),
            name: "Example".to_string(),
        };
        report.raw.insert(key, HashMap::from([("vk.ru".to_string(), Some(10.0))]));
        report.egress.insert(
            ("198.51.100.1".to_string(), "Example".to_string()),
            Some("203.0.113.1".parse().unwrap()),
        );
        report.org_names.insert(
            "203.0.113.1".to_string(),
            "GOO\x1b]0;PWNED\x07GLE\x1b[?25l - Google LLC".to_string(),
        );

        let out = render_dns_availability(
            &report,
            &AppConfig::default(),
            &crate::i18n::get_messages(crate::i18n::Language::En),
        );
        assert!(!out.contains("PWNED"), "OSC payload stripped: {out:?}");
        assert!(!out.contains("\x1b]"), "no OSC sequence survives: {out:?}");
        assert!(!out.contains("\x1b[?25l"), "no cursor-hide CSI survives: {out:?}");
        assert!(
            out.contains("\x1b[32m198.51.100.1→GOOGLE"),
            "sanitized org still renders cleanly and matches whitelist: {out}"
        );
    }

    /// Endpoints under the same provider must keep their configured insertion
    /// order so multi-endpoint cells line up consistently across columns.
    #[test]
    fn group_addrs_by_name_preserves_endpoint_order() {
        let servers = vec![
            ("192.0.2.2".to_string(), "Alpha".to_string(), 53),
            ("198.51.100.1".to_string(), "Beta".to_string(), 53),
            ("192.0.2.1".to_string(), "Alpha".to_string(), 5353),
        ];
        let grouped = group_addrs_by_name(&servers);
        assert_eq!(grouped.get("Alpha").map(Vec::as_slice), Some(["192.0.2.2", "192.0.2.1"].as_slice()));
        assert_eq!(grouped.get("Beta").map(Vec::as_slice), Some(["198.51.100.1"].as_slice()));
        assert!(!grouped.contains_key("Gamma"));
    }
}
