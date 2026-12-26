//! Whether a local DPI-bypass tool takes *this* process's traffic.
//!
//! The Keenetic package (`nfqws2-keenetic`) hooks `mangle POSTROUTING` and
//! `PREROUTING` on the provider interface, and it decides a packet's fate by
//! three things that have nothing to do with the destination: the interface it
//! leaves by, the mark the access policy left on its connection, and the
//! address family it belongs to. Two probes of the same host can therefore end
//! up in different worlds — one queued to the desync, one going straight out —
//! and a report that does not say which world it measured is unreadable.
//!
//! Everything here is read from the tool's own state, never guessed:
//!
//! * `/opt/etc/nfqws2/nfqws2.conf.run` — what the init script resolved on
//!   start: the queue number, the policy it looks for, the interfaces it hooked,
//!   the ports it queues, and whether the IPv6 half is on at all;
//! * `/opt/var/run/nfqws2.pid` — liveness;
//! * `/proc/net/netfilter/nfnetlink_queue` — that the queue is actually bound;
//! * `/proc/net/route` and `/proc/net/ipv6_route` — the interface our own
//!   traffic leaves by, one file per address family;
//! * `/proc/net/nf_conntrack` — the `ctmark` of our own flow, where the
//!   policy's `CONNMARK --set-xmark` shows up.
//!
//! The queue's packet counter is deliberately *not* used as evidence: measured
//! on a Keenetic, its idle rate is around 97 packets/s of other people's
//! traffic, so five probes of our own are indistinguishable from the noise and
//! the verdict flickered between runs. The mark is per-flow and exact; the
//! port and interface coverage is static configuration. Together they answer
//! the question without a coin flip.
//!
//! Nothing is written anywhere, and the only packets sent are the SYNs of one
//! or two TCP connections to the caller's target — the same first packet the
//! tests send.

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use super::is_tun_name;

/// The mark the package stamps on connections its access policy leaves alone
/// (`MARK_EXCLUDE` in `etc/init.d/common`): the first packet of such a
/// connection is marked and returned *above* the queue, so the desync never
/// sees it.
pub const MARK_EXCLUDE: u32 = 0x2000_0000;

const CONF_RUN: &str = "/opt/etc/nfqws2/nfqws2.conf.run";
/// The install's own config, where the working modes are defined.
const CONF: &str = "/opt/etc/nfqws2/nfqws2.conf";
const PIDFILE: &str = "/opt/var/run/nfqws2.pid";
const ROUTE_PROC: &str = "/proc/net/route";
const ROUTE6_PROC: &str = "/proc/net/ipv6_route";
const QUEUE_PROC: &str = "/proc/net/netfilter/nfnetlink_queue";
const CONNTRACK_PROC: &str = "/proc/net/nf_conntrack";

/// How long a probe connect is allowed to sit before the next attempt. Below
/// the kernel's initial retransmit timeout, so a probe is one SYN and no retry.
const PROBE_WAIT: Duration = Duration::from_millis(150);
/// Attempts to get a readable mark: the first entry can be missed while the
/// connection is still being created.
const PROBE_ATTEMPTS: usize = 2;

/// One reason the package does not process the detector's own traffic. The
/// answer is a list of these rather than a single value: the reasons are
/// independent, and a reader who fixes one only to meet the next has paid a
/// round trip for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The access policy excluded our connection before the queue.
    Excluded,
    /// Our traffic leaves by an interface the rules were not attached to — a
    /// second uplink. The common case on a router that routes its own traffic
    /// somewhere else.
    Interface,
    /// Our traffic leaves through a tunnel interface (`is_tun_name`) rather
    /// than an interface the rules were attached to — determined from the
    /// chosen bind interface or a per-destination lookup in `/proc/net/route`
    /// (`/proc/net/ipv6_route`), so a per-destination VPN route is caught even
    /// when the default route still points at the provider.
    Tunnel,
    /// A port the tests speak is not covered. Named per port and per side,
    /// because a reader has to add it in the right place.
    Port { port: u16, missing: Missing },
    /// Our traffic is IPv6 and the package installs no IPv6 rules at all
    /// (`IPV6_ENABLED=0`). The v4 rules can be perfect and this still holds.
    Ipv6,
    /// The rules take our traffic, but every profile that could take it filters
    /// by lists, so a run's numbers are a mixture of bypassed and unbypassed —
    /// or, for a target on no list at all, no desync. Nothing is broken; this is
    /// a property of the strategy. The entry carries the config lines that drop
    /// those filters for a test, because that is what a reader has to paste.
    ListRecipe { fixes: Vec<ListFix> },
    /// The same, for a filter written in no config variable the detector can
    /// name: the profile and the option are pointed at instead.
    ListNamed { profile: String, option: String },
}

/// Where a test port is missing. A reader has to add it in the right place, and
/// the two places are edited differently: the package's queue list or the
/// strategy's own filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    /// The package does not queue it (`TCP_PORTS`), so the kernel never sends it
    /// to the queue.
    Queue,
    /// The package queues it, but no acting profile takes it — the connection
    /// falls through every profile and goes out untouched.
    Filters,
    /// Neither side has it.
    Both,
}

/// One line of the test recipe: what to do with one config variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListFix {
    /// Set the variable to this value — its own value minus the positive lists.
    /// The value is a single line, so pasting it back is a one-line edit.
    Assign { variable: String, value: String },
    /// The variable holds a whole strategy over several profiles: pasting it
    /// back would be a page of text, not advice, so the entry names the options
    /// to drop from it instead.
    Drop { variable: String, options: Vec<String> },
}

/// The check itself did not complete. Not a `Problem`: these are not things to
/// fix in the package's config, they are the reasons the list above is shorter
/// than the truth, or empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unchecked {
    /// The package's resolved config could not be read, so nothing is known
    /// about its rules.
    Config,
    /// The package is running but nothing is bound to its queue.
    Queue,
    /// The interface our own traffic leaves by could not be determined, so
    /// coverage by interface cannot be judged.
    Route,
}

/// Address family a run uses. The package covers the two with separate rules,
/// so the verdict has to be asked for one of them by name: an IPv6 run must not
/// be judged by what the v4 rules do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// The state of the `nfqws2` package on this device, as far as it concerns the
/// detector's own traffic. Everything the notice can name is here; the queue
/// number and the connection mark stay inside — they decide the answer, they
/// are not something to show a reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intercept {
    /// Every reason that holds, in the order a reader should fix them.
    pub problems: Vec<Problem>,
    /// Non-empty when the check itself did not complete, so the list above is
    /// shorter than the truth or empty. Never a reason on the list: nothing in
    /// the package's config is wrong about it.
    pub unchecked: Vec<Unchecked>,
    /// The policy the package looks for (`POLICY_NAME`), when its config names
    /// one. `None` means the policy part of the verdict is unknown.
    pub policy: Option<String>,
    /// Interfaces the rules were attached to (`ISP_INTERFACE`, space separated).
    pub rules_interfaces: Vec<String>,
    /// The interface our own traffic leaves by — the chosen bind interface when
    /// one is active, or the longest-prefix match for the target in the routing
    /// table (falling back to the family's default route when no target was
    /// given).
    pub our_interface: Option<String>,
}

/// The facts the judgement rests on. Gathered before it so the judgement itself
/// can be tested without a router under it.
#[derive(Debug, Default)]
struct Facts {
    /// The run is IPv6.
    v6: bool,
    /// The package installs IPv6 rules at all (`IPV6_ENABLED`).
    ipv6_enabled: bool,
    /// Something is bound to the package's queue.
    queue_bound: bool,
    /// Interfaces the rules were attached to.
    rules_interfaces: Vec<String>,
    /// The interface our own traffic leaves by, when the route is known.
    our_interface: Option<String>,
    /// The kernel marked our connection as excluded by the access policy.
    excluded: bool,
    /// Ports the package queues (`TCP_PORTS`), kept as the raw spec to avoid
    /// expanding large ranges like `1-65535` into a vector.
    tcp_ports: String,
    /// The test ports no acting profile takes.
    untaken: Vec<u16>,
    /// Config lines that drop the lists which can filter a run.
    list_fixes: Vec<ListFix>,
    /// List options that live in no variable the detector can name, with the
    /// profile each one sits in.
    list_unnamed: Vec<(String, String)>,
}

/// What the facts mean. Every reason that holds is collected rather than the
/// first one returned: they are independent, and a reader who fixes one only to
/// meet the next has paid a round trip for it.
///
/// Ordered the way they are fixed — the policy decides above the queue, then
/// the config that keeps the queue from seeing us, then the strategy's filter.
fn judge(facts: &Facts) -> (Vec<Problem>, Vec<Unchecked>) {
    let mut problems = Vec::new();
    let mut unchecked = Vec::new();

    if facts.excluded {
        // The policy stamps the mark on the first packet, above the queue:
        // whatever the rules say about the port and the interface, this
        // connection never reaches them. The config is still reported beside it
        // — the exclusion is fixed in the policy, and the next problem is
        // waiting behind it.
        problems.push(Problem::Excluded);
    }
    if !facts.queue_bound {
        // Running, but nothing is listening on its queue: our packets would be
        // accepted straight back out, which is not "processed". Said as well as
        // the config, not instead of it: the usual cause is a service that has
        // not finished starting, and the config problems would still be there
        // after the restart.
        unchecked.push(Unchecked::Queue);
    }
    if facts.v6 && !facts.ipv6_enabled {
        // The v4 rules can be perfect and this still holds: with IPV6_ENABLED=0
        // the init script installs no ip6tables rules at all.
        problems.push(Problem::Ipv6);
    }
    match facts.our_interface.as_deref() {
        // Without knowing where our traffic leaves by, coverage by interface
        // cannot be judged at all.
        None => unchecked.push(Unchecked::Route),
        Some(ours) if !facts.rules_interfaces.iter().any(|rules| rules == ours) => {
            // Same outcome either way, different advice: a tunnel is a routing
            // decision, another provider interface is a configuration one.
            problems.push(if is_tun_name(ours) { Problem::Tunnel } else { Problem::Interface });
        }
        Some(_) => {}
    }
    // The tests speak HTTP on 80 and TLS on 443, and both have to get through:
    // the package queues what `TCP_PORTS` names, and some profile has to take
    // the port. Each side is reported on its own, because that is what tells a
    // reader where to add it.
    for port in TEST_PORTS {
        let missing = match (
            ports_contain(&facts.tcp_ports, port),
            !facts.untaken.contains(&port),
        ) {
            (true, true) => None,
            (false, false) => Some(Missing::Both),
            (false, true) => Some(Missing::Queue),
            (true, false) => Some(Missing::Filters),
        };
        if let Some(missing) = missing {
            problems.push(Problem::Port { port, missing });
        }
    }
    if !facts.list_fixes.is_empty() {
        // Interception is fine; the strategy is what decides which targets get
        // the desync. The recipe, not the concept, is what a reader can act on.
        problems.push(Problem::ListRecipe { fixes: facts.list_fixes.clone() });
    }
    for (profile, option) in &facts.list_unnamed {
        problems.push(Problem::ListNamed { profile: profile.clone(), option: option.clone() });
    }
    (problems, unchecked)
}

/// Measures how the `nfqws2` package treats a connection of `family` to
/// `target`.
///
/// `None` when the package is not running on this device — there is nothing to
/// say about interception, and the caller says nothing.
///
/// `target` is optional and only feeds the mark probe: a run whose family has
/// no address for the chosen domain still gets a verdict from the package's own
/// configuration, which is the half that says whether that family is covered at
/// all. The caller resolves addresses — `net/` does not reach into `dns/`.
pub async fn nfqws2(family: Family, target: Option<SocketAddr>) -> Option<Intercept> {
    let v6 = family == Family::V6;
    // Every read below is a blocking `/proc` or flash read, and this runs on the
    // single-threaded runtime the TUI draws on, so each group of reads is handed
    // to the blocking pool. A join error means the runtime is shutting down, and
    // the value it falls back to is the same "cannot tell" the readers already
    // answer with.
    let (pid, our_interface) = tokio::task::spawn_blocking(move || {
        let pid = pidfile_pid()?;
        // Where our traffic actually goes for this target, then the tunnel
        // question answers itself: a per-destination route into a VPN leaves the
        // interface the rules were hooked to. A chosen interface outranks the
        // route table: the device bind is what the probes leave through, and it
        // decides the egress whatever the table says.
        let our_interface = match crate::net::bind::target() {
            Some(chosen) => Some(chosen.name),
            None => match target {
                Some(target) => route_interface_for(target.ip()),
                None => route_interface_for(if v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }),
            },
        };
        Some((pid, our_interface))
    })
    .await
    .ok()
    .flatten()?;
    let Some((conf, queue_is_bound)) = tokio::task::spawn_blocking(|| {
        conf_run().map(|conf| {
            // The queue's liveness is read from the same `/proc` tree, so it is
            // gathered in the same blocking hop.
            let bound = conf.queue.is_some_and(queue_bound);
            (conf, bound)
        })
    })
    .await
    .ok()
    .flatten()
    else {
        // The package is up but its resolved config is unreadable: say so
        // rather than claim a verdict the numbers do not support.
        return Some(Intercept {
            problems: Vec::new(),
            unchecked: vec![Unchecked::Config],
            policy: None,
            rules_interfaces: Vec::new(),
            our_interface,
        });
    };

    let flow = match target {
        Some(target) => probe_flow(target).await,
        None => Flow::default(),
    };
    // The strategy comes from the live argv and the recipe from the config: two
    // more file reads, in one hop. An argv that cannot be read already answers
    // with `Strategy::default()`, so a join error answers the same way.
    let (strategy, list_fixes, list_unnamed) = tokio::task::spawn_blocking(move || {
        let strategy = strategy(pid);
        // The recipe needs the config the service was started from; without it
        // the options are still named, just not resolved to a variable.
        let (list_fixes, list_unnamed) = match std::fs::read_to_string(CONF) {
            Ok(conf) => {
                let mut flat: Vec<String> = Vec::new();
                for (_, option) in &strategy.lists {
                    if !flat.contains(option) {
                        flat.push(option.clone());
                    }
                }
                let (fixes, unnamed) = list_fixes(&conf, &flat);
                let named = unnamed
                    .into_iter()
                    .map(|option| {
                        let profile = strategy
                            .lists
                            .iter()
                            .find(|(_, held)| *held == option)
                            .map(|(profile, _)| profile.clone())
                            .unwrap_or_default();
                        (profile, option)
                    })
                    .collect();
                (fixes, named)
            }
            Err(_) => (Vec::new(), strategy.lists.clone()),
        };
        (strategy, list_fixes, list_unnamed)
    })
    .await
    .unwrap_or_else(|_| (Strategy::default(), Vec::new(), Vec::new()));
    let facts = Facts {
        v6,
        ipv6_enabled: conf.ipv6_enabled,
        queue_bound: queue_is_bound,
        rules_interfaces: conf.interfaces,
        our_interface,
        excluded: flow.mark == Some(MARK_EXCLUDE),
        tcp_ports: conf.ports,
        untaken: strategy.untaken,
        list_fixes,
        list_unnamed,
    };
    let (problems, unchecked) = judge(&facts);
    Some(Intercept {
        problems,
        unchecked,
        policy: conf.policy,
        rules_interfaces: facts.rules_interfaces,
        our_interface: facts.our_interface,
    })
}

/// What the kernel says about the probe's own connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Flow {
    /// `ctmark`, when the entry had one.
    mark: Option<u32>,
}

/// Binds a probe socket to the chosen Linux device when active, returning
/// `true` if `SO_BINDTODEVICE` succeeded.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_probe_device(
    socket: &tokio::net::TcpSocket,
    chosen: Option<&crate::net::bind::BindTarget>,
) -> bool {
    chosen.is_some_and(|c| c.device && socket.bind_device(Some(c.name.as_bytes())).is_ok())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn bind_probe_device(
    _socket: &tokio::net::TcpSocket,
    _chosen: Option<&crate::net::bind::BindTarget>,
) -> bool {
    false
}

/// Opens a probe connection and reads its own record back.
///
/// A failed or blocked connection is fine: the mark is set on the first packet,
/// so the answer does not depend on the handshake completing. The socket's
/// family is the target's: an IPv6 run must be judged by the IPv6 path, which
/// the package covers separately. Honors the active `--iface` bind target so
/// the SYN takes the same egress interface as the probes themselves.
async fn probe_flow(target: SocketAddr) -> Flow {
    let chosen = crate::net::bind::target();
    for _ in 0..PROBE_ATTEMPTS {
        let v6 = target.is_ipv6();
        let Ok(socket) = (if v6 {
            tokio::net::TcpSocket::new_v6()
        } else {
            tokio::net::TcpSocket::new_v4()
        }) else {
            return Flow::default();
        };
        let device_bound = bind_probe_device(&socket, chosen.as_ref());
        let bind = if device_bound {
            None
        } else {
            chosen.as_ref().and_then(|c| c.local(&target))
        }
        .unwrap_or_else(|| {
            if v6 {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            }
        });
        if socket.bind(bind).is_err() {
            return Flow::default();
        }
        let Ok(local) = socket.local_addr() else {
            return Flow::default();
        };
        let _ = tokio::time::timeout(PROBE_WAIT, socket.connect(target)).await;
        // The scan below reads the whole conntrack table, and this is the thread
        // the TUI draws on: the read goes to the blocking pool like the other
        // `/proc` readers in this module.
        let mark = tokio::task::spawn_blocking(move || conntrack_mark(local.port(), target))
            .await
            .ok()
            .flatten();
        if let Some(mark) = mark {
            return Flow { mark: Some(mark) };
        }
    }
    Flow::default()
}

/// The pid of the package's process, when its pidfile names a live one.
fn pidfile_pid() -> Option<u32> {
    let text = std::fs::read_to_string(PIDFILE).ok()?;
    let pid: String = text.trim().chars().filter(char::is_ascii_digit).collect();
    let pid = pid.parse::<u32>().ok()?;
    std::path::Path::new(&format!("/proc/{pid}")).exists().then_some(pid)
}

/// The ports the detector's tests speak: HTTP on 80 and TLS on 443. The DNS test
/// also reaches resolvers on 853, but DoT is a side road — a run's numbers are
/// made on 80 and 443, and a notice about 853 says nothing about them.
const TEST_PORTS: [u16; 2] = [80, 443];

/// The variable the package's own mode lives in, and the mode that drops the
/// list filtering: `MODE_ALL` is "everything the exclude lists do not cover",
/// which is what a test wants.
const MODE_VARIABLE: &str = "NFQWS_EXTRA_ARGS";
const MODE_ALL: &str = "$MODE_ALL";

/// What the running strategy does to a test run: the positive lists that stand
/// between the tests and the desync, and the ports nothing takes.
#[derive(Debug, Default)]
struct Strategy {
    /// Every list that filters *all* the acting profiles able to take one of
    /// the test ports, each with the profile it is written in. Empty when some
    /// profile takes the port without a list — then no host can be turned away
    /// from the desync, whatever the lists of the other profiles say.
    lists: Vec<(String, String)>,
    /// The test ports no acting profile takes, so nothing desyncs them.
    untaken: Vec<u16>,
}

/// What the running strategy does to a web run's traffic.
///
/// Read from the live argv rather than the config: the config holds
/// `NFQWS_EXTRA_ARGS="$MODE_AUTO"`, and it is the argv that shows what that
/// expanded to — plus whatever a custom strategy added on its own, which is the
/// only place a hand-written `--ipset` appears at all. Nothing is written and no
/// packet is sent for this: it is one small file.
fn strategy(pid: u32) -> Strategy {
    let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return Strategy::default();
    };
    let args: Vec<String> = raw
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    strategy_in(&args)
}

/// The parsing half of [`strategy`], on an argv in memory.
///
/// The package's argument model has profiles: `--new` ends one and starts the
/// next, the `--filter-*` options that follow are the profile's own filters and
/// they all have to match (a `--filter-tcp=443 --filter-l7=tls` profile takes
/// TLS on 443, nothing else). Profiles are tried in order and the first one that
/// matches a connection handles it, so the question is asked per test port: a
/// profile can take one of them without taking the other.
///
/// A profile with a positive list takes only the hosts that list names, and a
/// host outside it falls through to the next matching profile ("если имя хоста
/// удовлетворяет листам, выбирается этот профиль. иначе идет переход к
/// следующему" — the package's `docs/readme.md`). So a run is a mixture only
/// when *every* profile that takes the port is filtered by a list: a custom
/// strategy narrowed to its own domains ahead of the main one leaves the web
/// targets to the main strategy, which desyncs all of them. What the recipe has
/// to name in the other case is all of those lists — a host turned away by one
/// falls to the next, so dropping a single list changes nothing.
fn strategy_in(args: &[String]) -> Strategy {
    let profiles = profiles(args);
    let mut lists: Vec<(String, String)> = Vec::new();
    let mut untaken = Vec::new();
    for port in TEST_PORTS {
        let taking: Vec<&Profile> = profiles
            .iter()
            .filter(|profile| profile.acts && takes_port(&profile.filters, port))
            .collect();
        if taking.is_empty() {
            untaken.push(port);
            continue;
        }
        if taking.iter().any(|profile| profile.list_options.is_empty()) {
            // One of them takes every host that reaches it, so the desync is
            // not a question of which host a test names.
            continue;
        }
        for profile in taking {
            let label = profile_label(&profile.filters);
            for option in &profile.list_options {
                let pair = (label.clone(), option.clone());
                if !lists.contains(&pair) {
                    lists.push(pair);
                }
            }
        }
    }
    Strategy { lists, untaken }
}

/// The config lines that drop a profile's positive lists for a test.
///
/// Built from the config rather than described: a reader pastes a variable and
/// the value it should hold, the way the package's own instructions do. The
/// value is the variable's current one minus the positive list options, so
/// everything else it carries — the exclude lists, the desyncs — stays.
///
/// The second half is the options that live in no variable the detector can
/// name: a hand-run argv, or a config that changed after the service started.
fn list_fixes(conf: &str, options: &[String]) -> (Vec<ListFix>, Vec<String>) {
    let variables = conf_variables(conf);
    // Per variable, the options that have to leave it. An option can be written
    // in several variables and appears in the argv once per variable, so the
    // recipe is built per variable rather than per option.
    let mut per_variable: Vec<(String, Vec<String>)> = Vec::new();
    let mut unnamed = Vec::new();
    for option in options {
        let sources = list_sources_in_vars(&variables, option);
        if sources.is_empty() {
            // A hand-run argv, or a config that changed after the service
            // started: the option is named, but no recipe is invented for it.
            unnamed.push(option.clone());
            continue;
        }
        for source in sources {
            match source {
                // Handled below, on the variable's own value rather than on
                // where the lists landed in the argv.
                ListSource::Mode => {}
                ListSource::Variable(name) => {
                    match per_variable.iter_mut().find(|(variable, _)| *variable == name) {
                        Some((_, held)) => {
                            if !held.contains(option) {
                                held.push(option.clone());
                            }
                        }
                        None => per_variable.push((name, vec![option.clone()])),
                    }
                }
            }
        }
    }
    let mut fixes = Vec::new();
    for (name, held) in per_variable {
        let current = variables
            .iter()
            .find(|(variable, _)| *variable == name)
            .map(|(_, value)| value.as_str())
            .unwrap_or_default();
        if current.contains('\n') {
            // A value written over several lines is a strategy: several profiles,
            // their filters and their desyncs. Handing that back is not advice,
            // so the entry names what to drop instead.
            fixes.push(ListFix::Drop { variable: name, options: held });
            continue;
        }
        let value = current
            .split_whitespace()
            // A one-line value still carries the shell's line continuations when
            // the config broke it; they are not part of what the variable holds.
            .filter(|token| *token != "\\")
            .filter(|token| !held.iter().any(|option| option == token))
            .collect::<Vec<_>>()
            .join(" ");
        fixes.push(ListFix::Assign { variable: name, value });
    }
    // The mode is checked on its own value rather than on which profile its lists
    // reached: with `MODE_AUTO` the package hands a connection to the auto-list
    // profile as soon as it knows the host, which changes what a run measures
    // even where the argv does not show the lists — and a strategy built on
    // `MODE_ALL` is the one a test is meant to measure.
    let mode_value = variables
        .iter()
        .find(|(name, _)| name == MODE_VARIABLE)
        .map(|(_, value)| value.trim());
    if mode_value != Some(MODE_ALL) {
        fixes.push(ListFix::Assign {
            variable: MODE_VARIABLE.to_string(),
            value: MODE_ALL.to_string(),
        });
    }
    (fixes, unnamed)
}

/// A profile's filters as the argv spells them, without the `--filter-` prefix:
/// `tcp=443 l7=tls`. Tokens, not prose, so nothing here needs a translation.
fn profile_label(filters: &[String]) -> String {
    filters
        .iter()
        .map(|filter| filter.trim_start_matches("--filter-"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One profile of the argument model.
#[derive(Debug, Default)]
struct Profile {
    filters: Vec<String>,
    /// The positive hostlist or ipset options the profile carries, in the order
    /// they are written. A profile can have several (`--hostlist` beside
    /// `--hostlist-auto` is the stock layout), and each of them narrows what
    /// the profile takes.
    list_options: Vec<String>,
    /// Carries at least one `--lua-desync` instance.
    ///
    /// A profile without one does nothing to a packet, whatever its filters
    /// say: processing walks a profile's instances (`docs/readme.md`), and the
    /// package appends the mode's lists as a profile of their own whenever the
    /// strategy variables are empty — a profile that would otherwise look like
    /// it filters web traffic by a list while sending nothing through it.
    acts: bool,
}

/// Splits an argv into profiles on `--new`. Options before the first `--new`
/// are the first profile, which is also where the daemon's own options sit.
fn profiles(args: &[String]) -> Vec<Profile> {
    let mut profiles = vec![Profile::default()];
    for arg in args {
        if arg == "--new" {
            profiles.push(Profile::default());
            continue;
        }
        let profile = profiles.last_mut().expect("at least one profile");
        if arg.starts_with("--filter-") {
            profile.filters.push(arg.clone());
        } else if arg.starts_with("--lua-desync") {
            profile.acts = true;
        } else if is_list_filter(arg) {
            profile.list_options.push(arg.clone());
        }
    }
    profiles
}

/// Whether a profile's filters would take a connection to `port` — what a web
/// test sends, and what the package's own `TCP_PORTS` has to queue as well.
///
/// A profile with no filters of its own takes everything. Ports and L7 are
/// required to match when they are stated; a UDP-only filter is a different
/// protocol from what the tests use.
fn takes_port(filters: &[String], port: u16) -> bool {
    let mut tcp = false;
    let mut taken = false;
    let mut udp_only = false;
    let mut l7 = false;
    let mut web_l7 = false;
    for filter in filters {
        if let Some(ports) = filter.strip_prefix("--filter-tcp=") {
            tcp = true;
            taken |= ports_contain(ports, port);
        } else if let Some(udp_ports) = filter.strip_prefix("--filter-udp=") {
            udp_only |= udp_ports.trim() != "0";
        } else if let Some(names) = filter.strip_prefix("--filter-l7=") {
            l7 = true;
            web_l7 |= names.split(',').any(|name| matches!(name.trim(), "tls" | "http"));
        }
    }
    if udp_only && !tcp {
        return false;
    }
    if tcp && !taken {
        return false;
    }
    if l7 && !web_l7 {
        return false;
    }
    true
}

/// A *positive* list filter: the exclusions only ever widen what is desynced,
/// and `--ipset-ip=0.0.0.0` is how a strategy says "no single addresses".
fn is_list_filter(arg: &str) -> bool {
    if arg.starts_with("--hostlist-exclude=") || arg.starts_with("--ipset-exclude=") {
        return false;
    }
    if let Some(ip) = arg.strip_prefix("--ipset-ip=") {
        return !matches!(ip, "0.0.0.0" | "::");
    }
    ["--hostlist=", "--hostlist-auto=", "--hostlist-domains=", "--ipset="]
        .iter()
        .any(|prefix| arg.starts_with(prefix))
}

/// Where the option that carries a list comes from.
///
/// The argv alone does not say: the init script appends the mode's lists to the
/// web profile and the ipset lists to profiles of their own, so an option
/// visible in a profile may be written in no profile at all. Reading the config
/// back is what tells them apart.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ListSource {
    /// A value the config's `MODE_*` lines define (`MODE_LIST`, `MODE_ALL`,
    /// `MODE_AUTO`). Switching the mode is the test recipe: replacing
    /// `MODE_AUTO`/`MODE_LIST` with `MODE_ALL` drops exactly this filter, which
    /// is what the package ships for "everything except the exclude list".
    Mode,
    /// A variable of the config's strategy (`NFQWS_ARGS_IPSET`, `NFQWS_ARGS`,
    /// …) — one whose value carries the option, and therefore one to edit.
    Variable(String),
}

/// The variables the init script assembles the argv from, in the order it
/// appends them. A list filter sits in one of them, and naming it is the
/// difference between "edit this variable" and "search the whole strategy".
const STRATEGY_VARIABLES: [&str; 7] = [
    "NFQWS_ARGS_CUSTOM",
    "NFQWS_ARGS_UDP",
    "NFQWS_ARGS_QUIC",
    "NFQWS_ARGS_IPSET",
    "NFQWS_ARGS",
    "NFQWS_EXTRA_ARGS",
    "NFQWS_BASE_ARGS",
];

/// Every variable in `variables` that carries `option`, in the order the init
/// script appends them.
///
/// Every one of them, not the first: an option written in two variables appears
/// in the argv twice, and dropping it from one leaves the other filtering.
fn list_sources_in_vars(variables: &[(String, String)], option: &str) -> Vec<ListSource> {
    let Some((_, value)) = option.split_once('=') else {
        return Vec::new();
    };
    if value.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // A mode first: the same list can be written in a variable and referenced
    // by the mode, and the mode is the cheaper thing for a reader to change.
    if variables.iter().any(|(name, text)| name.starts_with("MODE_") && text.contains(value)) {
        out.push(ListSource::Mode);
    }
    for key in STRATEGY_VARIABLES {
        if variables.iter().any(|(name, text)| name == key && text.contains(value)) {
            out.push(ListSource::Variable(key.to_string()));
        }
    }
    out
}

#[cfg(test)]
fn list_sources_in(conf: &str, option: &str) -> Vec<ListSource> {
    list_sources_in_vars(&conf_variables(conf), option)
}

/// Byte index of the first unescaped `"` in a single line of a double-quoted
/// shell value. A trailing `\` at the end of a line is a line continuation and
/// does not escape the first character of the following line.
fn find_unescaped_dquote(s: &str) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(idx);
        }
    }
    None
}

/// The `KEY=value` pairs of the shell-sourced config.
///
/// A value may run over several lines: `NFQWS_ARGS` holds every desync of a
/// strategy and is never a single line, and a double- or single-quoted value is
/// closed by its matching unescaped quote rather than by the newline.
fn conf_variables(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let rest = rest.trim();
        let value = if let Some(after) = rest.strip_prefix('"') {
            if let Some(end) = find_unescaped_dquote(after) {
                after[..end].to_string()
            } else {
                let mut acc = after.to_string();
                for next in lines.by_ref() {
                    acc.push('\n');
                    if let Some(end) = find_unescaped_dquote(next) {
                        acc.push_str(&next[..end]);
                        break;
                    }
                    acc.push_str(next);
                }
                acc
            }
        } else if let Some(after) = rest.strip_prefix('\'') {
            if let Some(end) = after.find('\'') {
                after[..end].to_string()
            } else {
                let mut acc = after.to_string();
                for next in lines.by_ref() {
                    acc.push('\n');
                    if let Some(end) = next.find('\'') {
                        acc.push_str(&next[..end]);
                        break;
                    }
                    acc.push_str(next);
                }
                acc
            }
        } else {
            rest.to_string()
        };
        out.push((key.to_string(), value));
    }
    out
}

/// The resolved config the init script writes: `KEY=value` or `KEY="value"`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ConfRun {
    queue: Option<u32>,
    /// The access policy the package looks for (`POLICY_NAME`).
    policy: Option<String>,
    /// Interfaces the rules were attached to (`ISP_INTERFACE`, space separated).
    interfaces: Vec<String>,
    /// Destination ports specification (`TCP_PORTS`, `80,443` or `590:600`).
    ports: String,
    /// `IPV6_ENABLED`: with it off, the init script installs no ip6tables rules
    /// and IPv6 traffic goes out untouched no matter what the v4 side does.
    ipv6_enabled: bool,
}

fn conf_run() -> Option<ConfRun> {
    let text = std::fs::read_to_string(CONF_RUN).ok()?;
    Some(parse_conf_run(&text))
}

/// Reads the values this module needs out of the shell-sourced config.
fn parse_conf_run(text: &str) -> ConfRun {
    let mut conf = ConfRun::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        match key.trim() {
            "NFQUEUE_NUM" => conf.queue = value.parse::<u32>().ok(),
            "IPV6_ENABLED" => conf.ipv6_enabled = value.trim() != "0" && !value.trim().is_empty(),
            "POLICY_NAME" => conf.policy = (!value.is_empty()).then(|| value.to_string()),
            "ISP_INTERFACE" => {
                conf.interfaces = value.split_whitespace().map(str::to_string).collect();
            }
            "TCP_PORTS" => conf.ports = value.to_string(),
            _ => {}
        }
    }
    conf
}

/// Whether `port` is covered by a port list like `80,443,2053`, `590:600`, or
/// `1000-65535`, without expanding ranges into a vector.
fn ports_contain(spec: &str, port: u16) -> bool {
    spec.split(',').any(|part| {
        let part = part.trim();
        if let Some((from, to)) = part.split_once([':', '-']) {
            matches!(
                (from.trim().parse::<u16>(), to.trim().parse::<u16>()),
                (Ok(from), Ok(to)) if (from..=to).contains(&port)
            )
        } else {
            part.parse::<u16>() == Ok(port)
        }
    })
}

/// Whether the package bound its queue: one line per bound queue, and the queue
/// number is the first field.
fn queue_bound(queue: u32) -> bool {
    let Ok(text) = std::fs::read_to_string(QUEUE_PROC) else {
        return false;
    };
    queue_lines_contain(&text, queue)
}

/// The parsing half of [`queue_bound`], on a table in memory.
fn queue_lines_contain(table: &str, queue: u32) -> bool {
    table.lines().any(|line| {
        line.split_whitespace().next().and_then(|q| q.parse::<u32>().ok()) == Some(queue)
    })
}

/// The interface our traffic to `target` will leave by.
///
/// A route lookup, not the default route: a VPN is often reached by a
/// per-destination route (`1.1.1.1 dev tun0`), and the default route still
/// points at the provider in that case. Both files below hold the main table,
/// the one our own traffic uses.
///
/// Not covered: policy routing (`ip rule` with a fwmark selecting another
/// table) and the `local` table, so a lookup here can disagree with
/// `ip route get` for the router's own addresses. Those are not the cases a
/// probe of a remote host meets.
fn route_interface_for(target: IpAddr) -> Option<String> {
    match target {
        IpAddr::V4(ip) => {
            let text = std::fs::read_to_string(ROUTE_PROC).ok()?;
            route_lookup_v4(&text, ip)
        }
        IpAddr::V6(ip) => {
            let text = std::fs::read_to_string(ROUTE6_PROC).ok()?;
            route_lookup_v6(&text, ip)
        }
    }
}

/// Longest-prefix match in `/proc/net/route`, sharing the row parser with
/// [`super::os`]. Ties on prefix length go to the lower metric, as the kernel
/// does.
fn route_lookup_v4(table: &str, target: Ipv4Addr) -> Option<String> {
    let ip = u32::from_be_bytes(target.octets());
    let mut best: Option<(u32, u32, &str)> = None;
    for route in super::os::parse_proc_routes_v4(table) {
        if ip & route.mask != route.destination {
            continue;
        }
        let prefix = route.mask.count_ones();
        let better = match best {
            None => true,
            Some((best_prefix, best_metric, _)) => {
                prefix > best_prefix || (prefix == best_prefix && route.metric < best_metric)
            }
        };
        if better {
            best = Some((prefix, route.metric, route.iface));
        }
    }
    best.map(|(_, _, iface)| iface.to_string())
}

/// Longest-prefix match in `/proc/net/ipv6_route`.
///
/// `destination/plen source/plen nexthop metric … flags iface`, with the
/// addresses as 32 hex digits in *network* order and the prefix length as two
/// digits, so no byte swapping is needed here.
fn route_lookup_v6(table: &str, target: Ipv6Addr) -> Option<String> {
    let ip = u128::from_be_bytes(target.octets());
    let mut best: Option<(u8, u64, String)> = None;
    for line in table.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(destination), Some(plen), Some(metric), Some(iface)) =
            (fields.first(), fields.get(1), fields.get(5), fields.get(9))
        else {
            continue;
        };
        let (Some(destination), Ok(prefix)) = (hex_u128(destination), u8::from_str_radix(plen, 16))
        else {
            continue;
        };
        if prefix > 128 {
            continue;
        }
        // A /0 route matches everything, and shifting by 128 is not defined.
        let matches = prefix == 0 || {
            let masked = ip >> (128 - prefix) << (128 - prefix);
            masked == destination
        };
        if !matches {
            continue;
        }
        let metric = u64::from_str_radix(metric, 16).unwrap_or(u64::MAX);
        let better = match &best {
            None => true,
            Some((best_prefix, best_metric, _)) => {
                prefix > *best_prefix || (prefix == *best_prefix && metric < *best_metric)
            }
        };
        if better {
            best = Some((prefix, metric, (*iface).to_string()));
        }
    }
    best.map(|(_, _, iface)| iface)
}

/// A 128-bit address written as 32 hex digits.
fn hex_u128(text: &str) -> Option<u128> {
    (text.len() == 32).then(|| u128::from_str_radix(text, 16).ok())?
}

/// `ctmark` of the connection from `local_port` to `target`, if conntrack has it.
fn conntrack_mark(local_port: u16, target: SocketAddr) -> Option<u32> {
    let file = std::fs::File::open(CONNTRACK_PROC).ok()?;
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        if let Some(mark) = parse_conntrack_mark(&line, local_port, target) {
            return Some(mark);
        }
    }
    None
}

/// The mark on the conntrack line describing our connection.
///
/// `None` for any line that is not ours: the entry carries both directions, so
/// the source port alone would also match the reply tuple, whose port is the
/// target's. Only a line of our own address family, for TCP, with our port and
/// the target's port and address, is the connection the probe opened.
///
/// Keenetic adds its own fields to these lines (`nmark=`, `ifw=`, `no_if`), and
/// they are deliberately *not* read as evidence of anything: `no_if` is printed
/// for every locally originated flow, tunnel or not, so it says nothing about
/// where the traffic went. Which interface it left by comes from the routing
/// table instead, per destination.
fn parse_conntrack_mark(line: &str, local_port: u16, target: SocketAddr) -> Option<u32> {
    let family = if target.is_ipv6() { "ipv6" } else { "ipv4" };
    let mut tokens = line.split_whitespace();
    if tokens.next() != Some(family) || tokens.nth(1) != Some("tcp") {
        return None;
    }
    // Conntrack lines print the original tuple (`src=... dst=... sport=... dport=...`)
    // followed by the reply tuple. Match `dst`, `sport` and `dport` strictly
    // inside the original tuple (before the second `src=` begins) and parse
    // `dst` as `IpAddr` so expanded IPv6 addresses (`2001:0db8:0000:...`)
    // compare equal to canonical `Ipv6Addr` values.
    let mut tuple_idx = 0u8;
    let mut orig_dst: Option<IpAddr> = None;
    let mut orig_sport: Option<u16> = None;
    let mut orig_dport: Option<u16> = None;
    let mut mark: Option<u32> = None;
    for tok in tokens {
        if tok.starts_with("src=") {
            tuple_idx = tuple_idx.saturating_add(1);
            continue;
        }
        if tuple_idx == 1 {
            if let Some(v) = tok.strip_prefix("dst=") {
                orig_dst = v.parse::<IpAddr>().ok();
            } else if let Some(v) = tok.strip_prefix("sport=") {
                orig_sport = v.parse::<u16>().ok();
            } else if let Some(v) = tok.strip_prefix("dport=") {
                orig_dport = v.parse::<u16>().ok();
            }
        }
        if let Some(v) = tok.strip_prefix("mark=") {
            mark = v.parse::<u32>().ok();
        }
    }
    if orig_dst == Some(target.ip())
        && orig_sport == Some(local_port)
        && orig_dport == Some(target.port())
    {
        mark
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The init script writes these lines verbatim; the queue number, the
    /// policy name, the interfaces and the port list are what this module needs.
    #[test]
    fn conf_run_yields_queue_policy_interfaces_and_ports() {
        let text = "ISP_INTERFACE=\"wan0\"\nIPV6_ENABLED=0\nPOLICY_NAME=\"nfqws\"\n\
                    TCP_PORTS=80,443,1984\nNFQUEUE_NUM=300\n";
        let conf = parse_conf_run(text);
        assert_eq!(conf.queue, Some(300));
        assert_eq!(conf.policy.as_deref(), Some("nfqws"));
        assert_eq!(conf.interfaces, ["wan0"]);
        assert!(ports_contain(&conf.ports, 80));
        assert!(ports_contain(&conf.ports, 443));
        assert!(ports_contain(&conf.ports, 1984));
        assert!(!ports_contain(&conf.ports, 8080));
    }

    #[test]
    fn conf_run_handles_quote_less_values_and_multiple_interfaces() {
        let conf = parse_conf_run("ISP_INTERFACE=\"wwan0 nwg1\"\nNFQUEUE_NUM=\"512\"\n");
        assert_eq!(conf.queue, Some(512));
        assert_eq!(conf.interfaces, ["wwan0", "nwg1"]);
        assert!(conf.ports.is_empty(), "no TCP_PORTS line");
        assert_eq!(conf.policy, None, "no POLICY_NAME line");
        assert_eq!(parse_conf_run("POLICY_NAME=\"\"\n").policy, None, "an empty name is no name");
    }

    /// Both notations appear in the package's own config: `TCP_PORTS` is a plain
    /// list, `UDP_PORTS` and `--filter-tcp` use ranges up to `1-65535`.
    #[test]
    fn port_specs_match_single_ports_and_ranges_without_expanding() {
        assert!(ports_contain("80,443", 80));
        assert!(ports_contain("80,443", 443));
        assert!(!ports_contain("80,443", 81));
        assert!(ports_contain("590:600", 590));
        assert!(ports_contain("590:600", 595));
        assert!(ports_contain("590:600", 600));
        assert!(!ports_contain("590:600", 601));
        assert!(ports_contain("590-592,1400", 591));
        assert!(ports_contain("590-592,1400", 1400));
        assert!(ports_contain("1-65535", 443));
        assert!(ports_contain("1-65535", 65535));
        assert!(!ports_contain("", 80));
        assert!(ports_contain("abc,443", 443), "garbage is skipped, not fatal");
        assert!(!ports_contain("600:590", 595), "inverted range matches nothing");
    }

    /// `IPV6_ENABLED` decides whether the package touches IPv6 at all, and the
    /// init script treats anything but `0` as on.
    #[test]
    fn ipv6_flag_follows_the_config() {
        assert!(parse_conf_run("IPV6_ENABLED=1\n").ipv6_enabled);
        assert!(!parse_conf_run("IPV6_ENABLED=0\n").ipv6_enabled);
        assert!(!parse_conf_run("ISP_INTERFACE=\"wan0\"\n").ipv6_enabled, "absent means off");
    }

    /// The queue file lists bound queues; a queue number that is not there means
    /// nothing is reading it.
    #[test]
    fn queue_bound_only_for_a_listed_queue() {
        let table = "64511    272     0 1     0     0     0    12388  1\n\
                       300    757     0 2 65531     0     0  1247390  1\n";
        assert!(queue_lines_contain(table, 300));
        assert!(queue_lines_contain(table, 64511));
        assert!(!queue_lines_contain(table, 301));
    }

    /// The package's own `MARK_EXCLUDE` is what identifies an excluded flow.
    #[test]
    fn excluded_mark_is_the_one_the_package_sets() {
        assert_eq!(MARK_EXCLUDE, 0x2000_0000);
    }

    /// A real entry from a router: the mark sits beside the tuples, and the same
    /// line carries the reply direction, so a port alone is not enough to
    /// identify the connection the probe opened.
    #[test]
    fn conntrack_mark_requires_the_whole_tuple() {
        let line = "ipv4 2 tcp 6 115 SYN_SENT src=100.64.0.7 dst=31.13.72.174 \
                    sport=56678 dport=443 packets=4 bytes=240 [UNREPLIED] \
                    src=31.13.72.174 dst=100.64.0.7 sport=443 dport=56678 \
                    packets=0 bytes=0 [FASTNAT] mark=0 nmark=256 sc=0 ifw=37 ifl=33 use=2";
        let target: SocketAddr = "31.13.72.174:443".parse().unwrap();
        assert_eq!(parse_conntrack_mark(line, 56678, target), Some(0));
        assert_eq!(parse_conntrack_mark(line, 4711, target), None, "another flow");
        let other_target: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(parse_conntrack_mark(line, 56678, other_target), None, "another host");
        let udp = line.replace("tcp 6", "udp 17");
        assert_eq!(parse_conntrack_mark(&udp, 56678, target), None, "not TCP");
        let v6 = line.replace("ipv4", "ipv6");
        assert_eq!(parse_conntrack_mark(&v6, 56678, target), None, "not the family we probe");
    }

    /// Two records captured on a Keenetic, the provider one and a tunnelled one
    /// for the same kind of probe. Keenetic's own fields differ — `ifw=`/`ifl=`
    /// against `no_if` — and that difference is deliberately *not* used: `no_if`
    /// is printed for every locally originated flow. Only the mark is read here.
    #[test]
    fn keenetic_flow_fields_do_not_change_the_mark() {
        let routed = "ipv4 2 tcp 6 1174 ESTABLISHED src=192.168.77.5 dst=8.8.8.8 \
                      sport=44836 dport=443 packets=1555 bytes=403810 src=8.8.8.8 \
                      dst=100.64.0.7 sport=443 dport=44836 packets=2098 bytes=284515 \
                      [ASSURED] [FASTNAT] [RTCACHE o33/r37] mark=0 nmark=256 sc=0 \
                      ifw=37 ifl=33 mac=00:00:5e:00:53:01 slan attrs= use=2";
        let tunnelled = "ipv4 2 tcp 6 94 SYN_SENT src=172.16.9.2 dst=1.1.1.1 \
                         sport=51447 dport=443 packets=1 bytes=60 [UNREPLIED] src=1.1.1.1 \
                         dst=172.16.9.2 sport=443 dport=51447 packets=0 bytes=0 [FASTNAT] \
                         mark=0 nmark=0 sc=0 nomac swan no_if attrs= use=3";
        let routed_target: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let tunnelled_target: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(parse_conntrack_mark(routed, 44836, routed_target), Some(0));
        assert_eq!(parse_conntrack_mark(tunnelled, 51447, tunnelled_target), Some(0));
    }

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_string()).collect()
    }

    /// Every positive list option that can filter a run, which is what most of
    /// these tests ask about.
    fn lists(args: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (_, option) in strategy_in(args).lists {
            if !out.contains(&option) {
                out.push(option);
            }
        }
        out
    }

    /// The profile layout of a real strategy on a Keenetic: QUIC, then a
    /// discord hostlist on its own ports, then TLS on 443 and HTTP on 80 with no
    /// list of their own, and only at the end a profile of the mode's own lists
    /// — which carries no `--lua-desync` and so sends nothing through anything.
    /// Both test ports meet a profile that takes them without a list, so this is
    /// *not* list mode.
    #[test]
    fn a_layout_with_an_unfiltered_profile_for_each_port_is_not_list_mode() {
        let real = argv(&[
            "--daemon",
            "--qnum=300",
            "--filter-udp=443",
            "--filter-l7=quic",
            "--lua-desync=fake:blob=quic_initial:repeats=11",
            "--new",
            "--filter-tcp=2053,2083,2087,2096,5222,8443",
            "--hostlist-domains=discord.media",
            "--lua-desync=hostfakesplit:repeats=4",
            "--new",
            "--filter-tcp=443",
            "--filter-l7=tls",
            "--lua-desync=hostfakesplit:repeats=8",
            "--new",
            "--filter-tcp=80",
            "--filter-l7=http",
            "--lua-desync=multisplit:pos=1,3",
            "--new",
            "--ipset=/opt/etc/nfqws2/lists/ipset.list",
            "--ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list",
            "--ipset-ip=0.0.0.0",
            "--new",
        ]);
        assert!(lists(&real).is_empty(), "the TLS profile has no list of its own");
    }

    /// A custom strategy narrowed to its own domains is not what a web run
    /// meets. The init script appends `NFQWS_ARGS_CUSTOM` first, so a 443/tls
    /// profile with a google hostlist comes ahead of the main strategy — but a
    /// host that is not on the list falls through to it, and the main profile
    /// takes 80/443 without a list, so every target still gets the desync.
    ///
    /// The argv below is the one a Keenetic runs with the preset, its
    /// line-continuation backslashes included — the config is read as shell and
    /// the init script leaves them in the argument list, which is why anything
    /// reading a value back has to drop them. The QUIC and UDP profiles keep
    /// only their filters: they cannot take a port a web test speaks.
    #[test]
    fn a_profile_narrowed_to_its_own_domains_does_not_make_a_run_a_mixture() {
        let keenetic = argv(&[
            "--user=nobody",
            "--qnum=300",
            "--lua-init=@/opt/etc/nfqws2/lua/zapret-lib.lua",
            "--filter-tcp=2053,2083,2087,2096,8443",
            "--filter-l7=tls",
            "\\",
            "--hostlist-domains=discord.media",
            "--lua-desync=fake:blob=tls_google:repeats=7:tcp_ts=-600000:tcp_ts_up",
            "--new",
            "\\",
            "--filter-tcp=443",
            "--filter-l7=tls",
            "--hostlist=/opt/etc/nfqws2/lists/google.list",
            "\\",
            "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000:tcp_ts_up",
            "--new",
            "--filter-udp=19294-19344,50000-50100",
            "--filter-l7=discord,stun",
            "--new",
            "--filter-udp=443",
            "--filter-l7=quic",
            "--ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list",
            "--ipset-ip=0.0.0.0",
            "--new",
            "--filter-tcp=80,443",
            "--filter-l7=http,tls",
            "\\",
            "--lua-desync=fake:blob=tls_sochi:repeats=5:tcp_ts=-600000:tcp_ts_up",
            "--lua-desync=fake:blob=stun2_fake:repeats=5:tcp_ts=-600000:tcp_ts_up",
            "--lua-desync=hostfakesplit:host=mail.ru:tcp_ts=-600000:tcp_ts_up",
            "--ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list",
            "--ipset-ip=0.0.0.0",
            "--new",
            "--filter-tcp=80,443",
            "--filter-l7=http,tls",
            "--lua-desync=fake:blob=tls_sochi:repeats=5:tcp_ts=-600000:tcp_ts_up",
            "--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list",
        ]);
        assert!(lists(&keenetic).is_empty(), "the main profile takes 80/443 without a list");
        assert!(strategy_in(&keenetic).untaken.is_empty());
    }

    /// When every profile that takes the port is filtered by a list, each of
    /// them is a wall the host has to be on the right side of: turned away by
    /// one, it falls to the next and is turned away there too. So the recipe
    /// names all of them, and each against the profile it is written in — the
    /// reader has to edit every one of them, not the first.
    #[test]
    fn every_profile_that_takes_the_port_is_reported_when_they_all_filter() {
        let two = argv(&[
            "--filter-tcp=443",
            "--filter-l7=tls",
            "--hostlist=/opt/etc/nfqws2/lists/google.list",
            "--lua-desync=hostfakesplit",
            "--new",
            "--filter-tcp=80,443",
            "--filter-l7=http,tls",
            "--hostlist=/opt/etc/nfqws2/lists/user.list",
            "--lua-desync=multisplit",
        ]);
        assert_eq!(
            strategy_in(&two).lists,
            vec![
                (
                    "tcp=80,443 l7=http,tls".to_string(),
                    "--hostlist=/opt/etc/nfqws2/lists/user.list".to_string(),
                ),
                (
                    "tcp=443 l7=tls".to_string(),
                    "--hostlist=/opt/etc/nfqws2/lists/google.list".to_string(),
                ),
            ]
        );
    }

    /// The same layout with the list moved onto the TLS profile: now a web run
    /// is half bypassed and half not, which is what the reader has to be told.
    #[test]
    fn a_list_on_the_web_profile_is_list_mode() {
        let listed = argv(&[
            "--filter-udp=443",
            "--filter-l7=quic",
            "--new",
            "--filter-tcp=443",
            "--filter-l7=tls",
            "--ipset=/opt/etc/nfqws2/lists/ipset.list",
            "--lua-desync=hostfakesplit:repeats=8",
            "--new",
        ]);
        let found = strategy_in(&listed).lists;
        assert_eq!(found.len(), 1, "only 443 is taken by a profile that acts");
        assert_eq!(found[0].0, "tcp=443 l7=tls");
        assert!(found[0].1.starts_with("--ipset="), "{found:?}");
    }

    /// A profile can carry several positive lists — `--hostlist` beside
    /// `--hostlist-auto` is the stock layout — and every one of them narrows
    /// what the profile takes. Reporting one leaves the reader fixing half of
    /// it: the numbers stay mixed and the block does not say why.
    #[test]
    fn every_list_of_the_deciding_profile_is_reported() {
        let two = argv(&[
            "--filter-tcp=80,443",
            "--filter-l7=http,tls",
            "--lua-desync=multisplit",
            "--hostlist=/opt/etc/nfqws2/lists/user.list",
            "--hostlist-auto=/opt/etc/nfqws2/lists/auto.list",
            "--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list",
            "--ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list",
        ]);
        let options = lists(&two);
        assert_eq!(options.len(), 2, "both positive lists, no exclusions: {options:?}");
        assert!(options[0].starts_with("--hostlist="), "{options:?}");
        assert!(options[1].starts_with("--hostlist-auto="), "{options:?}");
        let listed = strategy_in(&two).lists;
        assert!(
            listed.iter().all(|(profile, _)| profile == "tcp=80,443 l7=http,tls"),
            "{listed:?}"
        );
    }

    /// Filters of one profile are all required: a TLS-on-443 profile does not
    /// take what a profile for other ports does, and neither takes another
    /// protocol.
    #[test]
    fn profile_filters_are_taken_together() {
        let other_ports = argv(&["--filter-tcp=2053,5222", "--hostlist=/tmp/user.list"]);
        assert!(lists(&other_ports).is_empty(), "not the ports a web test uses");
        let udp = argv(&["--filter-udp=443", "--filter-l7=quic", "--ipset=/tmp/quic.list"]);
        assert!(lists(&udp).is_empty(), "a UDP profile is not what a web test meets");
        let other_l7 = argv(&["--filter-tcp=443", "--filter-l7=mtproto", "--ipset=/tmp/x.list"]);
        assert!(lists(&other_l7).is_empty(), "not the protocol a web test speaks");
    }

    /// A port missing from the deciding profile is not uncovered: a connection
    /// the first profile does not take falls through to the next, so what counts
    /// is whether any profile that does something takes it.
    #[test]
    fn a_port_counts_as_taken_when_any_acting_profile_takes_it() {
        let split = argv(&[
            "--filter-tcp=443",
            "--filter-l7=tls",
            "--hostlist=/tmp/user.list",
            "--lua-desync=hostfakesplit",
            "--new",
            "--filter-tcp=80,443",
            "--filter-l7=http,tls",
            "--lua-desync=multisplit",
        ]);
        assert!(strategy_in(&split).untaken.is_empty(), "80 is taken by the second profile");
        let no_desync = argv(&[
            "--filter-tcp=443",
            "--lua-desync=multisplit",
            "--new",
            "--filter-tcp=80",
        ]);
        assert_eq!(strategy_in(&no_desync).untaken, vec![80], "a profile that acts on nothing");
        let only_tls = argv(&["--filter-tcp=443", "--lua-desync=multisplit"]);
        assert_eq!(strategy_in(&only_tls).untaken, vec![80]);
        let every_port = argv(&["--filter-l7=tls", "--lua-desync=multisplit"]);
        assert!(strategy_in(&every_port).untaken.is_empty(), "no port filter takes both");
    }

    /// Exclusions never make a profile list-driven, and `--ipset-ip=0.0.0.0` is
    /// how a strategy spells "no single addresses".
    #[test]
    fn exclusions_and_empty_ip_lists_do_not_count() {
        let excluded = argv(&[
            "--filter-tcp=443",
            "--hostlist-exclude=/tmp/exclude.list",
            "--lua-desync=multisplit",
        ]);
        assert!(lists(&excluded).is_empty());
        let empty_ip = argv(&["--filter-tcp=443", "--ipset-ip=0.0.0.0", "--lua-desync=multisplit"]);
        assert!(lists(&empty_ip).is_empty());
        let named = argv(&[
            "--filter-tcp=443",
            "--hostlist-domains=example.com",
            "--lua-desync=multisplit",
        ]);
        assert!(!lists(&named).is_empty(), "a literal domain list is still a list");
    }

    /// A list in the profile before any `--new` — where the daemon's own options
    /// also live — covers whatever that profile takes.
    #[test]
    fn a_list_in_the_first_profile_counts() {
        let first = argv(&["--hostlist=/tmp/user.list", "--filter-tcp=443", "--lua-desync=multisplit"]);
        assert!(!lists(&first).is_empty());
    }

    /// A filter seen in a profile is traced back to the variable that carries
    /// it, because that is what a reader has to edit: the mode's lists and the
    /// ipset lists are appended to profiles they are not written in, and the
    /// advice differs for each.
    #[test]
    fn a_filter_is_traced_to_the_variable_that_carries_it() {
        let conf = "# strategy\n\
                    MODE_LIST=\"--hostlist=/opt/etc/nfqws2/lists/user.list\"\n\
                    MODE_ALL=\"--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list\"\n\
                    NFQWS_ARGS_IPSET=\"--ipset=/opt/etc/nfqws2/lists/ipset.list --hostlist=/opt/etc/nfqws2/lists/both.list --ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list\"\n\
                    NFQWS_ARGS_CUSTOM=\"--filter-tcp=443 --filter-l7=tls\n\
                    --hostlist-domains=googlevideo.com\n\
                    --hostlist=/opt/etc/nfqws2/lists/both.list\n\
                    --lua-desync=fake\"\n\
                    NFQWS_EXTRA_ARGS=\"$MODE_LIST\"\n";
        assert_eq!(
            list_sources_in(conf, "--hostlist=/opt/etc/nfqws2/lists/user.list"),
            vec![ListSource::Mode]
        );
        assert_eq!(
            list_sources_in(conf, "--ipset=/opt/etc/nfqws2/lists/ipset.list"),
            vec![ListSource::Variable("NFQWS_ARGS_IPSET".to_string())]
        );
        // The desyncs make NFQWS_ARGS_CUSTOM several lines long, and a list
        // written inside it is still found.
        assert_eq!(
            list_sources_in(conf, "--hostlist-domains=googlevideo.com"),
            vec![ListSource::Variable("NFQWS_ARGS_CUSTOM".to_string())]
        );
        // Written in two variables, it appears in the argv twice: dropping it
        // from one leaves the other filtering, so both are reported.
        assert_eq!(
            list_sources_in(conf, "--hostlist=/opt/etc/nfqws2/lists/both.list"),
            vec![
                ListSource::Variable("NFQWS_ARGS_CUSTOM".to_string()),
                ListSource::Variable("NFQWS_ARGS_IPSET".to_string()),
            ]
        );
        // A value the config no longer holds — it was edited after the service
        // started — is left to the profile and the option to describe.
        assert!(list_sources_in(conf, "--hostlist=/gone.list").is_empty());
    }

    /// The recipe is a variable and what to do with it. A one-line value comes
    /// back as the line to set it to, with the exclude lists kept; a value that
    /// is a whole strategy over several profiles does not, because pasting a
    /// page of strategy back is not advice — only the option to drop is named.
    #[test]
    fn the_recipe_assigns_a_short_value_and_drops_from_a_strategy() {
        let conf = "# strategy\n\
                    MODE_LIST=\"--hostlist=/opt/etc/nfqws2/lists/user.list\"\n\
                    MODE_ALL=\"--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list\"\n\
                    NFQWS_ARGS_IPSET=\"--ipset=/opt/etc/nfqws2/lists/ipset.list --hostlist=/opt/etc/nfqws2/lists/both.list --ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list\"\n\
                    NFQWS_ARGS_CUSTOM=\"--filter-tcp=443 --filter-l7=tls \\\n\
                    --hostlist=/opt/etc/nfqws2/lists/google.list \\\n\
                    --hostlist=/opt/etc/nfqws2/lists/both.list \\\n\
                    --lua-desync=fake\"\n\
                    NFQWS_EXTRA_ARGS=\"$MODE_LIST\"\n";
        let (fixes, unnamed) = list_fixes(
            conf,
            &[
                "--hostlist=/opt/etc/nfqws2/lists/user.list".to_string(),
                "--ipset=/opt/etc/nfqws2/lists/ipset.list".to_string(),
                "--hostlist=/opt/etc/nfqws2/lists/google.list".to_string(),
                "--hostlist=/opt/etc/nfqws2/lists/both.list".to_string(),
            ],
        );
        assert!(unnamed.is_empty(), "{unnamed:?}");
        assert_eq!(
            fixes,
            vec![
                // A one-line variable comes back whole, minus the positive lists.
                ListFix::Assign {
                    variable: "NFQWS_ARGS_IPSET".to_string(),
                    value: "--ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list".to_string(),
                },
                // The strategy is several lines long, so it is not handed back.
                ListFix::Drop {
                    variable: "NFQWS_ARGS_CUSTOM".to_string(),
                    options: vec![
                        "--hostlist=/opt/etc/nfqws2/lists/google.list".to_string(),
                        "--hostlist=/opt/etc/nfqws2/lists/both.list".to_string(),
                    ],
                },
                // The mode is last, and comes from its own value: `$MODE_LIST`
                // is not `$MODE_ALL`, so a test wants it switched.
                ListFix::Assign {
                    variable: "NFQWS_EXTRA_ARGS".to_string(),
                    value: "$MODE_ALL".to_string(),
                },
            ]
        );
    }

    /// An option the config does not carry is not invented into a recipe. The
    /// mode is still checked: its variable is absent here, which is not
    /// `$MODE_ALL`, so switching it is part of the recipe.
    #[test]
    fn an_option_in_no_variable_is_reported_unnamed() {
        let conf = "NFQWS_ARGS=\"--lua-desync=fake\"\n";
        let (fixes, unnamed) = list_fixes(conf, &["--ipset=/tmp/hand.list".to_string()]);
        assert_eq!(
            fixes,
            vec![ListFix::Assign {
                variable: "NFQWS_EXTRA_ARGS".to_string(),
                value: "$MODE_ALL".to_string(),
            }]
        );
        assert_eq!(unnamed, vec!["--ipset=/tmp/hand.list".to_string()]);
    }

    /// How the package assembles argv for the stock strategies: the custom
    /// profiles, then `$NFQWS_ARGS_UDP`, `$NFQWS_QUIC`, and finally
    /// `$NFQWS_ARGS $NFQWS_EXTRA_ARGS` — the mode's lists land *in the same
    /// profile* as the web strategy, so 80/443 is desynced for listed targets
    /// only. This is the setup the check exists for.
    #[test]
    fn the_stock_layout_puts_the_mode_into_the_web_profile() {
        let stock = argv(&[
            "--filter-tcp=2053,2083,2087,2096,8443",
            "--hostlist-domains=discord.media",
            "--lua-desync=fake:blob=tls_google:repeats=8",
            "--new",
            "--filter-udp=19294-19344,50000-50100",
            "--filter-l7=discord,stun",
            "--lua-desync=fake:blob=discord_udp:repeats=6",
            "--new",
            "--filter-udp=443",
            "--filter-l7=quic",
            "--lua-desync=fake:blob=quic_google:repeats=11",
            "--new",
            "--filter-tcp=80,443",
            "--filter-l7=http,tls",
            "--lua-desync=fake:blob=stun_fake:repeats=8",
            "--lua-desync=multisplit:pos=1:seqovl=664",
            "--hostlist=/opt/etc/nfqws2/lists/user.list",
            "--hostlist-auto=/opt/etc/nfqws2/lists/auto.list",
            "--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list",
        ]);
        assert!(!lists(&stock).is_empty());
    }

    /// With `NFQWS_ARGS` empty the mode becomes a profile of its own: no
    /// filters and, more to the point, no `--lua-desync` — it takes no traffic
    /// and sends none through a list, so nothing about a run is a mixture.
    #[test]
    fn a_mode_profile_without_a_desync_does_not_count() {
        let empty_strategy = argv(&[
            "--filter-tcp=80,443,1000-65535",
            "--filter-l7=http,tls",
            "--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list",
            "--lua-desync=fake:blob=tls_clienthello",
            "--new",
            "--hostlist=/opt/etc/nfqws2/lists/user.list",
            "--hostlist-auto=/opt/etc/nfqws2/lists/auto.list",
            "--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list",
            "--new",
        ]);
        assert!(lists(&empty_strategy).is_empty(), "the web profile has no list of its own");
    }

    /// An auto-list profile takes only connections whose host is already known,
    /// and the package puts it in the same profile as the web strategy — so a
    /// run right after the mode was switched really is a mixture.
    #[test]
    fn an_auto_list_counts_as_a_list() {
        let auto = argv(&[
            "--filter-tcp=80,443",
            "--filter-l7=http,tls",
            "--lua-desync=fake:blob=tls_google",
            "--hostlist-auto=/opt/etc/nfqws2/lists/auto.list",
            "--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list",
        ]);
        assert!(!lists(&auto).is_empty());
    }

    /// The main table captured on a Keenetic, with its provider host route and
    /// a VPN host route. A lookup for a destination must pick the interface the
    /// kernel would — the default route is *not* the answer for `1.1.1.1`.
    #[test]
    fn route_lookup_picks_the_interface_for_the_destination() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                     ppp0\t00000000\t00000000\t0001\t0\t0\t1000\t00000000\t0\t0\t0\n\
                     tun0\t01010101\t00000000\t0005\t0\t0\t1000\tFFFFFFFF\t0\t0\t0\n\
                     br1\t00004D0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
                     ppp0\t097100CB\t00000000\t0005\t0\t0\t0\tFFFFFFFF\t0\t0\t0\n\
                     br0\t004DA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        let iface = |ip: &str| route_lookup_v4(table, ip.parse().unwrap()).unwrap();
        assert_eq!(iface("1.1.1.1"), "tun0", "a VPN host route wins over the default");
        assert_eq!(iface("194.67.78.213"), "ppp0", "the default route");
        assert_eq!(iface("203.0.113.9"), "ppp0", "its own host route");
        assert_eq!(iface("10.77.0.7"), "br1", "a /24 out of the LAN");
        assert_eq!(iface("192.168.77.50"), "br0");
    }

    /// A table with no matching route has no answer; the caller then says it
    /// cannot tell rather than guessing.
    #[test]
    fn route_lookup_without_a_match_is_none() {
        assert_eq!(route_lookup_v4("Iface\tDestination\n", "1.1.1.1".parse().unwrap()), None);
    }

    /// The v6 table is hex in network order with an explicit prefix length, and
    /// it carries a VPN host route of its own.
    #[test]
    fn ipv6_route_lookup_picks_the_interface_for_the_destination() {
        let table = "20010db8000100020003000400050006 80 00000000000000000000000000000000 00 \
                     00000000000000000000000000000000 00000100 00000000 00000000 00000001 tun0\n\
                     00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
                     00000000000000000000000000000000 000003e8 00000000 00000000 00000001 ppp0\n";
        let iface = |ip: &str| route_lookup_v6(table, ip.parse().unwrap()).unwrap();
        assert_eq!(iface("2001:db8:1:2:3:4:5:6"), "tun0");
        assert_eq!(iface("2001:db8:dead::1"), "ppp0", "anything else falls to ::/0");
    }

    /// An excluded connection is what the package stamps before the queue, so
    /// the mark has to survive parsing unchanged.
    #[test]
    fn excluded_connection_reports_the_exclude_mark() {
        let line = "ipv4 2 tcp 6 431 ESTABLISHED src=10.1.30.5 dst=142.250.74.14 \
                    sport=39122 dport=443 src=142.250.74.14 dst=10.1.30.5 sport=443 \
                    dport=39122 mark=536870912 use=1";
        let target: SocketAddr = "142.250.74.14:443".parse().unwrap();
        assert_eq!(parse_conntrack_mark(line, 39122, target), Some(MARK_EXCLUDE));
    }

    /// The facts of a package that covers us: queue bound, rules on the
    /// interface our traffic leaves by, both test ports queued and taken.
    fn covered() -> Facts {
        Facts {
            queue_bound: true,
            rules_interfaces: vec!["eth3".to_string()],
            our_interface: Some("eth3".to_string()),
            tcp_ports: "80,443,853".to_string(),
            ..Facts::default()
        }
    }

    /// Nothing wrong and nothing unchecked: the caller prints nothing at all.
    #[test]
    fn a_covered_connection_has_no_problems() {
        let (problems, unchecked) = judge(&covered());
        assert!(problems.is_empty(), "{problems:?}");
        assert!(unchecked.is_empty(), "{unchecked:?}");
    }

    /// The reasons are independent, so a config with two of them reports both:
    /// fixing them one per run is what the list exists to avoid.
    #[test]
    fn every_reason_that_holds_is_reported() {
        // The package queues 443 and no profile takes 80, so the HTTP half of a
        // run goes past nfqws2 while the TLS half does not.
        let facts = Facts {
            v6: true,
            ipv6_enabled: false,
            tcp_ports: "443".to_string(),
            untaken: vec![80],
            ..covered()
        };
        let (problems, unchecked) = judge(&facts);
        assert_eq!(
            problems,
            vec![Problem::Ipv6, Problem::Port { port: 80, missing: Missing::Both }]
        );
        assert!(unchecked.is_empty(), "{unchecked:?}");
    }

    /// The policy decides above the queue, so the exclusion is the first reason
    /// — and the config behind it is still reported, because it is the next
    /// thing the reader meets once the policy is fixed.
    #[test]
    fn an_exclusion_does_not_hide_the_config_behind_it() {
        let facts = Facts { excluded: true, v6: true, ipv6_enabled: false, ..covered() };
        let (problems, unchecked) = judge(&facts);
        assert_eq!(problems, vec![Problem::Excluded, Problem::Ipv6]);
        assert!(unchecked.is_empty(), "{unchecked:?}");
    }

    /// A tunnel and a plain second uplink reach the queue the same way and are
    /// fixed differently, so they are different reasons.
    #[test]
    fn a_tunnel_is_named_as_one() {
        let facts = Facts { our_interface: Some("tun0".to_string()), ..covered() };
        assert_eq!(judge(&facts).0, vec![Problem::Tunnel]);
    }

    /// An unbound queue is a reason the check did not complete, not a reason on
    /// the list: nothing in the config is wrong about a service that has not
    /// finished starting. The config problems are still reported beside it, so
    /// a reader who restarts does not have to come back for them.
    #[test]
    fn an_unbound_queue_is_reported_beside_the_config() {
        let facts = Facts { queue_bound: false, v6: true, ipv6_enabled: false, ..covered() };
        let (problems, unchecked) = judge(&facts);
        assert_eq!(problems, vec![Problem::Ipv6]);
        assert_eq!(unchecked, vec![Unchecked::Queue]);
    }

    /// Without a route for the family the interface question cannot be asked,
    /// and that has to be visible: an empty list must not read as "clean".
    #[test]
    fn an_unknown_route_is_named_as_unchecked() {
        let facts = Facts { our_interface: None, ..covered() };
        let (problems, unchecked) = judge(&facts);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(unchecked, vec![Unchecked::Route]);
    }

    /// Both ports the tests speak have to be queued by the package and taken by
    /// some profile, and each side is named on its own: that is what tells a
    /// reader where to add the port.
    #[test]
    fn a_port_missing_from_either_side_is_named() {
        let not_queued = Facts { tcp_ports: "443".to_string(), ..covered() };
        assert_eq!(
            judge(&not_queued).0,
            vec![Problem::Port { port: 80, missing: Missing::Queue }]
        );
        let not_taken = Facts { untaken: vec![443], ..covered() };
        assert_eq!(
            judge(&not_taken).0,
            vec![Problem::Port { port: 443, missing: Missing::Filters }]
        );
        let neither = Facts { tcp_ports: String::new(), untaken: vec![80, 443], ..covered() };
        assert_eq!(
            judge(&neither).0,
            vec![
                Problem::Port { port: 80, missing: Missing::Both },
                Problem::Port { port: 443, missing: Missing::Both },
            ]
        );
    }

    /// Linux `/proc/net/nf_conntrack` prints IPv6 addresses in fully expanded
    /// form (`2001:0db8:0000:...`), and each line holds both original and reply
    /// tuples. Matching must compare parsed `IpAddr`s and keep `dst`, `sport`
    /// and `dport` within the original tuple so a reversed flow cannot
    /// false-match by mixing fields across tuples.
    #[test]
    fn conntrack_matches_expanded_ipv6_and_rejects_cross_tuple_mix() {
        let v6_line = "ipv6 10 tcp 6 115 SYN_SENT \
                       src=2001:0db8:0000:0000:0000:0000:0000:0001 \
                       dst=2001:0db8:0000:0000:0000:0000:0000:0002 \
                       sport=56678 dport=443 packets=1 bytes=80 [UNREPLIED] \
                       src=2001:0db8:0000:0000:0000:0000:0000:0002 \
                       dst=2001:0db8:0000:0000:0000:0000:0000:0001 \
                       sport=443 dport=56678 packets=0 bytes=0 mark=536870912 use=2";
        let target: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        assert_eq!(parse_conntrack_mark(v6_line, 56678, target), Some(MARK_EXCLUDE));

        // Reversed flow: original tuple has sport=56678 & dport=443, reply
        // tuple has dst=2001:db8::2 — must NOT mix across tuples.
        let reversed_v6 = "ipv6 10 tcp 6 115 ESTABLISHED \
                           src=2001:0db8:0000:0000:0000:0000:0000:0002 \
                           dst=2001:0db8:0000:0000:0000:0000:0000:0001 \
                           sport=56678 dport=443 \
                           src=2001:0db8:0000:0000:0000:0000:0000:0001 \
                           dst=2001:0db8:0000:0000:0000:0000:0000:0002 \
                           sport=443 dport=56678 mark=536870912 use=2";
        assert_eq!(parse_conntrack_mark(reversed_v6, 56678, target), None);
    }

    /// Only `--filter-udp=0` disables UDP filtering; values that merely start
    /// with `0` (`--filter-udp=0,443`, `--filter-udp=0-65535`, `--filter-udp=01`)
    /// are active UDP filters and must not match TCP web ports without an
    /// accompanying `--filter-tcp`.
    #[test]
    fn filter_udp_zero_requires_exact_value() {
        assert!(takes_port(&["--filter-udp=0".to_string()], 443));
        assert!(!takes_port(&["--filter-udp=0,443".to_string()], 443));
        assert!(!takes_port(&["--filter-udp=0-65535".to_string()], 443));
        assert!(!takes_port(&["--filter-udp=01".to_string()], 443));
    }

    /// `conf_variables` handles escaped quotes inside double-quoted values,
    /// trailing comments after closing quotes, and single-quoted multiline
    /// values without truncating early or swallowing following assignments.
    #[test]
    fn conf_variables_handles_escaped_quotes_comments_and_single_quotes() {
        let conf = "A=\"one \\\"quoted\\\" value\"\n\
                    B=\"line1\n\
                    inner \\\"quote\\\"\n\
                    line3\" # trailing comment\n\
                    C='single\n\
                    multi'\n\
                    D=plain\n";
        let vars = conf_variables(conf);
        assert_eq!(vars[0], ("A".to_string(), "one \\\"quoted\\\" value".to_string()));
        assert_eq!(vars[1], ("B".to_string(), "line1\ninner \\\"quote\\\"\nline3".to_string()));
        assert_eq!(vars[2], ("C".to_string(), "single\nmulti".to_string()));
        assert_eq!(vars[3], ("D".to_string(), "plain".to_string()));
    }

    /// The list recipe reaches the entry as it was built: the judge does not
    /// invent one, and does not drop the options it could not resolve.
    #[test]
    fn the_list_recipe_and_the_unresolved_options_both_reach_the_entry() {
        let facts = Facts {
            list_fixes: vec![ListFix::Drop {
                variable: "NFQWS_ARGS_CUSTOM".to_string(),
                options: vec!["--hostlist=/opt/etc/nfqws2/lists/google.list".to_string()],
            }],
            list_unnamed: vec![(
                "tcp=443 l7=tls".to_string(),
                "--ipset=/tmp/hand.list".to_string(),
            )],
            ..covered()
        };
        assert_eq!(
            judge(&facts).0,
            vec![
                Problem::ListRecipe {
                    fixes: vec![ListFix::Drop {
                        variable: "NFQWS_ARGS_CUSTOM".to_string(),
                        options: vec!["--hostlist=/opt/etc/nfqws2/lists/google.list".to_string()],
                    }],
                },
                Problem::ListNamed {
                    profile: "tcp=443 l7=tls".to_string(),
                    option: "--ipset=/tmp/hand.list".to_string(),
                },
            ]
        );
    }
}



