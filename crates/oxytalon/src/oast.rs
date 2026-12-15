//! `oxytalon oast`: configure out-of-band callbacks (OAST), show their
//! state, and test that a callback lands.

use std::time::Duration;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::session::when;
use super::{Output, clip, st};

#[derive(Subcommand)]
pub(crate) enum OastCmd {
    /// Set the project's OAST provider: off (the default), interactsh (a
    /// public or your own interactsh server) or self-hosted (an HTTP
    /// listener the daemon runs, e.g. on a VPS). Person-only; audited.
    Configure {
        #[arg(long, value_parser = ["off", "interactsh", "self-hosted"])]
        provider: String,
        /// Interactsh server (host[:port], http:// or https://), tried in
        /// order; repeat for more [default: ProjectDiscovery's public
        /// servers: oast.fun, oast.pro, oast.live, ...].
        #[arg(long = "server", value_name = "HOST")]
        servers: Vec<String>,
        /// Interactsh server token, for a server that requires one. Stored
        /// in the project, never printed or audited. Configuring again
        /// without it clears it.
        #[arg(long, env = "OXYTALON_OAST_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Self-hosted: the URL payloads carry, which must reach the
        /// listener (http://oast.example.com, http://203.0.113.7:8081).
        #[arg(long, value_name = "URL")]
        public_url: Option<String>,
        /// Self-hosted: where the listener binds (ip:port, on the daemon's
        /// machine). Loopback unless --allow-remote.
        #[arg(long, value_name = "ADDR")]
        listen: Option<String>,
        /// Self-hosted: *.{public host} resolves to the listener, so the id
        /// goes in the host name (needed for host-only payloads); without
        /// it the id goes in the path.
        #[arg(long)]
        wildcard: bool,
        /// Self-hosted: allow a listen address that is not loopback (a
        /// public listener on a VPS).
        #[arg(long)]
        allow_remote: bool,
        /// Self-hosted: run a DNS listener authoritative for this zone
        /// (delegated to it with an NS record at your registrar, e.g.
        /// oast.example.com). Every name under it resolves to --dns-answer,
        /// so payload hosts are {id}.ZONE (implies --wildcard); the public
        /// URL's host must be the zone.
        #[arg(long, value_name = "ZONE")]
        dns_domain: Option<String>,
        /// Self-hosted: where the DNS listener binds, UDP and TCP (ip:port;
        /// resolvers ask port 53). Loopback unless --allow-remote.
        #[arg(long, value_name = "ADDR")]
        dns_listen: Option<String>,
        /// Self-hosted: the address every name in the zone resolves to (the
        /// server's public IPv4 and/or IPv6 address; repeat for both)
        /// [default: the --dns-listen address].
        #[arg(long = "dns-answer", value_name = "IP")]
        dns_answer: Vec<String>,
    },
    /// Provider, servers, listener state and a freshly registered sample
    /// callback URL.
    Status {
        /// Do not start the backend or register a sample.
        #[arg(long)]
        no_sample: bool,
    },
    /// Register a probe, print its callback URL (on stderr, at once) and
    /// poll until a callback lands or the polls run out. Send any request
    /// to the URL (e.g. with curl) to see it arrive.
    Test {
        /// How many times to poll.
        #[arg(long, default_value_t = 15)]
        polls: u32,
        /// Seconds between polls.
        #[arg(long, default_value_t = 2)]
        interval: u64,
        /// With a DNS listener, do not look the payload's name up from
        /// this machine (by default it does, which tests the delegation
        /// from the outside).
        #[arg(long)]
        no_lookup: bool,
    },
    /// Collaborator: mint a payload (a callback URL, DNS name and, with
    /// interactsh, an e-mail address) to put in a test by hand. Every
    /// callback it causes is recorded (see `oast interactions`). Sends
    /// nothing to any target.
    New {
        /// What it is for ("blind XSS in the support form").
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        note: Option<String>,
        /// The flow (request) it goes into.
        #[arg(long, value_name = "ID")]
        flow: Option<i64>,
        /// The job (fuzz, scan) it belongs to.
        #[arg(long, value_name = "ID")]
        job: Option<i64>,
        /// The finding it tests.
        #[arg(long, value_name = "ID")]
        finding: Option<i64>,
    },
    /// Collaborator payloads, newest first: minted by hand and by active
    /// scans, with their callback counts (also `oast list`).
    #[command(visible_alias = "list")]
    Payloads {
        #[arg(long, value_name = "ID")]
        job: Option<i64>,
        #[arg(long, value_name = "ID")]
        flow: Option<i64>,
        #[arg(long, value_name = "ID")]
        finding: Option<i64>,
        #[arg(long, value_parser = ["manual", "active"])]
        source: Option<String>,
        /// Only payloads that received a callback.
        #[arg(long)]
        hit: bool,
        /// At most this many (default 100, at most 1000).
        #[arg(long, default_value_t = 0)]
        limit: u32,
    },
    /// One payload: its forms, what it belongs to and every callback in full.
    Show { id: String },
    /// Recorded callbacks (DNS lookups, HTTP requests, SMTP conversations)
    /// with the payload, job, rule and request each belongs to. The raw
    /// text is what the caller sent: untrusted.
    Interactions {
        /// One payload's.
        #[arg(long, value_name = "ID")]
        payload: Option<String>,
        #[arg(long, value_name = "ID")]
        job: Option<i64>,
        #[arg(long, value_name = "ID")]
        finding: Option<i64>,
        /// dns, http, smtp, ...
        #[arg(long)]
        kind: Option<String>,
        /// Only those after this interaction id.
        #[arg(long, value_name = "ID")]
        after: Option<i64>,
        /// At most this many (default 100, at most 1000).
        #[arg(long, default_value_t = 0)]
        limit: u32,
        /// Print the raw text in full instead of one clipped line.
        #[arg(long)]
        full: bool,
        /// Keep printing new callbacks as they arrive (Ctrl-C to stop).
        #[arg(long)]
        follow: bool,
    },
}

fn parse_json(s: &str) -> Result<serde_json::Value, Error> {
    serde_json::from_str(s).map_err(|e| Error::internal(format!("bad reply from the daemon: {e}")))
}

fn opt(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "-".into(),
        serde_json::Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

/// A payload's forms and associations.
fn human_payload(p: &serde_json::Value) -> Vec<String> {
    let mut lines = vec![format!(
        "payload {}{}",
        opt(&p["id"]),
        match p["label"].as_str() {
            Some(l) => format!("  ({l})"),
            None => String::new(),
        }
    )];
    lines.push(format!("  url:    {}", opt(&p["url"])));
    if let Some(d) = p["dns"].as_str() {
        lines.push(format!("  dns:    {d}"));
    }
    if let Some(e) = p["email"].as_str() {
        lines.push(format!("  email:  {e}"));
    }
    let protocols: Vec<&str> = p["protocols"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    lines.push(format!(
        "  via:    {} ({}, {})",
        opt(&p["provider"]),
        protocols.join(", "),
        if p["live"].as_bool() == Some(true) {
            "watched now"
        } else {
            "not live in this session"
        }
    ));
    let mut tied = Vec::new();
    for (k, name) in [
        ("flow_id", "flow"),
        ("job_id", "job"),
        ("finding_id", "finding"),
    ] {
        if let Some(v) = p[k].as_i64() {
            tied.push(format!("{name} {v}"));
        }
    }
    if let Some(r) = p["rule_id"].as_str() {
        tied.push(format!("rule {r}"));
    }
    if let Some(r) = p["param"].as_str() {
        tied.push(format!("at {r}"));
    }
    if !tied.is_empty() {
        lines.push(format!("  for:    {}", tied.join(", ")));
    }
    if let Some(t) = p["target"].as_str() {
        lines.push(format!("  sent:   {}", clip(t, 200)));
    }
    if let Some(n) = p["note"].as_str() {
        lines.push(format!("  note:   {}", clip(n, 300)));
    }
    if p["finding_pending"].as_bool() == Some(true) {
        lines.push("  a callback raises the scan's finding".into());
    }
    lines
}

fn human_payloads(list: &[serde_json::Value]) -> String {
    if list.is_empty() {
        return "no OAST payloads (oxytalon oast new)".into();
    }
    let mut lines = vec![format!(
        "{:<33} {:<7} {:>5}  {:<20}  {:<20}  for",
        "ID", "SOURCE", "HITS", "LAST", "CREATED"
    )];
    for p in list {
        let mut tied = Vec::new();
        if let Some(l) = p["label"].as_str() {
            tied.push(clip(l, 40));
        }
        for (k, name) in [
            ("flow_id", "flow"),
            ("job_id", "job"),
            ("finding_id", "finding"),
        ] {
            if let Some(v) = p[k].as_i64() {
                tied.push(format!("{name} {v}"));
            }
        }
        if let Some(r) = p["rule_id"].as_str() {
            tied.push(r.to_string());
        }
        if let Some(r) = p["param"].as_str() {
            tied.push(r.to_string());
        }
        lines.push(format!(
            "{:<33} {:<7} {:>5}  {:<20}  {:<20}  {}",
            opt(&p["id"]),
            opt(&p["source"]),
            p["interactions"].as_u64().unwrap_or(0),
            p["last_ms"]
                .as_i64()
                .map(when)
                .unwrap_or_else(|| "-".into()),
            when(p["created_ms"].as_i64().unwrap_or(0)),
            tied.join(", ")
        ));
    }
    lines.join("\n")
}

fn delay(ms: i64) -> String {
    match ms {
        ..0 => "-".into(),
        0..1000 => format!("{ms}ms"),
        1000..120_000 => format!("{:.1}s", ms as f64 / 1000.0),
        120_000..7_200_000 => format!("{}m", ms / 60_000),
        _ => format!("{}h", ms / 3_600_000),
    }
}

fn human_interactions(list: &[serde_json::Value], full: bool) -> String {
    let mut lines = Vec::new();
    for i in list {
        let mut tied = Vec::new();
        if let Some(l) = i["label"].as_str() {
            tied.push(clip(l, 40));
        }
        if let Some(j) = i["job_id"].as_i64() {
            tied.push(format!("job {j}"));
        }
        if let Some(r) = i["rule_id"].as_str() {
            tied.push(r.to_string());
        }
        if let Some(r) = i["param"].as_str() {
            tied.push(r.to_string());
        }
        if let Some(f) = i["finding_id"].as_i64() {
            tied.push(format!("finding {f}"));
        }
        lines.push(format!(
            "#{} {} {:<5} from {}  payload {} (+{}{}){}",
            i["id"].as_i64().unwrap_or(0),
            when(i["at_ms"].as_i64().unwrap_or(0)),
            opt(&i["kind"]),
            opt(&i["remote_addr"]),
            opt(&i["payload_id"]),
            delay(i["delay_ms"].as_i64().unwrap_or(-1)),
            if i["late"].as_bool() == Some(true) {
                ", late"
            } else {
                ""
            },
            if tied.is_empty() {
                String::new()
            } else {
                format!("  [{}]", tied.join(", "))
            }
        ));
        let raw = i["raw"].as_str().unwrap_or("");
        if full {
            for l in raw.lines() {
                lines.push(format!(
                    "    | {}",
                    l.chars()
                        .filter(|c| !c.is_control() || *c == '\t')
                        .collect::<String>()
                ));
            }
        } else if let Some(first) = raw.lines().find(|l| !l.trim().is_empty()) {
            lines.push(format!(
                "    {}",
                clip(
                    &first
                        .chars()
                        .filter(|c| !c.is_control())
                        .collect::<String>(),
                    140
                )
            ));
        }
    }
    lines.join("\n")
}

/// A probe host without its port: the DNS name.
fn host_only(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !h.contains(':') => h,
        _ => host,
    }
}

/// The DNS listener's state, for `oast status`.
fn dns_lines(d: &pb::OastDnsStatus) -> Vec<String> {
    let mut lines = vec![format!(
        "dns:      {} on udp {} and tcp {}, answers {}",
        d.zone,
        d.udp,
        d.tcp,
        d.answers.join(", ")
    )];
    lines.push(format!(
        "queries:  {} ({} callbacks, {} other names in the zone, {} refused, {} rate-limited, {} malformed)",
        d.queries, d.matched, d.unmatched, d.refused, d.rate_limited, d.malformed
    ));
    lines.push(match d.last_query_ms {
        Some(ms) => format!("last:     {}", when(ms)),
        None => format!(
            "last:     no query yet; if `oast test` gets no DNS callback, check that {} has an NS record pointing at this server (with glue)",
            d.zone
        ),
    });
    lines
}

fn settings_lines(s: &pb::OastSettings) -> Vec<String> {
    let mut lines = vec![format!("provider: {}", s.provider)];
    match s.provider.as_str() {
        "interactsh" => {
            lines.push(format!(
                "servers:  {}",
                if s.servers.is_empty() {
                    oxytalon_core::oast::DEFAULT_SERVERS.join(", ") + " (public defaults)"
                } else {
                    s.servers.join(", ")
                }
            ));
            if s.token_set {
                lines.push("token:    set".into());
            }
        }
        "self-hosted" => {
            lines.push(format!("public:   {}", s.public_url));
            lines.push(format!(
                "listen:   {}{}",
                s.listen,
                if s.allow_remote {
                    " (remote clients allowed)"
                } else {
                    ""
                }
            ));
            lines.push(format!(
                "ids in:   {}",
                if s.wildcard || !s.dns_domain.is_empty() {
                    "the host name (wildcard domain)"
                } else {
                    "the path"
                }
            ));
            if !s.dns_domain.is_empty() {
                lines.push(format!(
                    "dns:      {} on {}{}",
                    s.dns_domain,
                    s.dns_listen,
                    if s.dns_answer.is_empty() {
                        String::new()
                    } else {
                        format!(", answers {}", s.dns_answer.join(", "))
                    }
                ));
            }
        }
        _ => {}
    }
    lines
}

pub(crate) async fn oast(cmd: OastCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        OastCmd::Configure {
            provider,
            servers,
            token,
            public_url,
            listen,
            wildcard,
            allow_remote,
            dns_domain,
            dns_listen,
            dns_answer,
        } => {
            // The token is an interactsh setting; one from the environment
            // does not apply to the other providers.
            let token = token.filter(|_| provider == "interactsh");
            let r = c
                .configure_oast(pb::ConfigureOastRequest {
                    provider,
                    servers,
                    token,
                    public_url: public_url.unwrap_or_default(),
                    listen: listen.unwrap_or_default(),
                    wildcard,
                    allow_remote,
                    dns_domain: dns_domain.unwrap_or_default(),
                    dns_listen: dns_listen.unwrap_or_default(),
                    dns_answer,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut lines = settings_lines(&r);
                lines[0] = format!("OAST provider set to {}", r.provider);
                lines.extend(r.note.clone());
                lines.join("\n")
            });
        }
        OastCmd::Status { no_sample } => {
            let r = c
                .oast_status(pb::OastStatusRequest { sample: !no_sample })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let settings = r.settings.clone().unwrap_or_default();
                let mut lines = settings_lines(&settings);
                if settings.provider == "off" {
                    lines.push(
                        "OAST is off: oxytalon oast configure --provider interactsh|self-hosted"
                            .into(),
                    );
                    return lines.join("\n");
                }
                lines.push(format!(
                    "backend:  {}",
                    match (&r.backend, r.running) {
                        (Some(b), true) => format!("{b}, running"),
                        _ => "not started (starts on first use)".into(),
                    }
                ));
                if let Some(l) = &r.listening {
                    lines.push(format!("bound:    {l}"));
                }
                if !r.protocols.is_empty() {
                    lines.push(format!("receives: {}", r.protocols.join(", ")));
                }
                if let Some(d) = &r.dns {
                    lines.extend(dns_lines(d));
                }
                if let Some(p) = &r.sample {
                    lines.push(format!("sample:   {}", p.url));
                    if p.host_carries_id {
                        lines.push(format!("          {}", host_only(&p.host)));
                    }
                }
                if let Some(e) = &r.error {
                    lines.push(format!("error:    {}", clip(e, 300)));
                }
                lines.extend(settings.note.clone());
                lines.join("\n")
            });
        }
        OastCmd::Test {
            polls,
            interval,
            no_lookup,
        } => {
            let settings = c
                .oast_status(pb::OastStatusRequest { sample: false })
                .await
                .map_err(st)?
                .into_inner()
                .settings
                .unwrap_or_default();
            let probe = c
                .oast_register(pb::OastRegisterRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let polls = polls.clamp(1, 1000);
            let interval = Duration::from_secs(interval.clamp(1, 60));
            // At once and on stderr, so it can be used while we poll (the
            // JSON envelope on stdout comes at the end).
            eprintln!(
                "callback URL: {}  (polling {polls}x every {}s; send a request to it, e.g. curl {})",
                probe.url,
                interval.as_secs(),
                probe.url
            );
            let dns_name = (!settings.dns_domain.is_empty() && probe.host_carries_id)
                .then(|| host_only(&probe.host).to_string());
            if let Some(name) = &dns_name {
                eprintln!("DNS name: {name}  (e.g. dig {name}, or nslookup {name})");
            }
            // Look the name up from here: the query goes through this
            // machine's resolver, the delegation, and back to the listener.
            let lookup = match &dns_name {
                Some(name) if !no_lookup => {
                    let name = name.clone();
                    Some(tokio::spawn(async move {
                        let r = tokio::time::timeout(
                            Duration::from_secs(10),
                            tokio::net::lookup_host((name.as_str(), 80)),
                        )
                        .await;
                        match r {
                            Ok(Ok(addrs)) => {
                                let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
                                serde_json::json!({ "name": name, "addresses": ips })
                            }
                            Ok(Err(e)) => {
                                serde_json::json!({ "name": name, "error": e.to_string() })
                            }
                            Err(_) => {
                                serde_json::json!({ "name": name, "error": "timed out after 10 s" })
                            }
                        }
                    }))
                }
                _ => None,
            };
            let mut interactions = Vec::new();
            for n in 0..polls {
                if n > 0 {
                    tokio::time::sleep(interval).await;
                }
                let r = c
                    .oast_poll(pb::OastPollRequest {
                        id: probe.id.clone(),
                    })
                    .await
                    .map_err(st)?
                    .into_inner();
                if !r.interactions.is_empty() {
                    interactions = r.interactions;
                    break;
                }
            }
            let lookup = match lookup {
                Some(h) => h.await.ok(),
                None => None,
            };
            let data = serde_json::json!({
                "probe": probe,
                "interactions": interactions,
                "lookup": lookup,
            });
            out.ok(&data, || {
                let mut lookup_line = None;
                if let Some(l) = &lookup {
                    lookup_line = Some(match l["addresses"].as_array() {
                        Some(a) => format!(
                            "lookup from here: {} -> {}",
                            l["name"].as_str().unwrap_or(""),
                            a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")
                        ),
                        None => format!(
                            "lookup from here failed: {} ({}); check the NS and glue records of the zone",
                            l["name"].as_str().unwrap_or(""),
                            l["error"].as_str().unwrap_or("")
                        ),
                    });
                }
                if interactions.is_empty() {
                    let mut s = format!("no interactions for {} after {polls} polls", probe.url);
                    if let Some(l) = lookup_line {
                        s = format!("{l}\n{s}");
                    }
                    return s;
                }
                let mut lines: Vec<String> = lookup_line.into_iter().collect();
                lines.push(format!(
                    "{} interaction(s) for {}:",
                    interactions.len(),
                    probe.url
                ));
                for i in &interactions {
                    let first = i.raw.lines().next().unwrap_or("");
                    lines.push(format!(
                        "  {} from {}  {}",
                        i.kind,
                        i.remote_addr,
                        clip(first, 120)
                    ));
                }
                lines.join("\n")
            });
        }
        OastCmd::New {
            label,
            note,
            flow,
            job,
            finding,
        } => {
            let r = c
                .oast_new_payload(pb::OastNewPayloadRequest {
                    label,
                    note,
                    flow_id: flow,
                    job_id: job,
                    finding_id: finding,
                })
                .await
                .map_err(st)?
                .into_inner();
            let p = parse_json(&r.payload_json)?;
            out.ok(&p, || {
                let mut lines = human_payload(&p);
                lines.push(format!(
                    "every callback is recorded: oxytalon oast interactions --payload {} --follow",
                    opt(&p["id"])
                ));
                lines.join("\n")
            });
        }
        OastCmd::Payloads {
            job,
            flow,
            finding,
            source,
            hit,
            limit,
        } => {
            let r = c
                .oast_list_payloads(pb::OastListPayloadsRequest {
                    job_id: job,
                    flow_id: flow,
                    finding_id: finding,
                    source,
                    hit,
                    limit,
                })
                .await
                .map_err(st)?
                .into_inner();
            let list = parse_json(&r.payloads_json)?;
            let items = list.as_array().cloned().unwrap_or_default();
            out.ok(&list, || human_payloads(&items));
        }
        OastCmd::Show { id } => {
            let r = c
                .oast_get_payload(pb::OastGetPayloadRequest { id: id.clone() })
                .await
                .map_err(st)?
                .into_inner();
            let p = parse_json(&r.payload_json)?;
            let r = c
                .oast_list_interactions(pb::OastListInteractionsRequest {
                    payload_id: Some(id),
                    limit: 1000,
                    ..Default::default()
                })
                .await
                .map_err(st)?
                .into_inner();
            let list = parse_json(&r.interactions_json)?;
            let items = list.as_array().cloned().unwrap_or_default();
            let data = serde_json::json!({ "payload": p, "interactions": list });
            out.ok(&data, || {
                let mut lines = human_payload(&p);
                lines.push(String::new());
                if items.is_empty() {
                    lines.push("no callbacks yet".into());
                } else {
                    lines.push(human_interactions(&items, true));
                }
                lines.join("\n")
            });
        }
        OastCmd::Interactions {
            payload,
            job,
            finding,
            kind,
            after,
            limit,
            full,
            follow,
        } => {
            let mut req = pb::OastListInteractionsRequest {
                payload_id: payload,
                job_id: job,
                finding_id: finding,
                kind,
                after_id: after,
                limit,
            };
            let mut first = true;
            loop {
                let r = c
                    .oast_list_interactions(req.clone())
                    .await
                    .map_err(st)?
                    .into_inner();
                let list = parse_json(&r.interactions_json)?;
                let items = list.as_array().cloned().unwrap_or_default();
                if !items.is_empty() || (first && !follow) {
                    out.ok(&list, || {
                        if items.is_empty() {
                            "no callbacks".into()
                        } else {
                            human_interactions(&items, full)
                        }
                    });
                }
                if !follow {
                    break;
                }
                if first && items.is_empty() && !out.json {
                    eprintln!("waiting for callbacks (Ctrl-C to stop)");
                }
                first = false;
                if let Some(last) = items.last().and_then(|i| i["id"].as_i64()) {
                    req.after_id = Some(last);
                } else if req.after_id.is_none() {
                    req.after_id = Some(0);
                }
                tokio::time::sleep(Duration::from_millis(1000)).await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_views() {
        let p = serde_json::json!({
            "id": "abc", "label": "blind xss", "url": "http://abc.oast.fun",
            "dns": "abc.oast.fun", "email": "oxytalon@abc.oast.fun",
            "protocols": ["dns", "http", "smtp"], "provider": "interactsh (oast.fun)",
            "live": true, "job_id": 4, "rule_id": "active/ssrf", "param": "query:url",
            "target": "GET https://t.test/a?url=x", "finding_pending": true,
            "source": "active", "interactions": 2, "created_ms": 1_796_378_400_000i64,
        });
        let text = human_payload(&p).join("\n");
        for want in [
            "payload abc  (blind xss)",
            "dns:    abc.oast.fun",
            "email:  oxytalon@abc.oast.fun",
            "watched now",
            "job 4, rule active/ssrf, at query:url",
            "sent:   GET https://t.test/a",
            "raises the scan's finding",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        assert!(human_payloads(std::slice::from_ref(&p)).contains("active/ssrf"));
        let i = serde_json::json!({
            "id": 7, "payload_id": "abc", "kind": "dns", "remote_addr": "198.51.100.2",
            "at_ms": 1_796_378_409_000i64, "delay_ms": 9000, "late": true, "job_id": 4,
            "rule_id": "active/ssrf", "raw": "\n;; QUESTION\nabc.oast.fun. IN A\u{1b}[31m",
        });
        let one = human_interactions(std::slice::from_ref(&i), false);
        assert!(
            one.contains("#7")
                && one.contains("(+9.0s, late)")
                && one.contains("[job 4, active/ssrf]"),
            "{one}"
        );
        assert!(
            one.contains(";; QUESTION") && !one.contains('\u{1b}'),
            "{one}"
        );
        let full = human_interactions(&[i], true);
        assert!(
            full.contains("| abc.oast.fun. IN A") && !full.contains('\u{1b}'),
            "{full}"
        );
        assert_eq!(delay(250), "250ms");
        assert_eq!(delay(600_000), "10m");
    }
}
