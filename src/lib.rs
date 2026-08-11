//! # HostDoctor
//!
//! Health checks for hosts, servers and web services - HTTP, TLS, TCP,
//! DNS, security headers and performance timing - condensed into one
//! normalized report with a health score.
//!
//! ```no_run
//! # async fn example() -> Result<(), hostdoctor::Error> {
//! use hostdoctor::HostDoctor;
//!
//! let doctor = HostDoctor::new();
//! let report = doctor.check("https://example.com").await?;
//!
//! println!("{} ({}/100)", report.status.as_str(), report.score);
//! println!("{}", report.to_json(true));
//! # Ok(())
//! # }
//! ```
//!
//! The JSON report structure, the issue codes and the scoring model are
//! defined in `spec/` and shared by every HostDoctor implementation.

mod error;
mod internal;
mod net;
mod options;
mod policy;
mod probe;
mod report;
mod scoring;
mod target;

#[cfg(feature = "cli")]
pub mod cli;

pub use error::Error;
pub use options::{Method, Options, Scoring};
pub use policy::TargetPolicy;
pub use report::{issue_code, CheckResult, HealthStatus, Issue, Report, Severity, SCHEMA_VERSION};
pub use target::{Target, TargetType};

use std::time::Instant;

use serde_json::{json, Map, Value};

use net::resolver::Resolved;
use report::issue_code as code;

/// The crate version, reported as `engine_version` in report metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The diagnosis engine. Construct once, reuse for many checks.
///
/// Probes report what they *observe* - an unreachable port or an expired
/// certificate is data in the report, not an `Err`. Errors are reserved
/// for invalid input and for targets safe mode refuses to touch.
#[derive(Debug, Clone, Default)]
pub struct HostDoctor {
    options: Options,
}

impl HostDoctor {
    /// A doctor with default options (safe mode on, 5s timeouts).
    pub fn new() -> Self {
        HostDoctor {
            options: Options::default(),
        }
    }

    /// A doctor with custom options.
    pub fn with_options(options: Options) -> Result<Self, Error> {
        options.validate()?;
        Ok(HostDoctor { options })
    }

    pub fn options(&self) -> &Options {
        &self.options
    }

    /// Full health check: network, TCP, TLS, HTTP, redirects, security
    /// headers and performance timing, condensed into one report.
    pub async fn check(&self, target: &str) -> Result<Report, Error> {
        let o = &self.options;
        let parsed = Target::parse(target)?;
        let policy = TargetPolicy::new(o.safe_mode);
        let started_at = now_iso();
        let t0 = Instant::now();

        policy.assert_host_allowed(&parsed.host)?;

        let mut checks: Vec<CheckResult> = Vec::new();
        let mut issues: Vec<Issue> = Vec::new();

        let (network, resolved) = probe::network::run(&parsed).await;
        collect(&mut checks, &mut issues, network);

        if resolved.is_empty() {
            if parsed.target_type == TargetType::Url {
                let mut data = Map::new();
                data.insert("reason".into(), json!("dns_resolution_failed"));
                issues.push(Issue::new(
                    code::HTTP_UNREACHABLE,
                    Severity::Critical,
                    format!("HTTP is unreachable: {} does not resolve.", parsed.host),
                    Some("http"),
                    data,
                ));
                if parsed.scheme.as_deref() == Some("https") {
                    let mut data = Map::new();
                    data.insert("reason".into(), json!("dns_resolution_failed"));
                    issues.push(Issue::new(
                        code::TLS_UNAVAILABLE,
                        Severity::Critical,
                        format!("TLS could not be tested: {} does not resolve.", parsed.host),
                        Some("tls"),
                        data,
                    ));
                }
            }
            return Ok(self.build_report(parsed, checks, issues, started_at, t0));
        }

        policy.assert_ips_allowed(&parsed.host, &resolved.all())?;

        match parsed.target_type {
            TargetType::Url => {
                self.check_url(&parsed, &policy, &resolved, &mut checks, &mut issues)
                    .await?
            }
            TargetType::HostPort => {
                self.check_host_port(&parsed, &policy, &resolved, &mut checks, &mut issues)
                    .await?
            }
            TargetType::Host => {
                self.check_bare_host(&parsed, &policy, &resolved, &mut checks, &mut issues)
                    .await?
            }
        }

        Ok(self.build_report(parsed, checks, issues, started_at, t0))
    }

    /// HTTP status, redirects and timing for a URL.
    pub async fn http(&self, url: &str) -> Result<Report, Error> {
        let parsed = Target::parse(&coerce_url(url))?;
        let policy = TargetPolicy::new(self.options.safe_mode);
        let started_at = now_iso();
        let t0 = Instant::now();

        let mut checks = Vec::new();
        let mut issues = Vec::new();
        let url = parsed.url().expect("coerced URL target");
        let http = probe::http::run(&url, &self.options, &policy).await?;
        collect(&mut checks, &mut issues, http);

        Ok(self.build_report(parsed, checks, issues, started_at, t0))
    }

    /// TLS certificate validity, expiration and hostname coverage.
    pub async fn tls(&self, host: &str, port: u16) -> Result<Report, Error> {
        let parsed = Target::parse(host)?;
        let policy = TargetPolicy::new(self.options.safe_mode);
        let started_at = now_iso();
        let t0 = Instant::now();

        let mut checks = Vec::new();
        let mut issues = Vec::new();
        let effective_port = parsed.port.unwrap_or(port);
        let tls =
            probe::tls::run(&parsed.host, effective_port, &self.options, &policy, None).await?;
        collect(&mut checks, &mut issues, tls);

        Ok(self.build_report(parsed, checks, issues, started_at, t0))
    }

    /// Single TCP port connectivity. A closed port is a finding here,
    /// because the caller asked about *this* port.
    pub async fn port(&self, host: &str, port: u16) -> Result<Report, Error> {
        let parsed = Target::parse(host)?;
        let policy = TargetPolicy::new(self.options.safe_mode);
        let started_at = now_iso();
        let t0 = Instant::now();

        let mut checks = Vec::new();
        let mut issues = Vec::new();
        let tcp =
            probe::tcp::run(&parsed.host, &[port], &[port], &self.options, &policy, None).await?;
        collect(&mut checks, &mut issues, tcp);

        Ok(self.build_report(parsed, checks, issues, started_at, t0))
    }

    /// Scans several ports in parallel. Closed ports are reported as data,
    /// not failures: a scan states facts, it does not require anything.
    pub async fn ports(&self, host: &str, ports: &[u16]) -> Result<Report, Error> {
        if ports.is_empty() {
            return Err(Error::InvalidOptions(
                "At least one port is required.".into(),
            ));
        }

        let parsed = Target::parse(host)?;
        let policy = TargetPolicy::new(self.options.safe_mode);
        let started_at = now_iso();
        let t0 = Instant::now();

        let mut seen = std::collections::HashSet::new();
        let unique: Vec<u16> = ports.iter().copied().filter(|p| seen.insert(*p)).collect();

        let mut checks = Vec::new();
        let mut issues = Vec::new();
        let tcp = probe::tcp::run(&parsed.host, &unique, &[], &self.options, &policy, None).await?;
        collect(&mut checks, &mut issues, tcp);

        Ok(self.build_report(parsed, checks, issues, started_at, t0))
    }

    /// DNS resolution only; no connection is made, so safe mode does not
    /// apply here.
    pub async fn network(&self, host: &str) -> Result<Report, Error> {
        let parsed = Target::parse(host)?;
        let started_at = now_iso();
        let t0 = Instant::now();

        let mut checks = Vec::new();
        let mut issues = Vec::new();
        let (network, _) = probe::network::run(&parsed).await;
        collect(&mut checks, &mut issues, network);

        Ok(self.build_report(parsed, checks, issues, started_at, t0))
    }

    /// Follows and reports the redirect chain of a URL.
    pub async fn redirects(&self, url: &str) -> Result<Report, Error> {
        let parsed = Target::parse(&coerce_url(url))?;
        let policy = TargetPolicy::new(self.options.safe_mode);
        let started_at = now_iso();
        let t0 = Instant::now();

        let target_url = parsed.url().expect("coerced URL target");
        let http = probe::http::run(&target_url, &self.options, &policy).await?;

        let mut data = match http.data.get("redirects") {
            Some(Value::Object(map)) => map.clone(),
            _ => {
                let mut map = Map::new();
                map.insert("count".into(), json!(0));
                map.insert("loop".into(), json!(false));
                map.insert("chain".into(), json!([]));
                map
            }
        };
        data.insert(
            "final_url".into(),
            http.data.get("final_url").cloned().unwrap_or(Value::Null),
        );
        data.insert(
            "final_status".into(),
            http.data.get("status_code").cloned().unwrap_or(Value::Null),
        );

        let keep = [
            code::REDIRECT_LOOP,
            code::TOO_MANY_REDIRECTS,
            code::REDIRECT_BLOCKED,
            code::HTTP_UNREACHABLE,
        ];
        let issues: Vec<Issue> = http
            .issues
            .into_iter()
            .filter(|issue| keep.contains(&issue.code.as_str()))
            .collect();

        let checks = vec![CheckResult::new("redirects", data, issues.clone())];
        Ok(self.build_report(parsed, checks, issues, started_at, t0))
    }

    /// Security response headers of a URL.
    pub async fn security(&self, url: &str) -> Result<Report, Error> {
        let parsed = Target::parse(&coerce_url(url))?;
        let policy = TargetPolicy::new(self.options.safe_mode);
        let started_at = now_iso();
        let t0 = Instant::now();

        let mut checks = Vec::new();
        let mut issues = Vec::new();

        let target_url = parsed.url().expect("coerced URL target");
        let http = probe::http::run(&target_url, &self.options, &policy).await?;
        if http.data.get("reachable") == Some(&Value::Bool(true)) {
            let https = http
                .data
                .get("final_url")
                .and_then(Value::as_str)
                .map(|u| u.starts_with("https:"))
                .unwrap_or(false);
            let headers = match http.data.get("headers") {
                Some(Value::Object(map)) => map.clone(),
                _ => Map::new(),
            };
            collect(
                &mut checks,
                &mut issues,
                probe::security::analyze(&headers, https),
            );
        } else {
            collect(&mut checks, &mut issues, http);
        }

        Ok(self.build_report(parsed, checks, issues, started_at, t0))
    }

    async fn check_url(
        &self,
        target: &Target,
        policy: &TargetPolicy,
        resolved: &Resolved,
        checks: &mut Vec<CheckResult>,
        issues: &mut Vec<Issue>,
    ) -> Result<(), Error> {
        let o = &self.options;
        let port = target.effective_port().unwrap_or(443);

        let tcp =
            probe::tcp::run(&target.host, &[port], &[port], o, policy, Some(resolved)).await?;
        let port_open = port_status(&tcp, port) == Some("open".to_string());
        collect(checks, issues, tcp);

        if !port_open {
            let mut data = Map::new();
            data.insert("reachable".into(), json!(false));
            data.insert("url".into(), json!(target.url()));
            data.insert("reason".into(), json!("tcp_connect_failed"));
            checks.push(CheckResult::new("http", data, Vec::new()));

            let mut issue_data = Map::new();
            issue_data.insert("reason".into(), json!("tcp_connect_failed"));
            issues.push(Issue::new(
                code::HTTP_UNREACHABLE,
                Severity::Critical,
                format!(
                    "HTTP is unreachable: TCP port {port} on {} is not open.",
                    target.host
                ),
                Some("http"),
                issue_data,
            ));
            if target.scheme.as_deref() == Some("https") {
                let mut issue_data = Map::new();
                issue_data.insert("reason".into(), json!("tcp_connect_failed"));
                issues.push(Issue::new(
                    code::TLS_UNAVAILABLE,
                    Severity::Critical,
                    format!(
                        "TLS could not be tested: TCP port {port} on {} is not open.",
                        target.host
                    ),
                    Some("tls"),
                    issue_data,
                ));
            }
            return Ok(());
        }

        if target.scheme.as_deref() == Some("https") {
            let tls = probe::tls::run(&target.host, port, o, policy, Some(resolved)).await?;
            collect(checks, issues, tls);
        }

        let url = target.url().expect("URL target");
        let http = probe::http::run(&url, o, policy).await?;
        let reachable = http.data.get("reachable") == Some(&Value::Bool(true));
        let final_url = http
            .data
            .get("final_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let headers = match http.data.get("headers") {
            Some(Value::Object(map)) => map.clone(),
            _ => Map::new(),
        };
        let timing = match http.data.get("timing") {
            Some(Value::Object(map)) => Some(map.clone()),
            _ => None,
        };
        collect(checks, issues, http);

        if !reachable {
            return Ok(());
        }

        // A plain-http target that lands on https after redirects still
        // deserves a TLS verdict - for the host that actually serves it.
        if target.scheme.as_deref() == Some("http") && final_url.starts_with("https:") {
            if let Ok(final_parsed) = url::Url::parse(&final_url) {
                let final_host = final_parsed
                    .host_str()
                    .unwrap_or("")
                    .trim_matches(['[', ']'])
                    .to_ascii_lowercase();
                if !final_host.is_empty() {
                    let final_port = final_parsed.port().unwrap_or(443);
                    let tls = probe::tls::run(&final_host, final_port, o, policy, None).await?;
                    collect(checks, issues, tls);
                }
            }
        }

        let https = final_url.starts_with("https:");
        collect(checks, issues, probe::security::analyze(&headers, https));

        if let Some(timing) = timing {
            checks.push(CheckResult::new("performance", timing, Vec::new()));
        }
        Ok(())
    }

    async fn check_host_port(
        &self,
        target: &Target,
        policy: &TargetPolicy,
        resolved: &Resolved,
        checks: &mut Vec<CheckResult>,
        issues: &mut Vec<Issue>,
    ) -> Result<(), Error> {
        let o = &self.options;
        let port = target.port.expect("host_port target");

        let tcp =
            probe::tcp::run(&target.host, &[port], &[port], o, policy, Some(resolved)).await?;
        let port_open = port_status(&tcp, port) == Some("open".to_string());
        collect(checks, issues, tcp);

        if port == 443 && port_open {
            let tls = probe::tls::run(&target.host, port, o, policy, Some(resolved)).await?;
            collect(checks, issues, tls);
        }
        Ok(())
    }

    async fn check_bare_host(
        &self,
        target: &Target,
        policy: &TargetPolicy,
        resolved: &Resolved,
        checks: &mut Vec<CheckResult>,
        issues: &mut Vec<Issue>,
    ) -> Result<(), Error> {
        let o = &self.options;
        let ports = o.unique_ports();

        let tcp = probe::tcp::run(&target.host, &ports, &[], o, policy, Some(resolved)).await?;

        let mut open_ports: Vec<u16> = Vec::new();
        let mut saw_timeout = false;
        if let Some(Value::Object(port_map)) = tcp.data.get("ports") {
            for (port, result) in port_map {
                match result.get("status").and_then(Value::as_str) {
                    Some("open") => {
                        if let Ok(port) = port.parse::<u16>() {
                            open_ports.push(port);
                        }
                    }
                    Some("timeout") => saw_timeout = true,
                    _ => {}
                }
            }
        }
        collect(checks, issues, tcp);

        if open_ports.is_empty() {
            let mut data = Map::new();
            data.insert("ports".into(), json!(ports));
            issues.push(Issue::new(
                if saw_timeout {
                    code::CONNECTION_TIMEOUT
                } else {
                    code::CONNECTION_REFUSED
                },
                Severity::Critical,
                format!(
                    "None of the checked TCP ports ({}) on {} are reachable.",
                    ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                    target.host
                ),
                Some("tcp"),
                data,
            ));
            return Ok(());
        }

        let scheme = if open_ports.contains(&443) {
            Some("https")
        } else if open_ports.contains(&80) {
            Some("http")
        } else {
            None
        };
        let Some(scheme) = scheme else {
            return Ok(());
        };

        if scheme == "https" {
            let tls = probe::tls::run(&target.host, 443, o, policy, Some(resolved)).await?;
            collect(checks, issues, tls);
        }

        let url = format!("{scheme}://{}/", target.host_for_url());
        let http = probe::http::run(&url, o, policy).await?;
        let reachable = http.data.get("reachable") == Some(&Value::Bool(true));
        let final_url = http
            .data
            .get("final_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let headers = match http.data.get("headers") {
            Some(Value::Object(map)) => map.clone(),
            _ => Map::new(),
        };
        let timing = match http.data.get("timing") {
            Some(Value::Object(map)) => Some(map.clone()),
            _ => None,
        };
        collect(checks, issues, http);

        if !reachable {
            return Ok(());
        }

        let https = final_url.starts_with("https:");
        collect(checks, issues, probe::security::analyze(&headers, https));

        if let Some(timing) = timing {
            checks.push(CheckResult::new("performance", timing, Vec::new()));
        }
        Ok(())
    }

    fn build_report(
        &self,
        target: Target,
        checks: Vec<CheckResult>,
        issues: Vec<Issue>,
        started_at: String,
        t0: Instant,
    ) -> Report {
        let score = scoring::score(&issues, &self.options.scoring);

        let mut metadata = Map::new();
        metadata.insert("engine".into(), json!("hostdoctor-rust"));
        metadata.insert("engine_version".into(), json!(VERSION));
        metadata.insert("safe_mode".into(), json!(self.options.safe_mode));

        Report {
            target,
            status: HealthStatus::from_score(score),
            score,
            started_at,
            duration_ms: t0.elapsed().as_millis() as u64,
            checks,
            issues,
            metadata,
        }
    }
}

fn collect(checks: &mut Vec<CheckResult>, issues: &mut Vec<Issue>, check: CheckResult) {
    issues.extend(check.issues.iter().cloned());
    match checks.iter_mut().find(|c| c.name == check.name) {
        Some(existing) => *existing = check,
        None => checks.push(check),
    }
}

fn port_status(tcp: &CheckResult, port: u16) -> Option<String> {
    tcp.data
        .get("ports")?
        .get(port.to_string())?
        .get("status")?
        .as_str()
        .map(str::to_string)
}

fn coerce_url(url: &str) -> String {
    let trimmed = url.trim();
    let has_scheme = trimmed
        .find("://")
        .map(|pos| {
            let prefix = &trimmed[..pos];
            !prefix.is_empty()
                && prefix.chars().next().map(|c| c.is_ascii_alphabetic()) == Some(true)
                && prefix
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
        })
        .unwrap_or(false);
    if has_scheme {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    }
}

fn now_iso() -> String {
    let format =
        time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
    time::OffsetDateTime::now_utc()
        .format(&format)
        .unwrap_or_default()
}
