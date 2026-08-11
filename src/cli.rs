//! The `hostdoctor` command-line interface.
//!
//! Exit codes are CI-friendly and identical across SDKs:
//! 0 healthy, 1 warning, 2 degraded/critical, 3 internal error / usage.

use std::time::Duration;

use clap::error::ErrorKind;
use clap::{Parser, Subcommand};

use crate::report::{HealthStatus, Report, Severity};
use crate::{Error, HostDoctor, Options};

pub const EXIT_HEALTHY: i32 = 0;
pub const EXIT_WARNING: i32 = 1;
pub const EXIT_CRITICAL: i32 = 2;
pub const EXIT_ERROR: i32 = 3;

#[derive(Parser)]
#[command(
    name = "hostdoctor",
    version,
    about = "HostDoctor - health checks for hosts, servers and web services.",
    after_help = "Exit codes:\n  0 healthy   1 warning   2 degraded/critical   3 error"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Machine-readable JSON report
    #[arg(long, global = true)]
    json: bool,

    /// Request timeout in seconds (default: 5)
    #[arg(long, global = true, value_name = "SECONDS")]
    timeout: Option<f64>,

    /// TCP connect timeout in seconds (default: 5)
    #[arg(long = "connect-timeout", global = true, value_name = "SECONDS")]
    connect_timeout: Option<f64>,

    /// Retries after a timeout (default: 0)
    #[arg(long, global = true, value_name = "N")]
    retries: Option<u32>,

    /// Expected HTTP status code(s), e.g. 200 or 200,204
    #[arg(long, global = true, value_name = "CODE[,CODE]")]
    expect: Option<String>,

    /// Redirect limit (default: 10)
    #[arg(long = "max-redirects", global = true, value_name = "N")]
    max_redirects: Option<u32>,

    /// Allow private/internal targets (SSRF guard off)
    #[arg(long = "no-safe-mode", global = true)]
    no_safe_mode: bool,

    /// Skip TLS verification for HTTP requests
    #[arg(long, global = true)]
    insecure: bool,

    /// Plain ASCII output (no unicode symbols)
    #[arg(long, global = true)]
    ascii: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Full health check (URL, host, IP or host:port)
    Check { target: String },
    /// HTTP status, redirects and timing
    Http { url: String },
    /// TLS certificate validity and expiration
    Tls {
        host: String,
        #[arg(default_value_t = 443)]
        port: u16,
    },
    /// Single TCP port connectivity
    Port { host: String, port: u16 },
    /// Scan several TCP ports in parallel (comma-separated)
    Ports { host: String, ports: String },
    /// IPv4/IPv6 DNS resolution
    Network { host: String },
    /// Follow and report the redirect chain
    Redirects { url: String },
    /// Security response headers
    Security { url: String },
}

/// Runs the CLI and returns the process exit code.
pub fn run() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => EXIT_HEALTHY,
                _ => EXIT_ERROR,
            };
            let _ = err.print();
            return code;
        }
    };

    match execute(cli) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("hostdoctor: {message}");
            EXIT_ERROR
        }
    }
}

fn execute(cli: Cli) -> Result<i32, String> {
    let options = build_options(&cli)?;
    let doctor = HostDoctor::with_options(options).map_err(|e| e.to_string())?;

    let runtime = tokio::runtime::Runtime::new()
        .map_err(|e| format!("internal error: cannot start runtime: {e}"))?;

    let report: Result<Report, Error> = runtime.block_on(async {
        match &cli.command {
            Command::Check { target } => doctor.check(target).await,
            Command::Http { url } => doctor.http(url).await,
            Command::Tls { host, port } => doctor.tls(host, *port).await,
            Command::Port { host, port } => doctor.port(host, *port).await,
            Command::Ports { host, ports } => {
                let ports = parse_ports(ports)?;
                doctor.ports(host, &ports).await
            }
            Command::Network { host } => doctor.network(host).await,
            Command::Redirects { url } => doctor.redirects(url).await,
            Command::Security { url } => doctor.security(url).await,
        }
    });

    let report = report.map_err(|e| e.to_string())?;

    if cli.json {
        println!("{}", report.to_json(true));
    } else {
        print!("{}", render(&report, cli.ascii));
    }

    Ok(match report.status {
        HealthStatus::Healthy => EXIT_HEALTHY,
        HealthStatus::Warning => EXIT_WARNING,
        HealthStatus::Degraded | HealthStatus::Critical => EXIT_CRITICAL,
    })
}

fn build_options(cli: &Cli) -> Result<Options, String> {
    let mut options = Options::default();
    if let Some(timeout) = cli.timeout {
        if !timeout.is_finite() || timeout <= 0.0 {
            return Err("flag --timeout requires a positive number of seconds".into());
        }
        options.timeout = Duration::from_secs_f64(timeout);
    }
    if let Some(timeout) = cli.connect_timeout {
        if !timeout.is_finite() || timeout <= 0.0 {
            return Err("flag --connect-timeout requires a positive number of seconds".into());
        }
        options.connect_timeout = Duration::from_secs_f64(timeout);
    }
    if let Some(retries) = cli.retries {
        options.retries = retries;
    }
    if let Some(max_redirects) = cli.max_redirects {
        options.max_redirects = max_redirects;
    }
    if let Some(expect) = &cli.expect {
        let mut statuses = Vec::new();
        for status in expect.split(',') {
            let status = status.trim();
            if status.is_empty() {
                continue;
            }
            let code: u16 = status
                .parse()
                .map_err(|_| format!("Invalid status code '{status}' in --expect."))?;
            if !(100..=599).contains(&code) {
                return Err(format!("Invalid status code '{status}' in --expect."));
            }
            if !statuses.contains(&code) {
                statuses.push(code);
            }
        }
        if statuses.is_empty() {
            return Err("Flag --expect requires at least one status code.".into());
        }
        options.expected_status = Some(statuses);
    }
    if cli.no_safe_mode {
        options.safe_mode = false;
    }
    if cli.insecure {
        options.verify_tls = false;
    }
    Ok(options)
}

fn parse_ports(value: &str) -> Result<Vec<u16>, Error> {
    let mut ports = Vec::new();
    for port in value.split(',') {
        let port = port.trim();
        if port.is_empty() {
            continue;
        }
        let parsed: u16 = port.parse().ok().filter(|p| *p >= 1).ok_or_else(|| {
            Error::InvalidOptions(format!("Argument port must be a number, got '{port}'."))
        })?;
        if !ports.contains(&parsed) {
            ports.push(parsed);
        }
    }
    if ports.is_empty() {
        return Err(Error::InvalidOptions(
            "At least one port is required.".into(),
        ));
    }
    Ok(ports)
}

// --- human-readable rendering -------------------------------------------

fn render(report: &Report, ascii: bool) -> String {
    let (ok, warn, fail) = if ascii {
        ("+", "!", "x")
    } else {
        ("\u{2713}", "\u{26a0}", "\u{2717}")
    };

    let mut lines: Vec<String> = Vec::new();
    lines.push(String::new());
    lines.push("HostDoctor".to_string());
    lines.push(String::new());
    lines.push(row("Target", &report.target.input));
    lines.push(row(
        "Time",
        &format!("{} ({} ms)", report.started_at, report.duration_ms),
    ));
    lines.push(String::new());

    for check in &report.checks {
        let issues = report.issues_for_check(&check.name);
        let symbol = symbol_for(&issues, ok, warn, fail);
        lines.extend(describe_check(&check.name, &check.data, symbol));
    }

    if !report.issues.is_empty() {
        lines.push(String::new());
        lines.push("Issues".to_string());
        for issue in &report.issues {
            let symbol = match issue.severity {
                Severity::Critical => fail,
                Severity::Warning => warn,
                Severity::Info => "i",
            };
            lines.push(format!("  {symbol} {:<24} {}", issue.code, issue.message));
        }
    }

    lines.push(String::new());
    lines.push(format!("Score: {}/100", report.score));
    lines.push(format!("Status: {}", ucfirst(report.status.as_str())));
    lines.push(String::new());

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn symbol_for<'a>(
    issues: &[&crate::report::Issue],
    ok: &'a str,
    warn: &'a str,
    fail: &'a str,
) -> &'a str {
    let mut symbol = ok;
    for issue in issues {
        match issue.severity {
            Severity::Critical => return fail,
            Severity::Warning => symbol = warn,
            Severity::Info => {}
        }
    }
    symbol
}

fn describe_check(
    name: &str,
    data: &serde_json::Map<String, serde_json::Value>,
    symbol: &str,
) -> Vec<String> {
    match name {
        "network" => vec![row(
            "Network",
            &format!("{symbol}  {}", describe_network(data)),
        )],
        "tcp" => describe_tcp(data, symbol),
        "tls" => vec![row("TLS", &format!("{symbol}  {}", describe_tls(data)))],
        "http" => vec![row("HTTP", &format!("{symbol}  {}", describe_http(data)))],
        "redirects" => describe_redirects(data, symbol),
        "security" => vec![row(
            "Security",
            &format!("{symbol}  {}", describe_security(data)),
        )],
        "performance" => vec![row("Timing", &describe_timing(data))],
        other => vec![row(&ucfirst(other), symbol)],
    }
}

fn describe_network(data: &serde_json::Map<String, serde_json::Value>) -> String {
    let ipv4: Vec<&str> = data
        .get("ipv4")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let ipv6_available = data
        .get("ipv6")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);

    let ipv4_part = if ipv4.is_empty() {
        "IPv4 unavailable".to_string()
    } else {
        format!(
            "IPv4 {}",
            ipv4.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
        )
    };
    let ipv6_part = if ipv6_available {
        "IPv6 available"
    } else {
        "IPv6 unavailable"
    };
    format!("{ipv4_part} | {ipv6_part}")
}

fn describe_tcp(data: &serde_json::Map<String, serde_json::Value>, symbol: &str) -> Vec<String> {
    let Some(ports) = data
        .get("ports")
        .and_then(|v| v.as_object())
        .filter(|m| !m.is_empty())
    else {
        return vec![row("TCP", &format!("{symbol}  no ports tested"))];
    };

    let mut lines = Vec::new();
    for (port, result) in ports {
        let status = result
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let mut detail = status.to_string();
        if status == "open" {
            if let Some(ms) = result.get("connect_time_ms").and_then(|v| v.as_f64()) {
                detail.push_str(&format!(" ({ms} ms)"));
            }
        }
        let port_symbol = if status == "open" {
            symbol
        } else if symbol == "+" || symbol == "\u{2713}" {
            "!"
        } else {
            symbol
        };
        lines.push(row(
            &format!("TCP :{port}"),
            &format!("{port_symbol}  {detail}"),
        ));
    }
    lines
}

fn describe_tls(data: &serde_json::Map<String, serde_json::Value>) -> String {
    if data.get("enabled") != Some(&serde_json::Value::Bool(true)) {
        return "unavailable".to_string();
    }

    let mut parts: Vec<String> = Vec::new();
    parts.push(
        data.get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("TLS")
            .to_string(),
    );
    parts.push(
        if data.get("valid") == Some(&serde_json::Value::Bool(true)) {
            "valid".to_string()
        } else {
            "INVALID".to_string()
        },
    );

    if let Some(cert) = data.get("certificate").and_then(|v| v.as_object()) {
        if let Some(days) = cert.get("days_remaining").and_then(|v| v.as_i64()) {
            parts.push(format!("{days} days remaining"));
        }
        if let Some(issuer) = cert.get("issuer").and_then(|v| v.as_str()) {
            parts.push(issuer.to_string());
        }
    }
    parts.join(" | ")
}

fn describe_http(data: &serde_json::Map<String, serde_json::Value>) -> String {
    if data.get("reachable") != Some(&serde_json::Value::Bool(true)) {
        let reason = data
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        return format!("unreachable ({reason})");
    }

    let mut parts: Vec<String> = Vec::new();
    parts.push(
        data.get("status_code")
            .and_then(|v| v.as_i64())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "?".to_string()),
    );
    if let Some(protocol) = data.get("protocol").and_then(|v| v.as_str()) {
        parts.push(protocol.to_string());
    }
    if let Some(ms) = data.get("response_time_ms").and_then(|v| v.as_f64()) {
        parts.push(format!("{} ms", ms as i64));
    }
    let redirects = data
        .get("redirects")
        .and_then(|v| v.get("count"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if redirects > 0 {
        parts.push(format!(
            "{redirects} redirect{}",
            if redirects > 1 { "s" } else { "" }
        ));
    }
    parts.join(" | ")
}

fn describe_redirects(
    data: &serde_json::Map<String, serde_json::Value>,
    symbol: &str,
) -> Vec<String> {
    let count = data.get("count").and_then(|v| v.as_i64()).unwrap_or(0);
    let looped = data.get("loop") == Some(&serde_json::Value::Bool(true));
    let summary = format!(
        "{count} redirect{}{}",
        if count == 1 { "" } else { "s" },
        if looped { " | LOOP DETECTED" } else { "" }
    );

    let mut lines = vec![row("Redirects", &format!("{symbol}  {summary}"))];
    if let Some(chain) = data.get("chain").and_then(|v| v.as_array()) {
        for hop in chain {
            let status = hop
                .get("status")
                .and_then(|v| v.as_i64())
                .map(|s| s.to_string())
                .unwrap_or_else(|| "?".to_string());
            let url = hop.get("url").and_then(|v| v.as_str()).unwrap_or("");
            lines.push(format!("    {status:<4} {url}"));
        }
    }
    lines
}

fn describe_security(data: &serde_json::Map<String, serde_json::Value>) -> String {
    let headers = data
        .get("headers")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    let mut present = 0;
    let mut applicable = 0;
    let mut missing: Vec<String> = Vec::new();
    for (key, info) in &headers {
        match info.get("present") {
            Some(serde_json::Value::Bool(true)) => {
                applicable += 1;
                present += 1;
            }
            Some(serde_json::Value::Bool(false)) => {
                applicable += 1;
                missing.push(key.replace('_', "-"));
            }
            _ => {}
        }
    }

    let score = data.get("score").and_then(|v| v.as_i64()).unwrap_or(0);
    let mut summary = format!("{present}/{applicable} headers present (score {score})");
    if !missing.is_empty() {
        summary.push_str(&format!(
            " | missing: {}",
            missing
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
        if missing.len() > 3 {
            summary.push_str(", ...");
        }
    }
    summary
}

fn describe_timing(data: &serde_json::Map<String, serde_json::Value>) -> String {
    let labels = [
        ("dns_ms", "DNS"),
        ("tcp_connect_ms", "TCP"),
        ("tls_handshake_ms", "TLS"),
        ("ttfb_ms", "TTFB"),
        ("total_ms", "Total"),
    ];
    let parts: Vec<String> = labels
        .iter()
        .filter_map(|(key, label)| {
            data.get(*key)
                .and_then(|v| v.as_f64())
                .map(|ms| format!("{label} {} ms", ms as i64))
        })
        .collect();
    if parts.is_empty() {
        "n/a".to_string()
    } else {
        parts.join(" | ")
    }
}

fn row(label: &str, value: &str) -> String {
    format!("{label:<12} {value}")
}

fn ucfirst(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}
