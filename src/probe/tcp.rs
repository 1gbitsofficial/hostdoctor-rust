use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use futures_util::future::join_all;
use serde_json::{json, Map, Value};
use tokio::net::TcpStream;

use crate::error::Error;
use crate::net::resolver::{self, Resolved};
use crate::options::Options;
use crate::policy::TargetPolicy;
use crate::probe::ms1;
use crate::report::{issue_code, CheckResult, Issue, Severity};

#[derive(Debug, Clone)]
pub struct PortResult {
    pub status: &'static str,
    pub connect_time_ms: Option<f64>,
    pub error: Option<String>,
}

/// TCP connect checks. Every port is dialed concurrently, so a scan costs
/// one timeout, not one per port. Closed ports are reported as data, not
/// failures, unless the caller marked them as required.
pub async fn run(
    host: &str,
    ports: &[u16],
    required_ports: &[u16],
    options: &Options,
    policy: &TargetPolicy,
    resolved: Option<&Resolved>,
) -> Result<CheckResult, Error> {
    policy.assert_host_allowed(host)?;

    let standalone = resolved.is_none();
    let resolved = match resolved {
        Some(r) => r.clone(),
        None => resolver::resolve(host).await,
    };

    if resolved.is_empty() {
        let mut issues = Vec::new();
        if standalone {
            issues.push(Issue::new(
                issue_code::DNS_RESOLUTION_FAILED,
                Severity::Critical,
                format!("DNS resolution failed for {host}: no A or AAAA records found."),
                Some("tcp"),
                Map::new(),
            ));
        }
        let mut data = Map::new();
        data.insert("host".into(), json!(host));
        data.insert("ip".into(), Value::Null);
        data.insert("ports".into(), Value::Object(Map::new()));
        return Ok(CheckResult::new("tcp", data, issues));
    }

    policy.assert_ips_allowed(host, &resolved.all())?;
    let ip = resolved.primary().expect("non-empty resolution");

    let mut results: Vec<(u16, PortResult)> = scan(ip, ports, options).await;

    // Timeouts may be transient; retry only those.
    for _ in 0..options.retries {
        let timed_out: Vec<u16> = results
            .iter()
            .filter(|(_, r)| r.status == "timeout")
            .map(|(p, _)| *p)
            .collect();
        if timed_out.is_empty() {
            break;
        }
        for (port, retried) in scan(ip, &timed_out, options).await {
            if let Some(entry) = results.iter_mut().find(|(p, _)| *p == port) {
                entry.1 = retried;
            }
        }
    }

    let mut issues = Vec::new();
    for port in required_ports {
        let status = results
            .iter()
            .find(|(p, _)| p == port)
            .map(|(_, r)| r.status)
            .unwrap_or("error");
        if status == "open" {
            continue;
        }

        let mut data = Map::new();
        data.insert("port".into(), json!(port));
        if status == "timeout" {
            issues.push(Issue::new(
                issue_code::CONNECTION_TIMEOUT,
                Severity::Critical,
                format!(
                    "TCP connection to {host}:{port} timed out after {}s.",
                    format_secs(options.connect_timeout)
                ),
                Some("tcp"),
                data,
            ));
        } else {
            let message = results
                .iter()
                .find(|(p, _)| p == port)
                .and_then(|(_, r)| r.error.clone());
            issues.push(Issue::new(
                issue_code::CONNECTION_REFUSED,
                Severity::Critical,
                match message {
                    Some(msg) => format!("TCP connection to {host}:{port} failed ({msg})."),
                    None => format!("TCP connection to {host}:{port} failed: connection refused."),
                },
                Some("tcp"),
                data,
            ));
        }
    }

    let mut port_data = Map::new();
    for (port, result) in &results {
        let mut entry = Map::new();
        entry.insert("status".into(), json!(result.status));
        if let Some(ms) = result.connect_time_ms {
            entry.insert("connect_time_ms".into(), json!(ms));
        }
        if let Some(error) = &result.error {
            entry.insert("error".into(), json!(error));
        }
        port_data.insert(port.to_string(), Value::Object(entry));
    }

    let mut data = Map::new();
    data.insert("host".into(), json!(host));
    data.insert("ip".into(), json!(ip.to_string()));
    data.insert("ports".into(), Value::Object(port_data));
    Ok(CheckResult::new("tcp", data, issues))
}

async fn scan(ip: IpAddr, ports: &[u16], options: &Options) -> Vec<(u16, PortResult)> {
    let attempts = ports.iter().map(|port| {
        let addr = SocketAddr::new(ip, *port);
        let timeout = options.connect_timeout;
        async move {
            let start = Instant::now();
            let result = tokio::time::timeout(timeout, TcpStream::connect(addr)).await;
            let outcome = match result {
                Ok(Ok(_stream)) => PortResult {
                    status: "open",
                    connect_time_ms: Some(ms1(start.elapsed())),
                    error: None,
                },
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => PortResult {
                    status: "closed",
                    connect_time_ms: None,
                    error: None,
                },
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::TimedOut => PortResult {
                    status: "timeout",
                    connect_time_ms: None,
                    error: None,
                },
                Ok(Err(err)) => PortResult {
                    status: "error",
                    connect_time_ms: None,
                    error: Some(err.to_string()),
                },
                Err(_elapsed) => PortResult {
                    status: "timeout",
                    connect_time_ms: None,
                    error: None,
                },
            };
            (*port, outcome)
        }
    });
    join_all(attempts).await
}

fn format_secs(duration: std::time::Duration) -> String {
    let secs = duration.as_secs_f64();
    if (secs - secs.round()).abs() < f64::EPSILON {
        format!("{}", secs as u64)
    } else {
        format!("{secs}")
    }
}
