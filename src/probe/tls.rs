use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::error::Error;
use crate::internal::hostname;
use crate::net::resolver::{self, Resolved};
use crate::net::tls;
use crate::options::Options;
use crate::policy::TargetPolicy;
use crate::probe::ms1;
use crate::report::{issue_code, CheckResult, Issue, Severity};

/// TLS inspection: one handshake that accepts whatever certificate the
/// server presents (so a broken certificate can still be *described*),
/// followed by an offline trust verdict against the root store. A failed
/// verdict is a finding, never a reason to show less.
pub async fn run(
    host: &str,
    port: u16,
    options: &Options,
    policy: &TargetPolicy,
    resolved: Option<&Resolved>,
) -> Result<CheckResult, Error> {
    policy.assert_host_allowed(host)?;

    let resolved = match resolved {
        Some(r) => r.clone(),
        None => resolver::resolve(host).await,
    };
    if resolved.is_empty() {
        return Ok(unavailable(
            host,
            port,
            None,
            "dns_resolution_failed",
            format!("Could not resolve {host} to test TLS on port {port}."),
        ));
    }

    policy.assert_ips_allowed(host, &resolved.all())?;
    let ip = resolved.primary().expect("non-empty resolution");
    let addr = SocketAddr::new(ip, port);

    let stream = match tokio::time::timeout(options.connect_timeout, TcpStream::connect(addr)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            return Ok(unavailable(
                host,
                port,
                Some(ip.to_string()),
                "connect_failed",
                format!("TCP connection to {host}:{port} failed: {err}."),
            ));
        }
        Err(_) => {
            return Ok(unavailable(
                host,
                port,
                Some(ip.to_string()),
                "connect_failed",
                format!(
                    "TCP connection to {host}:{port} failed: timed out after {}s.",
                    options.connect_timeout.as_secs_f64()
                ),
            ));
        }
    };

    let Some(server_name) = tls::server_name(host) else {
        return Ok(unavailable(
            host,
            port,
            Some(ip.to_string()),
            "handshake_failed",
            format!("TLS handshake with {host}:{port} failed; the service does not speak TLS or rejected the connection."),
        ));
    };

    let connector = TlsConnector::from(Arc::new(tls::insecure_config(false)));
    let start = Instant::now();
    let handshake =
        tokio::time::timeout(options.timeout, connector.connect(server_name, stream)).await;
    let handshake_ms = ms1(start.elapsed());

    let tls_stream = match handshake {
        Ok(Ok(stream)) => stream,
        _ => {
            return Ok(unavailable(
                host,
                port,
                Some(ip.to_string()),
                "handshake_failed",
                format!("TLS handshake with {host}:{port} failed; the service does not speak TLS or rejected the connection."),
            ));
        }
    };

    let (_, session) = tls_stream.get_ref();
    let protocol = session.protocol_version().map(tls::protocol_name);
    let cipher = session
        .negotiated_cipher_suite()
        .map(|s| tls::cipher_name(s.suite()));
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> = session
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| c.clone().into_owned()).collect())
        .unwrap_or_default();
    drop(tls_stream);

    let leaf = chain
        .first()
        .and_then(|der| X509Certificate::from_der(der.as_ref()).ok().map(|(_, c)| c));
    let Some(cert) = leaf else {
        let mut data = Map::new();
        data.insert("enabled".into(), json!(true));
        data.insert("valid".into(), json!(false));
        data.insert("host".into(), json!(host));
        data.insert("port".into(), json!(port));
        data.insert("ip".into(), json!(ip.to_string()));
        data.insert("protocol".into(), json!(protocol));
        return Ok(CheckResult::new(
            "tls",
            data,
            vec![Issue::new(
                issue_code::TLS_INVALID,
                Severity::Critical,
                format!("Could not parse the certificate presented by {host}:{port}."),
                Some("tls"),
                Map::new(),
            )],
        ));
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let valid_from = cert.validity().not_before.timestamp();
    let valid_until = cert.validity().not_after.timestamp();
    let days_remaining = (valid_until - now).div_euclid(86400);
    let expired = valid_until < now;
    let not_yet_valid = valid_from > now;

    let (san_dns, san_ips) = subject_alt_names(&cert);
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);
    let issuer = cert
        .issuer()
        .iter_organization()
        .next()
        .or_else(|| cert.issuer().iter_common_name().next())
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);

    let hostname_match = hostname::matches(host, &san_dns, &san_ips, cn.as_deref());
    let self_signed = cert.subject().as_raw() == cert.issuer().as_raw() && chain.len() <= 1;
    let trusted =
        tls::verify_chain(&chain, host, options.ca_file.as_deref()) == tls::ChainTrust::Trusted;

    let mut issues = Vec::new();
    if expired {
        let expired_days = days_remaining.abs();
        let mut data = Map::new();
        data.insert("valid_until".into(), json!(iso_date(valid_until)));
        issues.push(Issue::new(
            issue_code::TLS_EXPIRED,
            Severity::Critical,
            if expired_days == 0 {
                format!("TLS certificate for {host} expired today.")
            } else {
                format!("TLS certificate for {host} expired {expired_days} day(s) ago.")
            },
            Some("tls"),
            data,
        ));
    } else if not_yet_valid {
        let mut data = Map::new();
        data.insert("valid_from".into(), json!(iso_date(valid_from)));
        issues.push(Issue::new(
            issue_code::TLS_INVALID,
            Severity::Critical,
            format!(
                "TLS certificate for {host} is not valid before {}.",
                iso_date(valid_from)
            ),
            Some("tls"),
            data,
        ));
    } else if days_remaining <= options.tls_expiry_warning_days {
        let mut data = Map::new();
        data.insert("days_remaining".into(), json!(days_remaining));
        issues.push(Issue::new(
            issue_code::TLS_EXPIRING_SOON,
            Severity::Warning,
            format!("TLS certificate for {host} expires in {days_remaining} day(s)."),
            Some("tls"),
            data,
        ));
    }

    if !hostname_match {
        let covered = if san_dns.is_empty() {
            cn.clone().unwrap_or_else(|| "unknown".to_string())
        } else {
            san_dns
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut data = Map::new();
        data.insert("host".into(), json!(host));
        issues.push(Issue::new(
            issue_code::TLS_HOSTNAME_MISMATCH,
            Severity::Critical,
            format!(
                "TLS certificate does not match hostname {host} (certificate covers: {covered})."
            ),
            Some("tls"),
            data,
        ));
    }

    if !trusted && !expired && !not_yet_valid {
        let mut data = Map::new();
        data.insert("self_signed".into(), json!(self_signed));
        issues.push(Issue::new(
            issue_code::TLS_INVALID,
            Severity::Critical,
            format!(
                "TLS certificate chain for {host} is not trusted{}.",
                if self_signed {
                    " (self-signed certificate)"
                } else {
                    ""
                }
            ),
            Some("tls"),
            data,
        ));
    }

    let valid = trusted && hostname_match && !expired && !not_yet_valid;

    let mut certificate = Map::new();
    certificate.insert(
        "subject".into(),
        json!(cn.clone().or_else(|| san_dns.first().cloned())),
    );
    certificate.insert("issuer".into(), json!(issuer));
    certificate.insert("self_signed".into(), json!(self_signed));
    certificate.insert("valid_from".into(), json!(iso_date(valid_from)));
    certificate.insert("valid_until".into(), json!(iso_date(valid_until)));
    certificate.insert("days_remaining".into(), json!(days_remaining));
    certificate.insert("san".into(), json!(san_dns));
    certificate.insert("chain_length".into(), json!(chain.len()));

    let mut data = Map::new();
    data.insert("enabled".into(), json!(true));
    data.insert("valid".into(), json!(valid));
    data.insert("trusted".into(), json!(trusted));
    data.insert("hostname_match".into(), json!(hostname_match));
    data.insert("host".into(), json!(host));
    data.insert("port".into(), json!(port));
    data.insert("ip".into(), json!(ip.to_string()));
    data.insert("protocol".into(), json!(protocol));
    data.insert("cipher".into(), json!(cipher));
    data.insert("handshake_time_ms".into(), json!(handshake_ms));
    data.insert("certificate".into(), Value::Object(certificate));

    Ok(CheckResult::new("tls", data, issues))
}

fn unavailable(
    host: &str,
    port: u16,
    ip: Option<String>,
    reason: &str,
    message: String,
) -> CheckResult {
    let mut data = Map::new();
    data.insert("enabled".into(), json!(false));
    data.insert("valid".into(), json!(false));
    data.insert("host".into(), json!(host));
    data.insert("port".into(), json!(port));
    data.insert("ip".into(), json!(ip));

    let mut issue_data = Map::new();
    issue_data.insert("reason".into(), json!(reason));
    CheckResult::new(
        "tls",
        data,
        vec![Issue::new(
            issue_code::TLS_UNAVAILABLE,
            Severity::Critical,
            message,
            Some("tls"),
            issue_data,
        )],
    )
}

fn subject_alt_names(cert: &X509Certificate<'_>) -> (Vec<String>, Vec<String>) {
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(value) => dns.push(value.to_string()),
                GeneralName::IPAddress(bytes) => match bytes.len() {
                    4 => ips.push(
                        std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
                    ),
                    16 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(bytes);
                        ips.push(std::net::Ipv6Addr::from(octets).to_string());
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }
    (dns, ips)
}

fn iso_date(timestamp: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(timestamp)
        .map(|dt| {
            let format =
                time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
            dt.format(&format).unwrap_or_default()
        })
        .unwrap_or_default()
}
