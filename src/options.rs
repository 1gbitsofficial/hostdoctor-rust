use std::collections::HashMap;
use std::time::Duration;

use crate::error::Error;
use crate::scoring;

/// HTTP method used by the HTTP probe. Health checks read, they never write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Method {
    #[default]
    Get,
    Head,
}

impl Method {
    pub fn as_str(&self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
        }
    }
}

/// Scoring overrides: weights per category (connectivity, http, tls,
/// performance, security, ipv6, redirects) and deductions per issue code.
/// Customizing a category weight scales its deductions proportionally.
#[derive(Debug, Clone, Default)]
pub struct Scoring {
    pub weights: HashMap<String, f64>,
    pub deductions: HashMap<String, f64>,
}

/// Configuration for a [`HostDoctor`](crate::HostDoctor) instance.
/// `Options::default()` mirrors the defaults of every HostDoctor SDK.
#[derive(Debug, Clone)]
pub struct Options {
    /// Total per-request timeout (connect + TLS + response). Default 5s.
    pub timeout: Duration,
    /// TCP connect timeout. Default 5s.
    pub connect_timeout: Duration,
    /// Retries after *timeouts only* - a TLS failure is never retried. Default 0.
    pub retries: u32,
    /// SSRF guard; refuses loopback/private/link-local targets. Default true.
    pub safe_mode: bool,
    /// Redirect-chain limit. Default 10.
    pub max_redirects: u32,
    /// Response bodies are cut off after this many bytes. Default 1 MiB.
    pub max_body_bytes: u64,
    /// TLS_EXPIRING_SOON threshold in days. Default 14.
    pub tls_expiry_warning_days: i64,
    /// HTTP_TOO_SLOW threshold in milliseconds. Default 2000.
    pub slow_response_ms: u64,
    /// Expected HTTP status code(s); `None` accepts any status < 400.
    pub expected_status: Option<Vec<u16>>,
    /// Extra request headers (values are redacted in reports when sensitive).
    pub headers: Vec<(String, String)>,
    /// HTTP method, GET or HEAD. Default GET.
    pub method: Method,
    /// Verify TLS certificates for HTTP requests. Default true.
    pub verify_tls: bool,
    /// Custom User-Agent; `None` uses `HostDoctor/<version>`.
    pub user_agent: Option<String>,
    /// Health-score weight/deduction overrides.
    pub scoring: Scoring,
    /// Ports scanned for bare-host checks. Default `[80, 443]`.
    pub ports: Vec<u16>,
    /// Custom CA bundle (PEM file) for TLS verification.
    pub ca_file: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            retries: 0,
            safe_mode: true,
            max_redirects: 10,
            max_body_bytes: 1_048_576,
            tls_expiry_warning_days: 14,
            slow_response_ms: 2000,
            expected_status: None,
            headers: Vec::new(),
            method: Method::Get,
            verify_tls: true,
            user_agent: None,
            scoring: Scoring::default(),
            ports: vec![80, 443],
            ca_file: None,
        }
    }
}

impl Options {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.timeout.is_zero() {
            return Err(Error::InvalidOptions(
                "Option timeout must be greater than zero.".into(),
            ));
        }
        if self.connect_timeout.is_zero() {
            return Err(Error::InvalidOptions(
                "Option connect_timeout must be greater than zero.".into(),
            ));
        }
        if let Some(statuses) = &self.expected_status {
            if statuses.is_empty() {
                return Err(Error::InvalidOptions(
                    "Option expected_status must be a non-empty list of status codes.".into(),
                ));
            }
            for status in statuses {
                if !(100..=599).contains(status) {
                    return Err(Error::InvalidOptions(
                        "Option expected_status entries must be HTTP status codes (100-599)."
                            .into(),
                    ));
                }
            }
        }
        if self.ports.is_empty() {
            return Err(Error::InvalidOptions(
                "Option ports must be a non-empty list of ports.".into(),
            ));
        }
        if self.ports.contains(&0) {
            return Err(Error::InvalidOptions(
                "Option ports entries must be integers between 1 and 65535.".into(),
            ));
        }
        for category in self.scoring.weights.keys() {
            if !scoring::DEFAULT_WEIGHTS.iter().any(|(c, _)| c == category) {
                let known: Vec<&str> = scoring::DEFAULT_WEIGHTS.iter().map(|(c, _)| *c).collect();
                return Err(Error::InvalidOptions(format!(
                    "Unknown scoring category '{category}'. Known: {}.",
                    known.join(", ")
                )));
            }
        }
        for (category, weight) in &self.scoring.weights {
            if !weight.is_finite() || *weight < 0.0 {
                return Err(Error::InvalidOptions(format!(
                    "Scoring weight for '{category}' must be a non-negative number."
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn user_agent(&self) -> String {
        match &self.user_agent {
            Some(ua) if !ua.is_empty() => ua.clone(),
            _ => format!(
                "HostDoctor/{} (+https://github.com/1gbitsofficial/hostdoctor-rust)",
                crate::VERSION
            ),
        }
    }

    /// Deduplicated ports, preserving order (mirrors option normalization
    /// in the other SDKs).
    pub(crate) fn unique_ports(&self) -> Vec<u16> {
        let mut seen = std::collections::HashSet::new();
        self.ports
            .iter()
            .copied()
            .filter(|p| seen.insert(*p))
            .collect()
    }
}
