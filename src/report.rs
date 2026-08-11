use serde_json::{json, Map, Value};

use crate::target::Target;

/// Report schema version - independent of the crate version, shared by
/// every HostDoctor implementation.
pub const SCHEMA_VERSION: &str = "1.0";

/// Stable, machine-readable issue codes. These are part of the public
/// contract shared by every HostDoctor implementation and must never
/// change meaning.
pub mod issue_code {
    pub const DNS_RESOLUTION_FAILED: &str = "DNS_RESOLUTION_FAILED";
    pub const CONNECTION_TIMEOUT: &str = "CONNECTION_TIMEOUT";
    pub const CONNECTION_REFUSED: &str = "CONNECTION_REFUSED";
    pub const HTTP_UNREACHABLE: &str = "HTTP_UNREACHABLE";
    pub const HTTP_UNEXPECTED_STATUS: &str = "HTTP_UNEXPECTED_STATUS";
    pub const HTTP_TOO_SLOW: &str = "HTTP_TOO_SLOW";
    pub const REDIRECT_LOOP: &str = "REDIRECT_LOOP";
    pub const TOO_MANY_REDIRECTS: &str = "TOO_MANY_REDIRECTS";
    pub const REDIRECT_BLOCKED: &str = "REDIRECT_BLOCKED";
    pub const TLS_UNAVAILABLE: &str = "TLS_UNAVAILABLE";
    pub const TLS_INVALID: &str = "TLS_INVALID";
    pub const TLS_EXPIRED: &str = "TLS_EXPIRED";
    pub const TLS_EXPIRING_SOON: &str = "TLS_EXPIRING_SOON";
    pub const TLS_HOSTNAME_MISMATCH: &str = "TLS_HOSTNAME_MISMATCH";
    pub const IPV6_UNAVAILABLE: &str = "IPV6_UNAVAILABLE";
    pub const SECURITY_HEADER_MISSING: &str = "SECURITY_HEADER_MISSING";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    Healthy,
    Warning,
    Degraded,
    Critical,
}

impl HealthStatus {
    pub fn from_score(score: i64) -> Self {
        match score {
            s if s >= 90 => HealthStatus::Healthy,
            s if s >= 75 => HealthStatus::Warning,
            s if s >= 50 => HealthStatus::Degraded,
            _ => HealthStatus::Critical,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            HealthStatus::Healthy => "healthy",
            HealthStatus::Warning => "warning",
            HealthStatus::Degraded => "degraded",
            HealthStatus::Critical => "critical",
        }
    }
}

/// A single finding. The `code` is the machine contract; the `message` is
/// for humans and may be reworded between releases.
#[derive(Debug, Clone)]
pub struct Issue {
    pub code: String,
    pub severity: Severity,
    pub message: String,
    pub check: Option<String>,
    pub data: Map<String, Value>,
}

impl Issue {
    pub fn new(
        code: &str,
        severity: Severity,
        message: impl Into<String>,
        check: Option<&str>,
        data: Map<String, Value>,
    ) -> Self {
        Issue {
            code: code.to_string(),
            severity,
            message: message.into(),
            check: check.map(str::to_string),
            data,
        }
    }

    pub fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("code".into(), json!(self.code));
        out.insert("severity".into(), json!(self.severity.as_str()));
        out.insert("message".into(), json!(self.message));
        if let Some(check) = &self.check {
            out.insert("check".into(), json!(check));
        }
        if !self.data.is_empty() {
            out.insert("data".into(), Value::Object(self.data.clone()));
        }
        Value::Object(out)
    }
}

/// The outcome of one probe: its normalized data plus the issues it raised.
#[derive(Debug, Clone)]
pub struct CheckResult {
    pub name: String,
    pub data: Map<String, Value>,
    pub issues: Vec<Issue>,
}

impl CheckResult {
    pub fn new(name: &str, data: Map<String, Value>, issues: Vec<Issue>) -> Self {
        CheckResult {
            name: name.to_string(),
            data,
            issues,
        }
    }
}

/// The normalized health report. Serializes to the structure defined in
/// `spec/report.schema.json`, identical across all HostDoctor SDKs.
#[derive(Debug, Clone)]
pub struct Report {
    pub target: Target,
    pub status: HealthStatus,
    pub score: i64,
    pub started_at: String,
    pub duration_ms: u64,
    pub checks: Vec<CheckResult>,
    pub issues: Vec<Issue>,
    pub metadata: Map<String, Value>,
}

impl Report {
    pub fn check(&self, name: &str) -> Option<&CheckResult> {
        self.checks.iter().find(|c| c.name == name)
    }

    pub fn has_issue(&self, code: &str) -> bool {
        self.issues.iter().any(|i| i.code == code)
    }

    pub fn issues_for_check(&self, check: &str) -> Vec<&Issue> {
        self.issues
            .iter()
            .filter(|i| i.check.as_deref() == Some(check))
            .collect()
    }

    pub fn worst_severity(&self) -> Option<Severity> {
        self.issues.iter().map(|i| i.severity).max()
    }

    pub fn to_json_value(&self) -> Value {
        let mut checks = Map::new();
        for check in &self.checks {
            checks.insert(check.name.clone(), Value::Object(check.data.clone()));
        }

        let mut out = Map::new();
        out.insert("version".into(), json!(SCHEMA_VERSION));
        out.insert("target".into(), self.target.to_json());
        out.insert("status".into(), json!(self.status.as_str()));
        out.insert("score".into(), json!(self.score));
        out.insert("started_at".into(), json!(self.started_at));
        out.insert("duration_ms".into(), json!(self.duration_ms));
        out.insert("checks".into(), Value::Object(checks));
        out.insert(
            "issues".into(),
            Value::Array(self.issues.iter().map(Issue::to_json).collect()),
        );
        out.insert("metadata".into(), Value::Object(self.metadata.clone()));
        Value::Object(out)
    }

    pub fn to_json(&self, pretty: bool) -> String {
        let value = self.to_json_value();
        if pretty {
            serde_json::to_string_pretty(&value).expect("report serialization cannot fail")
        } else {
            serde_json::to_string(&value).expect("report serialization cannot fail")
        }
    }
}
