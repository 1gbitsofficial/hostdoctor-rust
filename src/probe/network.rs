use std::time::Instant;

use serde_json::{json, Map};

use crate::net::resolver::{self, Resolved};
use crate::probe::ms1;
use crate::report::{issue_code, CheckResult, Issue, Severity};
use crate::target::Target;

/// DNS resolution: which address families serve this host?
pub async fn run(target: &Target) -> (CheckResult, Resolved) {
    if target.is_ip() {
        let resolved = Resolved {
            ipv4: if target.is_ipv4 {
                vec![target.host.clone()]
            } else {
                Vec::new()
            },
            ipv6: if target.is_ipv6 {
                vec![target.host.clone()]
            } else {
                Vec::new()
            },
        };
        let data = data_for(&target.host, &resolved, 0.0);
        return (CheckResult::new("network", data, Vec::new()), resolved);
    }

    let start = Instant::now();
    let resolved = resolver::resolve(&target.host).await;
    let resolve_ms = ms1(start.elapsed());

    let mut issues = Vec::new();
    if resolved.is_empty() {
        issues.push(Issue::new(
            issue_code::DNS_RESOLUTION_FAILED,
            Severity::Critical,
            format!(
                "DNS resolution failed for {}: no A or AAAA records found.",
                target.host
            ),
            Some("network"),
            Map::new(),
        ));
    } else if resolved.ipv6.is_empty() {
        issues.push(Issue::new(
            issue_code::IPV6_UNAVAILABLE,
            Severity::Info,
            format!(
                "{} has no AAAA record; the service is not reachable over IPv6.",
                target.host
            ),
            Some("network"),
            Map::new(),
        ));
    }

    let data = data_for(&target.host, &resolved, resolve_ms);
    (CheckResult::new("network", data, issues), resolved)
}

fn data_for(host: &str, resolved: &Resolved, resolve_ms: f64) -> Map<String, serde_json::Value> {
    let mut data = Map::new();
    data.insert("host".into(), json!(host));
    data.insert("ipv4".into(), json!(resolved.ipv4));
    data.insert("ipv6".into(), json!(resolved.ipv6));
    data.insert("ipv4_available".into(), json!(!resolved.ipv4.is_empty()));
    data.insert("ipv6_available".into(), json!(!resolved.ipv6.is_empty()));
    data.insert("resolve_time_ms".into(), json!(resolve_ms));
    data
}
