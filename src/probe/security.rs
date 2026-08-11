use serde_json::{json, Map, Value};

use crate::report::{issue_code, CheckResult, Issue, Severity};

/// header name, report key, penalty weight, severity when missing, https only
const CHECKS: &[(&str, &str, f64, Severity, bool)] = &[
    (
        "strict-transport-security",
        "strict_transport_security",
        3.0,
        Severity::Warning,
        true,
    ),
    (
        "content-security-policy",
        "content_security_policy",
        3.0,
        Severity::Warning,
        false,
    ),
    (
        "x-content-type-options",
        "x_content_type_options",
        1.0,
        Severity::Info,
        false,
    ),
    (
        "referrer-policy",
        "referrer_policy",
        1.0,
        Severity::Info,
        false,
    ),
    (
        "permissions-policy",
        "permissions_policy",
        1.0,
        Severity::Info,
        false,
    ),
    (
        "x-frame-options",
        "x_frame_options",
        1.0,
        Severity::Info,
        false,
    ),
];

/// Inspects observable security response headers. This is a configuration
/// review, not a vulnerability scan: a perfect score here proves the
/// headers are set, never that the site is "secure".
pub fn analyze(headers: &Map<String, Value>, https: bool) -> CheckResult {
    let mut issues = Vec::new();
    let mut reported = Map::new();
    let mut max_penalty = 0.0;
    let mut penalty = 0.0;

    for (header, key, weight, severity, https_only) in CHECKS {
        if *https_only && !https {
            let mut entry = Map::new();
            entry.insert("present".into(), Value::Null);
            entry.insert("note".into(), json!("not applicable without TLS"));
            reported.insert((*key).to_string(), Value::Object(entry));
            continue;
        }

        max_penalty += weight;
        let value = header_value(headers, header);

        // frame-ancestors in CSP supersedes X-Frame-Options.
        if *header == "x-frame-options" && value.is_none() {
            if let Some(csp) = header_value(headers, "content-security-policy") {
                if csp.to_ascii_lowercase().contains("frame-ancestors") {
                    let mut entry = Map::new();
                    entry.insert("present".into(), json!(true));
                    entry.insert(
                        "note".into(),
                        json!("covered by Content-Security-Policy frame-ancestors"),
                    );
                    reported.insert((*key).to_string(), Value::Object(entry));
                    continue;
                }
            }
        }

        if let Some(value) = value {
            let mut entry = Map::new();
            entry.insert("present".into(), json!(true));
            entry.insert("value".into(), json!(value));
            reported.insert((*key).to_string(), Value::Object(entry));
            continue;
        }

        let mut entry = Map::new();
        entry.insert("present".into(), json!(false));
        reported.insert((*key).to_string(), Value::Object(entry));
        penalty += weight;

        let canonical = canonical_name(header);
        let mut data = Map::new();
        data.insert("header".into(), json!(canonical));
        data.insert("penalty".into(), json!(weight));
        issues.push(Issue::new(
            issue_code::SECURITY_HEADER_MISSING,
            *severity,
            format!("{canonical} header is missing."),
            Some("security"),
            data,
        ));
    }

    let score = if max_penalty > 0.0 {
        ((max_penalty - penalty) / max_penalty * 100.0).round() as i64
    } else {
        100
    };

    let mut data = Map::new();
    data.insert("score".into(), json!(score));
    data.insert("headers".into(), Value::Object(reported));
    CheckResult::new("security", data, issues)
}

fn header_value(headers: &Map<String, Value>, name: &str) -> Option<String> {
    let value = headers.get(name)?;
    match value {
        Value::Array(values) => values.first().and_then(Value::as_str).map(str::to_string),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn canonical_name(header: &str) -> String {
    header
        .split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Map<String, Value> {
        let mut map = Map::new();
        for (name, value) in pairs {
            map.insert((*name).to_string(), json!(value));
        }
        map
    }

    #[test]
    fn all_headers_present_scores_100() {
        let result = analyze(
            &headers(&[
                ("strict-transport-security", "max-age=63072000"),
                ("content-security-policy", "default-src 'self'"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("permissions-policy", "geolocation=()"),
                ("x-frame-options", "DENY"),
            ]),
            true,
        );
        assert_eq!(result.data["score"], json!(100));
        assert!(result.issues.is_empty());
    }

    #[test]
    fn missing_headers_are_reported_with_penalties() {
        let result = analyze(&headers(&[("x-content-type-options", "nosniff")]), true);
        // Missing: HSTS (3) + CSP (3) + referrer (1) + permissions (1) + XFO (1) = 9 of 10.
        assert_eq!(result.data["score"], json!(10));
        assert_eq!(result.issues.len(), 5);
        let hsts = result
            .issues
            .iter()
            .find(|i| i.data["header"] == json!("Strict-Transport-Security"))
            .unwrap();
        assert_eq!(hsts.severity, Severity::Warning);
        assert_eq!(hsts.data["penalty"], json!(3.0));
        assert_eq!(hsts.message, "Strict-Transport-Security header is missing.");
    }

    #[test]
    fn hsts_not_applicable_without_tls() {
        let result = analyze(&headers(&[]), false);
        let hsts = result.data["headers"]["strict_transport_security"].clone();
        assert_eq!(hsts["present"], Value::Null);
        assert_eq!(hsts["note"], json!("not applicable without TLS"));
        // HSTS is excluded from the maximum, so 5 issues remain (CSP + 4 info).
        assert_eq!(result.issues.len(), 5);
    }

    #[test]
    fn csp_frame_ancestors_covers_x_frame_options() {
        let result = analyze(
            &headers(&[(
                "content-security-policy",
                "default-src 'self'; frame-ancestors 'none'",
            )]),
            true,
        );
        let xfo = result.data["headers"]["x_frame_options"].clone();
        assert_eq!(xfo["present"], json!(true));
        assert_eq!(
            xfo["note"],
            json!("covered by Content-Security-Policy frame-ancestors")
        );
        assert!(!result
            .issues
            .iter()
            .any(|i| i.data["header"] == json!("X-Frame-Options")));
    }

    #[test]
    fn multi_value_headers_use_first_value() {
        let mut map = Map::new();
        map.insert("x-content-type-options".into(), json!(["nosniff", "other"]));
        let result = analyze(&map, true);
        assert_eq!(
            result.data["headers"]["x_content_type_options"]["value"],
            json!("nosniff")
        );
    }
}
