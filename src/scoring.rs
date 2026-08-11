use crate::options::Scoring;
use crate::report::{issue_code, Issue, Severity};

/// Default category weights - the health-score contract shared by every
/// HostDoctor implementation (see `spec/scoring.json`).
pub const DEFAULT_WEIGHTS: &[(&str, f64)] = &[
    ("connectivity", 25.0),
    ("http", 20.0),
    ("tls", 20.0),
    ("performance", 15.0),
    ("security", 10.0),
    ("ipv6", 5.0),
    ("redirects", 5.0),
];

const CATEGORY_BY_CODE: &[(&str, &str)] = &[
    (issue_code::DNS_RESOLUTION_FAILED, "connectivity"),
    (issue_code::CONNECTION_REFUSED, "connectivity"),
    (issue_code::CONNECTION_TIMEOUT, "connectivity"),
    (issue_code::HTTP_UNREACHABLE, "http"),
    (issue_code::HTTP_UNEXPECTED_STATUS, "http"),
    (issue_code::TLS_UNAVAILABLE, "tls"),
    (issue_code::TLS_INVALID, "tls"),
    (issue_code::TLS_EXPIRED, "tls"),
    (issue_code::TLS_HOSTNAME_MISMATCH, "tls"),
    (issue_code::TLS_EXPIRING_SOON, "tls"),
    (issue_code::HTTP_TOO_SLOW, "performance"),
    (issue_code::SECURITY_HEADER_MISSING, "security"),
    (issue_code::IPV6_UNAVAILABLE, "ipv6"),
    (issue_code::REDIRECT_LOOP, "redirects"),
    (issue_code::TOO_MANY_REDIRECTS, "redirects"),
    (issue_code::REDIRECT_BLOCKED, "redirects"),
];

const DEFAULT_DEDUCTIONS: &[(&str, f64)] = &[
    (issue_code::DNS_RESOLUTION_FAILED, 25.0),
    (issue_code::CONNECTION_REFUSED, 25.0),
    (issue_code::CONNECTION_TIMEOUT, 25.0),
    (issue_code::HTTP_UNREACHABLE, 20.0),
    (issue_code::HTTP_UNEXPECTED_STATUS, 20.0),
    (issue_code::TLS_UNAVAILABLE, 20.0),
    (issue_code::TLS_INVALID, 20.0),
    (issue_code::TLS_EXPIRED, 20.0),
    (issue_code::TLS_HOSTNAME_MISMATCH, 20.0),
    (issue_code::TLS_EXPIRING_SOON, 5.0),
    (issue_code::HTTP_TOO_SLOW, 10.0),
    (issue_code::SECURITY_HEADER_MISSING, 1.0),
    (issue_code::IPV6_UNAVAILABLE, 2.0),
    (issue_code::REDIRECT_LOOP, 5.0),
    (issue_code::TOO_MANY_REDIRECTS, 5.0),
    (issue_code::REDIRECT_BLOCKED, 5.0),
];

const OTHER_CATEGORY_CAP: f64 = 10.0;

/// Turns issues into a 0-100 health score. Every issue code belongs to a
/// category; deductions accumulate per category and are capped at the
/// category weight, so a pile of TLS problems can never erase more points
/// than the TLS category is worth.
pub fn score(issues: &[Issue], overrides: &Scoring) -> i64 {
    let weight_of = |category: &str| -> Option<f64> {
        overrides.weights.get(category).copied().or_else(|| {
            DEFAULT_WEIGHTS
                .iter()
                .find(|(c, _)| *c == category)
                .map(|(_, w)| *w)
        })
    };
    let default_weight_of = |category: &str| -> Option<f64> {
        DEFAULT_WEIGHTS
            .iter()
            .find(|(c, _)| *c == category)
            .map(|(_, w)| *w)
    };

    let mut by_category: Vec<(String, f64)> = Vec::new();

    for issue in issues {
        let category = CATEGORY_BY_CODE
            .iter()
            .find(|(code, _)| *code == issue.code)
            .map(|(_, cat)| *cat)
            .unwrap_or("other");

        let mut points = issue
            .data
            .get("penalty")
            .and_then(serde_json::Value::as_f64)
            .or_else(|| overrides.deductions.get(issue.code.as_str()).copied())
            .or_else(|| {
                DEFAULT_DEDUCTIONS
                    .iter()
                    .find(|(code, _)| *code == issue.code)
                    .map(|(_, d)| *d)
            })
            .unwrap_or_else(|| severity_default(issue.severity));

        // Scale deductions when the category weight was customized, so a
        // heavier category also punishes harder.
        if let (Some(default_weight), Some(weight)) =
            (default_weight_of(category), weight_of(category))
        {
            if default_weight > 0.0 && weight != default_weight {
                points = points * weight / default_weight;
            }
        }

        match by_category.iter_mut().find(|(c, _)| c == category) {
            Some((_, total)) => *total += points,
            None => by_category.push((category.to_string(), points)),
        }
    }

    let mut total = 0.0;
    for (category, points) in &by_category {
        let cap = weight_of(category).unwrap_or(OTHER_CATEGORY_CAP);
        total += points.min(cap);
    }

    (100 - total.round() as i64).clamp(0, 100)
}

fn severity_default(severity: Severity) -> f64 {
    match severity {
        Severity::Critical => 10.0,
        Severity::Warning => 5.0,
        Severity::Info => 1.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::HealthStatus;
    use serde_json::{json, Map};

    fn issue(code: &str, severity: Severity) -> Issue {
        Issue::new(code, severity, "test issue", None, Map::new())
    }

    fn issue_with_penalty(code: &str, severity: Severity, penalty: f64) -> Issue {
        let mut data = Map::new();
        data.insert("penalty".into(), json!(penalty));
        Issue::new(code, severity, "test issue", None, data)
    }

    #[test]
    fn perfect_score_without_issues() {
        assert_eq!(score(&[], &Scoring::default()), 100);
    }

    #[test]
    fn tls_expiring_soon_costs_five_points() {
        let issues = [issue(issue_code::TLS_EXPIRING_SOON, Severity::Warning)];
        assert_eq!(score(&issues, &Scoring::default()), 95);
    }

    #[test]
    fn ipv6_unavailable_costs_two_points() {
        let issues = [issue(issue_code::IPV6_UNAVAILABLE, Severity::Info)];
        assert_eq!(score(&issues, &Scoring::default()), 98);
    }

    #[test]
    fn category_deductions_are_capped_at_category_weight() {
        // Three critical TLS findings would be -60 raw; the TLS category caps at 20.
        let issues = [
            issue(issue_code::TLS_INVALID, Severity::Critical),
            issue(issue_code::TLS_EXPIRED, Severity::Critical),
            issue(issue_code::TLS_HOSTNAME_MISMATCH, Severity::Critical),
        ];
        assert_eq!(score(&issues, &Scoring::default()), 80);
    }

    #[test]
    fn security_penalties_come_from_issue_data_and_cap_at_ten() {
        let issues: Vec<Issue> = (0..4)
            .map(|_| {
                issue_with_penalty(issue_code::SECURITY_HEADER_MISSING, Severity::Warning, 3.0)
            })
            .collect();
        assert_eq!(score(&issues, &Scoring::default()), 90);
    }

    #[test]
    fn dead_host_stacks_across_categories() {
        let issues = [
            issue(issue_code::DNS_RESOLUTION_FAILED, Severity::Critical),
            issue(issue_code::HTTP_UNREACHABLE, Severity::Critical),
            issue(issue_code::TLS_UNAVAILABLE, Severity::Critical),
        ];
        let s = score(&issues, &Scoring::default());
        assert_eq!(s, 35);
        assert_eq!(HealthStatus::from_score(s), HealthStatus::Critical);
    }

    #[test]
    fn custom_weight_scales_deductions() {
        let mut overrides = Scoring::default();
        overrides.weights.insert("tls".into(), 40.0);
        let issues = [issue(issue_code::TLS_INVALID, Severity::Critical)];
        assert_eq!(score(&issues, &overrides), 60);
    }

    #[test]
    fn explicit_weights_and_deductions_form() {
        let mut overrides = Scoring::default();
        overrides.weights.insert("performance".into(), 30.0);
        overrides
            .deductions
            .insert(issue_code::HTTP_TOO_SLOW.into(), 15.0);
        let issues = [issue(issue_code::HTTP_TOO_SLOW, Severity::Warning)];
        // 15 scaled by 30/15 = 30, capped at 30.
        assert_eq!(score(&issues, &overrides), 70);
    }

    #[test]
    fn unknown_code_falls_back_to_severity_default() {
        let issues = [issue("CUSTOM_CHECK_FAILED", Severity::Critical)];
        assert_eq!(score(&issues, &Scoring::default()), 90);
    }

    #[test]
    fn score_is_clamped_to_zero() {
        let issues = [
            issue(issue_code::DNS_RESOLUTION_FAILED, Severity::Critical),
            issue(issue_code::HTTP_UNREACHABLE, Severity::Critical),
            issue(issue_code::HTTP_UNEXPECTED_STATUS, Severity::Critical),
            issue(issue_code::TLS_UNAVAILABLE, Severity::Critical),
            issue(issue_code::HTTP_TOO_SLOW, Severity::Warning),
            issue(issue_code::REDIRECT_LOOP, Severity::Critical),
            issue(issue_code::IPV6_UNAVAILABLE, Severity::Info),
            issue_with_penalty(issue_code::SECURITY_HEADER_MISSING, Severity::Warning, 10.0),
        ];
        let s = score(&issues, &Scoring::default());
        assert!(s >= 0);
        assert!(s < 50);
    }

    #[test]
    fn status_bands() {
        for (score, expected) in [
            (100, HealthStatus::Healthy),
            (90, HealthStatus::Healthy),
            (89, HealthStatus::Warning),
            (75, HealthStatus::Warning),
            (74, HealthStatus::Degraded),
            (50, HealthStatus::Degraded),
            (49, HealthStatus::Critical),
            (0, HealthStatus::Critical),
        ] {
            assert_eq!(HealthStatus::from_score(score), expected);
        }
    }
}
