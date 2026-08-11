use std::net::IpAddr;

/// RFC 6125-style certificate hostname matching. SAN entries win; the
/// subject CN is only consulted when the certificate carries no DNS SANs.
pub fn matches(host: &str, san_dns: &[String], san_ips: &[String], cn: Option<&str>) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();

    if let Ok(host_ip) = host.parse::<IpAddr>() {
        for san in san_ips {
            if let Ok(san_ip) = san.trim().parse::<IpAddr>() {
                if san_ip == host_ip {
                    return true;
                }
            }
        }
        return san_dns.is_empty()
            && cn
                .map(|cn| cn.to_ascii_lowercase() == host)
                .unwrap_or(false);
    }

    let names: Vec<&str> = if san_dns.is_empty() {
        cn.into_iter().collect()
    } else {
        san_dns.iter().map(String::as_str).collect()
    };

    names.iter().any(|pattern| {
        matches_pattern(
            &host,
            &pattern.trim().trim_end_matches('.').to_ascii_lowercase(),
        )
    })
}

fn matches_pattern(host: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }

    if !pattern.contains('*') {
        return host == pattern;
    }

    // Only a full leftmost wildcard label is accepted (*.example.com),
    // and it must not span a public suffix (*.com is rejected).
    if !pattern.starts_with("*.") || pattern.matches('*').count() != 1 {
        return false;
    }
    if pattern.matches('.').count() < 2 {
        return false;
    }

    let suffix = &pattern[1..]; // ".example.com"
    let Some(label) = host.strip_suffix(suffix) else {
        return false;
    };
    !label.is_empty() && !label.contains('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn exact_san_match() {
        assert!(matches("example.com", &dns(&["example.com"]), &[], None));
    }

    #[test]
    fn case_insensitive_match() {
        assert!(matches("example.com", &dns(&["EXAMPLE.COM"]), &[], None));
    }

    #[test]
    fn wildcard_matches_single_label() {
        assert!(matches(
            "www.example.com",
            &dns(&["*.example.com"]),
            &[],
            None
        ));
    }

    #[test]
    fn wildcard_does_not_match_apex() {
        assert!(!matches("example.com", &dns(&["*.example.com"]), &[], None));
    }

    #[test]
    fn wildcard_does_not_span_multiple_labels() {
        assert!(!matches(
            "a.b.example.com",
            &dns(&["*.example.com"]),
            &[],
            None
        ));
    }

    #[test]
    fn bare_tld_wildcard_is_rejected() {
        assert!(!matches("example.com", &dns(&["*.com"]), &[], None));
    }

    #[test]
    fn inner_wildcard_is_rejected() {
        assert!(!matches("www.example.com", &dns(&["www.*.com"]), &[], None));
    }

    #[test]
    fn cn_fallback_only_without_sans() {
        assert!(matches("example.com", &[], &[], Some("example.com")));
        assert!(!matches(
            "example.com",
            &dns(&["other.com"]),
            &[],
            Some("example.com")
        ));
    }

    #[test]
    fn ip_matches_ip_san() {
        assert!(matches("203.0.113.10", &[], &dns(&["203.0.113.10"]), None));
        assert!(!matches("203.0.113.11", &[], &dns(&["203.0.113.10"]), None));
    }

    #[test]
    fn ipv6_san_normalization() {
        assert!(matches(
            "2001:db8::1",
            &[],
            &dns(&["2001:DB8:0:0:0:0:0:1"]),
            None
        ));
    }

    #[test]
    fn trailing_dots_are_ignored() {
        assert!(matches("example.com.", &dns(&["example.com"]), &[], None));
    }

    #[test]
    fn no_names_no_match() {
        assert!(!matches("example.com", &[], &[], None));
    }
}
