use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{json, Map, Value};
use url::Url;

use crate::error::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetType {
    Url,
    HostPort,
    Host,
}

impl TargetType {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetType::Url => "url",
            TargetType::HostPort => "host_port",
            TargetType::Host => "host",
        }
    }
}

/// A parsed check target: a URL, a bare host/IP, or a host:port pair.
#[derive(Debug, Clone)]
pub struct Target {
    pub input: String,
    pub target_type: TargetType,
    pub host: String,
    pub scheme: Option<String>,
    pub port: Option<u16>,
    pub path_and_query: String,
    pub is_ipv4: bool,
    pub is_ipv6: bool,
}

impl Target {
    pub fn parse(input: &str) -> Result<Self, Error> {
        let raw = input.trim();
        if raw.is_empty() {
            return Err(Error::InvalidTarget("Target must not be empty.".into()));
        }

        if has_scheme(raw) {
            return Self::parse_url(raw);
        }

        // [v6] or [v6]:port
        if let Some(rest) = raw.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                return Err(Error::InvalidTarget(format!("Invalid target '{raw}'.")));
            };
            let host_part = &rest[..end];
            let after = &rest[end + 1..];
            let port = match after {
                "" => None,
                p => Some(Self::parse_port_str(
                    p.strip_prefix(':')
                        .ok_or_else(|| Error::InvalidTarget(format!("Invalid target '{raw}'.")))?,
                    raw,
                )?),
            };
            let host = normalize_host(host_part, raw)?;
            return Ok(Self::for_host(raw, host, port));
        }

        // Bare IPv6 literal (multiple colons, no brackets, no port syntax possible)
        if let Ok(v6) = raw.parse::<Ipv6Addr>() {
            return Ok(Self::for_host(raw, v6.to_string(), None));
        }

        // host:port
        if let Some((host_part, port_part)) = raw.rsplit_once(':') {
            if !host_part.is_empty()
                && !host_part.contains([':', '/', ' ', '\t'])
                && !port_part.is_empty()
                && port_part.len() <= 5
                && port_part.bytes().all(|b| b.is_ascii_digit())
            {
                let port = Self::parse_port_str(port_part, raw)?;
                let host = normalize_host(host_part, raw)?;
                return Ok(Self::for_host(raw, host, Some(port)));
            }
        }

        // bare host / IPv4
        let host = normalize_host(raw, raw)?;
        Ok(Self::for_host(raw, host, None))
    }

    fn parse_url(raw: &str) -> Result<Self, Error> {
        let scheme_end = raw.find("://").unwrap_or(0);
        let scheme = raw[..scheme_end].to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(Error::InvalidTarget(format!(
                "Unsupported scheme '{scheme}' in '{raw}'. Only http and https URLs are supported."
            )));
        }

        let url =
            Url::parse(raw).map_err(|_| Error::InvalidTarget(format!("Invalid URL '{raw}'.")))?;
        let host_str = url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| Error::InvalidTarget(format!("Invalid URL '{raw}'.")))?;

        let host = normalize_host(host_str, raw)?;
        let port = url.port();
        let mut path_and_query = if url.path().is_empty() {
            "/".to_string()
        } else {
            url.path().to_string()
        };
        if let Some(query) = url.query() {
            if !query.is_empty() {
                path_and_query.push('?');
                path_and_query.push_str(query);
            }
        }

        let (is_ipv4, is_ipv6) = ip_flags(&host);
        Ok(Target {
            input: raw.to_string(),
            target_type: TargetType::Url,
            host,
            scheme: Some(scheme),
            port,
            path_and_query,
            is_ipv4,
            is_ipv6,
        })
    }

    fn for_host(raw: &str, host: String, port: Option<u16>) -> Self {
        let (is_ipv4, is_ipv6) = ip_flags(&host);
        Target {
            input: raw.to_string(),
            target_type: if port.is_some() {
                TargetType::HostPort
            } else {
                TargetType::Host
            },
            host,
            scheme: None,
            port,
            path_and_query: "/".to_string(),
            is_ipv4,
            is_ipv6,
        }
    }

    fn parse_port_str(port: &str, raw: &str) -> Result<u16, Error> {
        let value: u32 = port
            .parse()
            .map_err(|_| Error::InvalidTarget(format!("Invalid target '{raw}'.")))?;
        if !(1..=65535).contains(&value) {
            return Err(Error::InvalidTarget(format!(
                "Invalid port {value} in target '{raw}'."
            )));
        }
        Ok(value as u16)
    }

    pub fn is_ip(&self) -> bool {
        self.is_ipv4 || self.is_ipv6
    }

    /// The port implied by the target: explicit port, else the scheme default.
    pub fn effective_port(&self) -> Option<u16> {
        if self.port.is_some() {
            return self.port;
        }
        match self.scheme.as_deref() {
            Some("https") => Some(443),
            Some("http") => Some(80),
            _ => None,
        }
    }

    /// Normalized URL for HTTP probing. `None` for non-URL targets.
    pub fn url(&self) -> Option<String> {
        if self.target_type != TargetType::Url {
            return None;
        }
        let scheme = self.scheme.as_deref()?;
        let mut authority = self.host_for_url();
        if let Some(port) = self.port {
            authority.push_str(&format!(":{port}"));
        }
        Some(format!("{scheme}://{authority}{}", self.path_and_query))
    }

    /// Host formatted for use inside a URL (IPv6 literals get brackets).
    pub fn host_for_url(&self) -> String {
        if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    pub fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("input".into(), json!(self.input));
        out.insert("type".into(), json!(self.target_type.as_str()));
        out.insert("host".into(), json!(self.host));
        out.insert("scheme".into(), json!(self.scheme));
        out.insert("port".into(), json!(self.port));
        Value::Object(out)
    }
}

fn has_scheme(raw: &str) -> bool {
    let Some(pos) = raw.find("://") else {
        return false;
    };
    let prefix = &raw[..pos];
    let mut chars = prefix.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}

fn ip_flags(host: &str) -> (bool, bool) {
    (
        host.parse::<Ipv4Addr>().is_ok(),
        host.parse::<Ipv6Addr>().is_ok(),
    )
}

fn normalize_host(host: &str, raw: &str) -> Result<String, Error> {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_string();
    if host.is_empty() {
        return Err(Error::InvalidTarget(format!(
            "Invalid target '{raw}': empty host."
        )));
    }

    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(host);
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return Ok(v6.to_string());
    }

    // IDN hosts: convert to punycode.
    let host = if host.is_ascii() {
        host
    } else {
        idna::domain_to_ascii(&host).map_err(|_| {
            Error::InvalidTarget(format!("Invalid hostname '{host}' in target '{raw}'."))
        })?
    };

    if !valid_hostname(&host) {
        return Err(Error::InvalidTarget(format!(
            "Invalid hostname '{host}' in target '{raw}'."
        )));
    }
    Ok(host)
}

/// Labels of `[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?` joined by dots,
/// 253 chars total - the same shape every HostDoctor SDK accepts.
fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        let inner_ok = bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
        let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_';
        inner_ok && edge(&bytes[0]) && edge(&bytes[bytes.len() - 1])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_url() {
        let target = Target::parse("https://Example.com/path?x=1").unwrap();
        assert_eq!(target.target_type, TargetType::Url);
        assert_eq!(target.host, "example.com");
        assert_eq!(target.scheme.as_deref(), Some("https"));
        assert_eq!(target.port, None);
        assert_eq!(target.effective_port(), Some(443));
        assert_eq!(
            target.url().as_deref(),
            Some("https://example.com/path?x=1")
        );
        assert!(!target.is_ip());
    }

    #[test]
    fn parses_url_with_explicit_port() {
        let target = Target::parse("http://example.com:8080").unwrap();
        assert_eq!(target.port, Some(8080));
        assert_eq!(target.effective_port(), Some(8080));
        assert_eq!(target.url().as_deref(), Some("http://example.com:8080/"));
    }

    #[test]
    fn parses_bare_host() {
        let target = Target::parse("example.com").unwrap();
        assert_eq!(target.target_type, TargetType::Host);
        assert_eq!(target.host, "example.com");
        assert_eq!(target.scheme, None);
        assert_eq!(target.port, None);
        assert_eq!(target.url(), None);
    }

    #[test]
    fn parses_host_port() {
        let target = Target::parse("192.0.2.10:22").unwrap();
        assert_eq!(target.target_type, TargetType::HostPort);
        assert_eq!(target.host, "192.0.2.10");
        assert_eq!(target.port, Some(22));
        assert!(target.is_ipv4);
        assert!(target.is_ip());
    }

    #[test]
    fn parses_bare_ipv6() {
        let target = Target::parse("2001:db8::10").unwrap();
        assert_eq!(target.target_type, TargetType::Host);
        assert_eq!(target.host, "2001:db8::10");
        assert!(target.is_ipv6);
    }

    #[test]
    fn parses_bracketed_ipv6_with_port() {
        let target = Target::parse("[2001:db8::10]:8443").unwrap();
        assert_eq!(target.target_type, TargetType::HostPort);
        assert_eq!(target.host, "2001:db8::10");
        assert_eq!(target.port, Some(8443));
        assert_eq!(target.host_for_url(), "[2001:db8::10]");
    }

    #[test]
    fn parses_ipv6_url() {
        let target = Target::parse("https://[2001:db8::10]:8443/health").unwrap();
        assert_eq!(target.host, "2001:db8::10");
        assert_eq!(target.port, Some(8443));
        assert_eq!(
            target.url().as_deref(),
            Some("https://[2001:db8::10]:8443/health")
        );
    }

    #[test]
    fn host_is_lowercased_and_trailing_dot_stripped() {
        let target = Target::parse("EXAMPLE.COM.").unwrap();
        assert_eq!(target.host, "example.com");
    }

    #[test]
    fn to_json_shape() {
        let target = Target::parse("https://example.com").unwrap();
        assert_eq!(
            target.to_json(),
            serde_json::json!({
                "input": "https://example.com",
                "type": "url",
                "host": "example.com",
                "scheme": "https",
                "port": null,
            })
        );
    }

    #[test]
    fn rejects_invalid_targets() {
        for input in [
            "",
            "   ",
            "ftp://example.com",
            "example.com:70000",
            "example.com:0",
            "exa mple.com",
            "https://",
        ] {
            assert!(
                Target::parse(input).is_err(),
                "{input:?} should be rejected"
            );
        }
    }
}
