use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::Error;

/// SSRF guard. In safe mode (the default) HostDoctor refuses to connect to
/// loopback, link-local, private/internal and other special-purpose
/// addresses, including targets that only become internal after DNS
/// resolution or an HTTP redirect.
#[derive(Debug, Clone, Copy)]
pub struct TargetPolicy {
    pub safe_mode: bool,
}

const BLOCKED_V4: &[(Ipv4Addr, u8, &str)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8, "unspecified range"),
    (Ipv4Addr::new(10, 0, 0, 0), 8, "private range"),
    (Ipv4Addr::new(100, 64, 0, 0), 10, "carrier-grade NAT range"),
    (Ipv4Addr::new(127, 0, 0, 0), 8, "loopback range"),
    (Ipv4Addr::new(169, 254, 0, 0), 16, "link-local range"),
    (Ipv4Addr::new(172, 16, 0, 0), 12, "private range"),
    (
        Ipv4Addr::new(192, 0, 0, 0),
        24,
        "IETF protocol assignments range",
    ),
    (Ipv4Addr::new(192, 168, 0, 0), 16, "private range"),
    (Ipv4Addr::new(198, 18, 0, 0), 15, "benchmarking range"),
    (Ipv4Addr::new(224, 0, 0, 0), 4, "multicast range"),
    (Ipv4Addr::new(240, 0, 0, 0), 4, "reserved range"),
];

const BLOCKED_V6: &[(Ipv6Addr, u8, &str)] = &[
    (
        Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
        128,
        "unspecified address",
    ),
    (
        Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
        128,
        "loopback address",
    ),
    (
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
        10,
        "link-local range",
    ),
    (
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
        7,
        "unique-local range",
    ),
    (
        Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
        8,
        "multicast range",
    ),
];

impl TargetPolicy {
    pub fn new(safe_mode: bool) -> Self {
        TargetPolicy { safe_mode }
    }

    pub fn assert_host_allowed(&self, host: &str) -> Result<(), Error> {
        if !self.safe_mode {
            return Ok(());
        }

        let host = host.to_ascii_lowercase();
        if host == "localhost" || host.ends_with(".localhost") {
            return Err(Error::blocked_host(&host, "localhost"));
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            if let Some(reason) = Self::blocked_reason_ip(ip) {
                return Err(Error::blocked_host(&host, &reason));
            }
        }
        Ok(())
    }

    pub fn assert_ips_allowed(&self, host: &str, ips: &[String]) -> Result<(), Error> {
        if !self.safe_mode {
            return Ok(());
        }
        for ip in ips {
            if let Some(reason) = Self::blocked_reason(ip) {
                return Err(Error::blocked_ip(host, ip, &reason));
            }
        }
        Ok(())
    }

    /// Returns the reason an IP is blocked in safe mode, or `None` if
    /// allowed. Evaluates regardless of the `safe_mode` flag so callers can
    /// introspect.
    pub fn blocked_reason(ip: &str) -> Option<String> {
        match ip.parse::<IpAddr>() {
            Ok(ip) => Self::blocked_reason_ip(ip),
            Err(_) => Some("not a valid IP address".to_string()),
        }
    }

    fn blocked_reason_ip(ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => blocked_reason_v4(v4).map(str::to_string),
            IpAddr::V6(v6) => blocked_reason_v6(v6),
        }
    }
}

fn blocked_reason_v4(ip: Ipv4Addr) -> Option<&'static str> {
    let value = u32::from(ip);
    for (network, bits, reason) in BLOCKED_V4 {
        let mask = if *bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        if value & mask == u32::from(*network) & mask {
            return Some(reason);
        }
    }
    None
}

fn blocked_reason_v6(ip: Ipv6Addr) -> Option<String> {
    // IPv4-mapped (::ffff:0:0/96) and NAT64 (64:ff9b::/96) addresses are
    // judged by their embedded IPv4 address.
    let octets = ip.octets();
    let mapped_prefix = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
    let nat64_prefix = [0u8, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
    if octets[..12] == mapped_prefix || octets[..12] == nat64_prefix {
        let embedded = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
        return blocked_reason_v4(embedded)
            .map(|reason| format!("maps to IPv4 {embedded}: {reason}"));
    }

    let value = u128::from(ip);
    for (network, bits, reason) in BLOCKED_V6 {
        let mask = if *bits == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(*bits))
        };
        if value & mask == u128::from(*network) & mask {
            return Some(reason.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCKED: &[&str] = &[
        "127.0.0.1",
        "127.255.255.254",
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "192.0.0.192",
        "198.18.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:192.168.0.1",
        "64:ff9b::7f00:1",
    ];

    const ALLOWED: &[&str] = &[
        "8.8.8.8",
        "203.0.113.10",
        "172.32.0.1",
        "9.255.255.255",
        "2001:4860:4860::8888",
        "::ffff:8.8.8.8",
    ];

    #[test]
    fn blocks_sensitive_ips_in_safe_mode() {
        let policy = TargetPolicy::new(true);
        for ip in BLOCKED {
            assert!(
                TargetPolicy::blocked_reason(ip).is_some(),
                "{ip} should be blocked"
            );
            assert!(
                policy
                    .assert_ips_allowed("example.com", &[ip.to_string()])
                    .is_err(),
                "{ip} should raise"
            );
        }
    }

    #[test]
    fn allows_public_ips() {
        let policy = TargetPolicy::new(true);
        for ip in ALLOWED {
            assert!(
                TargetPolicy::blocked_reason(ip).is_none(),
                "{ip} should be allowed"
            );
            assert!(policy
                .assert_ips_allowed("example.com", &[ip.to_string()])
                .is_ok());
        }
    }

    #[test]
    fn safe_mode_off_allows_everything() {
        let policy = TargetPolicy::new(false);
        assert!(policy
            .assert_ips_allowed(
                "example.com",
                &["127.0.0.1".to_string(), "169.254.169.254".to_string()]
            )
            .is_ok());
        assert!(policy.assert_host_allowed("localhost").is_ok());
    }

    #[test]
    fn blocks_localhost_hostnames() {
        let policy = TargetPolicy::new(true);
        assert!(policy.assert_host_allowed("localhost").is_err());
        assert!(policy.assert_host_allowed("api.localhost").is_err());
        assert!(policy.assert_host_allowed("127.0.0.1").is_err());
    }

    #[test]
    fn one_blocked_ip_among_many_blocks_the_target() {
        let policy = TargetPolicy::new(true);
        assert!(policy
            .assert_ips_allowed(
                "rebind.example",
                &["8.8.8.8".to_string(), "127.0.0.1".to_string()]
            )
            .is_err());
    }
}
