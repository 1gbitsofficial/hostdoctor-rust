use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A hostname resolved into its address families.
#[derive(Debug, Clone, Default)]
pub struct Resolved {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

impl Resolved {
    pub fn is_empty(&self) -> bool {
        self.ipv4.is_empty() && self.ipv6.is_empty()
    }

    pub fn all(&self) -> Vec<String> {
        let mut all = self.ipv4.clone();
        all.extend(self.ipv6.iter().cloned());
        all
    }

    /// The address a probe should dial: IPv4 first, IPv6 as fallback.
    pub fn primary(&self) -> Option<IpAddr> {
        self.ipv4
            .first()
            .or_else(|| self.ipv6.first())
            .and_then(|ip| ip.parse().ok())
    }
}

/// Resolves a hostname to its IPv4 and IPv6 addresses via the OS resolver
/// (so hosts-file overrides work). IP literals are returned as-is without
/// a lookup.
pub async fn resolve(host: &str) -> Resolved {
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Resolved {
            ipv4: vec![v4.to_string()],
            ipv6: Vec::new(),
        };
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return Resolved {
            ipv4: Vec::new(),
            ipv6: vec![v6.to_string()],
        };
    }

    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    if let Ok(addrs) = tokio::net::lookup_host((host, 0u16)).await {
        for addr in addrs {
            match addr.ip() {
                IpAddr::V4(v4) => {
                    let s = v4.to_string();
                    if !ipv4.contains(&s) {
                        ipv4.push(s);
                    }
                }
                IpAddr::V6(v6) => {
                    let s = v6.to_string();
                    if !ipv6.contains(&s) {
                        ipv6.push(s);
                    }
                }
            }
        }
    }

    Resolved { ipv4, ipv6 }
}
