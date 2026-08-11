use std::fmt;

/// Errors surfaced by the public API. Everything a probe can *observe*
/// (an unreachable port, a broken certificate, a slow response) is data in
/// the report, never an `Error` - errors are reserved for requests
/// HostDoctor refuses to perform or cannot interpret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The target string could not be parsed into a URL, host or host:port.
    InvalidTarget(String),
    /// Safe mode refused to touch the target (loopback, private range, ...).
    TargetBlocked(String),
    /// An option value is out of range or inconsistent.
    InvalidOptions(String),
}

impl Error {
    pub(crate) fn blocked_host(host: &str, reason: &str) -> Self {
        Error::TargetBlocked(format!(
            "Target '{host}' is blocked in safe mode ({reason}). Disable safe mode explicitly to allow it."
        ))
    }

    pub(crate) fn blocked_ip(host: &str, ip: &str, reason: &str) -> Self {
        Error::TargetBlocked(format!(
            "Target '{host}' resolves to {ip} ({reason}), which is blocked in safe mode. Disable safe mode explicitly to allow it."
        ))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidTarget(msg) | Error::TargetBlocked(msg) | Error::InvalidOptions(msg) => {
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for Error {}
