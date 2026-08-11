pub mod http;
pub mod network;
pub mod security;
pub mod tcp;
pub mod tls;

/// Milliseconds with one decimal, the timing precision every SDK reports.
pub(crate) fn ms1(duration: std::time::Duration) -> f64 {
    (duration.as_secs_f64() * 1000.0 * 10.0).round() / 10.0
}
