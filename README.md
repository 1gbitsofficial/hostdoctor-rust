# HostDoctor

> Diagnose your server in one command.

**HostDoctor** is an SDK for checking the health of a host, server, URL or network service — HTTP, TLS, TCP, DNS, security headers and performance timing — condensed into one normalized report with a health score.

```
$ hostdoctor check https://example.com

HostDoctor

Target       https://example.com
Time         2026-08-10T12:00:00Z (684 ms)

Network      ✓  IPv4 203.0.113.10 | IPv6 available
TCP :443     ✓  open (34 ms)
TLS          ✓  TLSv1.3 | valid | 71 days remaining | Let's Encrypt
HTTP         ✓  200 | HTTP/2 | 182 ms | 1 redirect
Security     ⚠  4/6 headers present (score 70) | missing: content-security-policy
Timing       DNS 12 ms | TCP 34 ms | TLS 51 ms | TTFB 106 ms | Total 181 ms

Issues
  ⚠ SECURITY_HEADER_MISSING   Content-Security-Policy header is missing.

Score: 91/100
Status: Healthy
```

HTTP • TLS • TCP • Network • Performance • Security

## Installation

As a library:

```bash
cargo add hostdoctor --no-default-features
```

As a CLI:

```bash
cargo install hostdoctor
```

Pure Rust (tokio + hyper + rustls) — no OpenSSL, no C dependencies to link against.

## Quick start

```rust
use hostdoctor::HostDoctor;

#[tokio::main]
async fn main() -> Result<(), hostdoctor::Error> {
    let doctor = HostDoctor::new();
    let report = doctor.check("https://example.com").await?;

    println!("{}", report.score);           // 91
    println!("{}", report.status.as_str()); // "healthy" | "warning" | "degraded" | "critical"
    println!("{}", report.to_json(true));   // normalized JSON report
    Ok(())
}
```

Every method accepts a URL, hostname, IP, or `host:port` where it makes sense, and every method returns the same normalized `Report`.

```rust
doctor.check("https://example.com").await?;   // full pipeline
doctor.check("192.0.2.10:22").await?;         // network + TCP port
doctor.check("example.com").await?;           // network + port scan + HTTP/TLS if 80/443 open

doctor.http("https://api.example.com/health").await?;
doctor.tls("example.com", 443).await?;        // certificate validity, expiry, hostname match
doctor.port("192.0.2.10", 22).await?;         // single TCP port (failure = issue)
doctor.ports("192.0.2.10", &[22, 80, 443, 3306]).await?; // parallel scan (facts, not failures)
doctor.network("example.com").await?;         // IPv4/IPv6 resolution
doctor.redirects("http://example.com").await?;// full redirect chain, loop detection
doctor.security("https://example.com").await?;// security response headers
```

### Reading the report

```rust
let report = doctor.check("https://example.com").await?;

for issue in &report.issues {
    // Codes are stable and machine-readable; messages are for humans.
    if issue.code == hostdoctor::issue_code::TLS_EXPIRING_SOON {
        alert_ops(&issue.message);
    }
}

report.check("tls").and_then(|tls| tls.data["certificate"]["days_remaining"].as_i64());
report.has_issue("REDIRECT_LOOP");
```

The JSON structure is defined in [`spec/report.schema.json`](spec/report.schema.json) and is shared by every HostDoctor implementation:

```json
{
  "version": "1.0",
  "target": { "input": "https://example.com", "type": "url", "host": "example.com", "scheme": "https", "port": null },
  "status": "healthy",
  "score": 91,
  "started_at": "2026-08-10T12:00:00Z",
  "duration_ms": 684,
  "checks": {
    "network": { "ipv4": ["203.0.113.10"], "ipv6": ["2001:db8::10"], "ipv4_available": true, "ipv6_available": true },
    "tcp": { "ports": { "443": { "status": "open", "connect_time_ms": 34.2 } } },
    "tls": { "enabled": true, "valid": true, "protocol": "TLSv1.3", "certificate": { "issuer": "Let's Encrypt", "days_remaining": 71 } },
    "http": { "status_code": 200, "protocol": "HTTP/2", "response_time_ms": 182.4, "redirects": { "count": 1, "loop": false } },
    "security": { "score": 70, "headers": { "content_security_policy": { "present": false } } },
    "performance": { "dns_ms": 12.1, "tcp_connect_ms": 34.2, "tls_handshake_ms": 51.0, "ttfb_ms": 106.3, "total_ms": 181.9 }
  },
  "issues": [
    { "code": "SECURITY_HEADER_MISSING", "severity": "warning", "message": "Content-Security-Policy header is missing.", "check": "security" }
  ],
  "metadata": { "engine": "hostdoctor-rust", "engine_version": "1.0.0", "safe_mode": true }
}
```

## CLI

```bash
hostdoctor check https://example.com
hostdoctor check https://example.com --json
hostdoctor tls example.com
hostdoctor port 203.0.113.10 22
hostdoctor ports 203.0.113.10 22,80,443,3306
hostdoctor redirects http://example.com
hostdoctor security https://example.com
hostdoctor network example.com
```

Exit codes are CI-friendly:

| Code | Meaning |
|------|---------|
| 0 | Healthy |
| 1 | Warning |
| 2 | Degraded / Critical |
| 3 | Internal error / invalid usage |

```yaml
# e.g. verify a deployment in GitHub Actions
- name: Post-deploy health check
  run: hostdoctor check https://api.example.com --expect=200 --timeout=10
```

## Options

Pass options when constructing the doctor:

```rust
use std::time::Duration;
use hostdoctor::{HostDoctor, Options};

let doctor = HostDoctor::with_options(Options {
    timeout: Duration::from_secs(5),         // request timeout
    connect_timeout: Duration::from_secs(5), // TCP connect timeout
    retries: 2,                  // retries after timeouts only — a TLS failure is never retried
    safe_mode: true,             // SSRF guard (see below)
    max_redirects: 10,
    max_body_bytes: 1_048_576,   // response bodies are cut off after 1 MB
    tls_expiry_warning_days: 14, // TLS_EXPIRING_SOON threshold
    slow_response_ms: 2000,      // HTTP_TOO_SLOW threshold
    expected_status: None,       // Some(vec![200, 204]); default: any status < 400
    headers: vec![],             // extra request headers (redacted in reports)
    method: hostdoctor::Method::Get, // or Head
    verify_tls: true,
    user_agent: None,            // default: HostDoctor/<version>
    scoring: Default::default(), // e.g. weights: {"tls": 30.0}
    ports: vec![80, 443],        // ports scanned for bare-host checks
    ca_file: None,               // custom CA bundle (PEM)
})?;
```

## Health score

The score starts at 100. Every issue deducts points in its category, and each category's total deduction is capped at its weight:

| Category | Weight | Example deductions |
|----------|--------|--------------------|
| Connectivity | 25 | DNS failure −25, port refused −25 |
| HTTP | 20 | unreachable −20, unexpected status −20 |
| TLS | 20 | invalid/expired/mismatch −20, expiring soon −5 |
| Performance | 15 | slow response −10 |
| Security headers | 10 | CSP/HSTS −3 each, others −1 |
| IPv6 | 5 | no AAAA record −2 |
| Redirects | 5 | loop −5, too many −5 |

| Score | Status |
|-------|--------|
| 90–100 | `healthy` |
| 75–89 | `warning` |
| 50–74 | `degraded` |
| 0–49 | `critical` |

Weights are tunable — deductions scale with the weight:

```rust
let mut options = Options::default();
options.scoring.weights.insert("tls".into(), 30.0);
options.scoring.weights.insert("performance".into(), 10.0);
```

## Issue codes

Issues carry stable machine-readable codes (full catalog in [`spec/issues.json`](spec/issues.json)):

`DNS_RESOLUTION_FAILED` · `CONNECTION_TIMEOUT` · `CONNECTION_REFUSED` · `HTTP_UNREACHABLE` · `HTTP_UNEXPECTED_STATUS` · `HTTP_TOO_SLOW` · `REDIRECT_LOOP` · `TOO_MANY_REDIRECTS` · `REDIRECT_BLOCKED` · `TLS_UNAVAILABLE` · `TLS_INVALID` · `TLS_EXPIRED` · `TLS_EXPIRING_SOON` · `TLS_HOSTNAME_MISMATCH` · `IPV6_UNAVAILABLE` · `SECURITY_HEADER_MISSING`

## Safe mode (SSRF protection)

HostDoctor opens connections to caller-supplied targets. If those targets come from *users* (a "check my site" form, a public API), an attacker could point it at `http://127.0.0.1` or `http://169.254.169.254` to probe your internal network.

Safe mode is **on by default** and refuses to touch loopback, link-local, private/CGNAT, multicast and other special-purpose ranges — including targets that only become internal **after DNS resolution or an HTTP redirect**. In safe mode the vetted IP is pinned for the actual connection, so DNS rebinding between check and connect doesn't work either. Blocked targets return `Error::TargetBlocked`.

Checking your own infrastructure? Turn it off explicitly:

```rust
let doctor = HostDoctor::with_options(Options { safe_mode: false, ..Options::default() })?;
```

```bash
hostdoctor port 10.0.0.5 22 --no-safe-mode
```

Two related guardrails are always on:

- Response bodies are cut off after `max_body_bytes` (default 1 MB) — a health check never downloads a 10 GB file.
- `Authorization`, `Cookie` and similar headers never appear in reports; they are replaced with `[REDACTED]`.

## What HostDoctor is (and isn't)

HostDoctor is a **library**, not a monitoring service: your application calls it, it runs the checks *right now* and hands back a structured result. No polling, no history, no alerting — those are things you can build *with* it.

The security check inspects **observable configuration** (response headers). A perfect security score means the headers are set — it is not a vulnerability scan and never a claim that a site is "secure".

## Testing

```bash
cargo test
```

Tests are network-free: integration tests spin up throwaway servers on loopback.

## Roadmap

- **1.1** — batch checks, JSON body expectations for API endpoints, config file, CI mode, retry policies
- **1.2** — probes for WebSocket, SSH banner, SMTP, MySQL, PostgreSQL, Redis
- **2.0** — public plugin system

The report schema, issue codes and scoring model live in [`spec/`](spec/) and are the contract shared with the other HostDoctor implementations.

## License

MIT
