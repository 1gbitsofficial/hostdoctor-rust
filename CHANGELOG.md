# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-08-11

### Added

- Full health check pipeline (`check`) for URLs, hosts, IPs and `host:port`
  targets: DNS resolution, TCP connectivity, TLS certificate inspection,
  HTTP with manual redirect following, security response headers and
  performance timing.
- Individual probes: `http`, `tls`, `port`, `ports`, `network`, `redirects`,
  `security` - each returning the same normalized `Report`.
- Health score (0-100) with per-category weights and deduction caps, plus
  the `healthy` / `warning` / `degraded` / `critical` status bands.
- Stable machine-readable issue codes shared with every HostDoctor SDK
  (catalog in `spec/issues.json`).
- Safe mode (on by default): refuses loopback, link-local, private/CGNAT
  and other special-purpose targets, re-validates every redirect hop and
  every DNS answer, and pins the vetted IP to defeat DNS rebinding.
- Secret redaction: `Authorization`, `Cookie` and similar headers never
  appear in reports.
- Response body cap (default 1 MB) for HTTP checks.
- `hostdoctor` CLI with human-readable and `--json` output and CI-friendly
  exit codes (0 healthy, 1 warning, 2 degraded/critical, 3 error).
- Report schema, issue catalog and scoring model in `spec/`, shared across
  HostDoctor implementations.
