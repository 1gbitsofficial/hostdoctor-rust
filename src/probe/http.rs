use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use http::{HeaderName, HeaderValue, Request, Uri, Version};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{json, Map, Value};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::error::Error;
use crate::internal::{redact, url_resolver};
use crate::net::{resolver, tls};
use crate::options::{Method, Options};
use crate::policy::TargetPolicy;
use crate::report::{issue_code, CheckResult, Issue, Severity};

const REDIRECT_STATUSES: &[u16] = &[301, 302, 303, 307, 308];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailKind {
    Dns,
    Refused,
    Timeout,
    TlsHandshake,
    TlsVerification,
    Other,
}

#[derive(Debug, Clone)]
struct HopError {
    kind: FailKind,
    message: String,
}

impl HopError {
    fn reason(&self) -> &'static str {
        match self.kind {
            FailKind::Dns => "dns_resolution_failed",
            FailKind::Refused => "connection_refused",
            FailKind::Timeout => "timeout",
            FailKind::TlsHandshake => "tls_handshake_failed",
            FailKind::TlsVerification => "tls_verification_failed",
            FailKind::Other => "request_failed",
        }
    }
}

#[derive(Debug)]
struct HopSuccess {
    status: u16,
    headers: Map<String, Value>,
    version: Version,
    ip: String,
    body_bytes: u64,
    body_truncated: bool,
    /// Cumulative milliseconds from the start of the hop.
    dns_ms: f64,
    connect_done_ms: f64,
    tls_done_ms: Option<f64>,
    ttfb_ms: f64,
    total_ms: f64,
    verified_tls: bool,
}

impl HopSuccess {
    fn header(&self, name: &str) -> Option<String> {
        match self.headers.get(name) {
            Some(Value::Array(values)) => {
                values.first().and_then(Value::as_str).map(str::to_string)
            }
            Some(Value::String(s)) => Some(s.clone()),
            _ => None,
        }
    }

    fn location(&self) -> Option<String> {
        self.header("location")
    }

    fn is_redirect(&self) -> bool {
        REDIRECT_STATUSES.contains(&self.status)
    }
}

/// Follows redirects manually, one request per hop, so every hop can be
/// re-validated against the SSRF policy and recorded in the chain. In safe
/// mode the resolved (and vetted) IP is pinned for the actual connection to
/// prevent DNS rebinding between validation and connection.
pub async fn run(
    url: &str,
    options: &Options,
    policy: &TargetPolicy,
) -> Result<CheckResult, Error> {
    let mut issues: Vec<Issue> = Vec::new();
    let mut chain: Vec<(String, u16, f64)> = Vec::new();
    let mut visited: Vec<String> = Vec::new();
    let mut current = url.to_string();
    let mut final_hop: Option<HopSuccess> = None;
    let mut failure: Option<(HopError, String, usize)> = None;
    let mut redirect_loop = false;
    let mut tls_verified: Option<bool> = None;

    let mut hop = 0usize;
    while let Ok(parsed) = Url::parse(&current) {
        let host = parsed
            .host_str()
            .unwrap_or("")
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        let scheme = parsed.scheme().to_ascii_lowercase();

        let mut pin_ip: Option<IpAddr> = None;
        let mut hop_block: Option<Error> = None;
        if let Err(err) = policy.assert_host_allowed(&host) {
            hop_block = Some(err);
        } else if policy.safe_mode {
            let resolved = resolver::resolve(&host).await;
            if !resolved.is_empty() {
                match policy.assert_ips_allowed(&host, &resolved.all()) {
                    Ok(()) => pin_ip = resolved.primary(),
                    Err(err) => hop_block = Some(err),
                }
            }
        }
        if let Some(err) = hop_block {
            if hop == 0 {
                return Err(err);
            }
            let mut data = Map::new();
            data.insert("url".into(), json!(current));
            issues.push(Issue::new(
                issue_code::REDIRECT_BLOCKED,
                Severity::Warning,
                format!(
                    "Redirect to '{current}' was not followed: the destination is blocked in safe mode."
                ),
                Some("http"),
                data,
            ));
            break;
        }

        visited.push(current.to_ascii_lowercase());
        let mut result = request_with_retries(&parsed, pin_ip, options, false).await;

        if let Err(error) = &result {
            // A trust failure is a TLS finding, not an availability one;
            // retry unverified unless the request carries credentials.
            if error.kind == FailKind::TlsVerification
                && options.verify_tls
                && !has_sensitive_headers(options)
            {
                let retried = request_with_retries(&parsed, pin_ip, options, true).await;
                if retried.is_ok() {
                    tls_verified = Some(false);
                }
                result = retried;
            }
        }

        let hop_result = match result {
            Ok(hop_result) => hop_result,
            Err(error) => {
                failure = Some((error, current.clone(), hop));
                break;
            }
        };

        if tls_verified.is_none() && scheme == "https" {
            tls_verified = Some(hop_result.verified_tls);
        }

        chain.push((current.clone(), hop_result.status, hop_result.total_ms));
        let location = hop_result.location();
        let is_redirect = hop_result.is_redirect();
        final_hop = Some(hop_result);

        let Some(location) = location.filter(|_| is_redirect) else {
            break;
        };

        if chain.len() > options.max_redirects as usize {
            let mut data = Map::new();
            data.insert("max_redirects".into(), json!(options.max_redirects));
            issues.push(Issue::new(
                issue_code::TOO_MANY_REDIRECTS,
                Severity::Warning,
                format!(
                    "Stopped following redirects after {} hops.",
                    options.max_redirects
                ),
                Some("http"),
                data,
            ));
            break;
        }

        let Some(next) = url_resolver::resolve(&current, &location) else {
            break;
        };
        let next_scheme = next.split("://").next().unwrap_or("").to_ascii_lowercase();
        if next_scheme != "http" && next_scheme != "https" {
            let mut data = Map::new();
            data.insert("url".into(), json!(next));
            issues.push(Issue::new(
                issue_code::REDIRECT_BLOCKED,
                Severity::Warning,
                format!("Redirect to non-HTTP location '{next}' was not followed."),
                Some("http"),
                data,
            ));
            break;
        }

        if visited.contains(&next.to_ascii_lowercase()) {
            redirect_loop = true;
            let mut data = Map::new();
            data.insert("url".into(), json!(next));
            issues.push(Issue::new(
                issue_code::REDIRECT_LOOP,
                Severity::Critical,
                format!("Redirect loop detected: '{next}' was already visited."),
                Some("http"),
                data,
            ));
            break;
        }

        current = next;
        hop += 1;
    }

    let redirect_count = chain
        .iter()
        .filter(|(_, status, _)| REDIRECT_STATUSES.contains(status))
        .count();

    let chain_json: Vec<Value> = chain
        .iter()
        .map(|(url, status, time)| {
            let mut entry = Map::new();
            entry.insert("url".into(), json!(url));
            entry.insert("status".into(), json!(status));
            entry.insert("response_time_ms".into(), json!(round1(*time)));
            Value::Object(entry)
        })
        .collect();

    let Some(final_hop) = final_hop else {
        let (error, failed_url) = match &failure {
            Some((error, failed_url, _)) => (error.clone(), failed_url.clone()),
            None => (
                HopError {
                    kind: FailKind::Other,
                    message: "no response".to_string(),
                },
                url.to_string(),
            ),
        };
        let mut data = Map::new();
        data.insert("reason".into(), json!(error.reason()));
        data.insert("url".into(), json!(failed_url));
        issues.push(Issue::new(
            issue_code::HTTP_UNREACHABLE,
            Severity::Critical,
            format!("HTTP request to {url} failed: {}.", error.message),
            Some("http"),
            data,
        ));

        let mut redirects = Map::new();
        redirects.insert("count".into(), json!(chain.len()));
        redirects.insert("loop".into(), json!(redirect_loop));
        redirects.insert("chain".into(), Value::Array(chain_json));

        let mut check = Map::new();
        check.insert("reachable".into(), json!(false));
        check.insert("url".into(), json!(url));
        check.insert("reason".into(), json!(error.reason()));
        check.insert("error".into(), json!(error.message));
        check.insert("redirects".into(), Value::Object(redirects));
        return Ok(CheckResult::new("http", check, issues));
    };

    if let Some((error, failed_url, failed_hop)) = &failure {
        let mut data = Map::new();
        data.insert("reason".into(), json!(error.reason()));
        data.insert("url".into(), json!(failed_url));
        issues.push(Issue::new(
            issue_code::HTTP_UNREACHABLE,
            Severity::Critical,
            format!(
                "Request to '{failed_url}' (redirect hop {failed_hop}) failed: {}.",
                error.message
            ),
            Some("http"),
            data,
        ));
    }

    let status_ok = match &options.expected_status {
        Some(expected) => expected.contains(&final_hop.status),
        None => final_hop.status < 400,
    };

    if !status_ok {
        let expectation = match &options.expected_status {
            Some(expected) => format!(
                "expected {}",
                expected
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
            None => "expected a non-error status".to_string(),
        };
        let severity = if final_hop.status >= 500 || options.expected_status.is_some() {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let mut data = Map::new();
        data.insert("status_code".into(), json!(final_hop.status));
        data.insert("expected".into(), json!(options.expected_status));
        issues.push(Issue::new(
            issue_code::HTTP_UNEXPECTED_STATUS,
            severity,
            format!("HTTP returned status {} ({expectation}).", final_hop.status),
            Some("http"),
            data,
        ));
    }

    let response_time_ms = round1(final_hop.total_ms);
    if response_time_ms > options.slow_response_ms as f64 {
        let mut data = Map::new();
        data.insert("response_time_ms".into(), json!(response_time_ms));
        data.insert("threshold_ms".into(), json!(options.slow_response_ms));
        issues.push(Issue::new(
            issue_code::HTTP_TOO_SLOW,
            Severity::Warning,
            format!(
                "Response took {} ms (threshold: {} ms).",
                response_time_ms as i64, options.slow_response_ms
            ),
            Some("performance"),
            data,
        ));
    }

    let final_url = chain
        .last()
        .map(|(url, _, _)| url.clone())
        .unwrap_or_else(|| url.to_string());

    let dns_ms = round1(final_hop.dns_ms);
    let connect_ms = round1(final_hop.connect_done_ms);
    let tcp_connect_ms = round1((final_hop.connect_done_ms - final_hop.dns_ms).max(0.0));
    let tls_handshake_ms = final_hop
        .tls_done_ms
        .map(|tls_done| round1((tls_done - final_hop.connect_done_ms).max(0.0)));
    let ttfb_ms = round1(final_hop.ttfb_ms);

    let content_length = match final_hop.header("content-length") {
        Some(value) => value.trim().parse::<i64>().ok().map(Value::from),
        None => {
            if final_hop.body_truncated {
                None
            } else {
                Some(Value::from(final_hop.body_bytes))
            }
        }
    };

    let mut redirects = Map::new();
    redirects.insert("count".into(), json!(redirect_count));
    redirects.insert("loop".into(), json!(redirect_loop));
    redirects.insert("chain".into(), Value::Array(chain_json));

    let mut timing = Map::new();
    timing.insert("dns_ms".into(), json!(dns_ms));
    timing.insert("tcp_connect_ms".into(), json!(tcp_connect_ms));
    timing.insert("tls_handshake_ms".into(), json!(tls_handshake_ms));
    timing.insert("ttfb_ms".into(), json!(ttfb_ms));
    timing.insert("total_ms".into(), json!(response_time_ms));

    let mut data = Map::new();
    data.insert("reachable".into(), json!(true));
    data.insert("url".into(), json!(url));
    data.insert("final_url".into(), json!(final_url));
    data.insert("status_code".into(), json!(final_hop.status));
    data.insert("status_ok".into(), json!(status_ok));
    data.insert("protocol".into(), json!(protocol_name(final_hop.version)));
    data.insert("ip".into(), json!(final_hop.ip));
    data.insert("response_time_ms".into(), json!(response_time_ms));
    data.insert("ttfb_ms".into(), json!(ttfb_ms));
    data.insert("connect_time_ms".into(), json!(connect_ms));
    data.insert("redirects".into(), Value::Object(redirects));
    data.insert(
        "content_type".into(),
        json!(final_hop.header("content-type")),
    );
    data.insert(
        "content_length".into(),
        content_length.unwrap_or(Value::Null),
    );
    data.insert(
        "compression".into(),
        json!(final_hop.header("content-encoding")),
    );
    data.insert("server".into(), json!(final_hop.header("server")));
    data.insert("body_truncated".into(), json!(final_hop.body_truncated));
    data.insert("timing".into(), Value::Object(timing));
    data.insert(
        "headers".into(),
        Value::Object(redact::headers(&final_hop.headers)),
    );

    if let Some(expected) = &options.expected_status {
        data.insert("expected_status".into(), json!(expected));
    }
    if let Some(verified) = tls_verified {
        data.insert("tls_verified".into(), json!(verified));
    }
    if !options.headers.is_empty() {
        let mut request_headers = Map::new();
        for (name, value) in &options.headers {
            request_headers.insert(name.to_ascii_lowercase(), json!(value));
        }
        let mut request = Map::new();
        request.insert("method".into(), json!(options.method.as_str()));
        request.insert(
            "headers".into(),
            Value::Object(redact::headers(&request_headers)),
        );
        data.insert("request".into(), Value::Object(request));
    }

    Ok(CheckResult::new("http", data, issues))
}

fn has_sensitive_headers(options: &Options) -> bool {
    options
        .headers
        .iter()
        .any(|(name, _)| redact::is_sensitive(name))
}

async fn request_with_retries(
    url: &Url,
    pin_ip: Option<IpAddr>,
    options: &Options,
    force_unverified: bool,
) -> Result<HopSuccess, HopError> {
    let attempts = 1 + options.retries;
    let mut result = Err(HopError {
        kind: FailKind::Other,
        message: "request was not attempted".to_string(),
    });
    for _ in 0..attempts {
        result = request_once(url, pin_ip, options, force_unverified).await;
        match &result {
            Ok(_) => return result,
            Err(error) if error.kind != FailKind::Timeout => return result,
            Err(_) => {}
        }
    }
    result
}

async fn request_once(
    url: &Url,
    pin_ip: Option<IpAddr>,
    options: &Options,
    force_unverified: bool,
) -> Result<HopSuccess, HopError> {
    let attempt = perform_request(url, pin_ip, options, force_unverified);
    match tokio::time::timeout(options.timeout, attempt).await {
        Ok(result) => result,
        Err(_) => Err(HopError {
            kind: FailKind::Timeout,
            message: format!(
                "operation timed out after {} ms",
                options.timeout.as_millis()
            ),
        }),
    }
}

async fn perform_request(
    url: &Url,
    pin_ip: Option<IpAddr>,
    options: &Options,
    force_unverified: bool,
) -> Result<HopSuccess, HopError> {
    let host = url
        .host_str()
        .ok_or_else(|| HopError {
            kind: FailKind::Other,
            message: "URL has no host".to_string(),
        })?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let scheme = url.scheme().to_ascii_lowercase();
    let https = scheme == "https";
    let port = url
        .port_or_known_default()
        .unwrap_or(if https { 443 } else { 80 });

    let start = Instant::now();

    // DNS (skipped when safe mode already resolved and vetted the host).
    let (ip, dns_ms) = match pin_ip {
        Some(ip) => (ip, 0.0),
        None => {
            let resolved = resolver::resolve(&host).await;
            let Some(ip) = resolved.primary() else {
                return Err(HopError {
                    kind: FailKind::Dns,
                    message: format!("could not resolve host '{host}'"),
                });
            };
            (ip, start.elapsed().as_secs_f64() * 1000.0)
        }
    };

    // TCP connect.
    let addr = SocketAddr::new(ip, port);
    let stream = match tokio::time::timeout(options.connect_timeout, TcpStream::connect(addr)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
            return Err(HopError {
                kind: FailKind::Refused,
                message: format!("connection to {host} port {port} refused"),
            });
        }
        Ok(Err(err)) => {
            return Err(HopError {
                kind: FailKind::Other,
                message: format!("connection to {host} port {port} failed: {err}"),
            });
        }
        Err(_) => {
            return Err(HopError {
                kind: FailKind::Timeout,
                message: format!("connection to {host} port {port} timed out"),
            });
        }
    };
    let connect_done_ms = start.elapsed().as_secs_f64() * 1000.0;

    let verify = options.verify_tls && !force_unverified;

    // TLS handshake + HTTP exchange.
    if https {
        let config = if verify {
            tls::verified_config(options.ca_file.as_deref(), true).map_err(|message| HopError {
                kind: FailKind::Other,
                message,
            })?
        } else {
            tls::insecure_config(true)
        };
        let Some(server_name) = tls::server_name(&host) else {
            return Err(HopError {
                kind: FailKind::TlsHandshake,
                message: format!("invalid TLS server name '{host}'"),
            });
        };
        let connector = TlsConnector::from(Arc::new(config));
        let tls_stream = match connector.connect(server_name, stream).await {
            Ok(stream) => stream,
            Err(err) => {
                let is_cert_error = err
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                    .map(|tls_err| matches!(tls_err, rustls::Error::InvalidCertificate(_)))
                    .unwrap_or(false);
                return Err(HopError {
                    kind: if is_cert_error {
                        FailKind::TlsVerification
                    } else {
                        FailKind::TlsHandshake
                    },
                    message: format!("TLS handshake with {host}:{port} failed: {err}"),
                });
            }
        };
        let tls_done_ms = start.elapsed().as_secs_f64() * 1000.0;

        let h2 = {
            let (_, session) = tls_stream.get_ref();
            session.alpn_protocol() == Some(b"h2")
        };
        let (status, version, headers, body_bytes, body_truncated, ttfb_ms) =
            exchange(tls_stream, h2, url, options, start).await?;

        Ok(HopSuccess {
            status,
            headers,
            version,
            ip: ip.to_string(),
            body_bytes,
            body_truncated,
            dns_ms,
            connect_done_ms,
            tls_done_ms: Some(tls_done_ms),
            ttfb_ms,
            total_ms: start.elapsed().as_secs_f64() * 1000.0,
            verified_tls: verify,
        })
    } else {
        let (status, version, headers, body_bytes, body_truncated, ttfb_ms) =
            exchange(stream, false, url, options, start).await?;

        Ok(HopSuccess {
            status,
            headers,
            version,
            ip: ip.to_string(),
            body_bytes,
            body_truncated,
            dns_ms,
            connect_done_ms,
            tls_done_ms: None,
            ttfb_ms,
            total_ms: start.elapsed().as_secs_f64() * 1000.0,
            verified_tls: verify,
        })
    }
}

type Exchange = (u16, Version, Map<String, Value>, u64, bool, f64);

async fn exchange<T>(
    stream: T,
    h2: bool,
    url: &Url,
    options: &Options,
    start: Instant,
) -> Result<Exchange, HopError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let head_only = options.method == Method::Head;
    let request = build_request(url, options, h2)?;

    let send_error = |err: hyper::Error| HopError {
        kind: FailKind::Other,
        message: format!("request failed: {err}"),
    };

    if h2 {
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(send_error)?;
        let driver = tokio::spawn(conn);
        let response = sender.send_request(request).await.map_err(send_error)?;
        let ttfb_ms = start.elapsed().as_secs_f64() * 1000.0;
        let (parts, body) = response.into_parts();
        let (body_bytes, body_truncated) =
            drain_body(body, head_only, options.max_body_bytes).await;
        driver.abort();
        Ok((
            parts.status.as_u16(),
            parts.version,
            header_map(&parts.headers),
            body_bytes,
            body_truncated,
            ttfb_ms,
        ))
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(send_error)?;
        let driver = tokio::spawn(conn);
        let response = sender.send_request(request).await.map_err(send_error)?;
        let ttfb_ms = start.elapsed().as_secs_f64() * 1000.0;
        let (parts, body) = response.into_parts();
        let (body_bytes, body_truncated) =
            drain_body(body, head_only, options.max_body_bytes).await;
        driver.abort();
        Ok((
            parts.status.as_u16(),
            parts.version,
            header_map(&parts.headers),
            body_bytes,
            body_truncated,
            ttfb_ms,
        ))
    }
}

fn build_request(
    url: &Url,
    options: &Options,
    h2: bool,
) -> Result<Request<Empty<Bytes>>, HopError> {
    let invalid = |what: &str| HopError {
        kind: FailKind::Other,
        message: format!("cannot build request: invalid {what}"),
    };

    let uri: Uri = if h2 {
        let mut absolute = url.clone();
        absolute.set_fragment(None);
        absolute.as_str().parse().map_err(|_| invalid("URL"))?
    } else {
        let mut path = url.path().to_string();
        if path.is_empty() {
            path = "/".to_string();
        }
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        path.parse().map_err(|_| invalid("path"))?
    };

    let mut builder = Request::builder()
        .method(options.method.as_str())
        .uri(uri)
        .version(if h2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        });

    if !h2 {
        let host_header = match url.port() {
            Some(port) => format!("{}:{port}", url.host_str().unwrap_or("")),
            None => url.host_str().unwrap_or("").to_string(),
        };
        builder = builder.header(http::header::HOST, host_header);
    }
    builder = builder
        .header(http::header::USER_AGENT, options.user_agent())
        .header(http::header::ACCEPT, "*/*")
        .header(http::header::ACCEPT_ENCODING, "gzip, deflate, br");
    if !h2 {
        builder = builder.header(http::header::CONNECTION, "close");
    }

    let mut request = builder
        .body(Empty::<Bytes>::new())
        .map_err(|_| invalid("request"))?;

    for (name, value) in &options.headers {
        let Ok(header_name) = name.parse::<HeaderName>() else {
            continue;
        };
        let Ok(header_value) = HeaderValue::from_str(value) else {
            continue;
        };
        request.headers_mut().insert(header_name, header_value);
    }

    Ok(request)
}

async fn drain_body(mut body: hyper::body::Incoming, head_only: bool, cap: u64) -> (u64, bool) {
    if head_only {
        return (0, false);
    }
    let mut bytes: u64 = 0;
    let mut truncated = false;
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    bytes += data.len() as u64;
                    if cap > 0 && bytes > cap {
                        // Abort the transfer; enough of the body has been seen.
                        truncated = true;
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    (bytes, truncated)
}

fn header_map(headers: &http::HeaderMap) -> Map<String, Value> {
    let mut out = Map::new();
    for (name, value) in headers {
        let name = name.as_str().to_string();
        let value = String::from_utf8_lossy(value.as_bytes()).to_string();
        match out.get_mut(&name) {
            Some(Value::Array(values)) => values.push(json!(value)),
            Some(existing) => {
                let first = existing.clone();
                out.insert(name, Value::Array(vec![first, json!(value)]));
            }
            None => {
                out.insert(name, json!(value));
            }
        }
    }
    out
}

fn protocol_name(version: Version) -> Option<&'static str> {
    match version {
        Version::HTTP_09 => Some("HTTP/0.9"),
        Version::HTTP_10 => Some("HTTP/1.0"),
        Version::HTTP_11 => Some("HTTP/1.1"),
        Version::HTTP_2 => Some("HTTP/2"),
        Version::HTTP_3 => Some("HTTP/3"),
        _ => None,
    }
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}
