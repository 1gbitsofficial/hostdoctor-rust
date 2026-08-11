//! Integration tests against throwaway local servers. Everything runs on
//! loopback, so these tests build their doctors with safe mode off - which
//! doubles as a test that the flag actually opens the gate.

use std::net::SocketAddr;
use std::sync::Arc;

use hostdoctor::{issue_code, Error, HostDoctor, Options, Severity};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn doctor_unsafe() -> HostDoctor {
    HostDoctor::with_options(Options {
        safe_mode: false,
        ..Options::default()
    })
    .unwrap()
}

fn response(status: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    out.push_str("Connection: close\r\n\r\n");
    out.push_str(body);
    out
}

/// A tiny canned HTTP server: `/` has some security headers, `/a -> /b ->
/// /ok` is a redirect chain, `/loop1 <-> /loop2` never terminates.
async fn spawn_http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut read = 0;
                loop {
                    match socket.read(&mut buf[read..]).await {
                        Ok(0) => break,
                        Ok(n) => {
                            read += n;
                            if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                            if read == buf.len() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let request = String::from_utf8_lossy(&buf[..read]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                let reply = match path.as_str() {
                    "/a" => response("301 Moved Permanently", &[("Location", "/b")], ""),
                    "/b" => response("302 Found", &[("Location", "/ok")], ""),
                    "/ok" => response(
                        "200 OK",
                        &[("Content-Type", "text/plain"), ("Server", "canned")],
                        "done",
                    ),
                    "/loop1" => response("302 Found", &[("Location", "/loop2")], ""),
                    "/loop2" => response("302 Found", &[("Location", "/loop1")], ""),
                    "/teapot" => response("503 Service Unavailable", &[], "nope"),
                    _ => response(
                        "200 OK",
                        &[
                            ("Content-Type", "text/html; charset=utf-8"),
                            ("Server", "canned"),
                            ("X-Content-Type-Options", "nosniff"),
                            ("Referrer-Policy", "no-referrer"),
                            ("Set-Cookie", "session=secret"),
                        ],
                        "<html></html>",
                    ),
                };
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    addr
}

/// A port that was bound once and released: connecting to it is refused.
async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

#[tokio::test]
async fn http_follows_redirect_chain() {
    let addr = spawn_http_server().await;
    let report = doctor_unsafe()
        .http(&format!("http://127.0.0.1:{}/a", addr.port()))
        .await
        .unwrap();

    let http = report.check("http").unwrap();
    assert_eq!(http.data["reachable"], serde_json::json!(true));
    assert_eq!(http.data["status_code"], serde_json::json!(200));
    assert_eq!(http.data["status_ok"], serde_json::json!(true));
    assert_eq!(http.data["protocol"], serde_json::json!("HTTP/1.1"));
    assert_eq!(http.data["server"], serde_json::json!("canned"));
    assert_eq!(http.data["redirects"]["count"], serde_json::json!(2));
    assert_eq!(http.data["redirects"]["loop"], serde_json::json!(false));
    let final_url = http.data["final_url"].as_str().unwrap();
    assert!(final_url.ends_with("/ok"), "final url was {final_url}");
    assert_eq!(http.data["redirects"]["chain"].as_array().unwrap().len(), 3);
    assert!(report.score >= 90, "score was {}", report.score);
}

#[tokio::test]
async fn http_detects_redirect_loops() {
    let addr = spawn_http_server().await;
    let report = doctor_unsafe()
        .redirects(&format!("http://127.0.0.1:{}/loop1", addr.port()))
        .await
        .unwrap();

    assert!(report.has_issue(issue_code::REDIRECT_LOOP));
    let redirects = report.check("redirects").unwrap();
    assert_eq!(redirects.data["loop"], serde_json::json!(true));
}

#[tokio::test]
async fn http_reports_unexpected_status() {
    let addr = spawn_http_server().await;
    let report = doctor_unsafe()
        .http(&format!("http://127.0.0.1:{}/teapot", addr.port()))
        .await
        .unwrap();

    assert!(report.has_issue(issue_code::HTTP_UNEXPECTED_STATUS));
    let issue = report
        .issues
        .iter()
        .find(|i| i.code == issue_code::HTTP_UNEXPECTED_STATUS)
        .unwrap();
    assert_eq!(issue.severity, Severity::Critical); // 5xx is critical
}

#[tokio::test]
async fn security_analyzes_final_response_headers() {
    let addr = spawn_http_server().await;
    let report = doctor_unsafe()
        .security(&format!("http://127.0.0.1:{}/", addr.port()))
        .await
        .unwrap();

    let security = report.check("security").unwrap();
    // Plain http: HSTS not applicable; present nosniff + referrer-policy of
    // the remaining 7 penalty points -> missing CSP(3) + permissions(1) + XFO(1).
    assert_eq!(security.data["score"], serde_json::json!(29));
    assert_eq!(
        security.data["headers"]["strict_transport_security"]["present"],
        serde_json::Value::Null
    );
    let csp_issue = report
        .issues
        .iter()
        .find(|i| i.data.get("header") == Some(&serde_json::json!("Content-Security-Policy")))
        .unwrap();
    assert_eq!(csp_issue.severity, Severity::Warning);
    assert_eq!(
        csp_issue.message,
        "Content-Security-Policy header is missing."
    );
}

#[tokio::test]
async fn sensitive_response_headers_are_redacted() {
    let addr = spawn_http_server().await;
    let report = doctor_unsafe()
        .http(&format!("http://127.0.0.1:{}/", addr.port()))
        .await
        .unwrap();

    let headers = &report.check("http").unwrap().data["headers"];
    assert_eq!(headers["set-cookie"], serde_json::json!("[REDACTED]"));
    assert_eq!(headers["server"], serde_json::json!("canned"));
}

#[tokio::test]
async fn ports_reports_open_and_closed_as_facts() {
    let addr = spawn_http_server().await;
    let closed = closed_port().await;
    let report = doctor_unsafe()
        .ports("127.0.0.1", &[addr.port(), closed])
        .await
        .unwrap();

    let ports = &report.check("tcp").unwrap().data["ports"];
    assert_eq!(
        ports[&addr.port().to_string()]["status"],
        serde_json::json!("open")
    );
    assert!(ports[&addr.port().to_string()]["connect_time_ms"].is_number());
    assert_eq!(
        ports[&closed.to_string()]["status"],
        serde_json::json!("closed")
    );
    // A scan states facts: the closed port is not an issue.
    assert!(report.issues.is_empty());
    assert_eq!(report.score, 100);
}

#[tokio::test]
async fn single_port_check_treats_closed_as_finding() {
    let closed = closed_port().await;
    let report = doctor_unsafe().port("127.0.0.1", closed).await.unwrap();

    assert!(report.has_issue(issue_code::CONNECTION_REFUSED));
    assert_eq!(report.score, 75);
}

#[tokio::test]
async fn full_check_of_host_port_target() {
    let addr = spawn_http_server().await;
    let report = doctor_unsafe()
        .check(&format!("127.0.0.1:{}", addr.port()))
        .await
        .unwrap();

    assert!(report.check("network").is_some());
    assert!(report.check("tcp").is_some());
    assert_eq!(report.score, 100);
    assert_eq!(report.status.as_str(), "healthy");
}

#[tokio::test]
async fn full_check_of_url_runs_the_whole_pipeline() {
    let addr = spawn_http_server().await;
    let report = doctor_unsafe()
        .check(&format!("http://127.0.0.1:{}/", addr.port()))
        .await
        .unwrap();

    for check in ["network", "tcp", "http", "security", "performance"] {
        assert!(report.check(check).is_some(), "missing check {check}");
    }
    let json = report.to_json_value();
    let keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        vec![
            "version",
            "target",
            "status",
            "score",
            "started_at",
            "duration_ms",
            "checks",
            "issues",
            "metadata"
        ]
    );
    assert_eq!(json["version"], serde_json::json!("1.0"));
    assert_eq!(
        json["metadata"]["engine"],
        serde_json::json!("hostdoctor-rust")
    );
    assert_eq!(json["target"]["type"], serde_json::json!("url"));
}

#[tokio::test]
async fn safe_mode_blocks_loopback_targets() {
    let doctor = HostDoctor::new();

    for result in [
        doctor.check("http://127.0.0.1/").await,
        doctor.port("10.0.0.5", 22).await,
        doctor.tls("localhost", 443).await,
        doctor
            .http("http://169.254.169.254/latest/meta-data/")
            .await,
    ] {
        match result {
            Err(Error::TargetBlocked(message)) => {
                assert!(message.contains("safe mode"), "message: {message}")
            }
            other => panic!("expected TargetBlocked, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn network_probe_does_not_apply_safe_mode() {
    // DNS resolution makes no connection, so even the default doctor may
    // look at loopback names.
    let report = HostDoctor::new().network("127.0.0.1").await.unwrap();
    let network = report.check("network").unwrap();
    assert_eq!(network.data["ipv4"], serde_json::json!(["127.0.0.1"]));
    assert_eq!(network.data["ipv4_available"], serde_json::json!(true));
}

#[tokio::test]
async fn tls_probe_describes_a_self_signed_certificate() {
    let subject_alt_names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(subject_alt_names).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());

    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(socket).await;
            });
        }
    });

    let report = doctor_unsafe().tls("127.0.0.1", addr.port()).await.unwrap();
    let tls = report.check("tls").unwrap();

    assert_eq!(tls.data["enabled"], serde_json::json!(true));
    assert_eq!(tls.data["valid"], serde_json::json!(false));
    assert_eq!(tls.data["trusted"], serde_json::json!(false));
    assert_eq!(tls.data["hostname_match"], serde_json::json!(true));
    assert_eq!(
        tls.data["certificate"]["self_signed"],
        serde_json::json!(true)
    );
    assert_eq!(
        tls.data["certificate"]["chain_length"],
        serde_json::json!(1)
    );
    assert!(tls.data["certificate"]["days_remaining"].as_i64().unwrap() > 0);

    let invalid = report
        .issues
        .iter()
        .find(|i| i.code == issue_code::TLS_INVALID)
        .unwrap();
    assert!(invalid.message.contains("self-signed certificate"));
    // TLS category caps at 20: invalid chain costs exactly its deduction.
    assert_eq!(report.score, 80);
}

#[tokio::test]
async fn invalid_targets_are_rejected() {
    let doctor = HostDoctor::new();
    for target in ["", "ftp://example.com", "exa mple.com:0"] {
        assert!(matches!(
            doctor.check(target).await,
            Err(Error::InvalidTarget(_)) | Err(Error::TargetBlocked(_))
        ));
    }
    assert!(matches!(
        doctor.ports("example.com", &[]).await,
        Err(Error::InvalidOptions(_))
    ));
}
