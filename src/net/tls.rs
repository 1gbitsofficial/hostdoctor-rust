use std::sync::{Arc, Once};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore,
    SignatureScheme,
};

/// Installs the ring crypto provider exactly once per process.
pub fn install_provider() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Root store used for trust decisions: the Mozilla root program via
/// webpki-roots, or - when a custom CA file is configured - only that file.
pub fn root_store(ca_file: Option<&str>) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    match ca_file {
        Some(path) => {
            let pem =
                std::fs::read(path).map_err(|e| format!("cannot read ca_file '{path}': {e}"))?;
            let mut cursor = std::io::Cursor::new(pem);
            for cert in rustls_pemfile::certs(&mut cursor) {
                let cert = cert.map_err(|e| format!("cannot parse ca_file '{path}': {e}"))?;
                roots
                    .add(cert)
                    .map_err(|e| format!("cannot load ca_file '{path}': {e}"))?;
            }
            if roots.is_empty() {
                return Err(format!("ca_file '{path}' contains no certificates"));
            }
        }
        None => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }
    Ok(roots)
}

/// TLS config that verifies the peer against the root store.
pub fn verified_config(ca_file: Option<&str>, alpn_h2: bool) -> Result<ClientConfig, String> {
    install_provider();
    let roots = root_store(ca_file)?;
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if alpn_h2 {
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(config)
}

/// TLS config that accepts any certificate. Used to *observe* a broken
/// certificate (the TLS probe) or to keep diagnosing HTTP after a trust
/// failure - never to hide one: the failure is always reported.
pub fn insecure_config(alpn_h2: bool) -> ClientConfig {
    install_provider();
    let provider = rustls::crypto::CryptoProvider::get_default()
        .expect("provider installed above")
        .clone();
    let mut config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll { provider }))
        .with_no_client_auth();
    if alpn_h2 {
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    config
}

/// The trust verdict for a captured certificate chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainTrust {
    /// Chain verifies against the root store (name not considered).
    Trusted,
    /// Chain does not verify (untrusted CA, expired, malformed, ...).
    Untrusted,
}

/// Verifies a captured chain against the root store, ignoring hostname
/// mismatches: HostDoctor reports hostname coverage separately, so a chain
/// that fails *only* the name check still counts as trusted.
pub fn verify_chain(
    certs: &[CertificateDer<'static>],
    host: &str,
    ca_file: Option<&str>,
) -> ChainTrust {
    install_provider();
    let Some((end_entity, intermediates)) = certs.split_first() else {
        return ChainTrust::Untrusted;
    };
    let Ok(roots) = root_store(ca_file) else {
        return ChainTrust::Untrusted;
    };
    let Ok(verifier) = WebPkiServerVerifier::builder(Arc::new(roots)).build() else {
        return ChainTrust::Untrusted;
    };
    let Some(server_name) = server_name(host) else {
        return ChainTrust::Untrusted;
    };

    match verifier.verify_server_cert(
        end_entity,
        intermediates,
        &server_name,
        &[],
        UnixTime::now(),
    ) {
        Ok(_) => ChainTrust::Trusted,
        Err(TlsError::InvalidCertificate(CertificateError::NotValidForName)) => ChainTrust::Trusted,
        Err(TlsError::InvalidCertificate(CertificateError::NotValidForNameContext { .. })) => {
            ChainTrust::Trusted
        }
        Err(_) => ChainTrust::Untrusted,
    }
}

pub fn server_name(host: &str) -> Option<ServerName<'static>> {
    ServerName::try_from(host.to_string()).ok()
}

/// Maps a rustls protocol version to the label the report uses
/// ("TLSv1.3", "TLSv1.2", ...), identical across SDKs.
pub fn protocol_name(version: rustls::ProtocolVersion) -> String {
    match version {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        rustls::ProtocolVersion::TLSv1_1 => "TLSv1.1".to_string(),
        rustls::ProtocolVersion::TLSv1_0 => "TLSv1".to_string(),
        other => format!("{other:?}"),
    }
}

/// Cipher-suite label normalized to the IANA name ("TLS_AES_256_GCM_SHA384").
pub fn cipher_name(suite: rustls::CipherSuite) -> String {
    let name = format!("{suite:?}");
    match name.strip_prefix("TLS13_") {
        Some(rest) => format!("TLS_{rest}"),
        None => name,
    }
}

/// Accepts any certificate but still verifies handshake signatures, so the
/// connection itself is real.
#[derive(Debug)]
struct AcceptAll {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
