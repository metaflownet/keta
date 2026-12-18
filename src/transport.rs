use std::sync::Arc;
use std::time::Duration;

use crate::verify_address::TransportOptions;

pub(crate) fn normalize_socks5_proxy(proxy: &str) -> Result<String, String> {
    let proxy = proxy.trim();
    if proxy.is_empty() {
        return Err("SOCKS5 proxy address must not be empty".to_string());
    }
    if proxy.starts_with("socks5://") {
        Ok(proxy.to_string())
    } else if let Some(address) = proxy.strip_prefix("socks5:") {
        Ok(format!("socks5://{}", address.trim_start_matches('/')))
    } else {
        Ok(format!("socks5://{proxy}"))
    }
}

pub(crate) struct HttpClient {
    agent: ureq::Agent,
}

impl HttpClient {
    pub(crate) fn new(timeout: Duration, transport: &TransportOptions) -> Result<Self, String> {
        let mut builder = ureq::AgentBuilder::new().timeout(timeout);
        if let Some(proxy) = transport.proxy.as_deref() {
            let proxy = normalize_socks5_proxy(proxy)?;
            let proxy = ureq::Proxy::new(&proxy)
                .map_err(|error| format!("invalid SOCKS5 proxy: {error}"))?;
            builder = builder.proxy(proxy);
        }
        if transport.tls_no_verify {
            let provider = ureq::rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .ok_or_else(|| "no TLS crypto provider is available".to_string())?;
            let tls_config = ureq::rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|error| format!("could not configure TLS: {error}"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
                .with_no_client_auth();
            builder = builder.tls_config(Arc::new(tls_config));
        }

        Ok(Self {
            agent: builder.build(),
        })
    }

    pub(crate) fn post_json(
        &self,
        url: &str,
        body: serde_json::Value,
        context: &str,
    ) -> Result<serde_json::Value, String> {
        self.agent
            .post(url)
            .send_json(body)
            .map_err(|error| format!("{context} request failed: {error}"))?
            .into_json()
            .map_err(|error| format!("{context} returned invalid JSON: {error}"))
    }

    pub(crate) fn get_json(&self, url: &str, context: &str) -> Result<serde_json::Value, String> {
        self.agent
            .get(url)
            .call()
            .map_err(|error| format!("{context} request failed: {error}"))?
            .into_json()
            .map_err(|error| format!("{context} returned invalid JSON: {error}"))
    }
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ureq::rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &ureq::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[ureq::rustls::pki_types::CertificateDer<'_>],
        _server_name: &ureq::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: ureq::rustls::pki_types::UnixTime,
    ) -> Result<ureq::rustls::client::danger::ServerCertVerified, ureq::rustls::Error> {
        Ok(ureq::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &ureq::rustls::pki_types::CertificateDer<'_>,
        _dss: &ureq::rustls::DigitallySignedStruct,
    ) -> Result<ureq::rustls::client::danger::HandshakeSignatureValid, ureq::rustls::Error> {
        Ok(ureq::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &ureq::rustls::pki_types::CertificateDer<'_>,
        _dss: &ureq::rustls::DigitallySignedStruct,
    ) -> Result<ureq::rustls::client::danger::HandshakeSignatureValid, ureq::rustls::Error> {
        Ok(ureq::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<ureq::rustls::SignatureScheme> {
        use ureq::rustls::SignatureScheme;
        vec![
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}
