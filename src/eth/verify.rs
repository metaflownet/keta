use std::sync::Arc;
use std::time::Duration;

use crate::verify_address::{Amount, Finding, Status, TransportOptions, VerifyOptions};

pub(super) fn verify_address(address: &str, options: VerifyOptions<'_>) -> Result<Finding, String> {
    let rpc = JsonRpc::new(options.api_url, options.timeout, &options.transport)?;

    let chain_id = rpc.call("eth_chainId", serde_json::json!([]))?;
    if chain_id.as_str() != Some("0x1") {
        return Err(format!(
            "configured endpoint is not Ethereum mainnet (eth_chainId returned {})",
            chain_id
        ));
    }

    let code = rpc
        .call("eth_getCode", serde_json::json!([address, "latest"]))?
        .as_str()
        .ok_or_else(|| "eth_getCode returned a non-string result".to_string())?
        .to_ascii_lowercase();

    let finding = if is_eip7702_designator(&code) {
        Finding::new(
            Status::Vulnerable,
            "eip-7702 delegated EOA",
            "account has an EIP-7702 delegation designator; the controlling public key is exposed by authorization",
        )
    } else if !is_empty_code(&code) {
        Finding::new(
            Status::Unknown,
            "contract",
            "contract code is not an externally owned account; key exposure cannot be determined from standard account RPC methods",
        )
    } else {
        let nonce = rpc.call(
            "eth_getTransactionCount",
            serde_json::json!([address, "latest"]),
        )?;
        let nonce = nonce
            .as_str()
            .ok_or_else(|| "eth_getTransactionCount returned a non-string result".to_string())?;
        if parse_quantity_nonzero(nonce)? {
            Finding::new(
                Status::Vulnerable,
                "externally owned account",
                "account nonce is nonzero, indicating a sent transaction whose signature exposes the public key",
            )
        } else {
            Finding::new(
                Status::Safe,
                "externally owned account",
                "account nonce is zero; no outgoing transaction has exposed the public key",
            )
        }
    };

    let balance = rpc.call("eth_getBalance", serde_json::json!([address, "latest"]))?;
    let balance = balance
        .as_str()
        .ok_or_else(|| "eth_getBalance returned a non-string result".to_string())?;
    let balance = format_wei_as_eth(&quantity_to_decimal(balance)?);

    Ok(finding.with_balance(Some(Amount {
        value: balance,
        unit: "ETH".to_string(),
    })))
}

fn is_empty_code(code: &str) -> bool {
    code == "0x" || code == "0x0"
}

fn is_eip7702_designator(code: &str) -> bool {
    // 0xef0100 followed by the 20-byte delegated-to address.
    code.starts_with("0xef0100") && code.len() == 48
}

fn parse_quantity_nonzero(value: &str) -> Result<bool, String> {
    let quantity = value
        .strip_prefix("0x")
        .ok_or_else(|| "JSON-RPC quantity must start with 0x".to_string())?;
    if quantity.is_empty() || !quantity.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("eth_getTransactionCount returned an invalid quantity".to_string());
    }
    Ok(quantity.trim_start_matches('0') != "")
}

fn quantity_to_decimal(value: &str) -> Result<String, String> {
    let quantity = value
        .strip_prefix("0x")
        .ok_or_else(|| "JSON-RPC quantity must start with 0x".to_string())?;
    if quantity.is_empty() {
        return Err("JSON-RPC quantity cannot be empty".to_string());
    }

    let mut decimal_digits = vec![0u8];
    for byte in quantity.bytes() {
        let nibble = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return Err("JSON-RPC quantity contains non-hexadecimal digits".to_string()),
        };
        let mut carry = nibble;
        for digit in &mut decimal_digits {
            let value = *digit * 16 + carry;
            *digit = value % 10;
            carry = value / 10;
        }
        while carry > 0 {
            decimal_digits.push(carry % 10);
            carry /= 10;
        }
    }

    Ok(decimal_digits
        .iter()
        .rev()
        .map(|digit| char::from(b'0' + digit))
        .collect())
}

fn format_wei_as_eth(wei: &str) -> String {
    let padded = format!("{:0>19}", wei);
    let split = padded.len() - 18;
    let whole = &padded[..split];
    let fraction = padded[split..].trim_end_matches('0');
    if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    }
}

struct JsonRpc {
    endpoint: String,
    agent: ureq::Agent,
}

impl JsonRpc {
    fn new(
        endpoint: &str,
        timeout: Duration,
        transport: &TransportOptions,
    ) -> Result<Self, String> {
        let mut builder = ureq::AgentBuilder::new().timeout(timeout);
        if let Some(proxy) = transport.proxy.as_deref() {
            let proxy_url = normalize_socks5_proxy(proxy)?;
            let proxy = ureq::Proxy::new(&proxy_url)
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
            endpoint: endpoint.to_string(),
            agent: builder.build(),
        })
    }

    fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let response = self
            .agent
            .post(&self.endpoint)
            .send_json(body)
            .map_err(|error| format!("{method} request failed: {error}"))?;
        let response: serde_json::Value = response
            .into_json()
            .map_err(|error| format!("{method} returned invalid JSON: {error}"))?;

        if let Some(error) = response.get("error") {
            return Err(format!("{method} JSON-RPC error: {error}"));
        }
        response
            .get("result")
            .cloned()
            .ok_or_else(|| format!("{method} response did not contain a result"))
    }
}

fn normalize_socks5_proxy(proxy: &str) -> Result<String, String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_eip7702_designator() {
        assert!(is_eip7702_designator(
            "0xef010012345678901234567890123456789012345678"
        ));
        assert!(!is_eip7702_designator("0xef0100"));
    }

    #[test]
    fn parses_nonce_quantities() {
        assert!(parse_quantity_nonzero("0x1").unwrap());
        assert!(!parse_quantity_nonzero("0x0").unwrap());
        assert!(!parse_quantity_nonzero("0x0000").unwrap());
        assert!(parse_quantity_nonzero("1").is_err());
    }

    #[test]
    fn converts_wei_quantities_to_eth() {
        assert_eq!(
            format_wei_as_eth(&quantity_to_decimal("0xde0b6b3a7640000").unwrap()),
            "1"
        );
        assert_eq!(
            format_wei_as_eth(&quantity_to_decimal("0x1").unwrap()),
            "0.000000000000000001"
        );
        assert_eq!(
            quantity_to_decimal("0x100000000000000000000000000000000").unwrap(),
            "340282366920938463463374607431768211456"
        );
    }
}
