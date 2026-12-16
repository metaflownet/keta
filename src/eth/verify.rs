use std::sync::Arc;
use std::time::Duration;

use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use bitcoin::secp256k1::{Message, Secp256k1};
use sha3::{Digest, Keccak256};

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

    let mut finding = if is_eip7702_designator(&code) {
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

    if finding.status == Status::Vulnerable {
        match recover_public_key(
            &rpc,
            address,
        ) {
            Ok(Some(public_key)) => finding.public_keys.push(public_key),
            Ok(None) => finding
                .reason
                .push_str("; no signed outgoing transaction was found by the history API"),
            Err(error) => finding
                .reason
                .push_str(&format!("; public key recovery failed: {error}")),
        }
    }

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

fn recover_public_key(
    rpc: &JsonRpc,
    address: &str,
) -> Result<Option<String>, String> {
    let history_url = format!(
        "{}/api/v2/addresses/{}/transactions?filter=from",
        rpc.base_url.trim_end_matches('/'),
        address
    );
    let history = rpc.get(&history_url)?;
    let items = history
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "history API response did not contain a transaction list".to_string())?;

    for item in items {
        let hash = match item.get("hash").and_then(serde_json::Value::as_str) {
            Some(hash) => hash,
            None => continue,
        };
        let transaction = rpc.call("eth_getTransactionByHash", serde_json::json!([hash]))?;
        if let Some(public_key) = recover_transaction_public_key(&transaction, address)? {
            return Ok(Some(public_key));
        }
    }

    Ok(None)
}

fn recover_transaction_public_key(
    transaction: &serde_json::Value,
    expected_address: &str,
) -> Result<Option<String>, String> {
    let from = transaction
        .get("from")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "transaction response omitted the sender address".to_string())?;
    if !from.eq_ignore_ascii_case(expected_address) {
        return Ok(None);
    }

    let tx_type = transaction
        .get("type")
        .and_then(serde_json::Value::as_str)
        .map(parse_hex_u64)
        .transpose()?
        .unwrap_or(0);
    let (signing_hash, parity) = transaction_signing_hash(transaction, tx_type)?;
    let mut signature = [0u8; 64];
    copy_quantity_32(transaction, "r", &mut signature[..32])?;
    copy_quantity_32(transaction, "s", &mut signature[32..])?;
    let recovery_id = RecoveryId::from_i32(parity)
        .map_err(|error| format!("invalid transaction signature parity: {error}"))?;
    let signature = RecoverableSignature::from_compact(&signature, recovery_id)
        .map_err(|error| format!("invalid transaction signature: {error}"))?;
    let message = Message::from_digest_slice(&signing_hash)
        .map_err(|error| format!("invalid transaction signing hash: {error}"))?;
    let public_key = Secp256k1::new()
        .recover_ecdsa(&message, &signature)
        .map_err(|error| format!("could not recover transaction public key: {error}"))?;
    let serialized = public_key.serialize_uncompressed();
    let address_hash = Keccak256::digest(&serialized[1..]);
    let recovered_address = hex::encode(&address_hash[12..]);
    if !recovered_address.eq_ignore_ascii_case(expected_address.trim_start_matches("0x")) {
        return Ok(None);
    }

    Ok(Some(format!("0x{}", hex::encode(&serialized[1..]))))
}

fn transaction_signing_hash(
    transaction: &serde_json::Value,
    tx_type: u64,
) -> Result<([u8; 32], i32), String> {
    let parity = if tx_type == 0 {
        let v = parse_hex_u64(required_string(transaction, "v")?)?;
        if v == 27 || v == 28 {
            (v - 27) as i32
        } else if v >= 35 {
            ((v - 35) % 2) as i32
        } else {
            return Err(format!("unsupported legacy transaction v value: {v}"));
        }
    } else {
        parse_hex_u64(
            required_string(transaction, "yParity")
                .or_else(|_| required_string(transaction, "v"))?,
        )? as i32
    };

    let mut fields = match tx_type {
        0 => vec![
            tx_quantity(transaction, "nonce")?,
            tx_quantity(transaction, "gasPrice")?,
            tx_quantity(transaction, "gas")?,
            tx_to(transaction)?,
            tx_quantity(transaction, "value")?,
            tx_data(transaction, "input")?,
        ],
        1 => vec![
            tx_quantity(transaction, "chainId")?,
            tx_quantity(transaction, "nonce")?,
            tx_quantity(transaction, "gasPrice")?,
            tx_quantity(transaction, "gas")?,
            tx_to(transaction)?,
            tx_quantity(transaction, "value")?,
            tx_data(transaction, "input")?,
            tx_access_list(transaction)?,
        ],
        2 => vec![
            tx_quantity(transaction, "chainId")?,
            tx_quantity(transaction, "nonce")?,
            tx_quantity(transaction, "maxPriorityFeePerGas")?,
            tx_quantity(transaction, "maxFeePerGas")?,
            tx_quantity(transaction, "gas")?,
            tx_to(transaction)?,
            tx_quantity(transaction, "value")?,
            tx_data(transaction, "input")?,
            tx_access_list(transaction)?,
        ],
        3 => vec![
            tx_quantity(transaction, "chainId")?,
            tx_quantity(transaction, "nonce")?,
            tx_quantity(transaction, "maxPriorityFeePerGas")?,
            tx_quantity(transaction, "maxFeePerGas")?,
            tx_quantity(transaction, "gas")?,
            tx_to(transaction)?,
            tx_quantity(transaction, "value")?,
            tx_data(transaction, "input")?,
            tx_access_list(transaction)?,
            tx_quantity(transaction, "maxFeePerBlobGas")?,
            tx_blob_hashes(transaction)?,
        ],
        4 => vec![
            tx_quantity(transaction, "chainId")?,
            tx_quantity(transaction, "nonce")?,
            tx_quantity(transaction, "maxPriorityFeePerGas")?,
            tx_quantity(transaction, "maxFeePerGas")?,
            tx_quantity(transaction, "gas")?,
            tx_to(transaction)?,
            tx_quantity(transaction, "value")?,
            tx_data(transaction, "input")?,
            tx_access_list(transaction)?,
            tx_authorizations(transaction)?,
        ],
        other => return Err(format!("unsupported Ethereum transaction type {other}")),
    };

    let encoded = if tx_type == 0 {
        let v = parse_hex_u64(required_string(transaction, "v")?)?;
        if v >= 35 {
            let chain_id = (v - 35 - (v - 35) % 2) / 2;
            fields.push(rlp_encode_bytes(&integer_bytes(chain_id)));
            fields.push(rlp_encode_bytes(&[]));
            fields.push(rlp_encode_bytes(&[]));
        }
        rlp_encode_list(&fields)
    } else {
        let mut envelope = vec![tx_type as u8];
        envelope.extend(rlp_encode_list(&fields));
        envelope
    };
    let digest = Keccak256::digest(encoded);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    Ok((hash, parity))
}

fn tx_quantity(transaction: &serde_json::Value, name: &str) -> Result<Vec<u8>, String> {
    Ok(rlp_encode_bytes(&quantity_bytes(required_string(
        transaction,
        name,
    )?)?))
}

fn tx_to(transaction: &serde_json::Value) -> Result<Vec<u8>, String> {
    match transaction.get("to") {
        None | Some(serde_json::Value::Null) => Ok(rlp_encode_bytes(&[])),
        Some(value) => {
            let value = value
                .as_str()
                .ok_or_else(|| "transaction 'to' field is not a string".to_string())?;
            Ok(rlp_encode_bytes(&hex_data(value)?))
        }
    }
}

fn tx_data(transaction: &serde_json::Value, name: &str) -> Result<Vec<u8>, String> {
    let value = required_string(transaction, name)?;
    Ok(rlp_encode_bytes(&hex_data(value)?))
}

fn tx_access_list(transaction: &serde_json::Value) -> Result<Vec<u8>, String> {
    let entries = transaction
        .get("accessList")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "transaction omitted its access list".to_string())?;
    let mut encoded_entries = Vec::new();
    for entry in entries {
        let address = entry
            .get("address")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "access-list entry omitted its address".to_string())?;
        let storage_keys = entry
            .get("storageKeys")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "access-list entry omitted storage keys".to_string())?;
        let mut keys = Vec::new();
        for key in storage_keys {
            let key = key
                .as_str()
                .ok_or_else(|| "access-list storage key is not a string".to_string())?;
            keys.push(rlp_encode_bytes(&hex_data(key)?));
        }
        encoded_entries.push(rlp_encode_list(&[
            rlp_encode_bytes(&hex_data(address)?),
            rlp_encode_list(&keys),
        ]));
    }
    Ok(rlp_encode_list(&encoded_entries))
}

fn tx_blob_hashes(transaction: &serde_json::Value) -> Result<Vec<u8>, String> {
    let hashes = transaction
        .get("blobVersionedHashes")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "blob transaction omitted versioned hashes".to_string())?;
    let mut encoded_hashes = Vec::new();
    for hash in hashes {
        let hash = hash
            .as_str()
            .ok_or_else(|| "blob versioned hash is not a string".to_string())?;
        encoded_hashes.push(rlp_encode_bytes(&hex_data(hash)?));
    }
    Ok(rlp_encode_list(&encoded_hashes))
}

fn tx_authorizations(transaction: &serde_json::Value) -> Result<Vec<u8>, String> {
    let authorizations = transaction
        .get("authorizationList")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "set-code transaction omitted its authorization list".to_string())?;
    let mut encoded_authorizations = Vec::new();
    for authorization in authorizations {
        encoded_authorizations.push(rlp_encode_list(&[
            rlp_encode_bytes(&quantity_bytes(required_string(authorization, "chainId")?)?),
            rlp_encode_bytes(&hex_data(required_string(authorization, "address")?)?),
            rlp_encode_bytes(&quantity_bytes(required_string(authorization, "nonce")?)?),
            rlp_encode_bytes(&quantity_bytes(required_string(authorization, "yParity")?)?),
            rlp_encode_bytes(&quantity_bytes(required_string(authorization, "r")?)?),
            rlp_encode_bytes(&quantity_bytes(required_string(authorization, "s")?)?),
        ]));
    }
    Ok(rlp_encode_list(&encoded_authorizations))
}

fn required_string<'a>(value: &'a serde_json::Value, name: &str) -> Result<&'a str, String> {
    value
        .get(name)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("transaction omitted '{name}'"))
}

fn quantity_bytes(value: &str) -> Result<Vec<u8>, String> {
    let quantity = value
        .strip_prefix("0x")
        .ok_or_else(|| "hexadecimal quantity must start with 0x".to_string())?;
    let padded;
    let quantity = if quantity.len() % 2 == 1 {
        padded = format!("0{quantity}");
        padded.as_str()
    } else {
        quantity
    };
    let mut bytes =
        hex::decode(quantity).map_err(|error| format!("invalid hexadecimal quantity: {error}"))?;
    while bytes.first() == Some(&0) {
        bytes.remove(0);
    }
    Ok(bytes)
}

fn hex_data(value: &str) -> Result<Vec<u8>, String> {
    let value = value
        .strip_prefix("0x")
        .ok_or_else(|| "hexadecimal value must start with 0x".to_string())?;
    hex::decode(value).map_err(|error| format!("invalid hexadecimal value: {error}"))
}

fn parse_hex_u64(value: &str) -> Result<u64, String> {
    let bytes = quantity_bytes(value)?;
    if bytes.len() > 8 {
        return Err("hexadecimal quantity exceeds 64 bits".to_string());
    }
    Ok(bytes
        .iter()
        .fold(0u64, |number, byte| (number << 8) | u64::from(*byte)))
}

fn integer_bytes(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    bytes
        .iter()
        .skip_while(|byte| **byte == 0)
        .copied()
        .collect()
}

fn copy_quantity_32(
    transaction: &serde_json::Value,
    name: &str,
    output: &mut [u8],
) -> Result<(), String> {
    let bytes = quantity_bytes(required_string(transaction, name)?)?;
    if bytes.len() > output.len() {
        return Err(format!("transaction signature field '{name}' is too long"));
    }
    let offset = output.len() - bytes.len();
    output[offset..].copy_from_slice(&bytes);
    Ok(())
}

fn rlp_encode_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return bytes.to_vec();
    }
    let mut encoded = rlp_length_prefix(bytes.len(), 0x80, 0xb7);
    encoded.extend_from_slice(bytes);
    encoded
}

fn rlp_encode_list(encoded_items: &[Vec<u8>]) -> Vec<u8> {
    let payload_length: usize = encoded_items.iter().map(Vec::len).sum();
    let mut encoded = rlp_length_prefix(payload_length, 0xc0, 0xf7);
    for item in encoded_items {
        encoded.extend_from_slice(item);
    }
    encoded
}

fn rlp_length_prefix(length: usize, short_base: u8, long_base: u8) -> Vec<u8> {
    if length <= 55 {
        return vec![short_base + length as u8];
    }
    let length_bytes = integer_bytes(length as u64);
    let mut prefix = vec![long_base + length_bytes.len() as u8];
    prefix.extend(length_bytes);
    prefix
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
    base_url: String,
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

        let base_url = endpoint.trim_end_matches('/').to_string();
        Ok(Self {
            endpoint: format!("{base_url}/api/eth-rpc"),
            base_url,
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

    fn get(&self, url: &str) -> Result<serde_json::Value, String> {
        let response = self
            .agent
            .get(url)
            .call()
            .map_err(|error| format!("transaction history request failed: {error}"))?;
        response
            .into_json()
            .map_err(|error| format!("transaction history API returned invalid JSON: {error}"))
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
            "0xef01001234567890123456789012345678901234567890"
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
