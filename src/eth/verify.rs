use alloy_primitives::{Address, U256};

use super::history::HistoryClient;
use super::rpc::JsonRpc;
use super::transaction;
use crate::transport::HttpClient;
use crate::verify_address::{Amount, Finding, Status, VerifyOptions};

pub(super) fn verify_address(
    address: Address,
    options: VerifyOptions<'_>,
) -> Result<Finding, String> {
    let http = HttpClient::new(options.timeout, &options.transport)?;
    let rpc = JsonRpc::new(options.api_url, &http);
    let history = HistoryClient::new(options.api_url, &http);
    let expected_address = address;
    let address = address.to_string();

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
        if parse_quantity(nonce, "eth_getTransactionCount")? != U256::ZERO {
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
        match recover_public_key(&rpc, &history, &address, expected_address) {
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

    Ok(finding.with_balance(Some(Amount {
        value: format_wei_as_eth(&parse_quantity(balance, "eth_getBalance")?.to_string()),
        unit: "ETH".to_string(),
    })))
}

fn recover_public_key(
    rpc: &JsonRpc<'_>,
    history: &HistoryClient<'_>,
    address: &str,
    expected_address: Address,
) -> Result<Option<String>, String> {
    for hash in history.outgoing_transaction_hashes(address)? {
        let transaction = rpc.call("eth_getTransactionByHash", serde_json::json!([hash]))?;
        if let Some(public_key) = transaction::recover_public_key(&transaction, expected_address)? {
            return Ok(Some(public_key));
        }
    }

    Ok(None)
}

fn parse_quantity(value: &str, field: &str) -> Result<U256, String> {
    let digits = value
        .strip_prefix("0x")
        .filter(|digits| !digits.is_empty())
        .ok_or_else(|| format!("{field} returned an invalid hexadecimal quantity"))?;
    U256::from_str_radix(digits, 16)
        .map_err(|error| format!("{field} returned an invalid hexadecimal quantity: {error}"))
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

fn is_empty_code(code: &str) -> bool {
    code == "0x"
}

fn is_eip7702_designator(code: &str) -> bool {
    code.starts_with("0xef0100") && code.len() == 48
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
    fn formats_wei_as_eth() {
        assert_eq!(format_wei_as_eth("1000000000000000000"), "1");
        assert_eq!(format_wei_as_eth("1"), "0.000000000000000001");
        assert_eq!(format_wei_as_eth("0"), "0");
    }

    #[test]
    fn parses_hexadecimal_quantities() {
        assert_eq!(parse_quantity("0x1", "quantity").unwrap(), U256::from(1));
        assert_eq!(parse_quantity("0x0", "quantity").unwrap(), U256::ZERO);
        assert!(parse_quantity("0x", "quantity").is_err());
        assert!(parse_quantity("1", "quantity").is_err());
    }
}
