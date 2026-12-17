use alloy_primitives::Address;
use alloy_rpc_types_eth::Transaction;

pub(super) fn recover_public_key(
    response: &serde_json::Value,
    expected_address: Address,
) -> Result<Option<String>, String> {
    let transaction: Transaction = serde_json::from_value(response.clone())
        .map_err(|error| format!("invalid Ethereum transaction response: {error}"))?;
    if transaction.inner.signer() != expected_address {
        return Ok(None);
    }

    let envelope = transaction.inner.inner();
    let public_key = envelope
        .signature()
        .recover_from_prehash(&envelope.signature_hash())
        .map_err(|error| format!("could not recover transaction public key: {error}"))?;
    if Address::from_public_key(&public_key) != expected_address {
        return Ok(None);
    }

    let encoded = public_key.to_encoded_point(false);
    Ok(Some(format!("0x{}", hex::encode(&encoded.as_bytes()[1..]))))
}
