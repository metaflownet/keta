pub(super) fn validate_address(address: &str) -> Result<(), String> {
    let hex = address
        .strip_prefix("0x")
        .ok_or_else(|| "Ethereum address must start with 0x".to_string())?;
    if hex.len() != 40 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Ethereum address must contain exactly 40 hexadecimal digits".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ethereum_address_shape() {
        assert!(validate_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44e").is_ok());
        assert!(validate_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44").is_err());
        assert!(validate_address("742d35Cc6634C0532925a3b844Bc454e4438f44e").is_err());
        assert!(validate_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44g").is_err());
    }
}
