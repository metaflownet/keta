use alloy_primitives::Address;
use std::str::FromStr;

pub(super) fn parse_address(address: &str) -> Result<Address, String> {
    if !address.starts_with("0x") {
        return Err("invalid Ethereum address: expected 0x prefix".to_owned());
    }
    Address::from_str(address).map_err(|error| format!("invalid Ethereum address: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ethereum_address_shape() {
        assert!(parse_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44e").is_ok());
        assert!(parse_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44").is_err());
        assert!(parse_address("742d35Cc6634C0532925a3b844Bc454e4438f44e").is_err());
        assert!(parse_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44g").is_err());
    }
}
