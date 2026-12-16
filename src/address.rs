use crate::chains::Chain;

pub fn validate(chain: Chain, address: &str) -> Result<(), String> {
    crate::adapter::find(chain)
        .ok_or_else(|| format!("{} address validation is not implemented", chain.name()))?
        .validate(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_known_chain() {
        let btc: Chain = "BTC".parse().unwrap();
        assert!(validate(btc, "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh").is_ok());
        assert!(validate(btc, "not-an-address").is_err());
    }
}
