use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Network};
use std::str::FromStr;

use crate::chains::Chain;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitcoinAddressType {
    P2pkh,
    P2sh,
    P2wpkh,
    P2wsh,
    P2tr,
}

impl BitcoinAddressType {
    pub fn label(self) -> &'static str {
        match self {
            Self::P2pkh => "p2pkh",
            Self::P2sh => "p2sh",
            Self::P2wpkh => "p2wpkh",
            Self::P2wsh => "p2wsh",
            Self::P2tr => "p2tr",
        }
    }

    pub fn is_always_exposed(self) -> bool {
        matches!(self, Self::P2tr)
    }

    pub fn spend_reveals_pubkey(self) -> bool {
        matches!(self, Self::P2pkh | Self::P2wpkh)
    }

    pub fn spend_reveals_script(self) -> bool {
        matches!(self, Self::P2sh | Self::P2wsh)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidatedAddress {
    Bitcoin(BitcoinAddressType),
}

pub fn validate_bitcoin(address: &str) -> Result<BitcoinAddressType, String> {
    let unchecked = Address::<NetworkUnchecked>::from_str(address)
        .map_err(|error| format!("invalid Bitcoin address: {error}"))?;
    let checked = unchecked
        .require_network(Network::Bitcoin)
        .map_err(|error| format!("invalid Bitcoin mainnet address: {error}"))?;
    let script = checked.script_pubkey();

    if script.is_p2pkh() {
        Ok(BitcoinAddressType::P2pkh)
    } else if script.is_p2sh() {
        Ok(BitcoinAddressType::P2sh)
    } else if script.is_p2wpkh() {
        Ok(BitcoinAddressType::P2wpkh)
    } else if script.is_p2wsh() {
        Ok(BitcoinAddressType::P2wsh)
    } else if script.is_p2tr() {
        Ok(BitcoinAddressType::P2tr)
    } else {
        Err("unsupported Bitcoin address script type".to_string())
    }
}

pub fn validate(chain: Chain, address: &str) -> Result<ValidatedAddress, String> {
    match chain {
        Chain::Bitcoin => validate_bitcoin(address).map(ValidatedAddress::Bitcoin),
    }
}

pub fn detect_chains(address: &str) -> Vec<Chain> {
    let mut candidates = Vec::new();

    if validate_bitcoin(address).is_ok() {
        candidates.push(Chain::Bitcoin);
    }

    candidates
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_standard_bitcoin_addresses() {
        let cases = [
            (
                "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                BitcoinAddressType::P2pkh,
            ),
            (
                "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
                BitcoinAddressType::P2sh,
            ),
            (
                "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
                BitcoinAddressType::P2wpkh,
            ),
            (
                "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
                BitcoinAddressType::P2wsh,
            ),
            (
                "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
                BitcoinAddressType::P2tr,
            ),
        ];

        for (address, expected) in cases {
            assert_eq!(validate_bitcoin(address), Ok(expected), "{address}");
        }
    }

    #[test]
    fn rejects_invalid_and_testnet_bitcoin_addresses() {
        let cases = [
            "not-a-bitcoin-address",
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wla",
            "tb1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        ];

        for address in cases {
            assert!(validate_bitcoin(address).is_err(), "{address}");
        }
    }

    #[test]
    fn detects_bitcoin() {
        assert_eq!(
            detect_chains("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
            vec![Chain::Bitcoin]
        );
        assert!(detect_chains("not-an-address").is_empty());
    }
}
