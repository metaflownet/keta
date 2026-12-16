mod address;
mod verify;

use address::validate_bitcoin;
use ureq::Agent;

use crate::adapter::ChainAdapter;
use crate::chains::Chain;
use crate::verify_address::{Finding, Status};

pub const CHAIN: Chain = Chain::new("BTC");

fn api_base() -> &'static str {
    CHAIN.config().api.trim_end_matches('/')
}

fn history_url(address: &str, limit: usize, offset: u64) -> String {
    format!(
        "{}/rawaddr/{address}?limit={limit}&offset={offset}",
        api_base()
    )
}

pub(crate) struct Bitcoin;

impl ChainAdapter for Bitcoin {
    fn ticker(&self) -> &'static str {
        CHAIN.name()
    }

    fn validate(&self, address: &str) -> Result<(), String> {
        validate_bitcoin(address).map(|_| ())
    }

    fn verify(&self, address: &str, agent: &Agent) -> Finding {
        let kind = match validate_bitcoin(address) {
            Ok(kind) => kind,
            Err(error) => return Finding::new(Status::Unknown, "invalid", error),
        };
        verify::verify_address(address, kind, agent)
    }

    fn funds_label(&self, finding: &Finding) -> String {
        match finding.balance {
            Some(sats) => format!("{} BTC", format_btc(sats)),
            None => "unknown".to_string(),
        }
    }

    fn explorer_url(&self, address: &str) -> String {
        format!("{}/address/{address}", api_base())
    }
}

fn format_btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_explorer_url() {
        let address = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        assert_eq!(
            Bitcoin.explorer_url(address),
            format!("https://blockchain.info/address/{address}")
        );
    }
}
