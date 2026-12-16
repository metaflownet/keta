mod address;
mod verify;

use crate::adapter::ChainAdapter;
use crate::chains::{Chain, Protocol};
use crate::verify_address::{Finding, Status, VerifyOptions};

pub const CHAIN: Chain = Chain::new("ETH");

pub(crate) struct Ethereum;

impl ChainAdapter for Ethereum {
    fn ticker(&self) -> &'static str {
        CHAIN.name()
    }

    fn validate(&self, address: &str) -> Result<(), String> {
        address::validate_address(address)
    }

    fn verify(&self, address: &str, options: VerifyOptions<'_>) -> Finding {
        if matches!(
            CHAIN.config().protocol,
            Some(protocol) if protocol != Protocol::EthereumJsonRpc
        ) {
            return Finding::new(
                Status::Unknown,
                "configuration",
                "ETH supports only the ethereum_json_rpc protocol",
            );
        }

        match verify::verify_address(address, options) {
            Ok(finding) => finding,
            Err(error) => Finding::new(Status::Unknown, "account", error),
        }
    }
}
