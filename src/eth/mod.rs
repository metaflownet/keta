mod address;
mod history;
mod rpc;
mod transaction;
mod verify;

use alloy_primitives::Address;

use crate::adapter::ChainAdapter;
use crate::chains::{Chain, Protocol};
use crate::verify_address::{Finding, Status, VerifyOptions};

pub const CHAIN: Chain = Chain::new("ETH");

pub(crate) struct Ethereum;

impl ChainAdapter for Ethereum {
    fn ticker(&self) -> &'static str {
        CHAIN.name()
    }

    fn check(&self, address: &str, options: VerifyOptions<'_>) -> Result<Finding, String> {
        let address: Address = address::parse_address(address)?;
        crate::ui::progress("address validated as ETH");
        if matches!(
            CHAIN.config().protocol,
            Some(protocol) if protocol != Protocol::EthereumJsonRpc
        ) {
            return Ok(Finding::new(
                Status::Unknown,
                "configuration",
                "ETH supports only the ethereum_json_rpc protocol",
            ));
        }

        match verify::verify_address(address, options) {
            Ok(finding) => Ok(finding),
            Err(error) => Ok(Finding::new(Status::Unknown, "account", error)),
        }
    }
}
