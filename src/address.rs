use crate::chains::Chain;
use crate::verify_address::{Finding, Status, VerifyOptions};

pub fn check(chain: Chain, address: &str, options: VerifyOptions<'_>) -> Result<Finding, String> {
    match crate::adapter::find(chain) {
        Some(adapter) => adapter.check(address, options),
        None => Ok(Finding::new(
            Status::Unknown,
            "unsupported",
            format!("{} checks are not implemented", chain.name()),
        )),
    }
}
