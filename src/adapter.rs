use crate::chains::Chain;
use crate::verify_address::{Finding, VerifyOptions};

pub trait ChainAdapter: Sync {
    fn ticker(&self) -> &'static str;
    fn check(&self, address: &str, options: VerifyOptions<'_>) -> Result<Finding, String>;
}

static ADAPTERS: &[&dyn ChainAdapter] = &[&crate::btc::Bitcoin, &crate::eth::Ethereum];

pub fn find(chain: Chain) -> Option<&'static dyn ChainAdapter> {
    ADAPTERS
        .iter()
        .copied()
        .find(|adapter| adapter.ticker() == chain.name())
}
