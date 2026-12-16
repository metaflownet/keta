use std::any::Any;

use crate::chains::Chain;
use crate::verify_address::{Finding, VerifyOptions};

pub trait ChainAdapter: Sync {
    fn ticker(&self) -> &'static str;
    fn validate(&self, address: &str) -> Result<(), String>;
    fn verify(&self, address: &str, options: VerifyOptions<'_>, chain_options: &dyn Any)
        -> Finding;
}

static ADAPTERS: &[&dyn ChainAdapter] = &[&crate::btc::Bitcoin];

pub fn find(chain: Chain) -> Option<&'static dyn ChainAdapter> {
    ADAPTERS
        .iter()
        .copied()
        .find(|adapter| adapter.ticker() == chain.name())
}
