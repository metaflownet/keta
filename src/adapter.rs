use ureq::Agent;

use crate::chains::Chain;
use crate::verify_address::Finding;

pub trait ChainAdapter: Sync {
    fn ticker(&self) -> &'static str;
    fn validate(&self, address: &str) -> Result<(), String>;
    fn verify(&self, address: &str, agent: &Agent, api_base: Option<&str>) -> Finding;
    fn funds_label(&self, finding: &Finding) -> String;
    fn explorer_url(&self, address: &str) -> String;
}

static ADAPTERS: &[&dyn ChainAdapter] = &[&crate::btc::Bitcoin];

pub fn find(chain: Chain) -> Option<&'static dyn ChainAdapter> {
    ADAPTERS
        .iter()
        .copied()
        .find(|adapter| adapter.ticker() == chain.name())
}
