use std::fmt;

use ureq::Agent;

use crate::address::ValidatedAddress;
use crate::chains::{Chain, ProbeKind};
use crate::verify_address_btc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Safe,
    Vulnerable,
    Unknown,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Safe => "safe",
            Self::Vulnerable => "vulnerable",
            Self::Unknown => "unknown",
        };
        f.write_str(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub status: Status,
    pub address_type: String,
    pub reason: String,
    pub public_keys: Vec<String>,
    pub balance_sats: Option<u64>,
}

impl Finding {
    pub(crate) fn new(
        status: Status,
        address_type: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            status,
            address_type: address_type.into(),
            reason: reason.into(),
            public_keys: Vec::new(),
            balance_sats: None,
        }
    }

    pub(crate) fn with_public_keys(mut self, public_keys: Vec<String>) -> Self {
        self.public_keys = public_keys;
        self
    }

    pub(crate) fn with_balance(mut self, balance_sats: Option<u64>) -> Self {
        self.balance_sats = balance_sats;
        self
    }
}

pub fn verify_address(
    chain: Chain,
    address: &str,
    validated: ValidatedAddress,
    agent: &Agent,
    api_base: Option<&str>,
) -> Finding {
    match (chain.config().probe, chain, validated) {
        (ProbeKind::Esplora, Chain::Bitcoin, ValidatedAddress::Bitcoin(kind)) => {
            verify_address_btc::verify_address_btc(address, kind, agent, api_base)
        }
    }
}
