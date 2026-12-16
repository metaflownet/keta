use std::fmt;
use std::time::Duration;

use crate::adapter;
use crate::chains::Chain;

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
    pub balance: Option<Amount>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Amount {
    pub value: String,
    pub unit: String,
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
            balance: None,
        }
    }

    pub(crate) fn with_public_keys(mut self, public_keys: Vec<String>) -> Self {
        self.public_keys = public_keys;
        self
    }

    pub(crate) fn with_balance(mut self, balance: Option<Amount>) -> Self {
        self.balance = balance;
        self
    }
}

#[derive(Debug, Clone, Copy)]
pub struct VerifyOptions<'a> {
    /// API URL, from `chains.json` unless overridden for this run.
    pub api_url: &'a str,
    pub timeout: Duration,
}

impl<'a> VerifyOptions<'a> {
    pub fn new(chain: Chain, api_url: Option<&'a str>, timeout: Duration) -> Result<Self, String> {
        let api_url = api_url.unwrap_or(&chain.config().api_url);
        if api_url.trim().is_empty() {
            return Err(format!("{} API URL must not be empty", chain.name()));
        }

        Ok(Self { api_url, timeout })
    }
}

pub fn verify_address(
    chain: Chain,
    address: &str,
    options: VerifyOptions<'_>,
    chain_options: &dyn std::any::Any,
) -> Finding {
    match adapter::find(chain) {
        Some(adapter) => adapter.verify(address, options, chain_options),
        None => Finding::new(
            Status::Unknown,
            "unsupported",
            format!("{} checks are not implemented", chain.name()),
        ),
    }
}
