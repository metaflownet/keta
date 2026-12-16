use std::fmt;
use std::time::Duration;

use clap::Args;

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

#[derive(Args, Debug, Clone, Default)]
#[command(next_help_heading = "Connection options")]
pub struct TransportOptions {
    /// Optional SOCKS5 proxy for outbound API connections.
    #[arg(long, value_name = "SOCKS5")]
    pub proxy: Option<String>,

    /// Skip TLS certificate validation for API connections.
    #[arg(long)]
    pub tls_no_verify: bool,
}

#[derive(Debug, Clone)]
pub struct VerifyOptions<'a> {
    /// API URL, from `chains.json` unless overridden for this run.
    pub api_url: &'a str,
    pub timeout: Duration,
    pub transport: TransportOptions,
}

impl<'a> VerifyOptions<'a> {
    pub fn new(
        chain: Chain,
        api_url: Option<&'a str>,
        timeout: Duration,
        transport: TransportOptions,
    ) -> Result<Self, String> {
        let api_url = api_url.unwrap_or(&chain.config().api_url);
        if api_url.trim().is_empty() {
            return Err(format!(
                "{} API URL is not configured; pass --api-url or set it in chains.json",
                chain.name()
            ));
        }

        Ok(Self {
            api_url,
            timeout,
            transport,
        })
    }
}

pub fn verify_address(chain: Chain, address: &str, options: VerifyOptions<'_>) -> Finding {
    match adapter::find(chain) {
        Some(adapter) => adapter.verify(address, options),
        None => Finding::new(
            Status::Unknown,
            "unsupported",
            format!("{} checks are not implemented", chain.name()),
        ),
    }
}
