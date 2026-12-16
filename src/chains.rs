use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Chain(&'static str);

fn default_validate_domain() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct ChainConfig {
    #[serde(skip)]
    pub name: String,
    pub protocol: Option<Protocol>,
    pub api_url: String,
    #[serde(default = "default_validate_domain")]
    pub validate_domain: bool,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    ElectrumJsonRpc,
    BitcoinCoreJsonRpc,
    EthereumJsonRpc,
    EsploraRest,
}

fn registry() -> &'static [ChainConfig] {
    static REGISTRY: OnceLock<Vec<ChainConfig>> = OnceLock::new();

    REGISTRY.get_or_init(|| {
        let file: BTreeMap<String, ChainConfig> =
            serde_json::from_str(include_str!("../chains.json"))
                .expect("chains.json must be valid JSON matching the chain schema");
        file.into_iter()
            .map(|(name, mut config)| {
                config.name = name;
                config
            })
            .collect()
    })
}

impl Chain {
    pub const fn new(ticker: &'static str) -> Self {
        Self(ticker)
    }

    pub fn name(self) -> &'static str {
        self.0
    }

    pub fn config(self) -> &'static ChainConfig {
        registry()
            .iter()
            .find(|config| config.name == self.0)
            .expect("every chain has a registry entry in chains.json")
    }

    pub fn supported_names() -> String {
        registry()
            .iter()
            .map(|config| config.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl FromStr for Chain {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let value = input.trim();
        registry()
            .iter()
            .find(|config| config.name.eq_ignore_ascii_case(value))
            .map(|config| Chain(config.name.as_str()))
            .ok_or_else(|| {
                format!(
                    "unsupported chain '{input}'; supported chains: {}",
                    Chain::supported_names()
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_registry_and_parses_tickers() {
        let btc: Chain = "BTC".parse().unwrap();
        assert_eq!(btc.name(), "BTC");
        assert_eq!(btc.config().protocol, Some(Protocol::ElectrumJsonRpc));
        assert!(!btc.config().api_url.is_empty());

        for ticker in ["BTC", "btc"] {
            assert_eq!(ticker.parse::<Chain>(), Ok(btc), "{ticker}");
        }
        assert!("unknown".parse::<Chain>().is_err());
    }
}
