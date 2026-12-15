use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Chain {
    Bitcoin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    Esplora,
}

#[derive(Debug, Deserialize)]
pub struct ChainConfig {
    pub chain: Chain,
    pub name: String,
    pub aliases: Vec<String>,
    pub api_base: String,
    #[serde(default)]
    pub tx_history_api: Option<String>,
    pub explorer_address: String,
    pub probe: ProbeKind,
}

#[derive(Debug, Deserialize)]
struct ChainFile {
    chains: Vec<ChainConfig>,
}

fn registry() -> &'static [ChainConfig] {
    static REGISTRY: OnceLock<Vec<ChainConfig>> = OnceLock::new();

    REGISTRY.get_or_init(|| {
        let file: ChainFile = serde_json::from_str(include_str!("../chains.json"))
            .expect("chains.json must be valid JSON matching the chain schema");
        file.chains
    })
}

impl Chain {
    pub fn config(self) -> &'static ChainConfig {
        registry()
            .iter()
            .find(|config| config.chain == self)
            .expect("every chain has a registry entry in chains.json")
    }

    pub fn explorer_url(self, address: &str) -> String {
        self.config().explorer_address.replace("{address}", address)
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
        f.write_str(&self.config().name)
    }
}

impl FromStr for Chain {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let value = input.trim();
        registry()
            .iter()
            .find(|config| {
                config.name.eq_ignore_ascii_case(value)
                    || config
                        .aliases
                        .iter()
                        .any(|alias| alias.eq_ignore_ascii_case(value))
            })
            .map(|config| config.chain)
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
    fn loads_registry_and_parses_aliases() {
        let configs = registry();
        assert!(configs.iter().any(|config| config.chain == Chain::Bitcoin));

        for alias in ["BTC", "btc", "bitcoin"] {
            assert_eq!(alias.parse::<Chain>(), Ok(Chain::Bitcoin), "{alias}");
        }
        assert!("unknown".parse::<Chain>().is_err());
    }

    #[test]
    fn builds_explorer_url() {
        let address = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        assert_eq!(
            Chain::Bitcoin.explorer_url(address),
            format!("https://mempool.space/address/{address}")
        );
    }
}
