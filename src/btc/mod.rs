mod address;
mod verify;

use address::validate_bitcoin;
use electrum_client::{Client, ConfigBuilder, ElectrumApi, Socks5Config};

use crate::adapter::ChainAdapter;
use crate::chains::{Chain, Protocol};
use crate::verify_address::{Finding, Status, VerifyOptions};

pub const CHAIN: Chain = Chain::new("BTC");

pub(crate) struct Bitcoin;

impl ChainAdapter for Bitcoin {
    fn ticker(&self) -> &'static str {
        CHAIN.name()
    }

    fn validate(&self, address: &str) -> Result<(), String> {
        validate_bitcoin(address).map(|_| ())
    }

    fn verify(&self, address: &str, options: VerifyOptions<'_>) -> Finding {
        if CHAIN.config().protocol != Some(Protocol::ElectrumJsonRpc) {
            return Finding::new(
                Status::Unknown,
                "configuration",
                "Bitcoin supports only the electrum_json_rpc protocol",
            );
        }
        let kind = match validate_bitcoin(address) {
            Ok(kind) => kind,
            Err(error) => return Finding::new(Status::Unknown, "invalid", error),
        };
        verify::verify_address(address, kind, options)
    }
}

fn electrum_client(options: VerifyOptions<'_>) -> Result<Client, String> {
    let chain_config = CHAIN.config();
    let endpoint = options.api_url;
    let socks5 = options
        .transport
        .proxy
        .as_deref()
        .map(parse_socks5)
        .transpose()?;

    let route = match &socks5 {
        Some(proxy) => format!(" via SOCKS5 {}", proxy.addr),
        None => String::new(),
    };
    let tls = if options.transport.tls_no_verify || !chain_config.validate_domain {
        ", TLS verification disabled"
    } else {
        ""
    };
    crate::ui::progress(format!(
        "connecting to Electrum server ({endpoint}){route}{tls}"
    ));

    let mut builder = ConfigBuilder::new()
        .timeout(Some(options.timeout))
        .retry(0)
        .validate_domain(chain_config.validate_domain && !options.transport.tls_no_verify);
    if let Some(proxy) = socks5 {
        builder = builder.socks5(Some(proxy));
    }

    let client = crate::ui::with_heartbeat("still waiting for Electrum connection", || {
        Client::from_config(endpoint, builder.build())
    })
    .map_err(|error| format!("could not connect to Electrum server: {error}"))?;

    let features = crate::ui::with_heartbeat("checking Electrum protocol support", || {
        client.server_features()
    })
    .map_err(|error| format!("Electrum protocol check failed: {error}"))?;
    crate::ui::progress(format!(
        "Electrum server identified as {}",
        features.server_version
    ));

    Ok(client)
}

fn parse_socks5(value: &str) -> Result<Socks5Config, String> {
    let value = value.trim();
    let value = value
        .strip_prefix("socks5://")
        .or_else(|| value.strip_prefix("socks5:"))
        .unwrap_or(value);

    let (credentials, addr) = match value.rsplit_once('@') {
        Some((credentials, addr)) => (Some(credentials), addr),
        None => (None, value),
    };

    if addr.is_empty() {
        return Err("invalid SOCKS5 proxy address".to_string());
    }

    match credentials {
        Some(credentials) => {
            let (username, password) = credentials
                .split_once(':')
                .ok_or_else(|| "SOCKS5 credentials must use user:password".to_string())?;
            Ok(Socks5Config::with_credentials(
                addr,
                username.to_string(),
                password.to_string(),
            ))
        }
        None => Ok(Socks5Config::new(addr)),
    }
}

pub(super) fn format_btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_socks5_proxy() {
        let proxy = parse_socks5("192.168.178.44:9100").unwrap();
        assert_eq!(proxy.addr, "192.168.178.44:9100");
        assert!(proxy.credentials.is_none());
    }

    #[test]
    fn parses_socks5_proxy_with_credentials() {
        let proxy = parse_socks5("socks5://user:secret@proxy.local:1080").unwrap();
        assert_eq!(proxy.addr, "proxy.local:1080");
        let credentials = proxy.credentials.unwrap();
        assert_eq!(credentials.username, "user");
        assert_eq!(credentials.password, "secret");
    }
}
