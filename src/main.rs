mod adapter;
mod address;
mod btc;
mod chains;
mod eth;
mod ui;
mod verify_address;

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;

use crate::chains::Chain;
use crate::verify_address::{Finding, Status, TransportOptions, VerifyOptions};

#[derive(Debug, Parser)]
#[command(
    name = "keta",
    version,
    about = "Checks crypto wallet addresses for exposed public keys"
)]
struct Cli {
    /// Chain to use (e.g. BTC or ETH).
    #[arg(long, value_name = "CHAIN", value_parser = parse_chain)]
    chain: Chain,

    /// Override the configured API URL for this run.
    #[arg(long, value_name = "API_URL")]
    api_url: Option<String>,

    /// API request timeout in seconds.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 60,
        value_parser = parse_timeout
    )]
    timeout: u64,

    #[command(flatten)]
    transport: TransportOptions,

    /// Wallet address(es) to check.
    #[arg(value_name = "ADDRESS", required = true)]
    addresses: Vec<String>,
}

fn parse_chain(value: &str) -> Result<Chain, String> {
    value.parse()
}

fn parse_timeout(value: &str) -> Result<u64, String> {
    let seconds: u64 = value
        .parse()
        .map_err(|_| "timeout must be a positive integer number of seconds".to_string())?;
    if seconds == 0 {
        return Err("timeout must be greater than 0 seconds".to_string());
    }
    Ok(seconds)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let options = match VerifyOptions::new(
        cli.chain,
        cli.api_url.as_deref(),
        Duration::from_secs(cli.timeout),
        cli.transport.clone(),
    ) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };

    let mut any_vulnerable = false;
    let mut any_unknown = false;

    for (index, raw_address) in cli.addresses.iter().enumerate() {
        if index > 0 {
            println!();
        }

        let address = raw_address.trim();
        let chain = cli.chain;

        ui::progress(format!("validating {} address", chain.name()));
        if let Err(error) = address::validate(chain, address) {
            print_invalid(Some(chain), address, &error);
            any_unknown = true;
            continue;
        }

        ui::progress(format!("address validated as {}", chain.name()));
        let finding = verify_address::verify_address(chain, address, options.clone());
        if finding.status == Status::Vulnerable {
            any_vulnerable = true;
        } else if finding.status == Status::Unknown {
            any_unknown = true;
        }

        print_finding(chain, address, &finding);
    }

    if any_vulnerable {
        ExitCode::from(1)
    } else if any_unknown {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn print_finding(chain: Chain, address: &str, finding: &Finding) {
    let color = ui::stdout_enabled();
    let status = finding.status.to_string();
    let label = |text: &str| ui::paint(text, ui::DIM, color);

    println!("{}  {}", ui::paint(chain.name(), ui::BOLD, color), address);
    println!(
        "  {}: {}",
        label("status"),
        ui::paint(&status, status_color(finding.status), color)
    );
    println!("  {}:   {}", label("type"), finding.address_type);

    let public_key = public_key_label(finding);
    let public_key_display = if finding.public_keys.is_empty() {
        public_key
    } else {
        ui::paint(&public_key, ui::CYAN, color)
    };
    println!("  {}: {}", label("public_key"), public_key_display);
    let funds = finding
        .balance
        .as_ref()
        .map(|amount| format!("{} {}", amount.value, amount.unit))
        .unwrap_or_else(|| "unknown".to_string());
    println!("  {}: {}", label("funds"), funds);
    println!("  {}: {}", label("reason"), finding.reason);
}

fn status_color(status: Status) -> &'static str {
    match status {
        Status::Safe => ui::GREEN,
        Status::Vulnerable => ui::RED,
        Status::Unknown => ui::YELLOW,
    }
}

fn public_key_label(finding: &Finding) -> String {
    if !finding.public_keys.is_empty() {
        return finding.public_keys.join(", ");
    }

    if finding.status == Status::Safe {
        "not exposed".to_string()
    } else if finding.status == Status::Vulnerable {
        "exposed (not recovered)".to_string()
    } else {
        "unknown".to_string()
    }
}

fn print_invalid(chain: Option<Chain>, address: &str, reason: &str) {
    let color = ui::stdout_enabled();
    let name = chain.map(|chain| chain.name()).unwrap_or("UNKNOWN");
    let label = |text: &str| ui::paint(text, ui::DIM, color);

    println!("{}  {address}", ui::paint(name, ui::BOLD, color));
    println!(
        "  {}: {}",
        label("status"),
        ui::paint("unknown", ui::YELLOW, color)
    );
    println!("  {}:   invalid", label("type"));
    println!("  {}: n/a", label("public_key"));
    println!("  {}: n/a", label("funds"));
    println!("  {}: {reason}", label("reason"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_cli_option() {
        let cli = Cli::try_parse_from([
            "keta",
            "--chain",
            "BTC",
            "--proxy",
            "192.168.178.44:9100",
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        ])
        .unwrap();

        assert_eq!(cli.transport.proxy.as_deref(), Some("192.168.178.44:9100"));
        assert!(!cli.transport.tls_no_verify);
    }

    #[test]
    fn parses_api_url_cli_option() {
        let cli = Cli::try_parse_from([
            "keta",
            "--chain",
            "BTC",
            "--api-url",
            "ssl://example.com:50002",
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        ])
        .unwrap();

        assert_eq!(cli.api_url.as_deref(), Some("ssl://example.com:50002"));
    }

    #[test]
    fn parses_timeout_cli_option() {
        let cli = Cli::try_parse_from([
            "keta",
            "--chain",
            "BTC",
            "--timeout",
            "600",
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        ])
        .unwrap();

        assert_eq!(cli.timeout, 600);
    }

    #[test]
    fn rejects_zero_timeout() {
        let result = Cli::try_parse_from([
            "keta",
            "--chain",
            "BTC",
            "--timeout",
            "0",
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        ]);

        assert!(result.is_err());
    }

    #[test]
    fn parses_tls_no_verify_cli_option() {
        let cli = Cli::try_parse_from([
            "keta",
            "--chain",
            "BTC",
            "--tls-no-verify",
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        ])
        .unwrap();

        assert!(cli.transport.tls_no_verify);
    }
}
