mod address;
mod chains;
mod verify_address;
mod verify_address_btc;

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use ureq::AgentBuilder;

use crate::chains::Chain;
use crate::verify_address::{Finding, Status};

#[derive(Debug, Parser)]
#[command(
    name = "keta",
    version,
    about = "Checks crypto wallet addresses for exposed public keys"
)]
struct Cli {
    /// Chain to use (e.g. BTC). Auto-detected when omitted.
    #[arg(long, value_name = "CHAIN", value_parser = parse_chain)]
    chain: Option<Chain>,

    /// Wallet address(es) to check.
    #[arg(value_name = "ADDRESS", required = true)]
    addresses: Vec<String>,
}

fn parse_chain(value: &str) -> Result<Chain, String> {
    value.parse()
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let agent = AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(20))
        .build();

    let mut any_vulnerable = false;
    let mut any_unknown = false;

    for (index, raw_address) in cli.addresses.iter().enumerate() {
        if index > 0 {
            println!();
        }

        let address = raw_address.trim();

        let (chain, validated) = match cli.chain {
            Some(chain) => match address::validate(chain, address) {
                Ok(validated) => (chain, validated),
                Err(error) => {
                    print_invalid(Some(chain), address, &error);
                    any_unknown = true;
                    continue;
                }
            },
            None => {
                let candidates = address::detect_chains(address);
                match candidates.as_slice() {
                    [chain] => match address::validate(*chain, address) {
                        Ok(validated) => (*chain, validated),
                        Err(error) => {
                            print_invalid(Some(*chain), address, &error);
                            any_unknown = true;
                            continue;
                        }
                    },
                    [] => {
                        print_invalid(
                            None,
                            address,
                            "could not detect chain from address; use --chain",
                        );
                        any_unknown = true;
                        continue;
                    }
                    chains => {
                        let names = chains
                            .iter()
                            .map(|chain| chain.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        print_invalid(
                            None,
                            address,
                            &format!("address is ambiguous between chains ({names}); use --chain"),
                        );
                        any_unknown = true;
                        continue;
                    }
                }
            }
        };

        let finding = verify_address::verify_address(chain, address, validated, &agent);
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
    println!("{}  {}", chain.config().name, address);
    println!("  status: {}", finding.status);
    println!("  type:   {}", finding.address_type);
    println!("  public_key: {}", public_key_label(finding));
    println!("  funds: {}", funds_label(finding));
    println!("  reason: {}", finding.reason);
    println!("  explorer: {}", chain.explorer_url(address));
}

fn public_key_label(finding: &Finding) -> String {
    if !finding.public_keys.is_empty() {
        return finding.public_keys.join(", ");
    }

    if finding.status == Status::Safe {
        "not exposed".to_string()
    } else {
        "unknown".to_string()
    }
}

fn funds_label(finding: &Finding) -> String {
    match finding.balance_sats {
        Some(sats) => format!("{} BTC ({sats} sats)", format_btc(sats)),
        None => "unknown".to_string(),
    }
}

fn format_btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

fn print_invalid(chain: Option<Chain>, address: &str, reason: &str) {
    let name = chain
        .map(|chain| chain.config().name.as_str())
        .unwrap_or("UNKNOWN");
    println!("{name}  {address}");
    println!("  status: {}", Status::Unknown);
    println!("  type:   invalid");
    println!("  public_key: n/a");
    println!("  funds: n/a");
    println!("  reason: {reason}");
}
