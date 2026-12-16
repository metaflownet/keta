use std::str::FromStr;
use std::time::{Duration, Instant};

use bitcoin::address::NetworkUnchecked;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::script::Instruction;
use bitcoin::{Address, Network, PublicKey, Script, Witness};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use ureq::Agent;

use super::address::BitcoinAddressType;
use super::history_url;
use crate::ui;
use crate::verify_address::{Finding, Status};

const MAX_HISTORY_PAGES: usize = 20;
const HISTORY_PAGE_SIZE: usize = 2500;
const HISTORY_TIME_BUDGET: Duration = Duration::from_secs(20);
const MAX_SCRIPT_DEPTH: usize = 3;

#[derive(Debug, Default, Deserialize)]
struct BlockchainInfoResponse {
    #[serde(default)]
    txs: Vec<BlockchainInfoTx>,
    #[serde(default)]
    n_tx: u64,
    #[serde(default)]
    final_balance: u64,
}

#[derive(Debug, Default, Deserialize)]
struct BlockchainInfoTx {
    #[serde(default)]
    inputs: Vec<BlockchainInfoInput>,
    #[serde(default)]
    out: Vec<BlockchainInfoOutput>,
}

#[derive(Debug, Default, Deserialize)]
struct BlockchainInfoOutput {
    #[serde(default)]
    addr: Option<String>,
    #[serde(default)]
    script: String,
}

#[derive(Debug, Default, Deserialize)]
struct BlockchainInfoInput {
    #[serde(default)]
    prev_out: Option<BlockchainInfoPrevOut>,
    #[serde(default)]
    script: String,
    #[serde(default)]
    witness: String,
}

#[derive(Debug, Default, Deserialize)]
struct BlockchainInfoPrevOut {
    #[serde(default)]
    addr: Option<String>,
}

#[derive(Debug, Default)]
struct SpendingInput {
    scriptsig: String,
    witness: Witness,
}

#[derive(Debug, Default)]
struct HistoryScan {
    public_keys: Vec<String>,
    spent: bool,
    n_tx: u64,
    complete: bool,
    balance: Option<u64>,
}

pub(super) fn verify_address(address: &str, kind: BitcoinAddressType, agent: &Agent) -> Finding {
    if kind.is_always_exposed() {
        ui::progress("extracting Taproot output key");
        let public_keys = bitcoin_taproot_output_key(address)
            .into_iter()
            .collect::<Vec<_>>();

        let (balance, error) = match fetch_balance(agent, address) {
            Ok(balance) => (Some(balance), None),
            Err(error) => {
                ui::progress(format!("address balance lookup failed: {error}"));
                (None, Some(error))
            }
        };
        return taproot_finding(kind, public_keys, balance, error);
    }

    ui::progress("scanning transaction history");
    let scan = match scan_history(agent, address) {
        Ok(scan) => scan,
        Err(error) => {
            return Finding::new(
                Status::Unknown,
                kind.label(),
                format!("could not inspect transaction history: {error}"),
            )
        }
    };

    classify_history(kind, scan)
}

fn taproot_finding(
    kind: BitcoinAddressType,
    public_keys: Vec<String>,
    balance: Option<u64>,
    error: Option<String>,
) -> Finding {
    let reason = match error {
        Some(error) => format!(
            "Taproot output key is a public key exposed on-chain in the output script; balance lookup failed: {error}"
        ),
        None => {
            "Taproot output key is a public key exposed on-chain in the output script".to_string()
        }
    };

    Finding::new(Status::Vulnerable, kind.label(), reason)
        .with_public_keys(public_keys)
        .with_balance(balance)
}

fn classify_history(kind: BitcoinAddressType, scan: HistoryScan) -> Finding {
    let HistoryScan {
        public_keys,
        spent,
        n_tx,
        complete,
        balance,
    } = scan;

    let finding = if spent {
        classify_spent_bitcoin(kind, public_keys)
    } else if !public_keys.is_empty() {
        Finding::new(
            Status::Vulnerable,
            kind.label(),
            "address has an output script that exposes a public key on-chain",
        )
        .with_public_keys(public_keys)
    } else if !complete {
        Finding::new(
            Status::Unknown,
            kind.label(),
            "transaction history scan was incomplete (time or page limit reached)",
        )
    } else {
        let reason = if n_tx == 0 {
            "no on-chain activity; no public key has been revealed"
        } else {
            "address has only received funds; its public key is not revealed until it spends"
        };

        Finding::new(Status::Safe, kind.label(), reason)
    };

    finding.with_balance(balance)
}

fn classify_spent_bitcoin(kind: BitcoinAddressType, public_keys: Vec<String>) -> Finding {
    if kind.spend_reveals_pubkey() {
        let reason = if public_keys.is_empty() {
            "address has spent outputs, so its public key is exposed on-chain; public key was not found in the fetched transaction history"
        } else {
            "address has spent outputs, so its public key is exposed on-chain"
        };

        return Finding::new(Status::Vulnerable, kind.label(), reason)
            .with_public_keys(public_keys);
    }

    if kind.spend_reveals_script() {
        if !public_keys.is_empty() {
            return Finding::new(
                Status::Vulnerable,
                kind.label(),
                "address has spent outputs and revealed a script containing a public key",
            )
            .with_public_keys(public_keys);
        }

        return Finding::new(
            Status::Unknown,
            kind.label(),
            "address has spent outputs, but no public key was found in the revealed redeem/witness script",
        );
    }

    Finding::new(
        Status::Unknown,
        kind.label(),
        "unsupported Bitcoin address type",
    )
}

fn fetch_balance(agent: &Agent, address: &str) -> Result<u64, String> {
    ui::progress("requesting address balance from history API");
    let url = history_url(address, 1, 0);
    let response: BlockchainInfoResponse =
        get_json_with_timeout(agent, &url, Some(HISTORY_TIME_BUDGET))?;
    ui::progress("address balance received");
    Ok(response.final_balance)
}

fn scan_history(agent: &Agent, address: &str) -> Result<HistoryScan, String> {
    let started = Instant::now();
    let mut offset = 0u64;
    let mut scan = HistoryScan::default();

    for _ in 0..MAX_HISTORY_PAGES {
        let remaining = HISTORY_TIME_BUDGET.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }

        ui::progress(format!(
            "requesting history page (offset {offset}, limit {HISTORY_PAGE_SIZE}, timeout {}s)",
            remaining.as_secs().max(1)
        ));

        let url = history_url(address, HISTORY_PAGE_SIZE, offset);
        let response: BlockchainInfoResponse = get_json_with_timeout(agent, &url, Some(remaining))?;
        scan.n_tx = response.n_tx;
        scan.balance = Some(response.final_balance);
        ui::progress(format!(
            "history page received ({} transaction(s), {} total)",
            response.txs.len(),
            response.n_tx
        ));

        if response.txs.is_empty() {
            ui::progress("no transaction history found");
            scan.complete = true;
            break;
        }

        scan.spent |= collect_history_public_keys(&response, address, &mut scan.public_keys);
        if !scan.public_keys.is_empty() {
            ui::progress(format!(
                "found {} public key candidate(s)",
                scan.public_keys.len()
            ));
            return Ok(scan);
        }

        offset = offset.saturating_add(response.txs.len() as u64);
        if offset >= response.n_tx {
            scan.complete = true;
            break;
        }
    }

    if scan.complete {
        ui::progress("transaction history scan complete");
    } else {
        ui::progress("transaction history scan incomplete; result may be unknown");
    }

    Ok(scan)
}

fn get_json_with_timeout<T: DeserializeOwned>(
    agent: &Agent,
    url: &str,
    timeout: Option<Duration>,
) -> Result<T, String> {
    let mut request = agent
        .get(url)
        .set("User-Agent", concat!("keta/", env!("CARGO_PKG_VERSION")));
    if let Some(timeout) = timeout {
        request = request.timeout(timeout);
    }

    let response = request
        .call()
        .map_err(|error| format!("request failed: {error}"))?;

    response
        .into_json::<T>()
        .map_err(|error| format!("invalid explorer response: {error}"))
}

fn bitcoin_taproot_output_key(address: &str) -> Option<String> {
    let unchecked = Address::<NetworkUnchecked>::from_str(address).ok()?;
    let checked = unchecked.require_network(Network::Bitcoin).ok()?;
    let script = checked.script_pubkey();
    let bytes = script.as_bytes();

    if bytes.len() == 34 && bytes[0] == 0x51 && bytes[1] == 0x20 {
        Some(hex::encode(&bytes[2..]))
    } else {
        None
    }
}

fn collect_history_public_keys(
    response: &BlockchainInfoResponse,
    address: &str,
    public_keys: &mut Vec<String>,
) -> bool {
    let mut spent = false;

    for tx in &response.txs {
        for output in &tx.out {
            if output.addr.as_deref() != Some(address) {
                continue;
            }
            if let Ok(script) = hex::decode(&output.script) {
                collect_script_public_keys(&script, 0, public_keys);
            }
        }

        for input in &tx.inputs {
            let spends_address = input
                .prev_out
                .as_ref()
                .and_then(|prevout| prevout.addr.as_deref())
                == Some(address);

            if !spends_address {
                continue;
            }

            spent = true;
            let witness = if input.witness.is_empty() {
                Witness::default()
            } else {
                deserialize_hex::<Witness>(&input.witness).unwrap_or_default()
            };

            let spending_input = SpendingInput {
                scriptsig: input.script.clone(),
                witness,
            };
            extract_public_keys_from_input(&spending_input, public_keys);
        }
    }

    spent
}

fn extract_public_keys_from_input(input: &SpendingInput, public_keys: &mut Vec<String>) {
    if let Ok(script_sig) = hex::decode(&input.scriptsig) {
        collect_script_public_keys(&script_sig, 0, public_keys);
    }

    for witness_item in input.witness.iter() {
        if let Some(public_key) = public_key_hex(witness_item) {
            push_unique(public_keys, public_key);
        } else {
            collect_script_public_keys(witness_item, 0, public_keys);
        }
    }
}

fn collect_script_public_keys(script: &[u8], depth: usize, public_keys: &mut Vec<String>) {
    if depth > MAX_SCRIPT_DEPTH {
        return;
    }

    let script = Script::from_bytes(script);
    for instruction in script.instructions().flatten() {
        let Instruction::PushBytes(data) = instruction else {
            continue;
        };
        let data = data.as_bytes();

        if let Some(public_key) = public_key_hex(data) {
            push_unique(public_keys, public_key);
        } else if depth < MAX_SCRIPT_DEPTH {
            collect_script_public_keys(data, depth + 1, public_keys);
        }
    }
}

fn public_key_hex(data: &[u8]) -> Option<String> {
    let plausible = (data.len() == 33 && matches!(data[0], 0x02 | 0x03))
        || (data.len() == 65 && data[0] == 0x04);

    if plausible && PublicKey::from_slice(data).is_ok() {
        Some(hex::encode(data))
    } else {
        None
    }
}

fn push_unique(public_keys: &mut Vec<String>, public_key: String) {
    if !public_keys.contains(&public_key) {
        public_keys.push(public_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::consensus::serialize;

    const PUBKEY_1: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const PUBKEY_2: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

    fn scan(public_keys: Vec<String>, spent: bool, n_tx: u64, complete: bool) -> HistoryScan {
        HistoryScan {
            public_keys,
            spent,
            n_tx,
            complete,
            balance: Some(123),
        }
    }

    fn push_data(data: &[u8]) -> Vec<u8> {
        assert!(data.len() < 76);
        let mut script = vec![data.len() as u8];
        script.extend_from_slice(data);
        script
    }

    fn input(scriptsig: Vec<u8>, witness_items: Vec<Vec<u8>>) -> SpendingInput {
        SpendingInput {
            scriptsig: hex::encode(scriptsig),
            witness: Witness::from_slice(&witness_items),
        }
    }

    fn witness_hex(items: &[Vec<u8>]) -> String {
        hex::encode(serialize(&Witness::from_slice(items)))
    }

    fn extract(input: &SpendingInput) -> Vec<String> {
        let mut public_keys = Vec::new();
        extract_public_keys_from_input(input, &mut public_keys);
        public_keys
    }

    fn history_response(
        prevout_address: &str,
        script: String,
        witness: String,
    ) -> BlockchainInfoResponse {
        BlockchainInfoResponse {
            n_tx: 1,
            txs: vec![BlockchainInfoTx {
                inputs: vec![BlockchainInfoInput {
                    prev_out: Some(BlockchainInfoPrevOut {
                        addr: Some(prevout_address.to_string()),
                    }),
                    script,
                    witness,
                }],
                out: Vec::new(),
            }],
            final_balance: 0,
        }
    }

    fn output_response(address: &str, script: String) -> BlockchainInfoResponse {
        BlockchainInfoResponse {
            n_tx: 1,
            txs: vec![BlockchainInfoTx {
                inputs: Vec::new(),
                out: vec![BlockchainInfoOutput {
                    addr: Some(address.to_string()),
                    script,
                }],
            }],
            final_balance: 0,
        }
    }

    fn pubkey_bytes(hex_key: &str) -> Vec<u8> {
        hex::decode(hex_key).unwrap()
    }

    #[test]
    fn taproot_output_key_is_extracted() {
        let address = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let key = bitcoin_taproot_output_key(address).expect("taproot output key");
        assert_eq!(key.len(), 64);
        assert!(key.chars().all(|character| character.is_ascii_hexdigit()));
    }

    #[test]
    fn taproot_finding_is_vulnerable() {
        let finding = taproot_finding(
            BitcoinAddressType::P2tr,
            vec![PUBKEY_1.to_string()],
            Some(42),
            None,
        );
        assert_eq!(finding.status, Status::Vulnerable);
        assert_eq!(finding.address_type, "p2tr");
        assert_eq!(finding.public_keys, vec![PUBKEY_1.to_string()]);
        assert_eq!(finding.balance, Some(42));

        let failed_balance = taproot_finding(
            BitcoinAddressType::P2tr,
            Vec::new(),
            None,
            Some("down".to_string()),
        );
        assert_eq!(failed_balance.balance, None);
        assert!(failed_balance
            .reason
            .contains("balance lookup failed: down"));
    }

    #[test]
    fn classifies_history_states() {
        let spent = classify_history(BitcoinAddressType::P2pkh, scan(Vec::new(), true, 2, true));
        assert_eq!(spent.status, Status::Vulnerable);
        assert!(spent.reason.contains("spent outputs"));

        let spent_script =
            classify_history(BitcoinAddressType::P2sh, scan(Vec::new(), true, 2, true));
        assert_eq!(spent_script.status, Status::Unknown);

        let output_key = classify_history(
            BitcoinAddressType::P2pkh,
            scan(vec![PUBKEY_1.to_string()], false, 1, true),
        );
        assert_eq!(output_key.status, Status::Vulnerable);
        assert_eq!(output_key.public_keys, vec![PUBKEY_1.to_string()]);

        let inactive =
            classify_history(BitcoinAddressType::P2wpkh, scan(Vec::new(), false, 0, true));
        assert_eq!(inactive.status, Status::Safe);
        assert!(inactive.reason.contains("no on-chain activity"));

        let funded = classify_history(BitcoinAddressType::P2pkh, scan(Vec::new(), false, 3, true));
        assert_eq!(funded.status, Status::Safe);
        assert!(funded.reason.contains("only received"));

        let incomplete =
            classify_history(BitcoinAddressType::P2pkh, scan(Vec::new(), false, 3, false));
        assert_eq!(incomplete.status, Status::Unknown);
        assert!(incomplete.reason.contains("incomplete"));
    }

    #[test]
    fn classifies_spent_addresses() {
        let cases = [
            (
                BitcoinAddressType::P2pkh,
                vec![PUBKEY_1.to_string()],
                Status::Vulnerable,
                true,
            ),
            (
                BitcoinAddressType::P2pkh,
                Vec::new(),
                Status::Vulnerable,
                false,
            ),
            (
                BitcoinAddressType::P2sh,
                vec![PUBKEY_1.to_string()],
                Status::Vulnerable,
                true,
            ),
            (BitcoinAddressType::P2sh, Vec::new(), Status::Unknown, false),
        ];

        for (kind, public_keys, expected_status, expect_keys) in cases {
            let finding = classify_spent_bitcoin(kind, public_keys);
            assert_eq!(finding.status, expected_status);
            assert_eq!(!finding.public_keys.is_empty(), expect_keys);
        }
    }

    #[test]
    fn extracts_public_keys_from_inputs() {
        let script_sig_p2pkh =
            [push_data(&[0x30; 71]), push_data(&pubkey_bytes(PUBKEY_1))].concat();

        let pubkey_1 = pubkey_bytes(PUBKEY_1);
        let pubkey_2 = pubkey_bytes(PUBKEY_2);
        let redeem_script = [
            vec![0x52],
            push_data(&pubkey_1),
            push_data(&pubkey_2),
            vec![0x52, 0xae],
        ]
        .concat();
        let script_sig_multisig = [push_data(&[0x30; 71]), push_data(&redeem_script)].concat();

        let cases = [
            (
                input(script_sig_p2pkh, Vec::new()),
                vec![PUBKEY_1.to_string()],
            ),
            (
                input(Vec::new(), vec![vec![0x30; 71], pubkey_bytes(PUBKEY_1)]),
                vec![PUBKEY_1.to_string()],
            ),
            (
                input(script_sig_multisig, Vec::new()),
                vec![PUBKEY_1.to_string(), PUBKEY_2.to_string()],
            ),
            (input(push_data(&[0x05; 33]), Vec::new()), Vec::new()),
        ];

        for (spending_input, expected) in cases {
            assert_eq!(extract(&spending_input), expected);
        }
    }

    #[test]
    fn parses_history_inputs() {
        let address = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let witness_response = history_response(
            address,
            String::new(),
            witness_hex(&[vec![0x30; 71], pubkey_bytes(PUBKEY_1)]),
        );

        let mut keys = Vec::new();
        collect_history_public_keys(&witness_response, address, &mut keys);
        assert_eq!(keys, vec![PUBKEY_1.to_string()]);

        let scriptsig = [push_data(&[0x30; 71]), push_data(&pubkey_bytes(PUBKEY_1))].concat();
        let scriptsig_response = history_response(address, hex::encode(scriptsig), String::new());

        keys.clear();
        collect_history_public_keys(&scriptsig_response, address, &mut keys);
        assert_eq!(keys, vec![PUBKEY_1.to_string()]);
    }

    #[test]
    fn extracts_public_keys_from_output_scripts() {
        let address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let p2pk_script = [push_data(&pubkey_bytes(PUBKEY_1)), vec![0xac]].concat();
        let response = output_response(address, hex::encode(p2pk_script));

        let mut keys = Vec::new();
        collect_history_public_keys(&response, address, &mut keys);
        assert_eq!(keys, vec![PUBKEY_1.to_string()]);

        let mut other_address_keys = Vec::new();
        collect_history_public_keys(&response, "other-address", &mut other_address_keys);
        assert!(other_address_keys.is_empty());
    }

    #[test]
    fn ignores_history_inputs_for_other_addresses() {
        let address = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let response = history_response(
            "other-address",
            String::new(),
            witness_hex(&[vec![0x30; 71], pubkey_bytes(PUBKEY_1)]),
        );

        let mut keys = Vec::new();
        collect_history_public_keys(&response, address, &mut keys);
        assert!(keys.is_empty());
    }
}
