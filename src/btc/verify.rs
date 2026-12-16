use std::collections::HashSet;
use std::str::FromStr;
use std::time::{Duration, Instant};

use bitcoin::address::NetworkUnchecked;
use bitcoin::consensus::deserialize;
use bitcoin::script::Instruction;
use bitcoin::{Address, Network, OutPoint, PublicKey, Script, ScriptBuf, Transaction, Witness};
use electrum_client::{Client, ElectrumApi};

use super::address::BitcoinAddressType;
use super::{electrum_client, BitcoinOptions};
use crate::ui;
use crate::verify_address::{Amount, Finding, Status, VerifyOptions};

const TRANSACTION_BATCH_SIZE: usize = 1_000;
const HISTORY_TIME_BUDGET: Duration = Duration::from_secs(600);
const MAX_SCRIPT_DEPTH: usize = 3;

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

pub(super) fn verify_address(
    address: &str,
    kind: BitcoinAddressType,
    options: VerifyOptions<'_>,
    bitcoin_options: BitcoinOptions,
) -> Finding {
    if kind.is_always_exposed() {
        ui::progress("extracting Taproot output key");
        let public_keys = bitcoin_taproot_output_key(address)
            .into_iter()
            .collect::<Vec<_>>();

        let (balance, error) = match electrum_client(options, &bitcoin_options) {
            Ok(client) => match fetch_balance(&client, address) {
                Ok(balance) => (Some(balance), None),
                Err(error) => {
                    ui::progress(format!("address balance lookup failed: {error}"));
                    (None, Some(error))
                }
            },
            Err(error) => {
                ui::progress(format!("address balance lookup failed: {error}"));
                (None, Some(error))
            }
        };
        return taproot_finding(kind, public_keys, balance, error);
    }

    let client = match electrum_client(options, &bitcoin_options) {
        Ok(client) => client,
        Err(error) => {
            return Finding::new(
                Status::Unknown,
                kind.label(),
                format!("could not inspect transaction history: {error}"),
            )
        }
    };

    ui::progress("scanning transaction history");
    let scan = match scan_history(&client, address) {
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
        .with_balance(balance.map(|sats| Amount {
            value: super::format_btc(sats),
            unit: "BTC".to_string(),
        }))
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
            "transaction history scan was incomplete (time or transaction limit reached)",
        )
    } else {
        let reason = if n_tx == 0 {
            "no on-chain activity; no public key has been revealed"
        } else {
            "address has only received funds; its public key is not revealed until it spends"
        };

        Finding::new(Status::Safe, kind.label(), reason)
    };

    finding.with_balance(balance.map(|sats| Amount {
        value: super::format_btc(sats),
        unit: "BTC".to_string(),
    }))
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

fn fetch_balance(client: &Client, address: &str) -> Result<u64, String> {
    ui::progress("requesting address balance");
    let script = address_script(address)?;
    let balance = ui::with_heartbeat("still waiting for address balance response", || {
        client.script_get_balance(&script)
    })
    .map_err(|error| format!("balance request failed: {error}"))?;
    let total = i128::from(balance.confirmed) + i128::from(balance.unconfirmed);
    ui::progress("address balance received");
    Ok(total.max(0) as u64)
}

fn scan_history(client: &Client, address: &str) -> Result<HistoryScan, String> {
    let script = address_script(address)?;

    ui::progress("requesting address balance");
    let balance = ui::with_heartbeat("still waiting for address balance response", || {
        client.script_get_balance(&script)
    })
    .map_err(|error| format!("balance request failed: {error}"))?;
    let balance = i128::from(balance.confirmed) + i128::from(balance.unconfirmed);
    let balance = balance.max(0) as u64;
    ui::progress("address balance received");

    ui::progress("requesting transaction history");
    let history = ui::with_heartbeat("still waiting for transaction history response", || {
        client.script_get_history(&script)
    })
    .map_err(|error| format!("transaction history request failed: {error}"))?;
    let n_tx = history.len() as u64;
    ui::progress(format!(
        "transaction history received ({n_tx} transaction(s))"
    ));

    let mut scan = HistoryScan {
        n_tx,
        balance: Some(balance),
        ..Default::default()
    };

    if history.is_empty() {
        ui::progress("no transaction history found");
        scan.complete = true;
        return Ok(scan);
    }

    let limit = history.len();
    let mut complete = true;

    let started = Instant::now();
    let mut transactions = Vec::with_capacity(limit);
    let txids = history
        .iter()
        .take(limit)
        .map(|entry| entry.tx_hash)
        .collect::<Vec<_>>();

    let mut dots = ui::Dots::default();
    let mut budget_reached = false;
    for batch in txids.chunks(TRANSACTION_BATCH_SIZE) {
        let remaining = HISTORY_TIME_BUDGET.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            complete = false;
            budget_reached = true;
            break;
        }

        dots.tick();
        let raw_transactions =
            ui::with_heartbeat("still waiting for transaction batch response", || {
                client.batch_transaction_get_raw(batch.iter())
            })
            .map_err(|error| format!("transaction batch request failed: {error}"))?;

        for raw in raw_transactions {
            let transaction: Transaction = deserialize(&raw)
                .map_err(|error| format!("invalid transaction in batch: {error}"))?;
            transactions.push(transaction);
        }
    }

    drop(dots);
    if budget_reached {
        ui::progress("transaction history time budget reached");
    }

    if transactions.len() < limit {
        complete = false;
    }

    scan.complete = complete;
    scan_transactions(&transactions, script.as_script(), &mut scan);

    if !scan.public_keys.is_empty() {
        ui::progress(format!(
            "found {} public key candidate(s)",
            scan.public_keys.len()
        ));
    }

    if scan.complete {
        ui::progress("transaction history scan complete");
    } else {
        ui::progress("transaction history scan incomplete; result may be unknown");
    }

    Ok(scan)
}

fn scan_transactions(transactions: &[Transaction], script: &Script, scan: &mut HistoryScan) {
    let mut address_outputs = HashSet::new();

    for transaction in transactions {
        let txid = transaction.compute_txid();
        for (vout, output) in transaction.output.iter().enumerate() {
            if output.script_pubkey.as_script() != script {
                continue;
            }

            address_outputs.insert(OutPoint {
                txid,
                vout: vout as u32,
            });
            collect_script_public_keys(output.script_pubkey.as_bytes(), 0, &mut scan.public_keys);
        }
    }

    for transaction in transactions {
        for input in &transaction.input {
            if !address_outputs.contains(&input.previous_output) {
                continue;
            }

            scan.spent = true;
            let spending_input = SpendingInput {
                scriptsig: hex::encode(input.script_sig.as_bytes()),
                witness: input.witness.clone(),
            };
            extract_public_keys_from_input(&spending_input, &mut scan.public_keys);
        }
    }
}

fn address_script(address: &str) -> Result<ScriptBuf, String> {
    let unchecked = Address::<NetworkUnchecked>::from_str(address)
        .map_err(|error| format!("invalid Bitcoin address: {error}"))?;
    let checked = unchecked
        .require_network(Network::Bitcoin)
        .map_err(|error| format!("invalid Bitcoin mainnet address: {error}"))?;
    Ok(checked.script_pubkey())
}

fn bitcoin_taproot_output_key(address: &str) -> Option<String> {
    let script = address_script(address).ok()?;
    let bytes = script.as_bytes();

    if bytes.len() == 34 && bytes[0] == 0x51 && bytes[1] == 0x20 {
        Some(hex::encode(&bytes[2..]))
    } else {
        None
    }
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
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, Sequence, TxIn, TxOut};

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

    fn extract(input: &SpendingInput) -> Vec<String> {
        let mut public_keys = Vec::new();
        extract_public_keys_from_input(input, &mut public_keys);
        public_keys
    }

    fn transaction(inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs,
            output: outputs,
        }
    }

    fn funding_transaction(script: ScriptBuf) -> Transaction {
        transaction(
            Vec::new(),
            vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: script,
            }],
        )
    }

    fn spending_transaction(
        previous_output: OutPoint,
        scriptsig: Vec<u8>,
        witness_items: Vec<Vec<u8>>,
    ) -> Transaction {
        transaction(
            vec![TxIn {
                previous_output,
                script_sig: ScriptBuf::from_bytes(scriptsig),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&witness_items),
            }],
            Vec::new(),
        )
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
        assert_eq!(
            finding.balance,
            Some(crate::verify_address::Amount {
                value: "0.00000042".to_string(),
                unit: "BTC".to_string(),
            })
        );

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
    fn scans_spending_inputs_for_public_keys() {
        let address = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let script = address_script(address).unwrap();
        let funding = funding_transaction(script.clone());
        let previous_output = OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        };
        let scriptsig = [push_data(&[0x30; 71]), push_data(&pubkey_bytes(PUBKEY_1))].concat();
        let spending = spending_transaction(previous_output, scriptsig, Vec::new());

        let mut scan = HistoryScan {
            n_tx: 2,
            balance: Some(123),
            ..Default::default()
        };
        scan_transactions(&[funding, spending], script.as_script(), &mut scan);

        assert!(scan.spent);
        assert_eq!(scan.public_keys, vec![PUBKEY_1.to_string()]);
    }

    #[test]
    fn scans_witness_inputs_for_public_keys() {
        let address = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let script = address_script(address).unwrap();
        let funding = funding_transaction(script.clone());
        let previous_output = OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        };
        let spending = spending_transaction(
            previous_output,
            Vec::new(),
            vec![vec![0x30; 71], pubkey_bytes(PUBKEY_1)],
        );

        let mut scan = HistoryScan::default();
        scan_transactions(&[funding, spending], script.as_script(), &mut scan);

        assert!(scan.spent);
        assert_eq!(scan.public_keys, vec![PUBKEY_1.to_string()]);
    }

    #[test]
    fn ignores_spends_from_other_scripts() {
        let address = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let script = address_script(address).unwrap();
        let other_script = address_script("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").unwrap();
        let funding = funding_transaction(other_script);
        let previous_output = OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        };
        let spending = spending_transaction(
            previous_output,
            Vec::new(),
            vec![vec![0x30; 71], pubkey_bytes(PUBKEY_1)],
        );

        let mut scan = HistoryScan::default();
        scan_transactions(&[funding, spending], script.as_script(), &mut scan);

        assert!(!scan.spent);
        assert!(scan.public_keys.is_empty());
    }

    #[test]
    fn extracts_public_keys_from_output_scripts() {
        let p2pk_script = [push_data(&pubkey_bytes(PUBKEY_1)), vec![0xac]].concat();
        let mut public_keys = Vec::new();
        collect_script_public_keys(&p2pk_script, 0, &mut public_keys);
        assert_eq!(public_keys, vec![PUBKEY_1.to_string()]);
    }
}
