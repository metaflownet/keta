use std::str::FromStr;
use std::time::{Duration, Instant};

use bitcoin::address::NetworkUnchecked;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::script::Instruction;
use bitcoin::{Address, Network, PublicKey, Script, Witness};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use ureq::Agent;

use crate::address::BitcoinAddressType;
use crate::chains::Chain;
use crate::ui;
use crate::verify_address::{Finding, Status};

const MAX_HISTORY_PAGES: usize = 20;
const HISTORY_PAGE_SIZE: usize = 2500;
const HISTORY_TIME_BUDGET: Duration = Duration::from_secs(20);
const MAX_SCRIPT_DEPTH: usize = 3;

#[derive(Debug, Default, Deserialize)]
struct EsploraStats {
    #[serde(default)]
    spent_txo_count: u64,
    #[serde(default)]
    funded_txo_count: u64,
    #[serde(default)]
    tx_count: u64,
    #[serde(default)]
    funded_txo_sum: u64,
    #[serde(default)]
    spent_txo_sum: u64,
}

#[derive(Debug, Default, Deserialize)]
struct EsploraAddressResponse {
    #[serde(default)]
    chain_stats: EsploraStats,
    #[serde(default)]
    mempool_stats: EsploraStats,
}

impl EsploraAddressResponse {
    fn spent_txo_count(&self) -> u64 {
        self.chain_stats
            .spent_txo_count
            .saturating_add(self.mempool_stats.spent_txo_count)
    }

    fn funded_txo_count(&self) -> u64 {
        self.chain_stats
            .funded_txo_count
            .saturating_add(self.mempool_stats.funded_txo_count)
    }

    fn tx_count(&self) -> u64 {
        self.chain_stats
            .tx_count
            .saturating_add(self.mempool_stats.tx_count)
    }

    fn balance_sats(&self) -> u64 {
        let funded = self
            .chain_stats
            .funded_txo_sum
            .saturating_add(self.mempool_stats.funded_txo_sum);
        let spent = self
            .chain_stats
            .spent_txo_sum
            .saturating_add(self.mempool_stats.spent_txo_sum);
        funded.saturating_sub(spent)
    }
}

#[derive(Debug, Default, Deserialize)]
struct BlockchainInfoResponse {
    #[serde(default)]
    txs: Vec<BlockchainInfoTx>,
    #[serde(default)]
    n_tx: u64,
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

#[derive(Debug)]
enum BitcoinResponseAction {
    Spent { balance_sats: u64 },
    Done(Finding),
}

pub(crate) fn verify_address_btc(
    address: &str,
    kind: BitcoinAddressType,
    agent: &Agent,
    api_base: Option<&str>,
) -> Finding {
    if kind.is_always_exposed() {
        ui::progress("extracting Taproot output key");
        let public_keys = bitcoin_taproot_output_key(address)
            .into_iter()
            .collect::<Vec<_>>();

        ui::progress("fetching address stats and balance");
        return match fetch_esplora_address(agent, Chain::Bitcoin, address, api_base) {
            Ok(response) => {
                ui::progress("address stats received");
                taproot_finding(kind, public_keys, Some(response.balance_sats()), None)
            }
            Err(error) => taproot_finding(kind, public_keys, None, Some(error)),
        };
    }

    ui::progress("fetching address stats and balance");
    let response = match fetch_esplora_address(agent, Chain::Bitcoin, address, api_base) {
        Ok(response) => {
            ui::progress("address stats received");
            response
        }
        Err(error) => {
            return Finding::new(
                Status::Unknown,
                kind.label(),
                format!("could not query Bitcoin explorer: {error}"),
            )
        }
    };

    match classify_bitcoin_response(kind, &response) {
        BitcoinResponseAction::Spent { balance_sats } => {
            ui::progress("address has spent outputs; checking spending history");
            let public_keys = fetch_history_public_keys(agent, Chain::Bitcoin, address);
            classify_spent_bitcoin(kind, public_keys, balance_sats)
        }
        BitcoinResponseAction::Done(finding) => {
            if response.tx_count() == 0 {
                ui::progress("no on-chain activity found");
                return finding;
            }
            ui::progress("address has transaction history; checking outputs and spending inputs");
            let public_keys = fetch_history_public_keys(agent, Chain::Bitcoin, address);
            classify_unspent_bitcoin(kind, finding, public_keys)
        }
    }
}

fn taproot_finding(
    kind: BitcoinAddressType,
    public_keys: Vec<String>,
    balance_sats: Option<u64>,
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
        .with_balance(balance_sats)
}

fn classify_bitcoin_response(
    kind: BitcoinAddressType,
    response: &EsploraAddressResponse,
) -> BitcoinResponseAction {
    let balance_sats = response.balance_sats();

    if response.spent_txo_count() > 0 {
        return BitcoinResponseAction::Spent { balance_sats };
    }

    let reason = if response.funded_txo_count() > 0 || response.tx_count() > 0 {
        "address has only received funds; its public key is not revealed until it spends"
    } else {
        "no on-chain activity; no public key has been revealed"
    };

    BitcoinResponseAction::Done(
        Finding::new(Status::Safe, kind.label(), reason).with_balance(Some(balance_sats)),
    )
}

fn classify_unspent_bitcoin(
    kind: BitcoinAddressType,
    fallback: Finding,
    public_keys: Result<Vec<String>, String>,
) -> Finding {
    match public_keys {
        Ok(public_keys) if !public_keys.is_empty() => Finding::new(
            Status::Vulnerable,
            kind.label(),
            "address has an output script that exposes a public key on-chain",
        )
        .with_public_keys(public_keys)
        .with_balance(fallback.balance_sats),
        Ok(_) => fallback,
        Err(error) => Finding::new(
            Status::Unknown,
            kind.label(),
            format!("could not inspect transaction outputs for exposed public keys: {error}"),
        )
        .with_balance(fallback.balance_sats),
    }
}

fn classify_spent_bitcoin(
    kind: BitcoinAddressType,
    public_keys: Result<Vec<String>, String>,
    balance_sats: u64,
) -> Finding {
    let (public_keys, fetch_error) = match public_keys {
        Ok(public_keys) => (public_keys, None),
        Err(error) => (Vec::new(), Some(error)),
    };

    if kind.spend_reveals_pubkey() {
        let mut reason =
            String::from("address has spent outputs, so its public key is exposed on-chain");
        if let Some(error) = &fetch_error {
            reason.push_str(&format!("; could not retrieve public key: {error}"));
        } else if public_keys.is_empty() {
            reason.push_str("; public key was not found in the fetched transaction history");
        }

        return Finding::new(Status::Vulnerable, kind.label(), reason)
            .with_public_keys(public_keys)
            .with_balance(Some(balance_sats));
    }

    if kind.spend_reveals_script() {
        if !public_keys.is_empty() {
            return Finding::new(
                Status::Vulnerable,
                kind.label(),
                "address has spent outputs and revealed a script containing a public key",
            )
            .with_public_keys(public_keys)
            .with_balance(Some(balance_sats));
        }

        let reason = match fetch_error {
            Some(error) => {
                format!("address has spent outputs; could not inspect the revealed script: {error}")
            }
            None => {
                "address has spent outputs, but no public key was found in the revealed redeem/witness script".to_string()
            }
        };

        return Finding::new(Status::Unknown, kind.label(), reason)
            .with_balance(Some(balance_sats));
    }

    Finding::new(
        Status::Unknown,
        kind.label(),
        "unsupported Bitcoin address type",
    )
    .with_balance(Some(balance_sats))
}

fn fetch_esplora_address(
    agent: &Agent,
    chain: Chain,
    address: &str,
    api_base: Option<&str>,
) -> Result<EsploraAddressResponse, String> {
    let url = esplora_address_url(chain, address, api_base);
    get_json(agent, &url)
}

fn esplora_address_url(chain: Chain, address: &str, api_base: Option<&str>) -> String {
    let base = api_base.unwrap_or(&chain.config().api_base);
    format!("{}/address/{address}", base.trim_end_matches('/'))
}

fn fetch_history_public_keys(
    agent: &Agent,
    chain: Chain,
    address: &str,
) -> Result<Vec<String>, String> {
    let template = chain
        .config()
        .tx_history_api
        .as_deref()
        .ok_or_else(|| "no transaction history API is configured for this chain".to_string())?;

    let started = Instant::now();
    let mut offset = 0u64;
    let mut public_keys = Vec::new();
    let mut complete = false;

    for _ in 0..MAX_HISTORY_PAGES {
        let remaining = HISTORY_TIME_BUDGET.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }

        ui::progress(format!(
            "scanning transaction history ({} transactions checked)",
            offset
        ));

        let url = template
            .replace("{address}", address)
            .replace("{limit}", &HISTORY_PAGE_SIZE.to_string())
            .replace("{offset}", &offset.to_string());
        let response: BlockchainInfoResponse = get_json_with_timeout(agent, &url, Some(remaining))?;
        if response.txs.is_empty() {
            complete = true;
            break;
        }

        collect_history_public_keys(&response, address, &mut public_keys);
        if !public_keys.is_empty() {
            ui::progress(format!(
                "found {} public key candidate(s)",
                public_keys.len()
            ));
            return Ok(public_keys);
        }

        offset = offset.saturating_add(response.txs.len() as u64);
        if offset >= response.n_tx || response.txs.len() < HISTORY_PAGE_SIZE {
            complete = true;
            break;
        }
    }

    if complete {
        ui::progress("no public keys found in transaction history");
        Ok(public_keys)
    } else {
        Err("transaction history scan was incomplete (time or page limit reached)".to_string())
    }
}

fn get_json<T: DeserializeOwned>(agent: &Agent, url: &str) -> Result<T, String> {
    get_json_with_timeout(agent, url, None)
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
) {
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

    fn response(spent: u64, funded: u64, txs: u64) -> EsploraAddressResponse {
        EsploraAddressResponse {
            chain_stats: EsploraStats {
                spent_txo_count: spent,
                funded_txo_count: funded,
                tx_count: txs,
                ..EsploraStats::default()
            },
            mempool_stats: EsploraStats::default(),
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
        assert_eq!(finding.balance_sats, Some(42));

        let failed_balance = taproot_finding(
            BitcoinAddressType::P2tr,
            Vec::new(),
            None,
            Some("down".to_string()),
        );
        assert_eq!(failed_balance.balance_sats, None);
        assert!(failed_balance
            .reason
            .contains("balance lookup failed: down"));
    }

    #[test]
    fn classifies_response_states() {
        let spent_cases = [
            (BitcoinAddressType::P2pkh, response(1, 1, 2)),
            (BitcoinAddressType::P2wpkh, response(1, 1, 2)),
            (BitcoinAddressType::P2sh, response(1, 1, 2)),
        ];

        for (kind, response) in spent_cases {
            let action = classify_bitcoin_response(kind, &response);
            assert!(matches!(action, BitcoinResponseAction::Spent { .. }));
        }

        let mut mempool_spend = response(0, 1, 1);
        mempool_spend.mempool_stats.spent_txo_count = 1;
        assert!(matches!(
            classify_bitcoin_response(BitcoinAddressType::P2pkh, &mempool_spend),
            BitcoinResponseAction::Spent { .. }
        ));

        let BitcoinResponseAction::Done(funded) =
            classify_bitcoin_response(BitcoinAddressType::P2pkh, &response(0, 3, 3))
        else {
            panic!("expected a completed finding");
        };
        assert_eq!(funded.status, Status::Safe);
        assert!(funded.reason.contains("only received"));

        let BitcoinResponseAction::Done(inactive) =
            classify_bitcoin_response(BitcoinAddressType::P2wpkh, &response(0, 0, 0))
        else {
            panic!("expected a completed finding");
        };
        assert_eq!(inactive.status, Status::Safe);
        assert!(inactive.reason.contains("no on-chain activity"));
    }

    #[test]
    fn classifies_spent_addresses() {
        let cases = [
            (
                BitcoinAddressType::P2pkh,
                Ok(vec![PUBKEY_1.to_string()]),
                Status::Vulnerable,
                true,
            ),
            (
                BitcoinAddressType::P2pkh,
                Ok(Vec::new()),
                Status::Vulnerable,
                false,
            ),
            (
                BitcoinAddressType::P2pkh,
                Err("history unavailable".to_string()),
                Status::Vulnerable,
                false,
            ),
            (
                BitcoinAddressType::P2sh,
                Ok(vec![PUBKEY_1.to_string()]),
                Status::Vulnerable,
                true,
            ),
            (
                BitcoinAddressType::P2sh,
                Ok(Vec::new()),
                Status::Unknown,
                false,
            ),
            (
                BitcoinAddressType::P2sh,
                Err("history unavailable".to_string()),
                Status::Unknown,
                false,
            ),
        ];

        for (kind, public_keys, expected_status, expect_keys) in cases {
            let finding = classify_spent_bitcoin(kind, public_keys, 123);
            assert_eq!(finding.status, expected_status);
            assert_eq!(finding.balance_sats, Some(123));
            assert_eq!(!finding.public_keys.is_empty(), expect_keys);
        }
    }

    #[test]
    fn balance_subtracts_spent_outputs_and_counts_mempool() {
        let mut response = response(0, 0, 0);
        response.chain_stats.funded_txo_sum = 100_000;
        response.chain_stats.spent_txo_sum = 40_000;
        response.mempool_stats.funded_txo_sum = 5_000;
        response.mempool_stats.spent_txo_sum = 1_000;
        assert_eq!(response.balance_sats(), 64_000);
    }

    #[test]
    fn uses_default_or_overridden_esplora_api() {
        let address = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let default_base = Chain::Bitcoin.config().api_base.trim_end_matches('/');
        assert_eq!(
            esplora_address_url(Chain::Bitcoin, address, None),
            format!("{default_base}/address/{address}")
        );
        assert_eq!(
            esplora_address_url(
                Chain::Bitcoin,
                address,
                Some("https://example.com/esplora/")
            ),
            format!("https://example.com/esplora/address/{address}")
        );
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
    fn classifies_unspent_address_with_output_key() {
        let fallback = Finding::new(
            Status::Safe,
            "p2pkh",
            "address has only received funds; its public key is not revealed until it spends",
        )
        .with_balance(Some(500));

        let exposed = classify_unspent_bitcoin(
            BitcoinAddressType::P2pkh,
            fallback.clone(),
            Ok(vec![PUBKEY_1.to_string()]),
        );
        assert_eq!(exposed.status, Status::Vulnerable);
        assert_eq!(exposed.public_keys, vec![PUBKEY_1.to_string()]);
        assert_eq!(exposed.balance_sats, Some(500));
        assert!(exposed.reason.contains("output script"));

        let safe =
            classify_unspent_bitcoin(BitcoinAddressType::P2pkh, fallback.clone(), Ok(Vec::new()));
        assert_eq!(safe.status, Status::Safe);
        assert!(safe.reason.contains("only received"));

        let failed = classify_unspent_bitcoin(
            BitcoinAddressType::P2pkh,
            fallback,
            Err("history unavailable".to_string()),
        );
        assert_eq!(failed.status, Status::Unknown);
        assert!(failed.reason.contains("could not inspect"));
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
