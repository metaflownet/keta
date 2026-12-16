# keta — post-quantum address exposure checker

## Purpose

A Rust CLI that checks whether a crypto wallet address has an exposed public key, making it vulnerable to a future quantum computer running Shor's algorithm. This follows the NSA advisory to transition to post-quantum cryptography: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/

The tool supports multiple blockchains and scans one or more wallet addresses per invocation.

## CLI

Binary name: `keta`.

```text
keta --chain <CHAIN> [--api <URL>] <ADDRESS>...
```

Examples:

```text
keta --chain BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
keta --chain ETH 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
keta --chain SOL 7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU
```

- `--chain` is required and case-insensitive (`BTC`, `btc`, etc.). It selects validation and probing for the given chain.
- `--api` overrides the chain API base URL; the default remains defined in `chains.json`.
- Multiple addresses may be passed; results print once per address.
- Formats that are recognized but unsupported are errors—not treated as safe.

## Architecture

Standard Cargo project with binary `keta`:

```text
Cargo.toml
chains.json     Chain registry: chain -> explorer/API endpoints and URL templates
src/
  main.rs       CLI parsing, orchestration, output, exit codes
  adapter.rs    Chain adapter trait and registry
  chains.rs     Loads chains.json and exposes typed chain lookup helpers
  address.rs    Chain-agnostic address validation dispatch
  verify_address.rs  Shared result types and chain verification dispatch
  ui.rs         Terminal colors and progress output
  btc/
    mod.rs      Bitcoin adapter registration and funds formatting
    address.rs  Bitcoin address validation and type classification
    verify.rs   Bitcoin exposure checks (Esplora stats, history, pubkey extraction)
```

All Bitcoin-specific logic lives under `src/btc/`. Common code in `src/` dispatches through the adapter registry and does not contain coin-specific validation, verification, or display logic.

### Chain registry (`chains.json` + `src/chains.rs`)

The mapping is defined in `chains.json` and loaded by `src/chains.rs`. It is keyed by ticker and each entry contains only:

- `api`: Esplora API base URL
- `history`: transaction-history API template

Explorer URL construction belongs to each chain adapter. The BTC adapter derives it from `api` by trimming its `/api` suffix and adding `/address/{address}`.

The CLI never hardcodes explorer URLs. Adding a chain requires adding an entry to this registry and implementing/registering an adapter in `src/adapter.rs` (with coin-specific code under `src/<chain>/`).

Initial target chains:

- UTXO / Bitcoin-family: BTC, LTC, DOGE, BCH, DASH, ZEC
- EVM: ETH, BSC, Polygon, Arbitrum, Optimism, Base, Avalanche C-Chain
- Other top chains: SOL, TRX, XRP, ADA, TON, DOT, ATOM, NEAR, APT, SUI, XLM, ALGO, EGLD, XMR, KAS

Chains whose exposure check cannot be implemented reliably are reported as `unknown`, never `safe`.

## Exposure rules

Each chain adapter classifies the address type and checks on-chain state.

1. **Public key embedded in the address** — always exposed:
   - Solana (address is the Ed25519 public key)
   - Stellar, Algorand, MultiversX, NEAR implicit accounts, Monero
   - Bitcoin Taproot (output key is in the output script, even if never spent)
   - Bitcoin P2PK, bare multisig, and other output scripts that directly contain a public key (even if never spent)

2. **Public key revealed by spending / first outgoing transaction** — exposed after activity:
   - Bitcoin-family P2PKH/P2WPKH: spending reveals the public key in scriptSig/witness
   - Bitcoin P2SH/P2WSH: spending reveals the redeem/witness script; exposed only if that script contains a public key, otherwise `unknown`
   - EVM accounts: any outgoing transaction exposes the key via nonce/signature; EIP-7702 delegation is treated as exposed; regular contract code is `not applicable/unknown`
   - Tron, XRP, Cosmos, NEAR named accounts, Aptos, etc.: check account state or outgoing transaction history

3. **Never-spent funded address** (where the pubkey is only hashed) — `safe` for quantum key-recovery exposure, with a note that the funds become vulnerable on first spend.

4. **Unknown/unsupported** — API failure, unsupported script type, contract wallets, shielded pools: status `unknown`, never `safe`.

For EVM `0x` addresses, remember the same address/key may be used on multiple EVM chains: if exposed on any configured EVM chain, the key is exposed across those chains. `--chain` selects which chain is checked and reported; users can re-run with another chain to check it separately.

## Data sources

- UTXO chains: Esplora-compatible APIs where available (BTC: mempool.space; LTC: litecoinspace.org); address stats `spent_txo_count` determines spend history and `funded_txo_sum - spent_txo_sum` gives the balance. BTC public keys are extracted from spending inputs and address-matching output scripts using a configured history API (`blockchain.info/rawaddr`, paginated) because Esplora address history is limited to recent pages. Other UTXO chains use their configured explorer API (e.g. BlockCypher for DOGE, chain-specific APIs where available).
- EVM chains: JSON-RPC — `eth_getCode` and `eth_getTransactionCount`; distinguish EOAs from contracts; handle EIP-7702 delegation.
- Solana/NEAR/Aptos/Sui etc.: chain RPC/account endpoints as defined in the registry.
- Network calls use timeouts and return structured errors; failed lookups become `unknown`.

## Output and exit codes

Per address, print:

```text
<CHAIN>  <ADDRESS>
  status: safe | vulnerable | unknown
  type:   <address type / account type>
  public_key: <revealed public key(s) | not exposed | unknown>
  funds: <BTC balance> | unknown
  reason: <why>
  explorer: <explorer link>
```

Exit codes:

- `0` — all addresses `safe`
- `1` — at least one `vulnerable`
- `2` — input/CLI error or at least one `unknown`/lookup failure (and no `vulnerable` override)

## Implementation steps

1. Create the Cargo binary project and CLI skeleton (`keta`, clap, required `--chain`, multiple addresses).
2. Add `src/chains.rs` with the chain registry and explorer mappings.
3. Add chain-agnostic address validation dispatch (`src/address.rs`).
4. Implement probe adapters for the initial chain set, starting with BTC, ETH/EVM, SOL, LTC, DOGE, TRX, XRP, ATOM, NEAR, and always-exposed chains.
5. Add output formatting, exit codes, error handling, and per-address isolation.
6. Add unit tests with address fixtures, mocked HTTP/RPC responses, and CLI tests for `--chain` and failures.
7. Add README usage and supported-chain notes, including limitations.
