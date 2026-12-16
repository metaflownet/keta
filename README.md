# keta

`keta` checks whether a crypto wallet address has an exposed public key.

If a public key is already visible on-chain, it can be used to derive the address's private key if the original key was generated insecurely. `keta` checks Bitcoin and Ethereum mainnet addresses and reports:

- whether the address is **safe**, **vulnerable**, or **unknown**
- the exposed public key, if one is found
- the address's current balance

Bitcoin uses an Electrum-compatible server. Ethereum uses a Blockscout instance. Configure its base URL in `chains.json` or pass it with `--api-url`:

```json
{
  "ETH": {
    "api_url": "https://eth.blockscout.com"
  }
}
```

`protocol` is optional for ETH because it currently has only the Ethereum JSON-RPC adapter. The ETH endpoint must report chain ID `0x1`; other EVM networks are not accepted as ETH mainnet. The configured Blockscout base URL serves both JSON-RPC (`/api/eth-rpc`) and REST history (`/api/v2`). The checker finds an outgoing transaction in history, then recovers its public key from the signed transaction returned by JSON-RPC.

## Install

Requires Rust and a Bitcoin Electrum server (electrs, ElectrumX, or Fulcrum).

```sh
cargo install --path .
```

Configure the chain endpoint in `chains.json`. For Bitcoin, `tcp://` and `ssl://` Electrum URLs are supported:

```json
{
  "BTC": {
    "protocol": "electrum_json_rpc",
    "api_url": "ssl://example.onion:50002"
  }
}
```

Pass an optional SOCKS5 proxy with `--proxy`, using `host:port` or `socks5://user:password@host:port`. It applies to Bitcoin and Ethereum API requests. Use `--api-url <API_URL>` to override the configured API URL for one run, `--timeout <SECONDS>` to set the request timeout (default `60`), and `--tls-no-verify` for APIs with self-signed certificates.

## Usage

```sh
keta --chain <CHAIN> [--proxy <SOCKS5>] [--api-url <API_URL>] [--timeout <SECONDS>] [--tls-no-verify] <ADDRESS>...
```

You can check one address:

```sh
keta --chain BTC bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
```

```sh
keta --chain ETH --api-url https://your-ethereum-rpc 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
```

Or several at once:

```sh
keta --chain BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy
```

`--chain` is required and case-insensitive (`BTC`, `btc`). Use `--proxy 192.168.1.10:9100` to route requests through SOCKS5. `--api-url` overrides `chains.json` for that invocation.

## Example

```text
$ keta --chain BTC bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
BTC  bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
  status: vulnerable
  type:   p2wpkh
  public_key: 02c52ecfd2e7211e4a3a6f3c8845579a475c9fd77b2b65014a0cd30869d4dae6ea
  funds: 4.00357353 BTC
  reason: address has spent outputs, so its public key is already revealed in the spending transaction
```

## Status

- **safe**: no public key is exposed
- **vulnerable**: a public key is exposed or the account has sent a transaction that exposed its key
- **unknown**: the check could not be completed, for example because an Electrum request failed

Exit codes: `0` when all checked addresses are safe, `1` if any is vulnerable, `2` if any result is unknown or invalid.

## Limitations

Electrum indexes history by output script. P2PK outputs that were mapped to a P2PKH address by blockchain.info are not indexed under that address by standard Electrum servers, so they are only detected if a transaction in the address's normal history also reveals the key. ETH uses `eth_getCode`, `eth_getTransactionCount`, and `eth_getBalance` through JSON-RPC, plus an address-history API to locate signed outgoing transactions for public-key recovery. Contract accounts are reported as unknown.
