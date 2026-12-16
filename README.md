# keta

`keta` checks whether a crypto wallet address has an exposed public key.

If a public key is already visible on-chain, it can be used to derive the address's private key if the original key was generated insecurely. `keta` checks Bitcoin addresses and reports:

- whether the address is **safe**, **vulnerable**, or **unknown**
- the exposed public key, if one is found
- the address's current balance

Currently, Bitcoin is supported.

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

Pass an optional SOCKS5 proxy with `--proxy`, using `host:port` or `socks5://user:password@host:port`. Use `--api-url <API_URL>` to override the configured API URL for one run, `--timeout <SECONDS>` to set the request timeout (default `60`), and `--tls-no-verify` for servers with self-signed certificates.

## Usage

```sh
keta --chain <CHAIN> [--proxy <SOCKS5>] [--api-url <API_URL>] [--timeout <SECONDS>] [--tls-no-verify] <ADDRESS>...
```

You can check one address:

```sh
keta --chain BTC bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
```

Or several at once:

```sh
keta --chain BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy
```

`--chain` is required and case-insensitive (`BTC`, `btc`). Use `--proxy 192.168.1.10:9100` for `.onion` endpoints. `--api-url` overrides `chains.json` for that invocation.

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
- **vulnerable**: a public key is exposed and shown in the output
- **unknown**: the check could not be completed, for example because an Electrum request failed

Exit codes: `0` when all checked addresses are safe, `1` if any is vulnerable, `2` if any result is unknown or invalid.

## Limitations

Electrum indexes history by output script. P2PK outputs that were mapped to a P2PKH address by blockchain.info are not indexed under that address by standard Electrum servers, so they are only detected if a transaction in the address's normal history also reveals the key.
