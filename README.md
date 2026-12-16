# keta

`keta` checks whether a crypto wallet address has an exposed public key.

If a public key is already visible on-chain, it can be used to derive the address's private key if the original key was generated insecurely. `keta` checks Bitcoin addresses and reports:

- whether the address is **safe**, **vulnerable**, or **unknown**
- the exposed public key, if one is found
- the address's current balance

Currently, Bitcoin is supported.

## Install

Requires Rust.

```sh
cargo install --path .
```

## Usage

```sh
keta --chain <CHAIN> [--api URL] <ADDRESS>...
```

You can check one address:

```sh
keta --chain BTC bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
```

Or several at once:

```sh
keta --chain BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy
```

`--chain` is required and case-insensitive (`BTC`, `btc`).

`--api` overrides the chain API base URL defined in `chains.json`, for example to use a self-hosted Esplora instance.

## Example

```text
$ keta --chain BTC bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
BTC  bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
  status: vulnerable
  type:   p2wpkh
  public_key: 02c52ecfd2e7211e4a3a6f3c8845579a475c9fd77b2b65014a0cd30869d4dae6ea
  funds: 4.00357353 BTC
  reason: address has spent outputs, so its public key is already revealed in the spending transaction
  explorer: https://mempool.space/address/bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
```

## Status

- **safe**: no public key is exposed
- **vulnerable**: a public key is exposed and shown in the output
- **unknown**: the check could not be completed, for example because an explorer request failed

Exit codes: `0` when all checked addresses are safe, `1` if any is vulnerable, `2` if any result is unknown or invalid.
