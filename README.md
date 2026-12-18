# keta

`keta` checks whether a BTC or ETH crypto wallet address has an exposed public key.

A public key visible on-chain is what a future quantum computer running Shor's algorithm could use to derive the address's private key. `keta` checks Bitcoin and Ethereum mainnet addresses for exposed public keys and reports:

- whether the address is **safe**, **vulnerable**, or **unknown**
- the exposed public key, if one is found
- the address's current balance

*Important*: Use your self-hosted sovereign servers if possible. Public blockchain APIs are rate-limited and may track your API calls. 

## Example
```shell
keta --chain BTC --api-url ssl://electrum.bitaroo.net:50002 --tls-no-verify bc1qfz0nwfxrm9t70z3yfwgwe8kxmqyxeflfd6amlg
check validating BTC address
check address validated as BTC
check connecting to Electrum server (ssl://electrum.bitaroo.net:50002), TLS verification disabled
check Electrum server identified as Fulcrum 2.1.3
check scanning transaction history
check requesting address balance
check address balance received
check requesting transaction history
check transaction history received (2 transaction(s))
.
check found 1 public key candidate(s)
check transaction history scan complete
BTC  bc1qfz0nwfxrm9t70z3yfwgwe8kxmqyxeflfd6amlg
  status: vulnerable
  type:   p2wpkh
  public_key: 03892d5862aa551b14482548d57908ed8d8b2ce64048b0a783a897ee4197cac1e1
  funds: 0.00000000 BTC
  reason: address has spent outputs, so its public key is exposed on-chain
```
## Install

### Homebrew (macOS arm64, Linux x86_64)

```sh
brew tap metaflownet/tap
brew trust metaflownet/tap
brew install keta
```
### From source

See [Build from source](#build-from-source).

## Usage

```sh
keta --chain <CHAIN> [--proxy <SOCKS5>] [--api-url <API_URL>] [--timeout <SECONDS>] [--tls-no-verify] <ADDRESS>...
```

You can check one address using a public server defined in chains.json:

```sh
keta --chain BTC bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
```

Or your self-sovereign server:
```sh
keta --chain ETH --api-url https://your-ethereum-rpc 0x742d35Cc6634C0532925a3b844Bc454e4438f44e

keta --chain BTC --proxy 192.168.178.44:9100 --proxy <your-socks5-proxy:port> --electrum-url ssl://<your-server.onion:port> --tls-no-verify bc1qfz0nwfxrm9t70z3yfwgwe8kxmqyxeflfd6amlg
```

Keta can check multiple addresses

```sh
keta --chain BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy
```

`--chain` is required and case-insensitive (`BTC`, `btc`). Use `--proxy 192.168.1.10:9100` to route requests through SOCKS5. `--api-url` overrides `chains.json` for that invocation.


By default, a public Electrum server and a JSON-RPC Ethereum server are configured in `chains.json`
Use your own wither by changing `chains.json` or using command-line args (see below). For Bitcoin, `tcp://` and `ssl://` Electrum URLs are supported:

```json
{
  "BTC": {
    "protocol": "electrum_json_rpc",
    "api_url": "ssl://example.onion:50002"
  }
}
```

Pass an optional SOCKS5 proxy with `--proxy`, using `host:port` or `socks5://user:password@host:port`. It applies to Bitcoin and Ethereum API requests. Use `--api-url <API_URL>` to override the configured API URL for one run, `--timeout <SECONDS>` to set the request timeout (default `60`), and `--tls-no-verify` for APIs with self-signed certificates.

## Crypto Address Status

- **safe**: no public key is exposed
- **vulnerable**: a public key is exposed or the account has sent a transaction that exposed its key
- **unknown**: the check could not be completed, for example because an Electrum request failed

Exit codes: `0` when all checked addresses are safe, `1` if any is vulnerable, `2` if any result is unknown or invalid.

## Limitations

Electrum indexes history by output script. P2PK outputs that were mapped to a P2PKH address by blockchain.info are not indexed under that address by standard Electrum servers, so they are only detected if a transaction in the address's normal history also reveals the key. ETH uses `eth_getCode`, `eth_getTransactionCount`, and `eth_getBalance` through JSON-RPC, plus an address-history API to locate signed outgoing transactions for public-key recovery. Contract accounts are reported as unknown.

## Releasing (for keta maintainers)

1. Bump the version in `Cargo.toml` (and `Cargo.lock`) and add a matching section to `RELEASE-NOTES.md`.
2. Commit and merge to `main`.
3. Create and push the matching tag:

   ```sh
   git tag -s vX.Y.Z -m "keta vX.Y.Z"
   git push origin vX.Y.Z
   ```

4. In GitHub, open Actions → **New release** → **Run workflow**, pick the **Tags** tab, select `vX.Y.Z`, and run it.

The workflow builds Linux/macOS/Windows binaries and publishes the GitHub Release with versioned binaries, `SHA256SUMS.txt`, and the matching `RELEASE-NOTES.md` section as the description.


## License

MIT
