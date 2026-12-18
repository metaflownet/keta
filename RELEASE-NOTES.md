# Release Notes

## v0.0.1 (Dec 18, 2026)

Initial release.

- Check whether BTC and ETH addresses have an exposed public key.
- Report `safe`, `vulnerable`, or `unknown` per address, with address type, exposed public key, balance, and reason.
- Bitcoin: Electrum-based history scan for P2PKH, P2WPKH, P2SH, P2WSH, and Taproot addresses.
- Ethereum: JSON-RPC account probing (`eth_getCode`, `eth_getTransactionCount`, `eth_getBalance`) with EIP-7702 delegation handling.
- Multiple addresses per invocation, with per-address isolation.
- SOCKS5 proxy support (`--proxy`), custom API URL (`--api-url`), request timeout (`--timeout`), and `--tls-no-verify` for self-signed servers.
- Exit codes: `0` all safe, `1` any vulnerable, `2` unknown or input error.
