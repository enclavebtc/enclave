# Enclave

A launchpad and exchange for RGB coins on Bitcoin L1. Balances, markets and liquidity are kept by a
program that runs inside an Intel TDX confidential machine. Trades settle at once in its ledger;
only deposits, launches and withdrawals touch the chain.

App and links: https://enclavebtc.fun

## What the code does and does not do

- The key that holds every deposit is made inside the enclave and never leaves it unsealed.
- Every command that spends a balance must be signed by that user's own key. The server that relays
  commands cannot forge, edit or replay one.
- There is no command to withdraw another user's balance or a market's liquidity. The full list is
  in the `match` on `cmd` in `src/pool/enclave/exchange.rs`.
- There is no withdrawal limit and no admin panel.
- The enclave follows the Bitcoin chain itself: it checks headers, work and merkle proofs, and
  credits a payment after 3 confirmations.
- After every command it checks that what it owes is covered by what it holds, coin by coin.

## Layout

| Path | What it is |
|---|---|
| `src/pool/enclave/exchange.rs` | balances, markets, deposits, withdrawals, the invariants |
| `src/pool/chain.rs` | the header chain and payment proofs |
| `src/pool/tdx.rs`, `src/pool/attest.rs` | hardware attestation |
| `src/bin/pool_enclave.rs` | the enclave program |
| `src/bin/pool_hostd.rs` | untrusted chain service |
| `src/bin/ex_app.rs`, `web/app/` | untrusted gateway and the web app |
| `web/verify.html` | the verification page, no libraries |
| `phala/` | reproducible image build and the deployed compose file |
| `timelock/` | the contract that delays code changes, and its tests |
| `vendor/rgb-lib/` | rgb-lib with one addition, marked `[Enclave patch]` |

## Check the running enclave

1. Open `/verify.html` on the app, or a copy of `web/verify.html` from this repository on your own
   disk, and ask for a proof. Your browser checks Intel's signature itself.
2. Compare the compose hash and the app id with the values in `release/`.
3. Rebuild the image from this source and compare its digest with the one in the compose file:

   ```
   BITCOIN_NETWORK=mainnet RELEASE=<n> phala/build-image.sh
   ```

4. On Ethereum, read the app contract: its owner, and every compose hash it ever allowed.

## Changing the code

The app contract on Ethereum decides which code may receive the enclave's sealing key. Its owner is
an OpenZeppelin TimelockController: a new version is proposed in public and can run 30 days later at
the earliest. This notice applies to every change and has no end date.

`exchange.rs` also holds an older upgrade path for AWS Nitro (`ex_upgrade_*`). The gateway relays
none of those commands and the enclave publishes no port, so it cannot be used in this deployment.

## What you still trust

- Intel, for the hardware and its attestation keys.
- Phala's key service. Its contract on Ethereum (`0xd343a3f5593b93D8056aB5D60c433622d7D65a80`) is
  owned by a 2 of 3 multisig without a delay, which can allow another operating system image or
  change the service. The timelock protects you from us, not from that multisig.
- The team, to keep the machine running. If it is off, nobody can withdraw until it is back.
- That a proposed version is read by someone during its 30 days.

## Tests

```
cargo build --release
target/release/chain_rules                                        # header and proof rules, offline
LIVE_ESPLORA=https://mempool.space/api target/release/chain_rules # the same against mainnet
```

`ex_test`, `ex_ha` and `ex_upgrade` run the exchange end to end on a local regtest node.
Timelock: `cd timelock && forge build && anvil --port 8546 & node test.mjs`.
