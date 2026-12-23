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
- The platform key may call `ex_wind_down`, which pays out only sats no account can claim: platform
  fees, the buyback pot, the part of a market's reserve backed by burned tokens, and surplus. User
  balances, open orders, pending launch fees and the reserve for every token outside the market
  stay, so users can still sell and withdraw after it.
- The platform key may also call `ex_sweep_all`, which pays out every sat the enclave can spend
  (all account balances, market reserves, token UTXOs, and confirmed unclaimed deposits at listed
  deposit addresses) to one address and retires the enclave. It is a full wind-down for a closed
  deployment where every account has the same owner; after it nothing is left to claim or withdraw.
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
| `timelock/` | the contract that delays code changes, its tests, and a checker |
| `release/` | the fingerprints and the compose file of the running release |
| `vendor/rgb-lib/` | rgb-lib with one addition, marked `[Enclave patch]` |

## Check the running enclave

Release **13** runs now. Its fingerprints, compose file and contract addresses are in
[`release/`](release/README.md).

1. **The machine.** Open `/verify.html` on the app, or `web/verify.html` from this repository on your
   own disk, and ask for a proof. Your browser checks Intel's signature itself. Fill in the values from
   `release/13/values.json`.
2. **The lock.** `node timelock/status.mjs` reads from Ethereum who owns the app contract, how long a
   change waits, every release it ever allowed and every change that is waiting. Pass the address of
   your own Ethereum node to use that instead of a public one.
3. **The source.** Rebuild the image and compare it with the one the enclave runs. On an x86_64
   machine with Docker it takes about 15 minutes:

   ```
   BITCOIN_NETWORK=mainnet RELEASE=13 phala/build-image.sh enclave-tdx:mainnet-r13
   release/compare.sh 13
   ```

   The `verify` workflow in this repository does the same on GitHub's machines.

## Changing the code

The app contract on Ethereum decides which code may receive the enclave's sealing key. Its owner is
an OpenZeppelin TimelockController: a new version is proposed in public and has to wait before it can
run. `node timelock/status.mjs` shows how long. This applies to every change and has no end date.

`exchange.rs` also holds an older upgrade path for AWS Nitro (`ex_upgrade_*`). The gateway relays
none of those commands and the enclave publishes no port, so it cannot be used in this deployment.

## What you still trust

- Intel, for the hardware and its attestation keys.
- Phala's key service. Its contract on Ethereum (`0xd343a3f5593b93D8056aB5D60c433622d7D65a80`) is
  owned by a 2 of 3 multisig without a delay, which can allow another operating system image or
  change the service. The timelock protects you from us, not from that multisig.
- The team, to keep the machine running. If it is off, nobody can withdraw until it is back.
- That a proposed version is read by someone while it waits.

## Tests

```
cargo build --release
target/release/chain_rules                                        # header and proof rules, offline
LIVE_ESPLORA=https://mempool.space/api target/release/chain_rules # the same against mainnet
```

`ex_test`, `ex_ha` and `ex_upgrade` run the exchange end to end on a local regtest node.
Timelock: `cd timelock && forge build && anvil --port 8546 & node test.mjs`.

## License

See `LICENSE`. In short: read it, build it, test it, check the running enclave with it. Offering the
same service to others with it needs permission. Third-party parts keep their own licenses.
