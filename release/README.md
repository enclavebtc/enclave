# Releases

The release that runs now is **13**. Everything needed to check it is in `13/`.

| File | What it is |
|---|---|
| `values.json` | every published fingerprint, for the fields on `/verify.html` |
| `docker-compose.yml` | the three containers, one image, pinned by digest |
| `app-compose.json` | the exact file the hardware measures: the compose above plus Phala's start script |

The compose hash is the sha256 of `app-compose.json`, nothing else:

```
sha256sum release/13/app-compose.json
```

It has to give `c82d8c6a0f0f2a71f2856f23bc500580428e97f289642596c6c18b7f2b7959ed`. The hardware signs the
same value, and the app contract on Ethereum allows it.

`docker-compose.yml` is written by a script from the image digest. To make it again:

```
NET=mainnet BACKUP_REPO=enclavebtc/enclave-backup \
PLATFORM_PUBKEY=035c44ef6bb4b608d028e79ca42939f5032e66743b426479a3741c58b3b5d6e737 \
phala/compose.sh ghcr.io/enclavebtc/enclave-tdx@sha256:7477c84332af275b3172d0cc8470c9af4b5cbfec1821193bc4abdc44e68e52c2
diff phala/docker-compose.yml release/13/docker-compose.yml
```

The names in `allowed_envs` are the only settings that can be changed without a new release: the
backup token, the registry login, the alert bot and `FIRST_START`. The enclave does not see them.

`mrtd` and `rtmr0` to `rtmr2` were read from the running machine, not computed here. They identify the
firmware, the machine's size and the dstack 0.6.7 system image. Phala's contract on Ethereum allows
that system image by its hash, `os_image_hash`. They change when the machine gets another size or
system version, while the code stays the same.

## Contracts on Ethereum

| | Address |
|---|---|
| App contract | `0x337EeedE6475C8Bb5a77AB35C35d9F9F48401d79` |
| Its owner, the timelock | `0xce8bc2b2b8fb465b9d373181626e33d9841f89e5` |
| The team wallet, which can only propose and cancel | `0x9c1B42A4468DA3B682Bfa39a3649880276d65A72` |

`node timelock/status.mjs` reads all of this from Ethereum and lists every waiting change.

## Proposed release 14 (wind-down)

Release 14 adds `ex_wind_down` (pays out only sats no account can claim) and `ex_sweep_all` (a
platform-key full sweep for a closed deployment where every account has the same owner). Source
commit `a7aa7ab0efb7f28386592dce6fe0948de276b51d`, image
`ghcr.io/enclavebtc/enclave-tdx@sha256:9b290ec8686995f9679fb7f2760900f636ee4551007842234f78ba7b846ce796`,
compose hash `1dabe92c814522c6167afef98e736e88a18712fa125e4f5145228a3375bc2da7` (the sha256 of
`14/app-compose.json`). Release 13 stays active until the release 14 timelock is executed.

## Every release the contract ever allowed

Releases 10 to 12 ran on 2026-12-22, before the timelock was installed. Their permission was taken
back the same day, so none of them can get the sealing key again.

| Release | Compose hash | Now |
|---|---|---|
| 10 | `40a9b8d8097a5c71779cf3e6e9aa5a13c7eca6bd5fda8bb08f4494f9495738de` | removed |
| 11 | `591a40f74dec5d9fbf5f8e05cec24554b931d93075f903b8e829db12cd171b51` | removed |
| 12 | `a598864e8b662fa7e45fcb7ec8d2ee31a9c16199479475e512b2468bf4f74aa5` | removed |
| 13 | `c82d8c6a0f0f2a71f2856f23bc500580428e97f289642596c6c18b7f2b7959ed` | allowed |
