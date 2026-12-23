//! Enclave trading app: the gateway between browsers and the enclave, plus the web app in web/app/.
//!
//! What lives where:
//!   - money (balances, markets, fees, withdrawals): only in the enclave. Every command that moves
//!     money, a deposit credit included, is signed in the browser with the user's key; this server
//!     only relays it and cannot forge or edit one.
//!   - social data (coin name, picture, description, links, signed comments, trade history for
//!     charts): here, saved in APP_DATA/social.json.
//!   - the enclave's sealed snapshot: saved here after every change (APP_DATA/snapshot.json). It is
//!     encrypted with a key only KMS releases to the same enclave code; after an enclave restart
//!     this server hands it back (ex_kms_restore).
//!
//! Modes:
//!   dev  (no ENCLAVE_ADDR): starts its own local enclave on regtest, fresh each run.
//!   live (ENCLAVE_ADDR=127.0.0.1:7100): talks to a running Nitro enclave. Sets it up on first
//!        start (key, KMS, anchor, platform key) or restores it from the saved snapshot.
//!   DEV_TOOLS=1 (default on regtest): faucet and a block every 30 s while the mempool has txs.
//!
//! Env: APP_ADDR (127.0.0.1:8800), APP_DATA (data/app), APP_WEB (web/app), APP_NETWORK (regtest),
//!      MIN_CONF (1), BITCOIN_CLI, BITCOIN_DATADIR, INDEXER_URL (Electrum or Esplora for the issuer wallet; default tcp://127.0.0.1:50001),
//!      KMS_KEY_ID + KMS_REGION (live: real KMS, credentials from the instance role KMS_ROLE),
//!      PLATFORM_PUBKEY (account that gets the platform half of fees; regtest default: a dev key),
//!      ANCHOR (txid:vout of the first anchor when not on regtest).
//!
//! Monitoring: every minute the server checks the enclave, the node, the heartbeat, the heartbeat
//! fund, the books against the chain, waiting withdrawals and the saved snapshot. GET /api/health
//! answers 200, or 503 when something needs a person now (point an uptime monitor at it: that also
//! catches the whole server being down). With TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID set, problems
//! and their end are sent there, plus a daily summary. HEALTH_FUND_MIN (20000): heartbeat fund
//! level that warns.
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use rgb_lib::bitcoin::{
    absolute::LockTime,
    consensus::{deserialize, serialize},
    psbt::Psbt,
    secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1},
    transaction::Version,
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
};
use rgb_lib::keys::{generate_keys, restore_keys, WitnessVersion};
use rgb_lib::wallet::{DatabaseType, Online, RgbWalletOpsOffline, SinglesigKeys, Wallet, WalletData};
use rgb_lib::{AssetSchema, ContractId, FileContent as _};
use enclave_core::pool::chain::{public_apis, serve_host_chain, Bitcoind, Esplora, Source};
use enclave_core::pool::util::*;
use enclave_core::pool::wire;
use serde_json::{json, Value};

/// every coin: one billion tokens, all of them in the market at launch
const SUPPLY: u64 = 1_000_000_000;
/// starting market cap in sats (the market's virtual reserve)
// A new market's starting market cap in sats, about $2,000 when it was set (BTC near $47,000).
const START_CAP: u64 = 4_250_000;
const FAUCET_SATS: u64 = 1_000_000;
const BLOCK_EVERY: Duration = Duration::from_secs(30);
const MAX_COMMENT: usize = 500;
const MAX_IMAGE: usize = 200_000;
const MAX_CONNS: usize = 200;
const DEV_KMS_SECRET: &str = "6465762d6b6d732d7374616e642d696e2d666f722d7465737473";
/// Saving the enclave's snapshot. Held while writing, so two changes cannot leave the older one on
/// disk: `written` is the (epoch, seq) on disk; `failed` a newer one that could not be saved, and
/// why, retried every minute until it is.
struct SnapFile {
    written: (u64, u64),
    failed: Option<((u64, u64), String, String)>,
    /// the copy off this server (SNAPSHOT_COPY): the newest (epoch, seq) it holds, when the one on
    /// disk first was newer than that, and why the last try failed
    copied: (u64, u64),
    behind_since: Option<Instant>,
    copy_error: Option<String>,
}
static SNAP: Mutex<SnapFile> = Mutex::new(SnapFile { written: (0, 0), failed: None, copied: (0, 0), behind_since: None, copy_error: None });

/// The snapshot is the only copy of the enclave's key outside the enclave, and only the newest
/// one is of use (an older one holds an anchor that is already spent). So every one that reaches
/// the disk is also copied off this server: SNAPSHOT_COPY is a shell command that gets the file's
/// path as $1 (for example: aws s3 cp "$1" s3://bucket/snapshot.json). It is encrypted; whoever
/// holds a copy can do nothing with it. Runs in its own thread, newest only.
fn copy_snapshots(dir: String) {
    let Ok(cmd) = std::env::var("SNAPSHOT_COPY") else { return };
    // the snapshot already on the disk goes out first: after a restart nothing says the copy
    // off this server has it (the last copy may have failed), and no change may come for hours
    if let Some(v) = std::fs::read(format!("{dir}/snapshot.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
        let at = (v["epoch"].as_u64().unwrap_or(0), v["seq"].as_u64().unwrap_or(0));
        let mut f = SNAP.lock().unwrap();
        if at > f.written {
            f.written = at;
        }
        if f.written > f.copied {
            f.behind_since.get_or_insert_with(Instant::now);
        }
    }
    // A lone change goes out at once. Under steady trading one upload starts every `every`
    // seconds (the store may limit how often it takes one), unless a transaction is waiting for
    // its snapshot to be off this server: that one goes as soon as the last upload ended.
    let every = Duration::from_secs(env("SNAPSHOT_COPY_EVERY", "30").parse().unwrap_or(30));
    std::thread::spawn(move || {
        let mut last: Option<Instant> = None;
        loop {
        std::thread::sleep(Duration::from_millis(200));
        let (written, copied) = { let f = SNAP.lock().unwrap(); (f.written, f.copied) };
        if written <= copied {
            continue;
        }
        // nothing goes up before this machine knows the store holds nothing newer than its disk
        if !STORE_CHECKED.load(Ordering::Relaxed) {
            if STALE.load(Ordering::Relaxed) || !check_store(&dir).unwrap_or(false) {
                std::thread::sleep(Duration::from_secs(30));
                continue;
            }
        }
        let gap = if COPY_NOW.load(Ordering::Relaxed) > 0 { Duration::from_secs(2) } else { every };
        if last.is_some_and(|t| t.elapsed() < gap) {
            continue;
        }
        let started = Instant::now();
        last = Some(started);
        // a stable copy to hand out: the live file may be replaced while the command runs
        let out = format!("{dir}/snapshot.out.json");
        let r = (|| -> Result<(u64, u64)> {
            let body = std::fs::read(format!("{dir}/snapshot.json"))?;
            let v: Value = serde_json::from_slice(&body)?;
            let at = (v["epoch"].as_u64().unwrap_or(0), v["seq"].as_u64().unwrap_or(0));
            write_atomic(&out, &body)?;
            // the file's path is $1; a command that does not name it gets it as its last argument
            let line = if cmd.contains("$1") { cmd.clone() } else { format!("{cmd} \"$1\"") };
            let o = Command::new("sh").args(["-c", &line, "sh", &out]).output()?;
            if !o.status.success() {
                bail!("{}", String::from_utf8_lossy(&o.stderr).trim().chars().take(200).collect::<String>());
            }
            Ok(at)
        })();
        let mut f = SNAP.lock().unwrap();
        match r {
            Ok(at) => {
                f.copied = at;
                f.copy_error = None;
                // a newer one written while this one went out is behind only since this upload began
                f.behind_since = if f.written > at { Some(started) } else { None };
            }
            Err(e) => {
                f.copy_error = Some(e.to_string());
                drop(f);
                std::thread::sleep(Duration::from_secs(10));
            }
        }
        }
    });
}

/// How many transactions are waiting for their snapshot to be copied off this server.
static COPY_NOW: AtomicUsize = AtomicUsize::new(0);

/// A machine that was replaced (its disk thought lost) may come back. Its snapshot is older than
/// the one its successor put in the store, and its anchor is spent, so it can do no harm on the
/// chain; but its uploads would put that old snapshot over the newest one. So no machine uploads
/// before it has seen that the store holds nothing newer than the disk it started from.
static STORE_CHECKED: AtomicBool = AtomicBool::new(false);
/// The store holds a newer snapshot than this machine started from: another one took over.
static STALE: AtomicBool = AtomicBool::new(false);
/// (epoch, seq) of the snapshot this machine started from (before its own restore wrote more).
static START_LABEL: Mutex<(u64, u64)> = Mutex::new((0, 0));

/// Runs SNAPSHOT_FETCH for a file of the store: `path` replaces BACKUP_PATH (None: the
/// snapshot itself). Some(bytes) when the store holds the file, None when it is reachable and
/// holds none, an error when it could not be asked.
fn fetch_copy(dir: &str, path: Option<&str>, name: &str) -> Result<Option<Vec<u8>>> {
    let cmd = std::env::var("SNAPSHOT_FETCH").context("SNAPSHOT_FETCH is not set")?;
    let tmp = format!("{dir}/{name}.fetched.json");
    let _ = std::fs::remove_file(&tmp);
    let mut c = Command::new("sh");
    c.args(["-c", &cmd, "sh", &tmp]);
    if let Some(p) = path {
        c.env("BACKUP_PATH", p);
    }
    let o = c.output()?;
    match o.status.code() {
        Some(0) => {
            let b = std::fs::read(&tmp).context("SNAPSHOT_FETCH said the store has the file but wrote none")?;
            let _ = std::fs::remove_file(&tmp);
            Ok(Some(b))
        }
        Some(3) => Ok(None),
        _ => bail!("{}", String::from_utf8_lossy(&o.stderr).trim().chars().take(200).collect::<String>()),
    }
}

/// Ok(true): the store holds nothing newer than this machine's start. Ok(false): it could not be
/// asked (tried again before the first upload). An error: another machine took over.
fn check_store(dir: &str) -> Result<bool> {
    if std::env::var("SNAPSHOT_FETCH").is_err() {
        STORE_CHECKED.store(true, Ordering::Relaxed);
        return Ok(true);
    }
    let start = *START_LABEL.lock().unwrap();
    match fetch_copy(dir, None, "snapshot.check") {
        Ok(None) => {}
        Ok(Some(b)) => {
            let v: Value = serde_json::from_slice(&b).context("the snapshot in the store is not JSON")?;
            let at = (v["epoch"].as_u64().unwrap_or(0), v["seq"].as_u64().unwrap_or(0));
            if at > start {
                STALE.store(true, Ordering::Relaxed);
                bail!("the store holds snapshot {}.{}, newer than {}.{} this disk started from: another machine took over from this one. \
                       Keep this machine stopped; it would put an old snapshot over the newest", at.0, at.1, start.0, start.1);
            }
        }
        Err(e) => {
            eprintln!("could not compare the disk with the copy off this server ({e}); asked again before the first upload");
            return Ok(false);
        }
    }
    STORE_CHECKED.store(true, Ordering::Relaxed);
    Ok(true)
}

/// Where the gateway's own records go in the store: beside the snapshot.
fn records_path() -> Option<String> {
    let p = std::env::var("BACKUP_PATH").ok()?;
    Some(match p.rsplit_once('/') {
        Some((d, _)) => format!("{d}/gateway.json"),
        None => "gateway.json".into(),
    })
}

/// The gateway's own records: social.json (accounts and their deposit addresses, token deliveries
/// and deposits still under way, coins not launched yet, activity, profiles) and the coin issuer's
/// key. Not balances (those are in the snapshot), but losing them strands token transfers that
/// are on their way and the issuer's sats. The enclave seals them (ex_seal_data) and they follow
/// the snapshot to the same store, a lone change at once, then at most once per SNAPSHOT_COPY_EVERY.
static RECORDS_ERR: Mutex<Option<(Instant, String)>> = Mutex::new(None);
fn copy_records(dir: String, enc_addr: String) {
    let (Ok(cmd), Some(path)) = (std::env::var("SNAPSHOT_COPY"), records_path()) else { return };
    let every = Duration::from_secs(env("SNAPSHOT_COPY_EVERY", "30").parse().unwrap_or(30));
    std::thread::spawn(move || {
        let enc = Enc { addr: enc_addr, child: None };
        let stamp = |f: &str| std::fs::metadata(format!("{dir}/{f}")).and_then(|m| m.modified()).ok();
        let (mut sent, mut last): (Option<_>, Option<Instant>) = (None, None);
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if !STORE_CHECKED.load(Ordering::Relaxed) || last.is_some_and(|t| t.elapsed() < every) {
                continue;
            }
            let now = (stamp("social.json"), stamp("issuer.key"));
            if sent == Some(now) {
                continue;
            }
            let r = (|| -> Result<()> {
                let data = json!({
                    "social": std::fs::read_to_string(format!("{dir}/social.json")).unwrap_or_default(),
                    "issuer_key": std::fs::read_to_string(format!("{dir}/issuer.key")).unwrap_or_default().trim(),
                }).to_string();
                let sealed = enc.call(&json!({"cmd": "ex_seal_data", "data": data}))?;
                let out = format!("{dir}/gateway.out.json");
                write_atomic(&out, sealed.to_string().as_bytes())?;
                let line = if cmd.contains("$1") { cmd.clone() } else { format!("{cmd} \"$1\"") };
                let o = Command::new("sh").args(["-c", &line, "sh", &out]).env("BACKUP_PATH", &path).output()?;
                if !o.status.success() {
                    bail!("{}", String::from_utf8_lossy(&o.stderr).trim().chars().take(200).collect::<String>());
                }
                Ok(())
            })();
            last = Some(Instant::now());
            match r {
                Ok(()) => {
                    sent = Some(now);
                    *RECORDS_ERR.lock().unwrap() = None;
                }
                // before the anchor there is no key to seal with, and nothing worth keeping
                Err(e) if e.to_string().contains("no snapshot key") => {}
                Err(e) => {
                    let mut g = RECORDS_ERR.lock().unwrap();
                    let since = g.as_ref().map(|x| x.0).unwrap_or_else(Instant::now);
                    *g = Some((since, e.to_string()));
                }
            }
        }
    });
}

/// A new machine that took the snapshot from the store takes the gateway's records too, before
/// they are read.
fn fetch_records(cfg: &Cfg, enc: &Enc) -> Result<()> {
    let Some(path) = records_path() else { return Ok(()) };
    let Some(b) = fetch_copy(&cfg.data, Some(&path), "gateway").context("the gateway's records in the store could not be asked; not starting without them")? else {
        println!("the store holds no gateway records");
        return Ok(());
    };
    let sealed: Value = serde_json::from_slice(&b).context("the gateway's records in the store are not JSON")?;
    let data = enc.call(&json!({"cmd": "ex_open_data", "iv": sealed["iv"], "ct": sealed["ct"]}))?;
    let d: Value = serde_json::from_str(data["data"].as_str().unwrap_or(""))?;
    let social = d["social"].as_str().unwrap_or("");
    if !social.is_empty() {
        serde_json::from_str::<Value>(social).context("the gateway's records hold a social.json that does not read")?;
        write_atomic(&format!("{}/social.json", cfg.data), social.as_bytes())?;
    }
    let key = d["issuer_key"].as_str().unwrap_or("");
    let kf = format!("{}/issuer.key", cfg.data);
    if !key.is_empty() && !std::path::Path::new(&kf).exists() {
        write_atomic(&kf, key.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&kf, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    println!("took the gateway's records from the store ({} bytes of social data, issuer key: {})", social.len(), if key.is_empty() { "none" } else { "yes" });
    Ok(())
}

/// Before a transaction that spends the anchor goes to the network, the snapshot that holds it
/// should be off this server too: if this disk were lost right after, the older copy would hold a
/// spent anchor and be of no use. Waits for the copy, at most 20 s: a store that is away must not
/// hold withdrawals back (the health check already reports it).
fn wait_for_copy() {
    if std::env::var("SNAPSHOT_COPY").is_err() {
        return;
    }
    let target = SNAP.lock().unwrap().written;
    let t = Instant::now();
    COPY_NOW.fetch_add(1, Ordering::Relaxed);
    while SNAP.lock().unwrap().copied < target && t.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(100));
    }
    COPY_NOW.fetch_sub(1, Ordering::Relaxed);
}

/// The (epoch, seq) of the snapshot on the disk, if one is there and reads.
fn disk_label(dir: &str) -> Option<(u64, u64)> {
    let v: Value = serde_json::from_slice(&std::fs::read(format!("{dir}/snapshot.json")).ok()?).ok()?;
    Some((v["epoch"].as_u64()?, v["seq"].as_u64()?))
}

/// The enclave's state has to be on the disk before anything more is built on it or sent to the
/// network. It is not when a write failed, and also when this gateway stopped between the
/// enclave's answer and the write: a new process knows nothing of that. So the two are compared,
/// and the enclave is asked for its sealed state again when the disk is behind.
fn disk_caught_up(cfg: &Cfg, enc: &Enc) -> Result<()> {
    let st = enc.call(&json!({"cmd": "ex_status"}))?;
    if st["anchor"].is_null() && st["retired"].as_bool() != Some(true) {
        return Ok(()); // no snapshot exists before the anchor
    }
    let at = (st["epoch"].as_u64().unwrap_or(0), st["seq"].as_u64().unwrap_or(0));
    let disk = disk_label(&cfg.data);
    if disk.is_some_and(|d| d >= at) {
        return Ok(());
    }
    let snap = enc.call(&json!({"cmd": "ex_snapshot"}))?["snapshot"].clone();
    // What this process believes is on the disk gives way to what is really there. Read under the
    // lock every write holds: a request that wrote a newer one meanwhile is seen, and ours is then
    // skipped as the older one.
    {
        let mut f = SNAP.lock().unwrap();
        f.written = disk_label(&cfg.data).unwrap_or((0, 0));
    }
    write_snapshot(&cfg.data, &snap)?;
    eprintln!("the disk was behind the enclave ({disk:?} against {at:?}): its snapshot is written now");
    Ok(())
}

/// A fresh enclave and an empty disk: ask the copy off this server (SNAPSHOT_FETCH, a shell command
/// that writes the newest snapshot to the path in $1; exit 3 means the store is reachable and holds
/// none). True when a snapshot was put on the disk.
fn fetch_snapshot(cfg: &Cfg) -> Result<bool> {
    if std::env::var("SNAPSHOT_FETCH").is_err() {
        return Ok(false);
    }
    match fetch_copy(&cfg.data, None, "snapshot") {
        Ok(Some(body)) => {
            let v: Value = serde_json::from_slice(&body).context("the snapshot from the copy off this server is not JSON")?;
            if v["epoch"].as_u64().is_none() || v["seq"].as_u64().is_none() || !v["kms"].is_object() {
                bail!("the file from the copy off this server is not a snapshot");
            }
            write_atomic(&format!("{}/snapshot.json", cfg.data), &body)?;
            println!("no snapshot on this disk: took snapshot {}.{} from the copy off this server", v["epoch"], v["seq"]);
            Ok(true)
        }
        Ok(None) => {
            println!("no snapshot on this disk, and the copy off this server holds none");
            Ok(false)
        }
        Err(e) => bail!("no snapshot on this disk, and the copy off this server could not be asked ({e}). Not starting: a new key must never be made while an old snapshot may exist"),
    }
}

fn write_snapshot(dir: &str, snap: &Value) -> Result<()> {
    let at = (snap["epoch"].as_u64().unwrap_or(0), snap["seq"].as_u64().unwrap_or(0));
    let mut f = SNAP.lock().unwrap();
    // the one it replaces stays beside it (same file, second name) until the next change
    let (cur, prev) = (format!("{dir}/snapshot.json"), format!("{dir}/snapshot.prev.json"));
    // a newer one is already on disk. The very first snapshot (a new key, before the anchor) is
    // epoch 0 seq 0: it must still be written, or a restart before the anchor loses the key
    if at <= f.written && std::path::Path::new(&cur).exists() {
        return Ok(());
    }
    if std::path::Path::new(&cur).exists() {
        let _ = std::fs::remove_file(&prev);
        let _ = std::fs::hard_link(&cur, &prev);
    }
    match write_atomic(&cur, snap.to_string().as_bytes()) {
        Ok(()) => {
            f.written = at;
            f.behind_since.get_or_insert_with(Instant::now);
            if f.failed.as_ref().is_some_and(|x| x.0 <= at) {
                f.failed = None;
            }
            Ok(())
        }
        Err(e) => {
            // two writes may fail out of order: the newer one is the one to retry
            if f.failed.as_ref().map_or(true, |x| x.0 <= at) {
                f.failed = Some((at, snap.to_string(), e.to_string()));
            }
            Err(e)
        }
    }
}

fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}
/// The node's fee estimate for a confirmation within about an hour, in sat/vB (1..=500; 2 when it has none yet).
fn fee_rate_now() -> u64 {
    cli(&["estimatesmartfee", "6"]).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v["feerate"].as_f64()).map(|btc_kvb| ((btc_kvb * 1e8).round() / 1e3).ceil() as u64).unwrap_or(2).clamp(1, 500)
}
// Sizes of the two transactions that issue a coin (vbytes, rounded up): the one that makes the
// issuer's UTXO for it, and the one that moves the whole supply to the creator's deposit address
// (P2WPKH in, seal of up to P2TR size plus the 32-byte commitment out: about 165 vB).
const ISSUE_UTXO_VSIZE: u64 = 200;
const ISSUE_MOVE_VSIZE: u64 = 180;
/// What launching a coin costs its creator: the network cost of its on-chain token,
/// the sats that sit on the token's output plus both transactions' fees at `rate`.
fn launch_fee(rate: u64) -> u64 {
    SEAL_SATS + (ISSUE_UTXO_VSIZE + ISSUE_MOVE_VSIZE) * rate
}

/// CHAIN_API: public chain APIs instead of a node of our own. A list of Esplora-style URLs
/// separated by commas, or "public" for the built-in list of this network. Unset: bitcoin-cli.
fn chain_api_list() -> Option<String> {
    let v = std::env::var("CHAIN_API").ok().filter(|s| !s.trim().is_empty())?;
    Some(if v.trim() == "public" { public_apis(&env("APP_NETWORK", "regtest")).to_string() } else { v })
}
fn chain_api() -> Option<&'static Esplora> {
    static API: std::sync::OnceLock<Option<Esplora>> = std::sync::OnceLock::new();
    API.get_or_init(|| chain_api_list().map(|l| Esplora::new(&l))).as_ref()
}
/// A question to the chain, asked the way bitcoin-cli is: answered by the public chain APIs
/// when CHAIN_API is set, else by our node. The node's own wallets (regtest dev tools) always
/// go to the node.
fn cli(args: &[&str]) -> Result<String> {
    if let Some(api) = chain_api() {
        if !args[0].starts_with('-') && !matches!(args[0], "loadwallet" | "createwallet") {
            // short arguments are numbers and flags, long ones (ids, raw transactions) are text
            let params: Vec<Value> = args[1..].iter()
                .map(|a| if a.len() <= 12 || a.starts_with('[') { serde_json::from_str(a).unwrap_or_else(|_| (*a).into()) } else { (*a).into() }).collect();
            return match api.rpc(args[0], &params) {
                Ok(Value::String(s)) => Ok(s),
                Ok(v) => Ok(v.to_string()),
                Err((_, m)) => bail!("chain API, {}: {m}", args[0]),
            };
        }
    }
    node_cli(args)
}
/// "pending" (waiting in the mempool), "confirmed", or "unknown" (not seen, or the chain cannot be asked now)
fn tx_state(txid: &str) -> &'static str {
    if let Some(api) = chain_api() {
        return match api.rpc("txstatus", &[txid.into()]) {
            Ok(v) if v["confirmed"] == true => "confirmed",
            Ok(v) if v["known"] == true => "pending",
            _ => "unknown",
        };
    }
    if cli(&["getmempoolentry", txid]).is_ok() {
        "pending"
    } else if cli(&["getrawtransaction", txid]).is_ok() {
        "confirmed"
    } else {
        "unknown"
    }
}
fn node_cli(args: &[&str]) -> Result<String> {
    let out = Command::new(env("BITCOIN_CLI", "bitcoin-cli")).arg(format!("-datadir={}", env("BITCOIN_DATADIR", "data/bitcoind"))).args(args).output()?;
    if !out.status.success() {
        bail!("bitcoin-cli {:?}: {}", args.first(), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}
fn get_tx(txid: &Txid) -> Result<Transaction> {
    Ok(deserialize(&hex_decode(&cli(&["getrawtransaction", &txid.to_string()])?)?)?)
}
/// A tx the issuer wallet just broadcast through its indexer: our node may not have it yet.
/// Wait a little for it, else take it from the indexer and hand it to our node, which needs it
/// anyway before it accepts the tx that spends it.
// The price of one BTC in dollars, only to show market caps and volumes in $ beside sats.
// Nothing is priced or settled in dollars. Three public sources, the first sane answer wins;
// a price older than an hour is not shown and the pages fall back to sats alone.
static BTC_USD: Mutex<Option<(f64, Instant)>> = Mutex::new(None);
fn refresh_price() {
    let sources: [(&str, &[&str]); 3] = [
        ("https://mempool.space/api/v1/prices", &["USD"]),
        ("https://mempool.emzy.de/api/v1/prices", &["USD"]),
        ("https://api.coinbase.com/v2/prices/BTC-USD/spot", &["data", "amount"]),
    ];
    for (url, path) in sources {
        let Ok(out) = Command::new("curl").args(["-sfS", "--max-time", "8", url]).output() else { continue };
        let Ok(mut v) = serde_json::from_slice::<Value>(&out.stdout) else { continue };
        for k in path {
            v = v.get_mut(*k).map(Value::take).unwrap_or(Value::Null);
        }
        let usd = v.as_f64().or_else(|| v.as_str().and_then(|t| t.parse().ok())).unwrap_or(0.0);
        if out.status.success() && usd > 1000.0 && usd < 10_000_000.0 {
            *BTC_USD.lock().unwrap() = Some((usd, Instant::now()));
            return;
        }
    }
}
fn btc_usd() -> Value {
    match *BTC_USD.lock().unwrap() {
        Some((usd, at)) if at.elapsed() < Duration::from_secs(3600) => json!(usd),
        _ => Value::Null,
    }
}

fn get_tx_or_indexer(txid: &Txid) -> Result<Transaction> {
    for _ in 0..10 {
        if let Ok(t) = get_tx(txid) {
            return Ok(t);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let url = host_indexer();
    if !url.starts_with("http") {
        return get_tx(txid);
    }
    let out = Command::new("curl").args(["-sfS", "--max-time", "20", &format!("{}/tx/{txid}/hex", url.trim_end_matches('/'))]).output()?;
    if !out.status.success() {
        bail!("transaction {txid} is not on our node or the indexer yet, try again in a minute");
    }
    let hex = String::from_utf8(out.stdout)?.trim().to_string();
    let tx: Transaction = deserialize(&hex_decode(&hex)?)?;
    if tx.compute_txid() != *txid {
        bail!("the indexer gave another transaction for {txid}");
    }
    let _ = cli(&["sendrawtransaction", &hex]);
    Ok(tx)
}
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}
/// Replace a file so that a crash at any moment leaves either the old content or the new, whole:
/// the new content is on disk (fsync) before it takes the name, and the rename itself is on disk
/// (fsync of the folder) before this returns. Each write has its own temp file.
fn write_atomic(path: &str, data: &[u8]) -> Result<()> {
    static N: AtomicUsize = AtomicUsize::new(0);
    let tmp = format!("{path}.{}.{}.tmp", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
    let done = (|| -> Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        if let Some(dir) = std::path::Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

struct Enc {
    addr: String,
    child: Option<Child>,
}
impl Drop for Enc {
    fn drop(&mut self) {
        if let Some(c) = &mut self.child {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
impl Enc {
    fn call(&self, req: &Value) -> Result<Value> {
        let v = wire::call_keep(&self.addr, req)?;
        if let Some(e) = v["error"].as_str() {
            bail!("{e}");
        }
        Ok(v)
    }
}

#[derive(Default)]
struct Social {
    /// per coin: name, ticker, picture, description, links, time
    meta: HashMap<String, Value>,
    /// every trade, oldest first
    trades: Vec<Value>,
    comments: HashMap<String, Vec<Value>>,
    /// registered accounts (a signed request, see /api/register), with their deposit address and
    /// script: the addresses the node watches for deposits
    users: HashMap<String, (String, String)>,
    /// deposit addresses already handed to the node's watch-only wallet
    watched: HashSet<String>,
    /// outputs that carry a new coin's supply: never offered as a BTC deposit
    token_ops: HashSet<String>,
    credited: HashSet<String>,
    /// per user: deposits and withdrawals
    activity: HashMap<String, Vec<Value>>,
    comment_nonces: HashMap<String, u64>,
    /// per user: public profile (name, bio, picture coin, when the name last changed)
    profiles: HashMap<String, Value>,
    /// per user: a coin issued on Bitcoin whose market is not open yet (it waits for a block and
    /// for the creator's signature). Kept here, not in the browser, so any device can finish it.
    launches: HashMap<String, Value>,
    /// per user: BTC outputs at their deposit address the owner has not credited yet
    waiting: HashMap<String, Vec<Value>>,
    /// token withdrawals to an RGB invoice whose proxy has not taken the transfer yet: retried
    /// until it does (the tokens are already on their way; the wallet needs this to see them)
    deliveries: Vec<Value>,
    /// token deposits from RGB wallets: one per invoice, from "waiting" (no transfer at the
    /// proxy yet) to "sent" (acked, waiting for its block), then "credited" or "refused"
    incoming: Vec<Value>,
    /// batch txs (by the txid they last had) whose older version was mined: their refunds are shown
    settled: HashSet<String>,
}

struct Cfg {
    dev_tools: bool,
    network: String,
    min_conf: u64,
    data: String,
    web: String,
    kms: Option<(String, String)>,
    /// the RGB proxy put in deposit invoices (wallets reach it to hand over their transfer)
    proxy: Option<String>,
    /// CLIENT_IPS=shared: every client arrives from one address (dstack's gateway relays bytes and
    /// names nobody), so a limit per address would be one bucket for everybody
    shared_ips: bool,
}

/// Requests per key (IP or account) in a sliding window.
#[derive(Default)]
struct Limits(HashMap<String, Vec<Instant>>);
impl Limits {
    /// Would `allow` refuse? Records nothing: for work that should count only when it succeeds.
    fn full(&mut self, key: &str, max: usize, window: Duration) -> bool {
        self.0.get_mut(key).map_or(false, |v| {
            v.retain(|t| t.elapsed() < window);
            v.len() >= max
        })
    }
    fn allow(&mut self, key: String, max: usize, window: Duration) -> bool {
        let v = self.0.entry(key).or_default();
        v.retain(|t| t.elapsed() < window);
        if v.len() >= max {
            return false;
        }
        v.push(Instant::now());
        true
    }
}

struct App {
    cfg: Cfg,
    enc: Enc,
    social: Mutex<Social>,
    dirty: AtomicBool,
    issuer: Mutex<(Wallet, Online)>,
    platform: String,
    last_block: Mutex<Instant>,
    limits: Mutex<Limits>,
    conns: AtomicUsize,
    /// deposit addresses of accounts that never registered: worked out when asked, kept only here
    seen: Mutex<HashMap<String, (String, String)>>,
    /// the enclave takes the launch fee before a coin is issued (ex_launch_pay); an older enclave
    /// takes it when the market opens
    prepay: bool,
    /// coins being issued right now, creator -> ticker: one at a time per creator, and no two
    /// with the same ticker, also while the slow issuing runs
    issuing: Mutex<HashMap<String, String>>,
    /// sats the enclave keeps from every BTC deposit for the heartbeat fund (0: an older enclave)
    deposit_fee: u64,
    /// the node's watch-only wallet that finds deposits (None: dev mode, which scans the UTXO set,
    /// or public chain APIs, which are asked per account)
    watch: Option<String>,
    /// public chain APIs: when each account's deposit address was last looked at
    scanned: Mutex<HashMap<String, Instant>>,
    /// public chain APIs: where the health check's sample of enclave UTXOs goes on next
    utxo_cursor: AtomicUsize,
    /// the last health check: {ok, critical, problems, checked_at}
    health: Mutex<(Value, Instant)>,
}

/// Hand a token transfer to the receiver's proxy: any of the invoice's endpoints will do.
fn deliver(d: &Value) -> Result<()> {
    let consignment = hex_decode(d["consignment"].as_str().unwrap_or(""))?;
    let vout = d["vout"].as_u64().map(|v| v as u32);
    let mut last = anyhow!("the invoice names no proxy");
    for e in d["endpoints"].as_array().cloned().unwrap_or_default() {
        match post_consignment(e.as_str().unwrap_or(""), d["recipient_id"].as_str().unwrap_or(""), d["txid"].as_str().unwrap_or(""), vout, &consignment) {
            Ok(()) => return Ok(()),
            Err(err) => last = err,
        }
    }
    Err(last)
}

/// How long a deposit invoice waits for its transfer (the enclave makes them valid 3 days).
const INVOICE_LIFE_MS: u64 = 3 * 86_400_000;

/// One problem the monitor found. `key` stays the same while the problem lasts.
fn problem(key: &str, level: &str, msg: String) -> Value {
    json!({"key": key, "level": level, "msg": msg})
}

/// Send `text` to Telegram (TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID); always also to the log.
fn notify(text: &str) {
    eprintln!("ALERT {text}");
    // set but empty (as an unused compose variable is) counts as not set
    let set = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let (Some(token), Some(chat)) = (set("TELEGRAM_BOT_TOKEN"), set("TELEGRAM_CHAT_ID")) else { return };
    // through curl's config on stdin: the token never shows in the process list
    let q = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
    let conf = format!("url = \"https://api.telegram.org/bot{}/sendMessage\"\ndata-urlencode = \"chat_id={}\"\ndata-urlencode = \"text={}\"\n",
                       q(&token), q(&chat), q(text));
    let child = Command::new("curl").args(["-s", "-m", "15", "-o", "/dev/null", "-K", "-"])
        .stdin(std::process::Stdio::piped()).spawn();
    if let Ok(mut c) = child {
        if let Some(mut i) = c.stdin.take() {
            let _ = i.write_all(conf.as_bytes());
        }
        let _ = c.wait();
    }
}

fn verify_signed(r: &Value) -> Result<String> {
    let pk = PublicKey::from_str(r["user"].as_str().context("user")?)?;
    let sig = Signature::from_compact(&hex_decode(r["sig"].as_str().context("sig")?)?)?;
    Secp256k1::new().verify_ecdsa(&Message::from_digest(ex_message(r)), &sig, &pk).map_err(|_| anyhow!("signature does not match"))?;
    Ok(pk.to_string())
}

/// Temporary credentials of the instance role, from the EC2 metadata service (IMDSv2).
fn imds_creds() -> Result<Value> {
    let ask = |req: String| -> Result<String> {
        let mut s = TcpStream::connect_timeout(&"169.254.169.254:80".parse()?, Duration::from_secs(3))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(req.as_bytes())?;
        let mut out = String::new();
        s.read_to_string(&mut out)?;
        let (head, body) = out.split_once("\r\n\r\n").context("imds: bad reply")?;
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            bail!("imds: {}", head.lines().next().unwrap_or(""));
        }
        Ok(body.to_string())
    };
    let token = ask("PUT /latest/api/token HTTP/1.1\r\nHost: 169.254.169.254\r\nX-aws-ec2-metadata-token-ttl-seconds: 300\r\nConnection: close\r\n\r\n".into())?;
    let role = env("KMS_ROLE", "pool-host");
    let c: Value = serde_json::from_str(&ask(format!(
        "GET /latest/meta-data/iam/security-credentials/{role} HTTP/1.1\r\nHost: 169.254.169.254\r\nX-aws-ec2-metadata-token: {}\r\nConnection: close\r\n\r\n",
        token.trim()
    ))?)?;
    Ok(json!({"akid": c["AccessKeyId"], "secret": c["SecretAccessKey"], "token": c["Token"]}))
}

impl App {
    /// KMS arguments for ex_kms_init / ex_kms_restore: the real service, or the dev stand-in
    fn kms_args(cfg: &Cfg) -> Result<Value> {
        Ok(match &cfg.kms {
            Some((region, key)) => json!({"region": region, "key_id": key, "creds": imds_creds()?}),
            None => json!({"region": "dev"}),
        })
    }

    /// A command that changes the enclave's state: keep the sealed snapshot it returns, and do
    /// not pass it on to the browser.
    fn mutate(&self, req: &Value) -> Result<Value> {
        save_snapshot(&self.cfg, &self.enc, req)
    }

    /// Everything that needs a person. `deep` also checks every enclave UTXO against the chain.
    /// A batch tx was replaced and an older version of it reached a block: the enclave gives the
    /// people added later their sats back (ex_settle). Show it in their activity, and move everyone
    /// else in that batch to the txid that was mined.
    fn settle_batches(&self, rebatched: bool) {
        if rebatched {
            if let Err(e) = self.mutate(&json!({"cmd": "ex_settle"})) {
                eprintln!("settle: {e}");
            }
        }
        let Ok(list) = self.enc.call(&json!({"cmd": "ex_refunds"})) else { return };
        let list = list.as_array().cloned().unwrap_or_default();
        let mut so = self.social.lock().unwrap();
        let mut groups: Vec<(String, String)> = vec![];
        for x in &list {
            let (r, m) = (x["replaced"].as_str().unwrap_or("").to_string(), x["mined"].as_str().unwrap_or("").to_string());
            if !so.settled.contains(&r) && !groups.iter().any(|g| g.0 == r) {
                groups.push((r, m));
            }
        }
        if groups.is_empty() {
            return;
        }
        for (replaced, mined) in groups {
            let mut back: HashMap<String, usize> = HashMap::new();
            for x in list.iter().filter(|x| x["replaced"] == replaced.as_str()) {
                *back.entry(x["user"].as_str().unwrap_or("").to_string()).or_default() += 1;
            }
            for (user, acts) in so.activity.iter_mut() {
                let mut n = back.get(user).copied().unwrap_or(0);
                for a in acts.iter_mut().rev().filter(|a| a["txid"] == replaced.as_str()) {
                    if n > 0 {
                        a["returned"] = true.into();
                        n -= 1;
                    } else {
                        a["txid"] = mined.clone().into();
                    }
                }
            }
            eprintln!("batch {replaced}: an older version {mined} was mined; {} later withdrawals given back", back.values().sum::<usize>());
            so.settled.insert(replaced);
        }
        drop(so);
        self.touch();
    }

    fn check_health(&self, deep: bool) -> Vec<Value> {
        let mut p = vec![];
        let st = match self.enc.call(&json!({"cmd": "ex_status"})) {
            Ok(v) => v,
            Err(e) => return vec![problem("enclave", "critical", format!("enclave not answering: {e}"))],
        };
        self.settle_batches(st["rebatched"] == true);
        let mut failed = unsaved(&self.cfg);
        if failed.is_none() {
            failed = disk_caught_up(&self.cfg, &self.enc).err().map(|e| e.to_string());
        }
        if let Some(e) = &failed {
            p.push(problem("snapshot", "critical", format!("snapshot not saved ({e}): trading and withdrawals are paused until it is; a restart now would lose the latest changes")));
        }
        {
            let f = SNAP.lock().unwrap();
            if std::env::var("SNAPSHOT_COPY").is_err() {
                if self.cfg.network != "regtest" {
                    p.push(problem("backup", "warning", "no copy of the snapshot leaves this server (SNAPSHOT_COPY is not set): losing this disk loses every balance".into()));
                }
            } else if STALE.load(Ordering::Relaxed) {
                p.push(problem("backup", "critical", "another machine took over from this one (the store holds a newer snapshot): keep this one stopped".into()));
            } else if f.behind_since.is_some_and(|t| t.elapsed() > Duration::from_secs(120)) {
                p.push(problem("backup", "critical", format!("the snapshot copy off this server is {} changes behind{}", f.written.1.saturating_sub(f.copied.1),
                    f.copy_error.as_ref().map(|e| format!(": {e}")).unwrap_or_default())));
            }
            if let Some((since, e)) = RECORDS_ERR.lock().unwrap().as_ref().filter(|x| x.0.elapsed() > Duration::from_secs(300)) {
                p.push(problem("records", "warning", format!("the gateway's records have not reached the store for {} min: {e}", since.elapsed().as_secs() / 60)));
            }
            // the whole state is sealed again on every change: watch its size
            let mb = std::fs::metadata(format!("{}/snapshot.json", self.cfg.data)).map(|m| m.len()).unwrap_or(0) / 2 / (1 << 20);
            let warn: u64 = env("HEALTH_STATE_MB", "40").parse().unwrap_or(40);
            if mb >= warn {
                p.push(problem("state", if mb >= 4 * warn { "critical" } else { "warning" }, format!("the enclave's state is {mb} MB (warning at {warn}): find out what is growing")));
            }
        }
        // the node
        match cli(&["getbestblockhash"]).and_then(|h| cli(&["getblockheader", &h])).and_then(|s| Ok(serde_json::from_str::<Value>(&s)?)) {
            Err(e) => p.push(problem("node", "critical", if chain_api().is_some() { format!("no chain API is answering: {e}") } else { format!("bitcoind not answering: {e}") })),
            Ok(h) => {
                let age = (now_ms() / 1000).saturating_sub(h["time"].as_u64().unwrap_or(0));
                if self.cfg.network != "regtest" && age > 90 * 60 {
                    p.push(problem("stale", "warning", format!("no new block for {} min (the enclave stops trading at 180)", age / 60)));
                }
                let node = h["height"].as_u64().unwrap_or(0);
                let enc = st["tip"].as_u64().unwrap_or(0);
                if node > enc + 2 {
                    p.push(problem("behind", "warning", format!("the enclave's chain view is {} blocks behind the node", node - enc)));
                }
            }
        }
        // the heartbeat (a retired enclave has no anchor to spend and nothing to heartbeat)
        if st["retired"].as_bool() != Some(true) {
            let (every, late) = (st["heartbeat"][0].as_u64().unwrap_or(6), st["heartbeat"][1].as_u64().unwrap_or(12));
            if let (Some(tip), Some(e)) = (st["tip"].as_u64(), st["exposed_since"].as_u64()) {
                let age = tip.saturating_sub(e);
                if age >= late {
                    p.push(problem("heartbeat", "critical", format!("trading paused: changes from {age} blocks ago are not anchored (heartbeat not getting into blocks)")));
                } else if age >= every + 3 {
                    p.push(problem("heartbeat", "warning", format!("heartbeat late: oldest unanchored change is {age} blocks old, trading stops at {late}")));
                }
            }
            if st["restored"].as_bool() == Some(true) {
                p.push(problem("restored", "warning", "started from a snapshot: trading waits until a heartbeat is in a block".into()));
            }
            if let Ok(f) = self.enc.call(&json!({"cmd": "ex_heartbeat_fund"})) {
                let min: u64 = env("HEALTH_FUND_MIN", "20000").parse().unwrap_or(20_000);
                let sats = f["sats"].as_u64().unwrap_or(0);
                if sats < min {
                    p.push(problem("fund", "warning", format!("heartbeat fund low: {sats} sats (below {min}); top up {}", f["address"].as_str().unwrap_or("?"))));
                }
            }
        }
        // the books, and each enclave UTXO on chain (mempool included: change of a waiting withdrawal counts)
        match self.enc.call(&json!({"cmd": "ex_summary"})) {
            Err(e) => p.push(problem("books", "critical", format!("books: {e}"))),
            Ok(s) if deep => {
                let held = |s: &Value| -> Vec<(String, u64)> {
                    s["utxos"].as_array().into_iter().flatten().filter_map(|u| Some((u["outpoint"].as_str()?.to_string(), u["sats"].as_u64()?))).collect()
                };
                let api = chain_api().is_some();
                let missing = |list: &[(String, u64)]| -> Vec<(String, u64)> {
                    list.iter().filter(|(op, sats)| {
                        let Some((txid, vout)) = op.split_once(':') else { return true };
                        match cli(&["gettxout", txid, vout, "true"]) {
                            // the public APIs cannot be asked right now: that says nothing about the output
                            Err(_) if api => false,
                            got => got.ok().and_then(|o| serde_json::from_str::<Value>(&o).ok()).and_then(|o| o["value"].as_f64()).map(|b| (b * 1e8).round() as u64) != Some(*sats),
                        }
                    }).cloned().collect()
                };
                let mut all = held(&s);
                if api && all.len() > 30 {
                    // public APIs: 30 outputs a round, the next 30 the round after
                    let from = self.utxo_cursor.fetch_add(30, Ordering::Relaxed) % all.len();
                    all.rotate_left(from);
                    all.truncate(30);
                }
                let first = missing(&all);
                // a withdrawal may have spent one in between: only what is still held and still missing counts
                if !first.is_empty() {
                    if let Ok(s2) = self.enc.call(&json!({"cmd": "ex_summary"})) {
                        let still: Vec<(String, u64)> = held(&s2).into_iter().filter(|u| first.contains(u)).collect();
                        for (op, sats) in missing(&still) {
                            p.push(problem(&format!("utxo:{op}"), "critical", format!("enclave UTXO {op} ({sats} sats) is spent, missing or different on chain")));
                        }
                    }
                }
            }
            Ok(_) => {}
        }
        // token transfers a proxy has not taken yet: try again
        let todo = std::mem::take(&mut self.social.lock().unwrap().deliveries);
        let had = !todo.is_empty();
        let mut left = vec![];
        for mut d in todo {
            match deliver(&d) {
                Ok(()) => eprintln!("delivered token transfer {} to its proxy", d["txid"]),
                Err(e) => {
                    d["tries"] = (d["tries"].as_u64().unwrap_or(0) + 1).into();
                    let hours = (now_ms().saturating_sub(d["t"].as_u64().unwrap_or(0))) / 3_600_000;
                    if hours >= 1 {
                        p.push(problem(&format!("dl:{}", d["txid"]), "warning", format!("token transfer {} not delivered to its proxy for {hours} h: {e}", d["txid"])));
                    }
                    left.push(d);
                }
            }
        }
        if had {
            // new ones may have been added meanwhile: keep them too
            let mut so = self.social.lock().unwrap();
            left.append(&mut so.deliveries);
            so.deliveries = left;
            drop(so);
            self.touch();
        }
        // waiting withdrawals: put back any the mempool dropped (any host may rebroadcast a signed tx)
        if let Some(pend) = self.enc.call(&json!({"cmd": "ex_pending"})).ok().filter(|_| failed.is_none()) {
            for w in pend.as_array().cloned().unwrap_or_default() {
                let txid = w["txid"].as_str().unwrap_or("").to_string();
                if let Some(api) = chain_api() {
                    match api.rpc("txstatus", &[txid.clone().into()]) {
                        // cannot be asked now, or in a block already (the enclave sees that by itself)
                        Err(_) => continue,
                        Ok(v) if v["confirmed"] == true => continue,
                        Ok(v) if v["known"] == true => {
                            let hours = v["time"].as_u64().map(|t| (now_ms() / 1000).saturating_sub(t) / 3600).unwrap_or(0);
                            if hours >= 6 {
                                p.push(problem(&format!("slow:{txid}"), "warning", format!("withdrawal {txid} waiting {hours} h in the mempool (its owner can speed it up)")));
                            }
                            continue;
                        }
                        Ok(_) => {}
                    }
                }
                match cli(&["getmempoolentry", &txid]).and_then(|s| Ok(serde_json::from_str::<Value>(&s)?)) {
                    Ok(m) => {
                        let hours = (now_ms() / 1000).saturating_sub(m["time"].as_u64().unwrap_or(0)) / 3600;
                        if hours >= 6 {
                            p.push(problem(&format!("slow:{txid}"), "warning", format!("withdrawal {txid} waiting {hours} h in the mempool (its owner can speed it up)")));
                        }
                    }
                    Err(_) => match { wait_for_copy(); cli(&["sendrawtransaction", w["tx"].as_str().unwrap_or("")]) } {
                        Ok(_) => eprintln!("rebroadcast withdrawal {txid}"),
                        Err(e) => p.push(problem(&format!("wd:{txid}"), "critical", format!("withdrawal {txid} is not in the mempool and could not be rebroadcast: {e}"))),
                    },
                }
            }
        }
        p
    }

    /// Deposits from RGB wallets: take each transfer the sender left at the proxy, have the enclave
    /// check it, and ack (the wallet then broadcasts) or nack (it does not); once the tx has its
    /// confirmations, the enclave credits it. Nothing here can credit anything by itself.
    fn poll_incoming(&self) {
        let list = self.social.lock().unwrap().incoming.clone();
        let mut changed = vec![];
        for (i, x) in list.iter().enumerate() {
            let status = x["status"].as_str().unwrap_or("");
            let (user, slot) = (x["user"].as_str().unwrap_or(""), x["slot"].as_u64().unwrap_or(0));
            let (ep, rid) = (x["endpoint"].as_str().unwrap_or(""), x["recipient_id"].as_str().unwrap_or(""));
            let mut y = x.clone();
            match status {
                "waiting" if now_ms().saturating_sub(x["t"].as_u64().unwrap_or(0)) > INVOICE_LIFE_MS => {
                    y["status"] = "expired".into();
                }
                "waiting" => match proxy_get_consignment(ep, rid) {
                    Ok(Some((history, txid, vout))) => {
                        let vout = vout.unwrap_or(0);
                        let check = self.enc.call(&json!({"cmd": "ex_check_token_deposit", "user": user, "slot": slot,
                                                          "history": hex_encode(&history), "txid": txid, "vout": vout}));
                        let ack = check.is_ok();
                        if let Err(e) = proxy_post_ack(ep, rid, ack) {
                            eprintln!("incoming {rid}: ack failed, retrying: {e}");
                            continue;
                        }
                        match check {
                            Ok(c) => {
                                y["status"] = "sent".into();
                                y["contract"] = c["contract"].clone();
                                y["tokens"] = c["tokens"].clone();
                                y["txid"] = txid.into();
                                y["vout"] = vout.into();
                                y["history"] = hex_encode(&history).into();
                            }
                            Err(e) => {
                                y["status"] = "refused".into();
                                y["reason"] = e.to_string().into();
                            }
                        }
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        eprintln!("incoming {rid}: {e}");
                        continue;
                    }
                },
                "sent" => {
                    let txid = x["txid"].as_str().unwrap_or("");
                    let conf = cli(&["getrawtransaction", txid, "true"]).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok())
                        .and_then(|v| v["confirmations"].as_u64()).unwrap_or(0);
                    if conf < self.cfg.min_conf.max(1) {
                        continue;
                    }
                    let op = format!("{txid}:{}", x["vout"]);
                    match self.mutate(&json!({"cmd": "ex_deposit_token", "user": user, "slot": slot, "outpoint": op, "history": x["history"]})) {
                        Ok(out) => {
                            y["status"] = "credited".into();
                            y["tokens"] = out["tokens"].clone();
                            y.as_object_mut().map(|o| o.remove("history"));
                            self.social.lock().unwrap().activity.entry(user.to_string()).or_default()
                                .push(json!({"t": now_ms(), "kind": "token deposit", "txid": txid, "contract": out["contract"], "tokens": out["tokens"]}));
                        }
                        // the enclave sees blocks a little after the node: try again on the next round
                        Err(e) if e.to_string().contains("not proven") || e.to_string().contains("no new block") => continue,
                        Err(e) => {
                            eprintln!("incoming {op}: {e}");
                            y["status"] = "refused".into();
                            y["reason"] = e.to_string().into();
                        }
                    }
                }
                _ => continue,
            }
            changed.push((i, y));
        }
        if changed.is_empty() {
            return;
        }
        let mut so = self.social.lock().unwrap();
        for (i, y) in changed {
            // match by slot: the list only grows, so the index still points at the same entry
            if so.incoming.get(i).is_some_and(|x| x["slot"] == y["slot"]) {
                so.incoming[i] = y;
            }
        }
        drop(so);
        self.touch();
    }

    fn touch(&self) {
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// An account's deposit address and script. Asking stores nothing: any public key has one,
    /// and anyone can ask for any key.
    fn user(&self, pk: &str) -> Result<(String, String)> {
        PublicKey::from_str(pk).map_err(|_| anyhow!("bad account key"))?;
        if let Some(u) = self.social.lock().unwrap().users.get(pk) {
            return Ok(u.clone());
        }
        if let Some(u) = self.seen.lock().unwrap().get(pk) {
            return Ok(u.clone());
        }
        let d = self.enc.call(&json!({"cmd": "ex_deposit_address", "user": pk}))?;
        let u = (d["address"].as_str().context("address")?.to_string(), d["script"].as_str().context("script")?.to_string());
        let mut seen = self.seen.lock().unwrap();
        if seen.len() >= 20_000 {
            seen.clear();
        }
        seen.insert(pk.to_string(), u.clone());
        Ok(u)
    }

    /// Make `pk` an account of this exchange: from now on the node watches its deposit address.
    /// Only the key's owner can ask (the caller checked their signature), a few new ones per
    /// address an hour: every account is one more address to watch, for good.
    fn register(&self, pk: &str, ip: &str) -> Result<(String, String)> {
        if let Some(u) = self.social.lock().unwrap().users.get(pk) {
            return Ok(u.clone());
        }
        let max = if self.cfg.network == "regtest" { 100_000 } else { 30 };
        self.limit_ip("register", ip, max, 40, Duration::from_secs(3600), "new accounts")?;
        let u = self.user(pk)?;
        self.watch_addresses(&[u.0.clone()], None)?;
        let mut so = self.social.lock().unwrap();
        so.users.insert(pk.to_string(), u.clone());
        so.watched.insert(u.0.clone());
        drop(so);
        self.touch();
        Ok(u)
    }

    /// Accounts the watch-only wallet does not know yet: those from before it existed, or all of
    /// them after the node lost its wallet. The node looks back through the blocks for what they
    /// were already paid: from WATCH_SINCE (unix time) if set, else from the exchange's first day.
    fn watch_existing(&self) {
        if self.watch.is_none() {
            return;
        }
        let (addrs, first): (Vec<String>, u64) = {
            let so = self.social.lock().unwrap();
            let first = so.meta.values().filter_map(|m| m["t"].as_u64()).chain(so.trades.iter().filter_map(|t| t["t"].as_u64())).min().unwrap_or(now_ms());
            (so.users.values().map(|u| u.0.clone()).filter(|a| !so.watched.contains(a)).collect(), first / 1000)
        };
        if addrs.is_empty() {
            return;
        }
        let since = std::env::var("WATCH_SINCE").ok().and_then(|s| s.parse().ok()).unwrap_or(first.saturating_sub(14 * 86400));
        eprintln!("watching {} deposit addresses the node did not know (looking back to unix time {since}; this can take a while)", addrs.len());
        match self.watch_addresses(&addrs, Some(since)) {
            Ok(()) => {
                self.social.lock().unwrap().watched.extend(addrs);
                self.touch();
            }
            Err(e) => eprintln!("watching deposit addresses: {e} (tried again at the next start; their deposits are not seen until then)"),
        }
    }

    /// Hand deposit addresses to the node's watch-only wallet. `since` (unix time) makes the node
    /// look through the blocks from then on for payments that are already there; None: from now.
    fn watch_addresses(&self, addrs: &[String], since: Option<u64>) -> Result<()> {
        let Some(w) = &self.watch else { return Ok(()) };
        for part in addrs.chunks(200) {
            let mut reqs = vec![];
            for a in part {
                let d: Value = serde_json::from_str(&cli(&["getdescriptorinfo", &format!("addr({a})")])?)?;
                reqs.push(json!({"desc": d["descriptor"], "timestamp": since.map(Value::from).unwrap_or("now".into())}));
            }
            let out: Value = serde_json::from_str(&cli(&[&format!("-rpcwallet={w}"), "-rpcclienttimeout=0", "importdescriptors", &Value::Array(reqs).to_string()])?)?;
            if let Some(bad) = out.as_array().into_iter().flatten().find(|r| r["success"] != true) {
                bail!("the node did not take a deposit address to watch: {}", bad["error"]["message"].as_str().unwrap_or("?"));
            }
        }
        Ok(())
    }

    fn markets(&self) -> Result<Vec<Value>> {
        Ok(self.enc.call(&json!({"cmd": "ex_markets"}))?.as_array().cloned().unwrap_or_default())
    }

    fn coin_view(&self, m: &Value, so: &Social) -> Value {
        let cid = m["contract"].as_str().unwrap_or("");
        let (v, r, t) = (m["virtual_sats"].as_u64().unwrap_or(0), m["real_sats"].as_u64().unwrap_or(0), m["tokens"].as_u64().unwrap_or(1));
        let price = (v + r) as f64 / t.max(1) as f64;
        let day = now_ms().saturating_sub(86_400_000);
        let trades: Vec<&Value> = so.trades.iter().filter(|x| x["contract"] == cid).collect();
        let vol: u64 = trades.iter().filter(|x| x["t"].as_u64().unwrap_or(0) >= day).map(|x| x["sats"].as_u64().unwrap_or(0)).sum();
        let open = trades.iter().find(|x| x["t"].as_u64().unwrap_or(0) >= day).map(|x| x["price_before"].as_f64().unwrap_or(price)).unwrap_or(price);
        let mut c = so.meta.get(cid).cloned().unwrap_or(json!({"ticker": m["ticker"], "name": m["ticker"]}));
        c["id"] = cid.into();
        c["creator"] = m["creator"].clone();
        c["price"] = price.into();
        c["mcap"] = ((price * SUPPLY as f64) as u64).into();
        c["liquidity"] = r.into();
        c["burned"] = m["burned"].clone();
        c["virtual"] = v.into();
        c["pool_tokens"] = t.into();
        c["supply"] = SUPPLY.into();
        c["volume24"] = vol.into();
        c["change24"] = (if open > 0.0 { (price / open - 1.0) * 100.0 } else { 0.0 }).into();
        c["trades"] = trades.len().into();
        c["last_trade"] = trades.last().map(|x| x["t"].clone()).unwrap_or(Value::Null);
        c["creator_fees"] = m["creator_fees"].clone();
        c["replies"] = so.comments.get(cid).map(|v| v.len()).unwrap_or(0).into();
        c
    }

    /// A limit per client address: `max` for each. Where clients share one address the same bucket
    /// would let one client use up everybody's share, so there it becomes a ceiling for all of
    /// them, `all` times higher: it stops a flood and leaves room for real use.
    fn limit_ip(&self, name: &str, ip: &str, max: usize, all: usize, window: Duration, what: &str) -> Result<()> {
        let (key, max) = self.per_ip(name, ip, max, all);
        self.limit(key, max, window, what)
    }
    fn per_ip(&self, name: &str, ip: &str, max: usize, all: usize) -> (String, usize) {
        if self.cfg.shared_ips { (format!("{name}:*"), max.saturating_mul(all)) } else { (format!("{name}:{ip}"), max) }
    }

    fn limit(&self, key: String, max: usize, window: Duration, what: &str) -> Result<()> {
        if !self.limits.lock().unwrap().allow(key, max, window) {
            bail!("too many {what}, try again later");
        }
        Ok(())
    }

    fn limit_peek(&self, key: &str, max: usize, window: Duration, what: &str) -> Result<()> {
        if self.limits.lock().unwrap().full(key, max, window) {
            bail!("too many {what}, try again later");
        }
        Ok(())
    }

    /// What the account's page shows of its waiting launch: no history, no picture.
    fn launch_summary(l: &Value) -> Value {
        let txid = l["outpoint"].as_str().unwrap_or("").split(':').next().unwrap_or("").to_string();
        let conf = cli(&["getrawtransaction", &txid, "true"]).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v["confirmations"].as_u64()).unwrap_or(0);
        json!({"ticker": l["ticker"], "name": l["meta"]["name"], "txid": txid, "first": l["first"], "t": l["t"],
               "launch_fee": l["launch_fee"].as_u64().unwrap_or(0).max(l["paid"].as_u64().unwrap_or(0)), "confirmations": conf})
    }

    fn api(&self, ip: &str, method: &str, route: &str, query: &str, body: &[u8]) -> Result<Value> {
        let q = |k: &str| query.split('&').find_map(|kv| kv.strip_prefix(&format!("{k}="))).map(unescape);
        let b = || -> Result<Value> { Ok(serde_json::from_slice(body)?) };
        if method == "POST" {
            self.limit_ip("post", ip, 120, 50, Duration::from_secs(60), "requests")?;
        }
        match (method, route) {
            ("GET", "/api/info") => {
                let st = self.enc.call(&json!({"cmd": "ex_status"}))?;
                let info = self.enc.call(&json!({"cmd": "info"}))?;
                let left = BLOCK_EVERY.saturating_sub(self.last_block.lock().unwrap().elapsed()).as_secs();
                let pending = cli(&["getmempoolinfo"]).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).map(|v| v["size"].clone()).unwrap_or(0.into());
                Ok(json!({"network": self.cfg.network, "dev": self.cfg.dev_tools, "faucet": self.cfg.dev_tools, "signed": info["signed"],
                    "height": match cli(&["getblockcount"]).ok().and_then(|h| h.parse::<u64>().ok()) { Some(h) => h.into(), None if chain_api().is_some() => info["tip"].clone(), None => bail!("the node is not answering") }, "enclave_tip": info["tip"], "min_conf": self.cfg.min_conf,
                    "measurement": st["measurement"], "platform": self.platform, "supply": SUPPLY, "start_cap": START_CAP, "launch_fee": launch_fee(fee_rate_now()), "launch_prepay": self.prepay, "deposit_fee": self.deposit_fee, "now": now_ms(), "buyback": st["buyback"],
                    "fee_bps": FEE_BPS as u64, "pool": info["pool_pubkey"], "btc_usd": btc_usd(),
                    "heartbeat_fund": self.enc.call(&json!({"cmd": "ex_heartbeat_fund"})).ok(), "next_block_in": if self.cfg.dev_tools { json!(left) } else { Value::Null },
                    "mempool": pending, "faucet_sats": FAUCET_SATS}))
            }
            ("GET", "/api/coins") => {
                let ms = self.markets()?;
                let so = self.social.lock().unwrap();
                let mut coins: Vec<Value> = ms.iter().map(|m| self.coin_view(m, &so)).collect();
                coins.sort_by_key(|c| std::cmp::Reverse(c["created"].as_u64().unwrap_or(0)));
                let recent: Vec<Value> = so.trades.iter().rev().take(30).cloned().collect();
                Ok(json!({"coins": coins, "recent": recent}))
            }
            ("GET", "/api/coin") => {
                let id = q("id").context("id")?;
                let m = self.markets()?.into_iter().find(|m| m["contract"] == id.as_str()).context("no such coin")?;
                let users: Vec<String> = self.social.lock().unwrap().users.keys().cloned().collect();
                let mut holders = vec![];
                for u in users {
                    let bal = self.enc.call(&json!({"cmd": "ex_balance", "user": u}))?;
                    if let Some(n) = bal["tokens"][&id].as_u64().filter(|n| *n > 0) {
                        holders.push(json!({"user": u, "tokens": n}));
                    }
                }
                holders.sort_by_key(|h| std::cmp::Reverse(h["tokens"].as_u64().unwrap_or(0)));
                holders.truncate(100);
                let so = self.social.lock().unwrap();
                let mut c = self.coin_view(&m, &so);
                c["history"] = so.trades.iter().filter(|x| x["contract"] == id.as_str()).cloned().collect::<Vec<_>>().into();
                c["holders"] = holders.into();
                c["comments"] = so.comments.get(&id).cloned().unwrap_or_default().into();
                Ok(c)
            }
            ("GET", "/api/me") => {
                let user = q("user").context("user")?;
                let (address, _) = self.user(&user)?;
                let bal = self.enc.call(&json!({"cmd": "ex_balance", "user": user}))?;
                let ms = self.markets()?;
                self.scan_user(&user, q("scan").as_deref() == Some("1"));
                let mut acts = self.social.lock().unwrap().activity.get(&user).cloned().unwrap_or_default();
                for a in acts.iter_mut().filter(|a| a["txid"].is_string()) {
                    let mut state = if a["returned"] == true { "returned" } else { tx_state(a["txid"].as_str().unwrap()) };
                    // a transaction this app sent moments ago may not have reached the API that is asked yet
                    if state == "unknown" && now_ms().saturating_sub(a["t"].as_u64().unwrap_or(0)) < 600_000 {
                        state = "pending";
                    }
                    a["status"] = state.into();
                }
                let launch = self.social.lock().unwrap().launches.get(&user).cloned().map(|l| Self::launch_summary(&l));
                let so = self.social.lock().unwrap();
                let holdings: Vec<Value> = bal["tokens"].as_object().map(|o| o.iter().filter_map(|(cid, n)| {
                    let m = ms.iter().find(|m| m["contract"] == cid.as_str())?;
                    Some(json!({"coin": self.coin_view(m, &so), "tokens": n}))
                }).collect()).unwrap_or_default();
                let created: Vec<Value> = ms.iter().filter(|m| m["creator"] == user.as_str()).map(|m| self.coin_view(m, &so)).collect();
                let orders: Vec<Value> = bal["orders"].as_array().into_iter().flatten().map(|o| {
                    let mut o = o.clone();
                    o["ticker"] = ms.iter().find(|m| m["contract"] == o["contract"]).map(|m| m["ticker"].clone()).unwrap_or(Value::Null);
                    o
                }).collect();
                Ok(json!({"user": user, "sats": bal["sats"], "address": address, "holdings": holdings, "created": created, "orders": orders,
                    // false: this key never registered, so nothing watches its deposit address yet
                    "watched": so.users.contains_key(&user),
                    "launch": launch,
                    "waiting": so.waiting.get(&user).cloned().unwrap_or_default(),
                    "incoming": so.incoming.iter().filter(|x| x["user"] == user.as_str()).rev().take(20).map(|x| {
                        let mut x = x.clone();
                        x.as_object_mut().map(|o| o.remove("history"));
                        x
                    }).collect::<Vec<_>>(),
                    "activity": acts.into_iter().rev().collect::<Vec<_>>(), "is_platform": user == self.platform}))
            }
            ("GET", "/api/reserves") => {
                let s = self.enc.call(&json!({"cmd": "ex_summary"}))?;
                let st = self.enc.call(&json!({"cmd": "ex_status"}))?;
                let p = if self.platform.is_empty() { json!({"sats": 0}) } else { self.enc.call(&json!({"cmd": "ex_balance", "user": self.platform}))? };
                Ok(json!({"summary": s, "status": st, "platform": self.platform, "platform_sats": p["sats"]}))
            }
            // Read-only plan for the one-shot full wind-down: every confirmed UTXO at every known
            // account's deposit address. The platform key signs the list into `ex_sweep_all`, and
            // the enclave checks each output against its owner's deposit key on chain.
            ("GET", "/api/sweep_plan") => {
                let api = chain_api().context("sweep plan needs CHAIN_API")?;
                let mut users: HashMap<String, String> = self.social.lock().unwrap().users.iter().map(|(u, (a, _))| (u.clone(), a.clone())).collect();
                {
                    let so = self.social.lock().unwrap();
                    for u in so.profiles.keys().chain(so.activity.keys()).chain(so.waiting.keys()).chain(so.launches.keys()) {
                        if PublicKey::from_str(u).is_ok() { users.entry(u.clone()).or_insert_with(String::new); }
                    }
                    for x in so.incoming.iter().chain(so.deliveries.iter()) {
                        if let Some(u) = x["user"].as_str().filter(|u| PublicKey::from_str(u).is_ok()) { users.entry(u.to_string()).or_insert_with(String::new); }
                    }
                    for t in &so.trades {
                        if let Some(u) = t["user"].as_str().filter(|u| PublicKey::from_str(u).is_ok()) { users.entry(u.to_string()).or_insert_with(String::new); }
                    }
                    for cs in so.comments.values() {
                        for c in cs {
                            if let Some(u) = c["user"].as_str().filter(|u| PublicKey::from_str(u).is_ok()) { users.entry(u.to_string()).or_insert_with(String::new); }
                        }
                    }
                }
                for u in self.seen.lock().unwrap().keys() {
                    if PublicKey::from_str(u).is_ok() { users.entry(u.clone()).or_insert_with(String::new); }
                }
                if PublicKey::from_str(&self.platform).is_ok() {
                    users.entry(self.platform.clone()).or_insert_with(String::new);
                }
                let mut resolved: Vec<(String, String)> = vec![];
                for (u, a) in users {
                    let addr = if a.is_empty() { self.user(&u)?.0 } else { a };
                    resolved.push((u, addr));
                }
                resolved.sort();
                let accounts = resolved.len();
                let mut deposits = vec![];
                for (u, addr) in resolved {
                    let list = api.rpc("addressutxos", &[addr.clone().into()]).map_err(|(_, e)| anyhow!("sweep plan: {addr}: {e}"))?;
                    for utxo in list.as_array().into_iter().flatten() {
                        if utxo["confirmations"].as_u64().unwrap_or(0) < 1 { continue; }
                        let (Some(txid), Some(vout), Some(sats)) = (utxo["txid"].as_str(), utxo["vout"].as_u64(), utxo["value"].as_u64()) else { continue };
                        deposits.push(json!({"user": u, "address": addr, "outpoint": format!("{txid}:{vout}"), "sats": sats}));
                    }
                }
                let sats: u64 = deposits.iter().filter_map(|d| d["sats"].as_u64()).sum();
                Ok(json!({"deposits": deposits, "accounts": accounts, "sats": sats}))
            }
            // An account is a key; this makes it one of this exchange's, so its deposits are found.
            // Signed by the key, so nobody can register keys that are not theirs. Asking again is free.
            ("POST", "/api/register") => {
                let r = b()?;
                if r["cmd"] != "register" {
                    bail!("not a register request");
                }
                let user = verify_signed(&r)?;
                let (address, _) = self.register(&user, &ip)?;
                Ok(json!({"address": address, "watched": true}))
            }
            ("POST", "/api/faucet") => {
                if !self.cfg.dev_tools {
                    bail!("no faucet on this network");
                }
                let user = b()?["user"].as_str().context("user")?.to_string();
                self.limit_ip("faucet", ip, 5, 20, Duration::from_secs(3600), "faucet requests")?;
                self.limit(format!("faucet:{user}"), 5, Duration::from_secs(3600), "faucet requests")?;
                let (address, script) = self.register(&user, &ip)?;
                let txid = Txid::from_str(&cli(&["-rpcwallet=miner", "sendtoaddress", &address, &format!("{:.8}", FAUCET_SATS as f64 / 1e8)])?)?;
                let vout = get_tx(&txid)?.output.iter().position(|o| hex_encode(o.script_pubkey.as_bytes()) == script).context("faucet output")?;
                self.block()?;
                let op = OutPoint::new(txid, vout as u32).to_string();
                Ok(json!({"outpoint": op, "sats": FAUCET_SATS}))
            }
            // Signed by the creator: it spends the issuer's sats and reserves the ticker for them.
            // The coin is issued on Bitcoin now; its market opens with ex_launch once that is in a block.
            ("POST", "/api/issue") => {
                let r = b()?;
                let req = &r["req"];
                if req["cmd"] != "issue" {
                    bail!("not an issue request");
                }
                let user = verify_signed(req)?;
                let ticker = req["ticker"].as_str().context("ticker")?.to_string();
                let name = req["name"].as_str().context("name")?.trim().to_string();
                let first = req["first"].as_u64().unwrap_or(0);
                let nonce = req["nonce"].as_u64().context("nonce")?;
                if ticker.len() < 2 || ticker.len() > 8 || !ticker.starts_with(|c: char| c.is_ascii_uppercase()) || !ticker.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
                    bail!("ticker: 2 to 8 capital letters or digits, starting with a letter");
                }
                if name.is_empty() || name.len() > 40 || !name.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                    bail!("name: 1 to 40 plain characters");
                }
                {
                    let so = self.social.lock().unwrap();
                    if nonce <= so.comment_nonces.get(&user).copied().unwrap_or(0) {
                        bail!("replayed request");
                    }
                    if let Some(l) = so.launches.get(&user) {
                        bail!("your coin {} is still waiting for its confirmation: one launch at a time", l["ticker"].as_str().unwrap_or(""));
                    }
                    if so.launches.values().any(|l| l["ticker"] == ticker.as_str()) {
                        bail!("ticker {ticker} is taken");
                    }
                    // taken for the whole time the coin is being issued (it takes seconds): a second
                    // request in that time, from this creator or for this ticker, is refused here
                    let mut busy = self.issuing.lock().unwrap();
                    if busy.contains_key(&user) {
                        bail!("your coin is being issued: one launch at a time");
                    }
                    if busy.values().any(|t| *t == ticker) {
                        bail!("ticker {ticker} is taken");
                    }
                    busy.insert(user.clone(), ticker.clone());
                }
                struct Busy<'a>(&'a App, String);
                impl Drop for Busy<'_> {
                    fn drop(&mut self) {
                        self.0.issuing.lock().unwrap().remove(&self.1);
                    }
                }
                let _busy = Busy(self, user.clone());
                if self.markets()?.iter().any(|m| m["ticker"] == ticker.as_str()) {
                    bail!("ticker {ticker} is taken");
                }
                // counted only when a coin was really issued: a failed try costs the creator nothing
                let ((kip, kip_max), kuser) = (self.per_ip("issue", ip, 6, 50), format!("issue:{user}"));
                self.limit_peek(&kip, kip_max, Duration::from_secs(3600), "new coins")?;
                self.limit_peek(&kuser, 3, Duration::from_secs(3600), "new coins")?;
                let (_, script) = self.user(&user)?;
                // the creator pays the issuing cost from their balance: check it before spending ours
                let rate = fee_rate_now();
                let fee = launch_fee(rate);
                let have = self.enc.call(&json!({"cmd": "ex_balance", "user": user}))?["sats"].as_u64().unwrap_or(0);
                if have < fee + first {
                    bail!("launching costs about {fee} sats (the network cost of the coin's token at {rate} sat/vB){}; your balance is {have} sats",
                        if first > 0 { format!(" plus your first buy of {first} sats") } else { String::new() });
                }
                // The creator pays first, inside the enclave, with their signature: issuing spends
                // our own sats on Bitcoin, and a coin that is issued and then dropped is paid for.
                let mut paid = 0;
                if self.prepay {
                    let pay = &r["pay"];
                    if pay["cmd"] != "ex_launch_pay" || pay["user"] != user.as_str() {
                        bail!("the launch fee payment is missing: reload the page and try again");
                    }
                    paid = pay["fee"].as_u64().context("fee")?;
                    if paid < fee {
                        bail!("the network fee went up: launching now costs {fee} sats. Try again");
                    }
                    if paid > fee + fee / 2 {
                        bail!("the launch fee went down to {fee} sats. Try again");
                    }
                    if have < paid + first {
                        bail!("launching costs {paid} sats plus your first buy of {first} sats; your balance is {have} sats");
                    }
                    self.mutate(pay)?;
                }
                let iss = match self.issue(&ticker, &name, &script, rate) {
                    Ok(i) => i,
                    Err(e) => {
                        // nothing was made: the fee goes back
                        if paid > 0 {
                            if let Err(r) = self.mutate(&json!({"cmd": "ex_launch_settle", "user": user, "refund": true})) {
                                eprintln!("LAUNCH FEE NOT RETURNED to {user} ({paid} sats): {r}");
                                bail!("the coin could not be issued ({e}) and your launch fee of {paid} sats could not be returned right now. It is held for you, not lost: contact us");
                            }
                        }
                        return Err(e);
                    }
                };
                let _ = self.limit(kip, kip_max, Duration::from_secs(3600), "new coins");
                let _ = self.limit(kuser, 3, Duration::from_secs(3600), "new coins");
                let m = &r["meta"];
                let image = m["image"].as_str().filter(|s| s.starts_with("data:image/") && s.len() <= MAX_IMAGE);
                let clip = |k: &str, n: usize| m[k].as_str().map(|s| s.chars().take(n).collect::<String>()).unwrap_or_default();
                let link = |k: &str| m["links"][k].as_str().filter(|s| s.starts_with("https://") && s.len() < 200).map(|s| s.to_string());
                let launch = json!({"ticker": ticker, "outpoint": iss["outpoint"], "history": iss["history"], "blinding": iss["blinding"],
                    // paid ahead: the launch itself names no fee
                    "virtual_sats": iss["virtual_sats"], "launch_fee": if self.prepay { json!(0) } else { iss["launch_fee"].clone() }, "paid": paid, "first": first, "t": now_ms(),
                    "meta": {"name": name, "description": clip("description", 600), "image": image,
                             "links": {"web": link("web"), "x": link("x"), "telegram": link("telegram")}}});
                let sum = Self::launch_summary(&launch);
                {
                    let mut so = self.social.lock().unwrap();
                    so.comment_nonces.insert(user.clone(), nonce);
                    if paid > 0 {
                        so.activity.entry(user.clone()).or_default().push(json!({"t": now_ms(), "kind": "coin launch", "ticker": ticker, "sats": paid, "status": "paid"}));
                    }
                    so.launches.insert(user, launch);
                }
                // on disk before the creator hears of it: the launch must outlive a restart
                self.touch();
                self.save();
                Ok(json!({"launch": sum}))
            }
            ("GET", "/api/launch_status") => {
                let user = q("user").context("user")?;
                let so = self.social.lock().unwrap();
                Ok(json!({"launch": so.launches.get(&user).map(Self::launch_summary)}))
            }
            // everything ex_launch needs, for the creator's browser to sign
            ("GET", "/api/launch") => {
                let user = q("user").context("user")?;
                let so = self.social.lock().unwrap();
                Ok(json!({"launch": so.launches.get(&user)}))
            }
            // the creator gives a waiting launch up (the token stays on Bitcoin, unused)
            ("POST", "/api/launch_drop") => {
                let r = b()?;
                if r["cmd"] != "launch_drop" {
                    bail!("not a launch drop");
                }
                let user = verify_signed(&r)?;
                let nonce = r["nonce"].as_u64().context("nonce")?;
                {
                    let mut so = self.social.lock().unwrap();
                    if nonce <= so.comment_nonces.get(&user).copied().unwrap_or(0) {
                        bail!("replayed request");
                    }
                    so.comment_nonces.insert(user.clone(), nonce);
                }
                // the coin was issued: its fee, paid ahead, is spent
                let paid = self.social.lock().unwrap().launches.get(&user).is_some_and(|l| l["paid"].as_u64().unwrap_or(0) > 0);
                if paid {
                    if let Err(e) = self.mutate(&json!({"cmd": "ex_launch_settle", "user": user, "refund": false})) {
                        if !e.to_string().contains("no paid launch") {
                            return Err(e);
                        }
                    }
                }
                self.social.lock().unwrap().launches.remove(&user);
                self.touch();
                self.save();
                Ok(json!({"dropped": true}))
            }
            ("POST", "/api/token_invoice") => {
                let r = b()?;
                let user = r["user"].as_str().context("user")?.to_string();
                self.user(&user)?;
                self.limit_ip("inv", ip, 30, 100, Duration::from_secs(3600), "invoices")?;
                let proxy = self.cfg.proxy.clone().context("receiving from RGB wallets is not set up here (PROXY_URL)")?;
                let slot = enclave_core::pool::util::random_u64() >> 11; // stays exact in JSON
                let mut req = json!({"cmd": "ex_token_invoice", "user": user, "slot": slot, "endpoints": [proxy]});
                if let Some(c) = r["contract"].as_str().filter(|c| !c.is_empty()) {
                    req["contract"] = c.into();
                }
                if let Some(n) = r["amount"].as_u64().filter(|n| *n > 0) {
                    req["amount"] = n.into();
                }
                let inv = self.enc.call(&req)?;
                let x = json!({"t": now_ms(), "user": user, "slot": slot, "contract": req["contract"], "amount": req["amount"],
                               "invoice": inv["invoice"], "recipient_id": inv["recipient_id"], "endpoint": proxy, "status": "waiting"});
                self.social.lock().unwrap().incoming.push(x.clone());
                self.touch();
                Ok(x)
            }
            // a command signed by the platform key: the enclave checks the
            // signature, so the host only relays it and saves the snapshot like any change
            ("POST", "/api/platform") => {
                let req = b()?;
                let cmd = req["cmd"].as_str().context("cmd")?.to_string();
                if cmd != "ex_set_buyback" && cmd != "ex_wind_down" && cmd != "ex_sweep_all" {
                    bail!("command not relayed: {cmd}");
                }
                self.limit_ip("platform", ip, 10, 50, Duration::from_secs(3600), "platform commands")?;
                let mut out = self.mutate(&req)?;
                if cmd == "ex_wind_down" || cmd == "ex_sweep_all" {
                    if let Some(tx) = out["tx"].as_str() {
                        wait_for_copy();
                        let sent = cli(&["sendrawtransaction", tx]);
                        out["broadcast"] = sent.is_ok().into();
                        if let Err(e) = sent {
                            out["warning"] = format!("signed but not yet accepted by the network: {e}").into();
                        }
                    }
                }
                self.touch();
                Ok(out)
            }
            ("POST", "/api/send") => {
                let r = b()?;
                let req = r["req"].clone();
                let cmd = req["cmd"].as_str().context("cmd")?.to_string();
                const ALLOWED: &[&str] = &["ex_buy", "ex_sell", "ex_limit", "ex_cancel", "ex_launch", "ex_withdraw_btc", "ex_withdraw_token", "ex_bump", "ex_credit_btc"];
                if !ALLOWED.contains(&cmd.as_str()) {
                    bail!("command not relayed: {cmd}");
                }
                let user = req["user"].as_str().context("user")?.to_string();
                if cmd == "ex_launch" && req["virtual_sats"].as_u64() != Some(START_CAP) {
                    bail!("every market starts at {START_CAP} sats: drop this launch and make the coin again");
                }
                if cmd == "ex_launch" {
                    // only a coin issued here, at the fee it was quoted: the creator's browser signs
                    // the launch, so nothing in it is taken on trust
                    let so = self.social.lock().unwrap();
                    let l = so.launches.get(&user).filter(|l| l["outpoint"] == req["outpoint"]).context("no coin of yours is waiting to launch here")?;
                    if req["launch_fee"].as_u64().unwrap_or(0) != l["launch_fee"].as_u64().unwrap_or(0) || req["ticker"] != l["ticker"] {
                        bail!("this launch is not the one that was prepared: reload the page");
                    }
                }
                self.user(&user)?;
                let before = if cmd == "ex_buy" || cmd == "ex_sell" {
                    self.markets()?.into_iter().find(|m| m["contract"] == req["contract"])
                } else {
                    None
                };
                let out = match self.mutate(&req) {
                    Err(e) if cmd == "ex_credit_btc" && e.to_string().contains("already credited") => {
                        self.social.lock().unwrap().credited.insert(req["outpoint"].as_str().unwrap_or("").to_string());
                        self.touch();
                        return Err(e);
                    }
                    x => x?,
                };
                let mut warning = None;
                match cmd.as_str() {
                    "ex_buy" | "ex_sell" => {
                        let cid = req["contract"].as_str().unwrap_or("").to_string();
                        let all = self.markets()?;
                        let after = all.iter().find(|m| m["contract"] == cid.as_str()).cloned().context("market")?;
                        let p = |m: &Value| (m["virtual_sats"].as_u64().unwrap_or(0) + m["real_sats"].as_u64().unwrap_or(0)) as f64 / m["tokens"].as_u64().unwrap_or(1).max(1) as f64;
                        let buy = cmd == "ex_buy";
                        let t = json!({"t": now_ms(), "contract": cid, "ticker": after["ticker"], "user": user, "side": if buy {"buy"} else {"sell"},
                            "sats": if buy { out["paid_sats"].clone() } else { out["got_sats"].clone() },
                            "tokens": if buy { out["got_tokens"].clone() } else { out["sold_tokens"].clone() },
                            "fee": out["fee"].clone(), "price": p(&after), "price_before": before.as_ref().map(p).unwrap_or(p(&after))});
                        let mut so = self.social.lock().unwrap();
                        so.trades.push(t);
                        // limit orders this trade reached filled in the same step: each is a trade of its owner's
                        for f in out["filled"].as_array().into_iter().flatten() {
                            let owner = f["user"].as_str().unwrap_or("").to_string();
                            so.trades.push(json!({"t": now_ms(), "contract": cid, "ticker": after["ticker"], "user": owner, "side": f["side"],
                                "sats": f["sats"], "tokens": f["tokens"], "price": p(&after), "price_before": p(&after), "limit": f["id"]}));
                            so.activity.entry(owner).or_default().push(json!({"t": now_ms(), "kind": "limit fill", "id": f["id"], "contract": cid,
                                "ticker": after["ticker"], "side": f["side"], "sats": f["sats"], "tokens": f["tokens"], "done": f["done"]}));
                        }
                        // the platform's coin bought back with part of the fee, tokens burned ("01" is the burn account)
                        let bb = &out["buyback"];
                        if let Some(bc) = bb["contract"].as_str() {
                            if let Some(m) = all.iter().find(|m| m["contract"] == bc) {
                                so.trades.push(json!({"t": now_ms(), "contract": bc, "ticker": m["ticker"], "user": "01", "side": "buy",
                                    "sats": bb["sats"], "tokens": bb["tokens"], "fee": bb["fee"], "price": p(m), "price_before": p(m), "buyback": true}));
                                for f in bb["filled"].as_array().into_iter().flatten() {
                                    let owner = f["user"].as_str().unwrap_or("").to_string();
                                    so.trades.push(json!({"t": now_ms(), "contract": bc, "ticker": m["ticker"], "user": owner, "side": f["side"],
                                        "sats": f["sats"], "tokens": f["tokens"], "price": p(m), "price_before": p(m), "limit": f["id"]}));
                                    so.activity.entry(owner).or_default().push(json!({"t": now_ms(), "kind": "limit fill", "id": f["id"], "contract": bc,
                                        "ticker": m["ticker"], "side": f["side"], "sats": f["sats"], "tokens": f["tokens"], "done": f["done"]}));
                                }
                            }
                        }
                    }
                    "ex_limit" | "ex_cancel" => {
                        let mut so = self.social.lock().unwrap();
                        let ticker = out["contract"].as_str().and_then(|c| so.meta.get(c)).map(|m| m["ticker"].clone()).unwrap_or(Value::Null);
                        let a = if cmd == "ex_limit" {
                            json!({"t": now_ms(), "kind": "limit order", "id": out["id"], "contract": out["contract"], "ticker": ticker,
                                   "side": out["side"], "amount": out["amount"], "cap": out["cap"]})
                        } else {
                            json!({"t": now_ms(), "kind": "order cancelled", "id": out["cancelled"], "contract": out["contract"], "ticker": ticker,
                                   "side": out["side"], "returned": out["returned"]})
                        };
                        so.activity.entry(user.clone()).or_default().push(a);
                    }
                    "ex_launch" => {
                        let cid = out["contract"].as_str().unwrap_or("").to_string();
                        let stored = self.social.lock().unwrap().launches.get(&user).filter(|l| l["outpoint"] == req["outpoint"]).map(|l| l["meta"].clone());
                        let m = stored.as_ref().unwrap_or(&r["meta"]);
                        let image = m["image"].as_str().filter(|s| s.starts_with("data:image/") && s.len() <= MAX_IMAGE);
                        let clip = |k: &str, n: usize| m[k].as_str().map(|s| s.chars().take(n).collect::<String>()).unwrap_or_default();
                        let link = |k: &str| m["links"][k].as_str().filter(|s| s.starts_with("https://") && s.len() < 200).map(|s| s.to_string());
                        let mut so = self.social.lock().unwrap();
                        if out["launch_fee"].as_u64().unwrap_or(0) > 0 {
                            so.activity.entry(user.clone()).or_default().push(json!({"t": now_ms(), "kind": "coin launch", "contract": cid,
                                "ticker": req["ticker"], "sats": out["launch_fee"], "status": "paid"}));
                        }
                        if stored.is_some() {
                            so.launches.remove(&user);
                        }
                        so.meta.insert(cid, json!({"ticker": req["ticker"], "name": clip("name", 40),
                            "description": clip("description", 600), "image": image, "created": now_ms(),
                            "links": {"web": link("web"), "x": link("x"), "telegram": link("telegram")}}));
                    }
                    "ex_credit_btc" => {
                        let op = req["outpoint"].as_str().unwrap_or("").to_string();
                        let mut so = self.social.lock().unwrap();
                        so.credited.insert(op.clone());
                        if let Some(w) = so.waiting.get_mut(&user) {
                            w.retain(|x| x["outpoint"] != op.as_str());
                        }
                        so.activity.entry(user.clone()).or_default().push(json!({"t": now_ms(), "kind": "deposit", "sats": out["credited_sats"], "fee": out["deposit_fee"].as_u64().filter(|f| *f > 0), "outpoint": op}));
                    }
                    "ex_withdraw_token" => {
                        let tx = out["tx"].as_str().context("tx")?;
                        wait_for_copy();
                        let sent = cli(&["sendrawtransaction", tx]);
                        let a = json!({"t": now_ms(), "kind": "token withdrawal", "txid": out["txid"], "contract": req["contract"],
                            "tokens": out["amount"], "fee": out["fee_sats"], "fee_rate": out["fee_rate"], "to": out["recipient_id"], "broadcast": sent.is_ok()});
                        self.social.lock().unwrap().activity.entry(user.clone()).or_default().push(a);
                        if let Err(e) = &sent {
                            warning = Some(format!("signed but not yet accepted by the network: {e}"));
                        }
                        if out["recipient_id"].is_string() {
                            let d = json!({"t": now_ms(), "user": user, "recipient_id": out["recipient_id"], "endpoints": out["endpoints"],
                                           "txid": out["txid"], "vout": out["vout"], "consignment": out["history"], "tries": 0});
                            if let Err(e) = deliver(&d) {
                                warning = Some(format!("tokens sent; the wallet's proxy did not take the transfer yet ({e}). Retrying every minute."));
                                self.social.lock().unwrap().deliveries.push(d);
                            }
                        }
                    }
                    _ => {
                        let tx = out["tx"].as_str().context("tx")?;
                        wait_for_copy();
                        let sent = cli(&["sendrawtransaction", tx]);
                        let a = json!({"t": now_ms(), "kind": if cmd == "ex_bump" {"speed-up"} else {"withdrawal"}, "txid": out["txid"],
                            "sats": out["sats"], "fee": out["fee"], "fee_rate": out["fee_rate"], "to": r["to"], "broadcast": sent.is_ok()});
                        let mut so = self.social.lock().unwrap();
                        // the chain was full: this replaced the last waiting tx by one that also pays
                        // this user, so everyone in it now waits for the new txid
                        if let Some(old) = out["replaces"].as_str() {
                            for x in so.activity.values_mut().flatten().filter(|x| x["txid"] == old) {
                                x["txid"] = out["txid"].clone();
                            }
                        }
                        so.activity.entry(user.clone()).or_default().push(a);
                        drop(so);
                        if let Err(e) = sent {
                            warning = Some(format!("signed but not yet accepted by the network: {e}"));
                        }
                    }
                }
                self.touch();
                Ok(json!({"result": out, "warning": warning}))
            }
            // every name set, so lists show names instead of keys
            ("GET", "/api/names") => {
                let so = self.social.lock().unwrap();
                let names: serde_json::Map<String, Value> = so.profiles.iter()
                    .filter_map(|(u, p)| p["name"].as_str().map(|n| (u.clone(), Value::from(n)))).collect();
                Ok(Value::Object(names))
            }
            // a public profile: name, bio, picture, coins made, coins held (holder lists are public
            // already), recent trades and posts; never deposits, withdrawals or the balance
            ("GET", "/api/user") => {
                let user = q("user").context("user")?;
                PublicKey::from_str(&user).map_err(|_| anyhow!("not an account key"))?;
                let bal = self.enc.call(&json!({"cmd": "ex_balance", "user": user}))?;
                let ms = self.markets()?;
                let so = self.social.lock().unwrap();
                let p = so.profiles.get(&user).cloned().unwrap_or(json!({}));
                let holding: Vec<Value> = bal["tokens"].as_object().map(|o| o.iter().filter_map(|(cid, n)| {
                    let m = ms.iter().find(|m| m["contract"] == cid.as_str())?;
                    Some(json!({"coin": self.coin_view(m, &so), "tokens": n}))
                }).collect()).unwrap_or_default();
                let created: Vec<Value> = ms.iter().filter(|m| m["creator"] == user.as_str()).map(|m| self.coin_view(m, &so)).collect();
                // the picture is a coin they still hold or made: sold out, it goes back to their pattern
                let pic = p["pic"].as_str().filter(|c| holding.iter().chain(created.iter()).any(|x| x["coin"]["id"] == *c || x["id"] == *c))
                    .and_then(|c| so.meta.get(c)).map(|m| json!({"id": p["pic"], "ticker": m["ticker"], "image": m["image"]}));
                let trades: Vec<Value> = so.trades.iter().rev().filter(|t| t["user"] == user.as_str()).take(30).cloned().collect();
                let mut posts: Vec<Value> = so.comments.iter().flat_map(|(cid, cs)| cs.iter().filter(|c| c["user"] == user.as_str()).map(move |c| {
                    json!({"coin": cid, "t": c["t"], "text": c["text"]})
                })).collect();
                posts.sort_by_key(|x| std::cmp::Reverse(x["t"].as_u64().unwrap_or(0)));
                posts.truncate(30);
                for x in posts.iter_mut() {
                    x["ticker"] = x["coin"].as_str().and_then(|c| so.meta.get(c)).map(|m| m["ticker"].clone()).unwrap_or(Value::Null);
                }
                Ok(json!({"user": user, "name": p["name"], "bio": p["bio"], "pic": pic, "created": created, "holding": holding, "trades": trades, "posts": posts}))
            }
            // a profile is signed by its account key like a comment
            ("POST", "/api/profile") => {
                let r = b()?;
                if r["cmd"] != "profile" {
                    bail!("not a profile");
                }
                let user = verify_signed(&r)?;
                self.limit(format!("profile:{user}"), 10, Duration::from_secs(3600), "profile changes")?;
                let name = r["name"].as_str().unwrap_or("").trim().to_string();
                let bio = r["bio"].as_str().unwrap_or("").trim().replace(['\n', '\r'], " ");
                let pic = r["pic"].as_str().filter(|x| !x.is_empty()).map(String::from);
                if !name.is_empty() && !(3..=20).contains(&name.len()) || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    bail!("a name is 3 to 20 letters, digits or _");
                }
                if bio.chars().count() > 160 {
                    bail!("a bio is at most 160 characters");
                }
                if let Some(c) = &pic {
                    // only a coin the account holds or made
                    let bal = self.enc.call(&json!({"cmd": "ex_balance", "user": user}))?;
                    let made = self.markets()?.iter().any(|m| m["contract"] == c.as_str() && m["creator"] == user.as_str());
                    if !made && bal["tokens"][c.as_str()].as_u64().unwrap_or(0) == 0 {
                        bail!("pick a coin you hold or made");
                    }
                }
                let nonce = r["nonce"].as_u64().context("nonce")?;
                let mut so = self.social.lock().unwrap();
                if nonce <= so.comment_nonces.get(&user).copied().unwrap_or(0) {
                    bail!("replayed request");
                }
                let old = so.profiles.get(&user).cloned().unwrap_or(json!({}));
                let changed = old["name"].as_str().unwrap_or("") != name;
                if changed && !name.is_empty() {
                    let taken = so.profiles.iter().any(|(u, p)| *u != user && p["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(&name)));
                    if taken {
                        bail!("that name is taken");
                    }
                    if now_ms().saturating_sub(old["name_at"].as_u64().unwrap_or(0)) < 86_400_000 && old["name"].is_string() {
                        bail!("a name can be changed once a day");
                    }
                }
                so.comment_nonces.insert(user.clone(), nonce);
                let name_at = if changed { now_ms() } else { old["name_at"].as_u64().unwrap_or(0) };
                so.profiles.insert(user, json!({"name": if name.is_empty() { Value::Null } else { name.into() }, "bio": bio, "pic": pic, "name_at": name_at}));
                drop(so);
                self.touch();
                Ok(json!({"ok": true}))
            }
            ("POST", "/api/comment") => {
                let r = b()?;
                if r["cmd"] != "comment" {
                    bail!("not a comment");
                }
                let user = verify_signed(&r)?;
                // the signature is checked: the account is the one to count, whatever address it comes from
                self.limit(format!("comment:{user}"), 20, Duration::from_secs(60), "comments")?;
                self.limit_ip("comment", ip, 20, 50, Duration::from_secs(60), "comments")?;
                let cid = r["contract"].as_str().context("contract")?.to_string();
                let text = r["text"].as_str().context("text")?.trim().to_string();
                if text.is_empty() || text.chars().count() > MAX_COMMENT {
                    bail!("comments are 1 to {MAX_COMMENT} characters");
                }
                let nonce = r["nonce"].as_u64().context("nonce")?;
                let mut so = self.social.lock().unwrap();
                if !so.meta.contains_key(&cid) {
                    bail!("no such coin");
                }
                if nonce <= so.comment_nonces.get(&user).copied().unwrap_or(0) {
                    bail!("replayed comment");
                }
                so.comment_nonces.insert(user.clone(), nonce);
                so.comments.entry(cid).or_default().push(json!({"t": now_ms(), "user": user, "text": text, "nonce": nonce, "sig": r["sig"]}));
                drop(so);
                self.touch();
                Ok(json!({"ok": true}))
            }
            _ => bail!("not found"),
        }
    }

    fn block(&self) -> Result<()> {
        cli(&["-rpcwallet=miner", "-generate", "1"])?;
        *self.last_block.lock().unwrap() = Instant::now();
        Ok(())
    }

    /// The host issues the coin as an RGB asset and sends the whole supply to the creator's
    /// deposit address. The creator then signs ex_launch with the returned history; the
    /// enclave validates that history against its own verified chain before opening the market.
    fn issue(&self, ticker: &str, name: &str, deposit_script: &str, rate: u64) -> Result<Value> {
        let (outpoint, history, blinding) = {
            let mut g = self.issuer.lock().unwrap();
            let (w, online) = &mut *g;
            let move_fee = ISSUE_MOVE_VSIZE * rate;
            w.create_utxos(online.clone(), false, Some(1), Some((SEAL_SATS + move_fee) as u32), rate, false)
                .map_err(|e| anyhow!("the coin issuer is out of funds or busy ({e})"))?;
            let asset = w.issue_asset_nia(ticker.into(), name.into(), 0, vec![SUPPLY])?;
            let cid = ContractId::from_str(&asset.asset_id).map_err(|e| anyhow!("{e:?}"))?;
            let g = w.list_unspents(Some(online.clone()), false, false)?.into_iter()
                .find(|u| u.rgb_allocations.iter().any(|a| a.asset_id.as_deref() == Some(&asset.asset_id))).context("issued utxo")?.utxo;
            let g_txid = Txid::from_str(&g.outpoint.txid)?;
            let g_prev = get_tx_or_indexer(&g_txid)?;
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn { previous_output: OutPoint::new(g_txid, g.outpoint.vout), sequence: Sequence::MAX, ..Default::default() }],
                output: vec![
                    TxOut { value: Amount::from_sat(SEAL_SATS), script_pubkey: ScriptBuf::from_bytes(hex_decode(deposit_script)?) },
                    TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([]) },
                ],
            };
            let mut psbt = Psbt::from_unsigned_tx(tx)?;
            psbt.inputs[0].witness_utxo = Some(g_prev.output[g.outpoint.vout as usize].clone());
            psbt.inputs[0].non_witness_utxo = Some(g_prev);
            // below 2^53, so the browser signs it as an exact number
            let blinding = random_u64() >> 11;
            let t = w.color_psbt_and_consume(&mut psbt, coloring(cid, HashMap::from([(0, SUPPLY)]), blinding))?;
            let f = format!("{}/issue-{ticker}.rgb", self.cfg.data);
            t[0].save_file(&f)?;
            let signed = w.sign_psbt(psbt.to_string(), None)?;
            let tx = Psbt::from_str(&w.finalize_psbt(signed, None)?)?.extract_tx_unchecked_fee_rate();
            let txid = Txid::from_str(&cli(&["sendrawtransaction", &hex_encode(&serialize(&tx))])?)?;
            (OutPoint::new(txid, 0).to_string(), hex_encode(&std::fs::read(&f)?), blinding)
        };
        self.social.lock().unwrap().token_ops.insert(outpoint.clone());
        self.touch();
        if self.cfg.dev_tools {
            self.block()?;
        }
        Ok(json!({"outpoint": outpoint, "history": history, "blinding": blinding, "virtual_sats": START_CAP, "launch_fee": launch_fee(rate)}))
    }

    /// With public chain APIs: look at one account's deposit address when its owner asks for
    /// their page. (Nobody else needs to know sooner: a deposit is credited by its owner's
    /// signature, so by someone who has the page open.) At most every 15 s while they are on the
    /// wallet page (`eager`) or a payment of theirs is on its way, else every 2 minutes: public
    /// APIs limit how much one caller may ask. The mempool counts, so a payment shows as on its
    /// way before its first block.
    fn scan_user(&self, user: &str, eager: bool) {
        let Some(api) = chain_api() else { return };
        let every = if eager || self.social.lock().unwrap().waiting.contains_key(user) { 15 } else { 120 };
        {
            let mut seen = self.scanned.lock().unwrap();
            if seen.get(user).is_some_and(|t| t.elapsed() < Duration::from_secs(every)) {
                return;
            }
            if seen.len() > 50_000 {
                seen.clear();
            }
            seen.insert(user.to_string(), Instant::now());
        }
        let Some((addr, _)) = self.social.lock().unwrap().users.get(user).cloned() else { return };
        match api.rpc("addressutxos", &[addr.into()]) {
            Ok(list) => {
                let mut so = self.social.lock().unwrap();
                let w: Vec<Value> = list.as_array().into_iter().flatten().filter_map(|u| {
                    let op = format!("{}:{}", u["txid"].as_str()?, u["vout"]);
                    (!so.credited.contains(&op) && !so.token_ops.contains(&op)).then(|| json!({"outpoint": op, "sats": u["value"], "confirmations": u["confirmations"]}))
                }).collect();
                if w.is_empty() {
                    so.waiting.remove(user);
                } else {
                    so.waiting.insert(user.to_string(), w);
                }
            }
            Err((_, e)) => eprintln!("deposit scan for {}..: {e}", &user[..user.len().min(12)]),
        }
    }

    /// Find BTC sent to known deposit addresses. The owner credits each one by signing.
    fn scan_deposits(&self) -> Result<()> {
        if chain_api().is_some() {
            return Ok(()); // see scan_user
        }
        let users: Vec<(String, String, String)> = self.social.lock().unwrap().users.iter().map(|(u, (a, s))| (u.clone(), a.clone(), s.clone())).collect();
        if users.is_empty() {
            return Ok(());
        }
        // The node's watch-only wallet knows every deposit address and answers from its own
        // records, whatever the number of accounts. It also sees a payment the moment it reaches
        // the mempool (0 confirmations): shown at once as on its way, so nobody stares at an empty
        // page for a block. Only shown: the enclave credits nothing before it has its own proof. (Scanning the whole UTXO set for a list of
        // addresses, as the dev mode still does, takes minutes on mainnet and has a size limit.)
        let unspents: Vec<(String, String, u64, u64)> = match &self.watch {
            Some(w) => serde_json::from_str::<Value>(&cli(&[&format!("-rpcwallet={w}"), "listunspent", "0"])?)?.as_array().into_iter().flatten()
                .map(|u| (format!("{}:{}", u["txid"].as_str().unwrap_or(""), u["vout"]), u["scriptPubKey"].as_str().unwrap_or("").to_string(),
                          (u["amount"].as_f64().unwrap_or(0.0) * 1e8).round() as u64, u["confirmations"].as_u64().unwrap_or(0))).collect(),
            None => {
                let descs: Vec<String> = users.iter().map(|(_, a, _)| format!("addr({a})")).collect();
                let v: Value = serde_json::from_str(&cli(&["scantxoutset", "start", &serde_json::to_string(&descs)?])?)?;
                let tip = v["height"].as_u64().unwrap_or(0);
                v["unspents"].as_array().into_iter().flatten()
                    .map(|u| (format!("{}:{}", u["txid"].as_str().unwrap_or(""), u["vout"]), u["scriptPubKey"].as_str().unwrap_or("").to_string(),
                              (u["amount"].as_f64().unwrap_or(0.0) * 1e8).round() as u64, tip.saturating_sub(u["height"].as_u64().unwrap_or(tip)) + 1)).collect()
            }
        };
        let owner: HashMap<&str, &str> = users.iter().map(|(u, _, s)| (s.as_str(), u.as_str())).collect();
        let mut waiting: HashMap<String, Vec<Value>> = HashMap::new();
        {
            let so = self.social.lock().unwrap();
            for (op, script, sats, conf) in unspents {
                if so.credited.contains(&op) || so.token_ops.contains(&op) {
                    continue;
                }
                if let Some(user) = owner.get(script.as_str()) {
                    waiting.entry(user.to_string()).or_default().push(json!({"outpoint": op, "sats": sats, "confirmations": conf}));
                }
            }
        }
        self.social.lock().unwrap().waiting = waiting;
        Ok(())
    }

    fn save(&self) {
        if self.dirty.swap(false, Ordering::Relaxed) {
            let data = self.social.lock().unwrap().to_json().to_string().into_bytes();
            if let Err(e) = write_atomic(&format!("{}/social.json", self.cfg.data), &data) {
                eprintln!("saving social data: {e}");
                self.dirty.store(true, Ordering::Relaxed);
            }
        }
    }
}

impl Social {
    fn to_json(&self) -> Value {
        json!({"meta": self.meta, "trades": self.trades, "comments": self.comments, "users": self.users, "watched": self.watched, "token_ops": self.token_ops,
               "credited": self.credited, "activity": self.activity, "comment_nonces": self.comment_nonces, "profiles": self.profiles, "launches": self.launches,
               "deliveries": self.deliveries, "incoming": self.incoming, "settled": self.settled})
    }
    fn from_json(v: Value) -> Self {
        macro_rules! f {
            ($k:expr) => {
                serde_json::from_value(v[$k].clone()).unwrap_or_default()
            };
        }
        Social { meta: f!("meta"), trades: f!("trades"), comments: f!("comments"), users: f!("users"), watched: f!("watched"), token_ops: f!("token_ops"),
                 credited: f!("credited"), activity: f!("activity"), comment_nonces: f!("comment_nonces"), profiles: f!("profiles"), launches: f!("launches"), waiting: HashMap::new(),
                 deliveries: f!("deliveries"), incoming: f!("incoming"), settled: f!("settled") }
    }
}

/// Why changes are refused right now, if a snapshot could not be written: the enclave's state is
/// ahead of the disk, and nothing more may be built on it (or broadcast) until the disk has it. A
/// withdrawal sent to the network from a state that is then lost would leave every older snapshot
/// with a spent anchor, that is, useless.
fn unsaved(cfg: &Cfg) -> Option<String> {
    let retry = SNAP.lock().unwrap().failed.as_ref().map(|f| f.1.clone());
    if let Some(snap) = retry.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
        let _ = write_snapshot(&cfg.data, &snap);
    }
    SNAP.lock().unwrap().failed.as_ref().map(|f| f.2.clone())
}
fn save_snapshot(cfg: &Cfg, enc: &Enc, req: &Value) -> Result<Value> {
    if let Some(e) = unsaved(cfg) {
        bail!("paused: the exchange could not save its state ({e}). Nothing is lost; try again in a minute");
    }
    // a refused command changes the state too (its nonce is spent): its snapshot is kept as well
    let mut out = wire::call_keep(&enc.addr, req)?;
    if let Some(snap) = out.as_object_mut().and_then(|o| o.remove("snapshot")) {
        if let Err(e) = write_snapshot(&cfg.data, &snap) {
            eprintln!("snapshot not saved: {e}");
            bail!("paused: the exchange could not save its state ({e}). Your request was taken and shows once it can; do not repeat it");
        }
    }
    if let Some(e) = out["error"].as_str() {
        bail!("{e}");
    }
    Ok(out)
}

/// The issuer wallet keeps its keys in APP_DATA/issuer.key (test networks only: hot key).
fn issuer_wallet(cfg: &Cfg) -> Result<(Wallet, Online)> {
    let kf = format!("{}/issuer.key", cfg.data);
    let keys = match std::fs::read_to_string(&kf) {
        Ok(m) => restore_keys(bitcoin_network(), m.trim().to_string(), WitnessVersion::SegWitV0)?,
        Err(_) => {
            let k = generate_keys(bitcoin_network(), WitnessVersion::SegWitV0);
            write_atomic(&kf, k.mnemonic.as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&kf, std::fs::Permissions::from_mode(0o600))?;
            }
            k
        }
    };
    let dir = format!("{}/issuer", cfg.data);
    std::fs::create_dir_all(&dir)?;
    let data = WalletData {
        data_dir: dir,
        bitcoin_network: bitcoin_network(),
        database_type: DatabaseType::Sqlite,
        max_allocations_per_utxo: 1,
        supported_schemas: vec![AssetSchema::Nia],
    };
    let mut w = Wallet::new(data, SinglesigKeys::from_keys(&keys, None))?;
    let online = w.go_online(online_opts_at(&host_indexer()))?;
    Ok((w, online))
}

fn start() -> Result<App> {
    let live = std::env::var("ENCLAVE_ADDR").is_ok();
    let network = env("APP_NETWORK", "regtest");
    let cfg = Cfg {
        dev_tools: env("DEV_TOOLS", if network == "regtest" { "1" } else { "0" }) == "1",
        // what the enclave itself asks for before it credits a deposit: 6 on mainnet, 1 elsewhere
        min_conf: env("MIN_CONF", if network == "mainnet" { "3" } else { "1" }).parse()?,
        data: env("APP_DATA", "data/app"),
        web: env("APP_WEB", "web/app"),
        kms: std::env::var("KMS_KEY_ID").ok().map(|k| (env("KMS_REGION", "us-east-2"), k)),
        proxy: std::env::var("PROXY_URL").ok().or_else(|| (network == "regtest").then(|| "rpc://127.0.0.1:3000/json-rpc".to_string())),
        shared_ips: std::env::var("CLIENT_IPS").as_deref() == Ok("shared"),
        network,
    };
    if !["regtest", "signet", "mainnet"].contains(&cfg.network.as_str()) {
        bail!("APP_NETWORK must be regtest, signet or mainnet, not {:?}", cfg.network);
    }
    if !live {
        // dev mode starts from nothing each run. Never on a real network, and never over a folder
        // that holds a real enclave's snapshot (its only copy of the key).
        if cfg.network != "regtest" {
            bail!("APP_NETWORK={} needs a running enclave: set ENCLAVE_ADDR (without it this is the regtest dev mode, which starts from an empty folder)", cfg.network);
        }
        let real = std::fs::read_to_string(format!("{}/snapshot.json", cfg.data)).is_ok_and(|s| s.contains("\"kind\":\"aws\"") || s.contains("\"kind\":\"tdx\""));
        if real {
            bail!("{} holds a real enclave's snapshot: dev mode will not delete it. Set ENCLAVE_ADDR, or another APP_DATA", cfg.data);
        }
        let _ = std::fs::remove_dir_all(&cfg.data);
    } else if cfg.network != "regtest" {
        if cfg.dev_tools {
            bail!("DEV_TOOLS (faucet, blocks on demand) only exist on regtest");
        }
        // on Intel TDX (Phala Cloud) the snapshot key comes from the dstack KMS, inside the enclave
        if cfg.kms.is_none() && std::env::var("ENCLAVE_PLATFORM").as_deref() != Ok("tdx") {
            bail!("{}: set KMS_KEY_ID, the key that wraps the snapshot key (or ENCLAVE_PLATFORM=tdx on Phala)", cfg.network);
        }
    }
    std::fs::create_dir_all(&cfg.data)?;
    if cfg.network == "regtest" {
        let _ = cli(&["loadwallet", "miner"]);
    }
    let enc = if live {
        Enc { addr: std::env::var("ENCLAVE_ADDR")?, child: None }
    } else {
        let src: Arc<dyn Source> = match chain_api_list() {
            Some(l) => Arc::new(Esplora::new(&l)),
            None => Arc::new(Bitcoind),
        };
        let chain_addr = serve_host_chain("127.0.0.1:0", src)?;
        let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.to_string();
        let dir = format!("{}/enclave", cfg.data);
        std::fs::create_dir_all(&dir)?;
        let child = Command::new("target/release/pool_enclave")
            .env("CMD_ADDR", &addr).env("CHAIN_ADDR", &chain_addr).env("DATA_DIR", &dir).env("DEV_KMS_SECRET", DEV_KMS_SECRET)
            .stdout(std::process::Stdio::null()).spawn()?;
        Enc { addr, child: Some(child) }
    };
    print!("waiting for the enclave at {}", enc.addr);
    let _ = std::io::stdout().flush();
    let mut info = None;
    for _ in 0..2400 {
        if let Ok(v) = enc.call(&json!({"cmd": "info"})) {
            info = Some(v);
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let info = info.context("enclave did not answer")?;
    println!(", measurement {}..", &info["measurement"].as_str().unwrap_or("?")[..16.min(info["measurement"].as_str().unwrap_or("?").len())]);
    if live && cfg.network != "regtest" && info["signed"] != true {
        bail!("{}: the enclave at ENCLAVE_ADDR is not a Nitro enclave in production mode", cfg.network);
    }
    let snap_file = format!("{}/snapshot.json", cfg.data);
    *START_LABEL.lock().unwrap() = disk_label(&cfg.data).unwrap_or((0, 0));
    if std::path::Path::new(&snap_file).exists() {
        // a disk that was replaced and came back stops here, before it restores or uploads anything
        check_store(&cfg.data)?;
    }
    let mut fetched = false;
    if info["pool_pubkey"].is_null() {
        // A fresh enclave and no snapshot is either the very first start or a lost snapshot. Only a
        // person can tell, so a new key is made only when asked for: FIRST_START=1.
        // an empty disk (a new machine, a lost volume): the copy off this server comes first, and
        // when it holds a snapshot that one is used, whatever FIRST_START says
        if !std::path::Path::new(&snap_file).exists() {
            fetched = fetch_snapshot(&cfg)?;
            // what it started from is what the store holds (or nothing: a first start)
            *START_LABEL.lock().unwrap() = disk_label(&cfg.data).unwrap_or((0, 0));
            STORE_CHECKED.store(true, Ordering::Relaxed);
        }
        if live && !std::path::Path::new(&snap_file).exists() && std::env::var("FIRST_START").as_deref() != Ok("1") {
            bail!("the enclave has no key and {snap_file} does not exist. If this exchange ever held funds, STOP: put its latest snapshot \
                   back there (the copy off this server) and start again. Only for the very first start, run with FIRST_START=1");
        }
        if std::path::Path::new(&snap_file).exists() {
            // a snapshot that is there but does not read must stop the start: the branch below makes a new key
            let snap = std::fs::read_to_string(&snap_file).with_context(|| format!("{snap_file} exists but cannot be read; not making a new key over it"))?;
            // the enclave restarted: hand its sealed state back; KMS releases the key only to the same code
            let mut req = App::kms_args(&cfg)?;
            req["cmd"] = "ex_kms_restore".into();
            req["snapshot"] = serde_json::from_str(&snap)?;
            let r = save_snapshot(&cfg, &enc, &req)?;
            println!("restored the enclave from its snapshot: {r}");
            if fetched && !std::path::Path::new(&format!("{}/social.json", cfg.data)).exists() {
                fetch_records(&cfg, &enc)?;
            }
        } else {
            let pk = enc.call(&json!({"cmd": "new_key"}))?["pool_pubkey"].as_str().unwrap().to_string();
            let mut req = App::kms_args(&cfg)?;
            req["cmd"] = "ex_kms_init".into();
            let k = save_snapshot(&cfg, &enc, &req)?;
            println!("new enclave key {pk}, snapshot key wrapped: {}", k["kms"]);
        }
    }
    // the enclave may have kept running while this gateway was away, one change ahead of the disk
    disk_caught_up(&cfg, &enc).context("the enclave's state is ahead of the disk and could not be written")?;
    // The enclave's network is part of its image; this gateway's is an env var. They must agree
    // before anything permanent is set: an address of the enclave's tells which one it runs on.
    let fund = enc.call(&json!({"cmd": "ex_heartbeat_fund"}))?["address"].as_str().unwrap_or("").to_string();
    let theirs = if fund.starts_with("bcrt1") { "regtest" } else if fund.starts_with("tb1") { "signet" } else if fund.starts_with("bc1") { "mainnet" } else { "?" };
    let ours = match enclave_core::pool::util::network() {
        rgb_lib::bitcoin::Network::Bitcoin => "mainnet",
        rgb_lib::bitcoin::Network::Signet => "signet",
        rgb_lib::bitcoin::Network::Regtest => "regtest",
        _ => "?",
    };
    if ours != cfg.network {
        bail!("APP_NETWORK={} but BITCOIN_NETWORK says {ours}: set both to the same network", cfg.network);
    }
    if theirs != cfg.network {
        bail!("the enclave runs on {theirs} (its addresses look like {}..), this gateway was started with APP_NETWORK={}", &fund[..fund.len().min(8)], cfg.network);
    }
    // first start (or a first start that stopped for want of an anchor): the anchor, then the
    // account that gets the platform half of fees. A retired enclave has no anchor on purpose.
    let st = enc.call(&json!({"cmd": "ex_status"}))?;
    let retired = st["retired"].as_bool() == Some(true);
    if st["anchor"].is_null() && !retired {
        let pk = enc.call(&json!({"cmd": "info"}))?["pool_pubkey"].as_str().context("no enclave key")?.to_string();
        let main = rgb_lib::bitcoin::CompressedPublicKey::from_str(&pk)?;
        let script = ScriptBuf::new_p2wpkh(&main.wpubkey_hash());
        let addr = rgb_lib::bitcoin::Address::from_script(&script, enclave_core::pool::util::network())?;
        let anchor = match std::env::var("ANCHOR") {
            Ok(a) => a,
            Err(_) if cfg.network == "regtest" => {
                let txid = Txid::from_str(&cli(&["-rpcwallet=miner", "sendtoaddress", &addr.to_string(), "0.0001"])?)?;
                let vout = get_tx(&txid)?.output.iter().position(|o| o.script_pubkey == script).unwrap();
                cli(&["-rpcwallet=miner", "-generate", "1"])?;
                OutPoint::new(txid, vout as u32).to_string()
            }
            // with public chain APIs the gateway waits for the payment and takes it itself: no
            // second start, so nothing restarts the enclave while its new key is still only in
            // its memory (there is no snapshot before the anchor, by design)
            Err(_) if chain_api().is_some() => {
                let need = if cfg.network == "mainnet" { 50_000 } else { 10_000 };
                let conf = cfg.min_conf.max(1) as u64;
                println!("first start: send ONE payment of at least {need} sats to the enclave's anchor address {addr}; it is taken by itself after {conf} confirmation(s). \
                          Do not restart or update this machine meanwhile: the key exists only in memory until then, a restart makes a new key and a new address, and what was sent to this one is lost");
                let mut told = String::new();
                loop {
                    let seen = cli(&["addressutxos", &addr.to_string()]).ok()
                        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                        .and_then(|l| l.as_array().cloned())
                        .unwrap_or_default();
                    // say what is there and why it does not count yet, once per change
                    let now: String = seen.iter().map(|u| format!("{} sats with {} confirmation(s); ", u["value"], u["confirmations"])).collect();
                    if !now.is_empty() && now != told {
                        println!("at the anchor address: {now}waiting for one output of at least {need} sats with {conf} confirmation(s)");
                        told = now;
                    }
                    let found = seen.into_iter()
                            .filter(|u| u["value"].as_u64().unwrap_or(0) >= need && u["confirmations"].as_u64().unwrap_or(0) >= conf)
                            .max_by_key(|u| u["value"].as_u64().unwrap_or(0));
                    if let Some(u) = found {
                        let a = format!("{}:{}", u["txid"].as_str().unwrap_or(""), u["vout"]);
                        println!("anchor payment seen: {a}");
                        break a;
                    }
                    std::thread::sleep(Duration::from_secs(30));
                }
            }
            // the anchor pays for heartbeats until fees come in, and for an upgrade announcement
            // if one is ever needed early: on mainnet it starts with room for both
            Err(_) => bail!("first start: send {} sats to the enclave's anchor address {addr}, wait for {} confirmation(s), then start again with ANCHOR=txid:vout",
                if cfg.network == "mainnet" { 50_000 } else { 10_000 }, cfg.min_conf.max(1)),
        };
        // (dev mode with public-API stand-ins: the block just mined shows up a few seconds late)
        let mut tries = 0;
        loop {
            match save_snapshot(&cfg, &enc, &json!({"cmd": "ex_set_anchor", "outpoint": anchor})) {
                // the enclave checks the block itself, a little after the chain API has it
                Err(e) if chain_api().is_some() && tries < 60 && e.to_string().contains("not proven") => {
                    tries += 1;
                    std::thread::sleep(Duration::from_secs(if live { 20 } else { 2 }));
                }
                r => {
                    r?;
                    break;
                }
            }
        }
    }
    if st["upgrade_key"].is_null() && !retired {
        // set once and for good: the account that gets the platform's fees and the only key that
        // can announce an upgrade. The well-known dev key is for the local dev mode alone.
        let platform = match std::env::var("PLATFORM_PUBKEY") {
            Ok(p) => p,
            Err(_) if !live => Key::fixed(0x50).pk.to_string(),
            Err(_) => bail!("first start: set PLATFORM_PUBKEY (the account that gets the platform half of fees and announces upgrades; it can never be changed)"),
        };
        if live && platform == Key::fixed(0x50).pk.to_string() {
            bail!("PLATFORM_PUBKEY is the public dev key: anyone could sign for it");
        }
        PublicKey::from_str(&platform).map_err(|_| anyhow!("PLATFORM_PUBKEY is not a public key"))?;
        save_snapshot(&cfg, &enc, &json!({"cmd": "ex_set_upgrade_key", "pubkey": platform}))?;
    }
    let st = enc.call(&json!({"cmd": "ex_status"}))?;
    let (platform, prepay) = (st["upgrade_key"].as_str().unwrap_or("").to_string(), st["launch_pay"] == true);
    // A social.json that is there but does not read is not "no data": starting empty would forget
    // waiting launches and which outputs carry tokens. Stop and let a person look.
    let social_file = format!("{}/social.json", cfg.data);
    let mut social = match std::fs::read(&social_file) {
        Err(_) => Social::default(),
        Ok(b) => Social::from_json(serde_json::from_slice::<Value>(&b).map_err(|e| anyhow!("{social_file} does not read ({e}): fix or move it aside by hand, it is not deleted"))?),
    };
    copy_snapshots(cfg.data.clone());
    copy_records(cfg.data.clone(), enc.addr.clone());
    let (mut w, online) = issuer_wallet(&cfg)?;
    let bal = w.get_btc_balance(Some(online.clone()), false)?.vanilla.spendable;
    if bal < 10_000_000 && cfg.network == "regtest" {
        cli(&["-rpcwallet=miner", "sendtoaddress", &w.get_address()?, "1"])?;
        cli(&["-rpcwallet=miner", "-generate", "1"])?;
    } else if bal < 100_000 {
        println!("the coin issuer is low on funds ({bal} sats): send some to {}", w.get_address()?);
    }
    // The node's watch-only wallet for deposit addresses: on every real network, and in the dev
    // mode when asked for (WATCH_WALLET=1), which otherwise scans the UTXO set.
    // With public chain APIs (CHAIN_API) there is no node and no wallet: see scan_user.
    let watch = (chain_api().is_none() && (live || std::env::var("WATCH_WALLET").as_deref() == Ok("1"))).then(|| env("WATCH_WALLET_NAME", "enclave-watch"));
    if let Some(api) = chain_api() {
        println!("chain data from public APIs, asked in turn: {}", api.names());
    }
    if let Some(w) = &watch {
        let _ = cli(&["loadwallet", w]);
        if cli(&[&format!("-rpcwallet={w}"), "getwalletinfo"]).is_err() {
            // no private keys, empty, descriptors, loaded again when the node restarts
            cli(&["createwallet", w, "true", "true", "", "false", "true", "true"]).context("making the node's watch-only wallet")?;
            social.watched.clear(); // a new wallet knows no address yet
        }
    }
    Ok(App {
        cfg,
        enc,
        seen: Mutex::new(HashMap::new()),
        watch,
        scanned: Mutex::new(HashMap::new()),
        utxo_cursor: AtomicUsize::new(0),
        prepay,
        deposit_fee: st["deposit_fee"].as_u64().unwrap_or(0),
        issuing: Mutex::new(HashMap::new()),
        social: Mutex::new(social),
        dirty: AtomicBool::new(false),
        issuer: Mutex::new((w, online)),
        platform,
        last_block: Mutex::new(Instant::now()),
        limits: Mutex::new(Limits::default()),
        conns: AtomicUsize::new(0), health: Mutex::new((json!({"ok": true, "problems": [], "checked_at": null}), Instant::now())),
    })
}

/// %XX in a query value
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A TDX document comes from the enclave without Intel's TCB data. It is attached here, from a copy
/// kept for ten minutes: the data is signed by Intel, so the verifier does not care who fetched it,
/// and the enclave never waits on the internet for an attestation.
fn with_collateral(mut doc: Value) -> Result<Value> {
    static KEPT: Mutex<Option<(Instant, Value)>> = Mutex::new(None);
    if doc["mode"] != "tdx" || !doc["collateral"].is_null() {
        return Ok(doc);
    }
    let kept = KEPT.lock().unwrap().clone();
    let c = match kept {
        Some((at, c)) if at.elapsed() < Duration::from_secs(600) => c,
        old => match enclave_core::pool::tdx::collateral(&hex_decode(doc["quote"].as_str().context("quote")?)?) {
            Ok(c) => {
                *KEPT.lock().unwrap() = Some((Instant::now(), c.clone()));
                c
            }
            // Intel's data stays valid for days: an older copy still verifies while the PCCS is away
            Err(e) => old.map(|(_, c)| c).ok_or(e)?,
        },
    };
    doc["collateral"] = c;
    Ok(doc)
}

fn file(web: &str, path: &str) -> Option<(&'static str, Vec<u8>)> {
    // This origin holds people's account keys (in the browser's storage), so it serves the trading
    // app and nothing else: no front page, no script from anywhere but here (see the CSP below).
    let p = match path {
        "/" | "/app" | "/app/" | "/index.html" => "/app.html",
        p => p,
    };
    if p.contains("..") || !p.starts_with('/') {
        return None;
    }
    let ty = match p.rsplit('.').next()? {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "webp" => "image/webp",
        _ => return None,
    };
    // the attestation check page lives next to the app (it is also published on its own)
    let f = if p == "/verify.html" { format!("{web}/../verify.html") } else { format!("{web}{p}") };
    std::fs::read(f).ok().map(|b| (ty, b))
}

fn serve(app: &App, s: TcpStream) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
    let peer = s.peer_addr().map(|a| a.ip()).ok();
    let mut r = BufReader::new(match s.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    });
    let mut first = String::new();
    if r.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    let (mut len, mut fwd) = (0usize, None);
    for _ in 0..100 {
        let mut h = String::new();
        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        let lower = h.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
        if let Some(v) = lower.strip_prefix("x-forwarded-for:") {
            fwd = v.split(',').next().map(|x| x.trim().to_string());
        }
    }
    if len > 2_000_000 {
        return;
    }
    let mut body = vec![0u8; len];
    if r.read_exact(&mut body).is_err() {
        return;
    }
    // behind a local proxy (Caddy), the client is the first X-Forwarded-For entry
    let ip = match (peer, fwd) {
        (Some(p), Some(f)) if p.is_loopback() => f,
        (Some(p), _) => p.to_string(),
        _ => "?".into(),
    };
    let mut parts = first.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let (code, ty, out): (u16, &str, Vec<u8>) = if route == "/api/health" {
        // for an uptime monitor: 503 when something needs a person now, or the checks stopped
        let (mut v, at) = app.health.lock().unwrap().clone();
        let stale = at.elapsed() > Duration::from_secs(300);
        if stale {
            v["problems"].as_array_mut().map(|a| a.push(problem("monitor", "critical", "health checks stopped running".into())));
            v["critical"] = true.into();
            v["ok"] = false.into();
        }
        (if v["critical"] == true { 503 } else { 200 }, "application/json", v.to_string().into_bytes())
    } else if route.starts_with("/api/") {
        match app.api(&ip, method, route, query, &body) {
            Ok(v) => (200, "application/json", v.to_string().into_bytes()),
            Err(e) => (400, "application/json", json!({"error": e.to_string()}).to_string().into_bytes()),
        }
    } else if route == "/attest" {
        // what the verification page asks: a fresh attestation for the caller's nonce
        let nonce = query.split('&').find_map(|kv| kv.strip_prefix("nonce=")).unwrap_or("");
        let v = if let Err(e) = app.limit_ip("attest", &ip, 20, 1, Duration::from_secs(60), "attestation requests").and_then(|_| app.limit("attest:all".into(), 30, Duration::from_secs(60), "attestation requests")) {
            json!({"error": e.to_string()})
        } else if (8..=64).contains(&nonce.len()) && nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            app.enc.call(&json!({"cmd": "attest", "nonce": nonce.to_ascii_lowercase(), "collateral": false})).and_then(with_collateral).unwrap_or_else(|e| json!({"error": e.to_string()}))
        } else {
            json!({"error": "nonce must be 8..64 hex chars"})
        };
        (200, "application/json", v.to_string().into_bytes())
    } else {
        match file(&app.cfg.web, route) {
            Some((ty, b)) => (200, ty, b),
            None => (404, "text/plain", b"not found".to_vec()),
        }
    };
    let mut w = s;
    // pictures and the chart library never change under the same name: the browser may keep them.
    // Pages, scripts and every answer of the API are always fetched fresh.
    let keep = code == 200 && (ty.starts_with("image/") || route.starts_with("/vendor/"));
    // Scripts run only from this server's own files: a script from anywhere else (a CDN, an
    // injected tag) could read the account key. The attestation page carries its own inline script.
    // (it also asks any enclave and a block explorer directly: it holds no key and reads no storage)
    let (scripts, connect) = if route == "/verify.html" { ("'self' 'unsafe-inline'", "https:") } else { ("'self'", "'self'") };
    // A copy of the verification page kept somewhere else (the public repo, a saved file) asks for the
    // attestation from another origin. The document is public and proves itself, so any page may read it.
    let cors = if route == "/attest" { "Access-Control-Allow-Origin: *\r\n" } else { "" };
    let head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: {ty}\r\nContent-Length: {}\r\nCache-Control: {}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; script-src {scripts}; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; \
         img-src 'self' data: blob:; connect-src {connect}; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\n\
         X-Frame-Options: DENY\r\nStrict-Transport-Security: max-age=31536000\r\n{cors}Connection: close\r\n\r\n",
        match code { 200 => "OK", 404 => "Not Found", 503 => "Service Unavailable", _ => "Bad Request" },
        out.len(),
        if keep { "public, max-age=604800" } else { "no-store" }
    );
    let _ = w.write_all(head.as_bytes()).and_then(|_| w.write_all(&out));
}

fn main() -> Result<()> {
    let addr = env("APP_ADDR", "127.0.0.1:8800");
    let app = Arc::new(start()?);
    let bg = app.clone();
    let mut last_beat = Instant::now() - Duration::from_secs(60);
    let mut last_incoming = Instant::now();
    let mut fund_seen: HashSet<String> = HashSet::new();
    let name = format!("Enclave {}", bg.cfg.network);
    let mut alerted: HashMap<String, (Instant, Value)> = HashMap::new();
    let mut last_deep = Instant::now() - Duration::from_secs(600);
    let mut last_daily = Instant::now();
    let mut last_health = Instant::now() - Duration::from_secs(60);
    let mut last_fund_scan = Instant::now() - Duration::from_secs(600);
    let fund_conf = bg.cfg.min_conf.max(1) as u64;
    if env("BTC_PRICE", "1") == "1" {
        std::thread::spawn(|| loop {
            refresh_price();
            std::thread::sleep(Duration::from_secs(300));
        });
    }
    let pool0 = bg.enc.call(&json!({"cmd": "info"})).ok().and_then(|i| i["pool_pubkey"].as_str().map(String::from));
    std::thread::spawn(move || {
        bg.watch_existing();
        loop {
        std::thread::sleep(Duration::from_secs(3));
        // the anchor heartbeat: the enclave refuses it until it is due (every 6 blocks), and
        // stops trading if it is 12 blocks late, so asking once a minute is enough
        if last_beat.elapsed() >= Duration::from_secs(60) {
            last_beat = Instant::now();
            let retired = bg.enc.call(&json!({"cmd": "ex_status"})).ok().is_some_and(|s| s["retired"].as_bool() == Some(true));
            if !retired {
            // credit what was paid to the heartbeat fund (anyone may pay in; it only pays heartbeats)
            // (scantxoutset reads the whole UTXO set: on mainnet that takes a while, so every 10 min)
            let scan = last_fund_scan.elapsed() >= Duration::from_secs(600);
            if scan {
                last_fund_scan = Instant::now();
            }
            if let Some(f) = scan.then(|| bg.enc.call(&json!({"cmd": "ex_heartbeat_fund"})).ok()).flatten() {
                let addr = f["address"].as_str().unwrap_or("");
                // (outpoint, confirmations) of what sits on the fund's address
                let found: Option<Vec<(String, u64)>> = match chain_api() {
                    Some(api) => api.rpc("addressutxos", &[addr.into()]).ok().map(|l| l.as_array().into_iter().flatten()
                        .map(|u| (format!("{}:{}", u["txid"].as_str().unwrap_or(""), u["vout"]), u["confirmations"].as_u64().unwrap_or(0))).collect()),
                    None => cli(&["scantxoutset", "start", &format!("[\"addr({addr})\"]")]).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).map(|v| {
                        let tip = v["height"].as_u64().unwrap_or(0);
                        v["unspents"].as_array().into_iter().flatten()
                            .map(|u| (format!("{}:{}", u["txid"].as_str().unwrap_or(""), u["vout"]), tip.saturating_sub(u["height"].as_u64().unwrap_or(tip)) + 1)).collect()
                    }),
                };
                if let Some(found) = found {
                    for (op, conf) in found {
                        if fund_seen.contains(&op) || conf < fund_conf {
                            continue;
                        }
                        match bg.mutate(&json!({"cmd": "ex_fund_heartbeat", "outpoint": op})) {
                            Ok(r) => { eprintln!("heartbeat fund +{} sats", r["credited_sats"]); fund_seen.insert(op); }
                            Err(e) if e.to_string().contains("already credited") => { fund_seen.insert(op); }
                            Err(e) => eprintln!("heartbeat fund {op}: {e}"),
                        }
                    }
                }
            }
            let rate = fee_rate_now();
            match bg.mutate(&json!({"cmd": "ex_heartbeat", "fee_rate": rate})) {
                Ok(out) => match out["tx"].as_str().map(|tx| { wait_for_copy(); cli(&["sendrawtransaction", tx]) }) {
                    Some(Ok(txid)) => eprintln!("heartbeat {txid} at {rate} sat/vB, fee {}", out["fee"]),
                    other => eprintln!("heartbeat signed but not broadcast: {other:?}"),
                },
                Err(e) if e.to_string().contains("not due") || e.to_string().contains("already pay") => {}
                Err(e) => eprintln!("heartbeat: {e}"),
            }
            }
        }
        // monitoring, once a minute (UTXOs against the chain every 5 minutes)
        if last_health.elapsed() >= Duration::from_secs(60) {
            last_health = Instant::now();
            // The enclave was restarted under us (a reboot, a crash): it has no key, or not ours.
            // Only a start of this gateway hands the snapshot back, so stop here and let the
            // service manager start us again.
            if bg.enc.child.is_none() {
                if let Ok(i) = bg.enc.call(&json!({"cmd": "info"})) {
                    if i["pool_pubkey"].as_str() != pool0.as_deref() {
                        eprintln!("the enclave was restarted (its key is {}): stopping, to restore it from the snapshot at the next start", i["pool_pubkey"]);
                        bg.save();
                        std::process::exit(3);
                    }
                }
            }
            let deep = last_deep.elapsed() >= Duration::from_secs(300);
            if deep {
                last_deep = Instant::now();
            }
            let found = bg.check_health(deep);
            let critical = found.iter().any(|x| x["level"] == "critical");
            let keys: HashSet<String> = found.iter().map(|x| x["key"].as_str().unwrap_or("").to_string()).collect();
            let mut lines = vec![];
            for x in &found {
                let k = x["key"].as_str().unwrap_or("").to_string();
                let again = x["level"] == "critical" && alerted.get(&k).is_some_and(|(t, _)| t.elapsed() >= Duration::from_secs(1800));
                if !alerted.contains_key(&k) || again {
                    lines.push(format!("{}: {}", x["level"].as_str().unwrap_or("").to_uppercase(), x["msg"].as_str().unwrap_or("")));
                    alerted.insert(k, (Instant::now(), x.clone()));
                } else if let Some(e) = alerted.get_mut(&k) {
                    // still open: keep when it was reported, show what it says now (amounts change)
                    e.1 = x.clone();
                }
            }
            // a deep-only problem stays until the next deep check says otherwise
            let gone: Vec<String> = alerted.keys().filter(|k| !keys.contains(*k) && (deep || !k.starts_with("utxo:"))).cloned().collect();
            for k in gone {
                if let Some((_, x)) = alerted.remove(&k) {
                    lines.push(format!("RESOLVED: {}", x["msg"].as_str().unwrap_or("")));
                }
            }
            if !lines.is_empty() {
                notify(&format!("[{name}]\n{}", lines.join("\n")));
            }
            let all: Vec<Value> = alerted.values().map(|(_, x)| x.clone()).collect();
            *bg.health.lock().unwrap() = (json!({"ok": all.is_empty(), "critical": critical || all.iter().any(|x| x["level"] == "critical"),
                                                 "problems": all, "checked_at": now_ms() / 1000}), Instant::now());
            if last_daily.elapsed() >= Duration::from_secs(86_400) {
                last_daily = Instant::now();
                let s = bg.enc.call(&json!({"cmd": "ex_summary"})).unwrap_or_default();
                let f = bg.enc.call(&json!({"cmd": "ex_heartbeat_fund"})).unwrap_or_default();
                notify(&format!("[{name}] daily: {} open problems; {} accounts, holds {} sats, owes {}, heartbeat fund {} sats, {} withdrawals waiting",
                                alerted.len(), s["users"], s["sats_held"], s["sats_owed"], f["sats"], s["pending_withdrawals"]));
            }
        }
        if last_incoming.elapsed() >= Duration::from_secs(10) {
            last_incoming = Instant::now();
            bg.poll_incoming();
        }
        if let Err(e) = bg.scan_deposits() {
            eprintln!("deposit scan: {e}");
        }
        bg.save();
        if bg.cfg.dev_tools {
            let busy = node_cli(&["getmempoolinfo"]).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).and_then(|v| v["size"].as_u64()).unwrap_or(0) > 0;
            if busy && bg.last_block.lock().unwrap().elapsed() >= BLOCK_EVERY {
                let _ = bg.block();
            } else if !busy {
                *bg.last_block.lock().unwrap() = Instant::now();
            }
        }
        }
    });
    let l = TcpListener::bind(&addr)?;
    println!("Enclave app on http://{addr} ({}, dev tools {})", app.cfg.network, if app.cfg.dev_tools { "on" } else { "off" });
    for s in l.incoming().flatten() {
        if app.conns.load(Ordering::Relaxed) >= MAX_CONNS {
            continue;
        }
        app.conns.fetch_add(1, Ordering::Relaxed);
        let app = app.clone();
        std::thread::spawn(move || {
            serve(&app, s);
            app.conns.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}
