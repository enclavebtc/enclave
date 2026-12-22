//! Upgrading the exchange to new code without anyone holding the funds in between. Regtest.
//!   0. old enclave A: KMS-wrapped snapshot key, anchor, the dev's upgrade key
//!   1. the dev announces new code N: A puts N's measurement on chain, spending the anchor
//!   2. the week of warning: handover refused until 1008 blocks; a user who distrusts N leaves
//!   3. handover: only to an enclave attested to run N; A retires
//!   4. N checks the announcement in its own chain, takes over, wraps a new key with KMS
//!   5. old code restored from A's last snapshot is retired too; the books on N match the chain
//!
//! Locally every enclave is a process here (new code = the same program measured differently).
//! On Nitro (ENCLAVE_A, ENCLAVE_N: command bridges of two running enclaves, old and new image)
//! the steps that need a third enclave are left out, and N's KMS key is real (KMS_KEY_ID,
//! KMS_REGION, KMS_CREDS). BITCOIN_CLI / BITCOIN_DATADIR point at the parent's regtest node.
use std::process::{Child, Command};
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use rgb_lib::bitcoin::{
    consensus::deserialize,
    hashes::{sha256, Hash},
    OutPoint, ScriptBuf, Transaction, Txid,
};
use enclave_core::pool::chain::{serve_host_chain, Bitcoind};
use enclave_core::pool::util::*;
use enclave_core::pool::wire;
use serde_json::{json, Value};

const DATA: &str = "data/exup";
const DELAY: u32 = 1008;

fn cli(args: &[&str]) -> Result<String> {
    let bin = std::env::var("BITCOIN_CLI").unwrap_or("bitcoin-cli".into());
    let dir = std::env::var("BITCOIN_DATADIR").unwrap_or("data/bitcoind".into());
    let out = Command::new(bin).arg(format!("-datadir={dir}")).args(args).output()?;
    if !out.status.success() {
        bail!("bitcoin-cli {:?}: {}", args, String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}
fn mine(n: u32) -> Result<()> {
    cli(&["-rpcwallet=miner", "-generate", &n.to_string()]).map(|_| ())
}
fn get_tx(txid: &Txid) -> Result<Transaction> {
    Ok(deserialize(&hex_decode(&cli(&["getrawtransaction", &txid.to_string()])?)?)?)
}
fn broadcast_hex(hex: &str) -> Result<Txid> {
    Ok(Txid::from_str(&cli(&["sendrawtransaction", hex])?)?)
}
fn send_to(script: &str, sats: u64) -> Result<OutPoint> {
    let script = ScriptBuf::from_bytes(hex_decode(script)?);
    let addr = rgb_lib::bitcoin::Address::from_script(&script, rgb_lib::bitcoin::Network::Regtest)?;
    let txid = Txid::from_str(&cli(&["-rpcwallet=miner", "sendtoaddress", &addr.to_string(), &format!("{:.8}", sats as f64 / 1e8)])?)?;
    let vout = get_tx(&txid)?.output.iter().position(|o| o.script_pubkey == script).unwrap();
    Ok(OutPoint::new(txid, vout as u32))
}

fn nitro() -> bool {
    std::env::var("ENCLAVE_A").is_ok()
}
/// fee rate in sat/vB of a mempool tx with all its unconfirmed ancestors (what a miner sees)
fn package_rate(txid: &Txid) -> Result<f64> {
    let v: Value = serde_json::from_str(&cli(&["getmempoolentry", &txid.to_string()])?)?;
    Ok((v["fees"]["ancestor"].as_f64().unwrap() * 1e8).round() / v["ancestorsize"].as_f64().unwrap())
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
    /// an enclave already running (on Nitro: the parent's bridge to it)
    fn remote(addr: String) -> Result<Self> {
        let e = Enc { addr, child: None };
        e.raw(&json!({"cmd": "info"})).context("enclave does not answer")?;
        Ok(e)
    }
    /// `new_code`: the same program measured differently, standing in for a new build (new PCRs)
    fn start(name: &str, chain_addr: &str, new_code: bool) -> Result<Self> {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.to_string();
        let dir = format!("{DATA}/{name}");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let mut cmd = Command::new("target/release/pool_enclave");
        cmd.env("CMD_ADDR", &addr).env("CHAIN_ADDR", chain_addr).env("DATA_DIR", &dir)
            .env("DEV_KMS_SECRET", "6465762d6b6d732d7374616e642d696e2d666f722d7465737473")
            .stdout(std::process::Stdio::null());
        if new_code {
            cmd.env("SIMULATE_OTHER_CODE", "1");
            // simulated TDX: new code is a CVM with another compose hash, under its own agent
            if let Ok(other) = std::env::var("DSTACK_SIMULATOR_NEW_CODE") {
                cmd.env("DSTACK_SIMULATOR_ENDPOINT", other);
            }
        }
        let e = Enc { addr, child: Some(cmd.spawn()?) };
        for _ in 0..2400 {
            if wire::call(&e.addr, &json!({"cmd": "info"})).is_ok() {
                return Ok(e);
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        bail!("enclave did not start")
    }
    fn raw(&self, req: &Value) -> Result<Value> {
        let v = wire::call(&self.addr, req)?;
        if let Some(e) = v["error"].as_str() {
            bail!("{e}");
        }
        Ok(v)
    }
    fn measurement(&self) -> Result<String> {
        Ok(self.raw(&json!({"cmd": "info"}))?["measurement"].as_str().unwrap().to_string())
    }
}

/// someone with a signing key: a user, or the dev with the upgrade key
struct Signer {
    key: Key,
    nonce: u64,
}
impl Signer {
    fn signed(&mut self, mut req: Value) -> Value {
        self.nonce += 1;
        req["nonce"] = self.nonce.into();
        ex_sign(&self.key, req)
    }
    fn pk(&self) -> String {
        self.key.pk.to_string()
    }
    fn script(&self) -> String {
        hex_encode(self.key.script().as_bytes())
    }
}

fn expect_refused(what: &str, r: Result<Value>) -> Result<()> {
    match r {
        Ok(v) => bail!("{what}: ACCEPTED (bad!) {v}"),
        Err(e) => {
            println!("   {what:<62} -> {e}");
            Ok(())
        }
    }
}
fn sats(e: &Enc, u: &Signer) -> Result<u64> {
    Ok(e.raw(&json!({"cmd": "ex_balance", "user": u.pk()}))?["sats"].as_u64().unwrap())
}
/// the old leader's handover to `to`, through the challenge / offer handshake
fn handover(from: &Enc, to: &Enc) -> Result<Value> {
    let nonce = from.raw(&json!({"cmd": "replica_challenge"}))?["nonce"].clone();
    let doc = to.raw(&json!({"cmd": "replica_offer", "nonce": nonce}))?;
    from.raw(&json!({"cmd": "ex_upgrade_export", "doc": doc}))
}

fn main() -> Result<()> {
    std::fs::create_dir_all(DATA)?;
    let _ = cli(&["loadwallet", "miner"]);
    let chain_addr = if nitro() { String::new() } else { serve_host_chain("127.0.0.1:0", Arc::new(Bitcoind))? };
    let kms = |e: &Enc| -> Result<Value> {
        if nitro() {
            let creds: Value = serde_json::from_str(&std::env::var("KMS_CREDS")?)?;
            e.raw(&json!({"cmd": "ex_kms_init", "region": std::env::var("KMS_REGION")?, "key_id": std::env::var("KMS_KEY_ID")?, "creds": creds}))
        } else {
            e.raw(&json!({"cmd": "ex_kms_init", "region": "dev"}))
        }
    };
    let mut dev = Signer { key: Key::fixed(0x44), nonce: 0 };
    let mut bob = Signer { key: Key::fixed(0x62), nonce: 0 };
    let mut carol = Signer { key: Key::fixed(0x63), nonce: 0 };

    println!("== 0. old enclave A");
    let a = if nitro() { Enc::remote(std::env::var("ENCLAVE_A")?)? } else { Enc::start("A", &chain_addr, false)? };
    let info = a.raw(&json!({"cmd": "info"}))?;
    println!("   A attestation signed by AWS: {}, measurement {}..", info["signed"], &info["measurement"].as_str().unwrap()[..16]);
    if nitro() && info["signed"] != true {
        bail!("ENCLAVE_A is not a signed Nitro enclave");
    }
    let pk = a.raw(&json!({"cmd": "new_key"}))?["pool_pubkey"].as_str().unwrap().to_string();
    EX_POOL.set(pk.clone()).unwrap();
    if !nitro() {
        // on Nitro, A runs without a KMS key: this run needs a real one only for N
        a.raw(&json!({"cmd": "ex_kms_init", "region": "dev"}))?;
    }
    let main = hex_encode(ScriptBuf::new_p2wpkh(&rgb_lib::bitcoin::CompressedPublicKey::from_str(&pk)?.wpubkey_hash()).as_bytes());
    let anchor = send_to(&main, 10_000)?;
    mine(1)?;
    a.raw(&json!({"cmd": "ex_set_anchor", "outpoint": anchor.to_string()}))?;
    a.raw(&json!({"cmd": "ex_set_upgrade_key", "pubkey": dev.pk()}))?;
    expect_refused("host swaps in its own upgrade key", a.raw(&json!({"cmd": "ex_set_upgrade_key", "pubkey": bob.pk()})))?;
    for (u, n) in [(&mut bob, 500_000), (&mut carol, 300_000)] {
        let d = a.raw(&json!({"cmd": "ex_deposit_address", "user": u.pk()}))?;
        let op = send_to(d["script"].as_str().unwrap(), n)?;
        mine(1)?;
        a.raw(&u.signed(json!({"cmd": "ex_credit_btc", "outpoint": op.to_string()})))?;
    }
    println!("   A runs {}.., Bob {} sats, Carol {} sats, upgrade key {}..", &a.measurement()?[..16], sats(&a, &bob)?, sats(&a, &carol)?, &dev.pk()[..16]);

    println!("== 1. the dev announces new code N");
    let n = if nitro() { Enc::remote(std::env::var("ENCLAVE_N")?)? } else { Enc::start("N", &chain_addr, true)? };
    let m_new = n.measurement()?;
    expect_refused("Bob signs an upgrade announcement", a.raw(&bob.signed(json!({"cmd": "ex_upgrade_announce", "measurement": m_new}))))?;
    expect_refused("dev announces the code A already runs", a.raw(&dev.signed(json!({"cmd": "ex_upgrade_announce", "measurement": a.measurement()?}))))?;
    let req = dev.signed(json!({"cmd": "ex_upgrade_announce", "measurement": m_new, "fee_rate": 2}));
    let ann = a.raw(&req)?;
    expect_refused("host replays the dev's announcement", a.raw(&req))?;
    let ann_txid = broadcast_hex(ann["tx"].as_str().unwrap())?;
    mine(1)?;
    let opret = get_tx(&ann_txid)?.output.iter().find(|o| o.script_pubkey.is_op_return()).context("no op_return")?.script_pubkey.clone();
    let want = [b"ENCLAVE-UPGRADE".as_slice(), sha256::Hash::hash(&hex_decode(&m_new)?).as_byte_array()].concat();
    println!("   on chain in {ann_txid}: OP_RETURN \"ENCLAVE-UPGRADE\" + sha256(N's measurement): {}", opret.as_bytes().ends_with(&want));
    if !opret.as_bytes().ends_with(&want) {
        bail!("announcement does not name N");
    }
    let st = a.raw(&json!({"cmd": "ex_status"}))?;
    println!("   anyone can read it from A: {} confirmations, {} blocks to go", st["upgrade"]["confirmations"], st["upgrade"]["blocks_left"]);

    println!("== 2. the week of warning");
    expect_refused("handover right after the announcement", handover(&a, &n))?;
    let w = a.raw(&carol.signed(json!({"cmd": "ex_withdraw_btc", "sats": 290_000, "fee_rate": 1, "script": carol.script()})))?;
    let t = broadcast_hex(w["tx"].as_str().unwrap())?;
    println!("   Carol does not trust N: withdraws 290000 sats in the window at 1 sat/vB, fee {} ({t})", w["fee"]);
    let b = a.raw(&carol.signed(json!({"cmd": "ex_bump", "txid": t.to_string(), "fee_rate": 25})))?;
    let child = broadcast_hex(b["tx"].as_str().unwrap())?;
    let rate = package_rate(&child)?;
    println!("   her withdrawal is slow; she bumps it to 25 sat/vB: child pays {}, together {rate:.2} sat/vB", b["fee"]);
    if rate < 25.0 {
        bail!("bump left the package under the signed rate");
    }
    mine(DELAY - 2)?;
    expect_refused("handover one block early (1007 confirmations)", handover(&a, &n))?;
    mine(1)?;

    println!("== 3. handover, only to N");
    if !nitro() {
        let t_old = Enc::start("T", &chain_addr, false)?;
        expect_refused("handover to an enclave running the old code", handover(&a, &t_old))?;
    }
    let bob_before = sats(&a, &bob)?;
    let h = handover(&a, &n)?;
    let snap = h["snapshot"].clone();
    println!("   A handed over to N after {DELAY} blocks and retired");
    expect_refused("Bob withdraws through retired A", a.raw(&bob.signed(json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "script": bob.script()}))))?;
    expect_refused("dev announces again on retired A", a.raw(&dev.signed(json!({"cmd": "ex_upgrade_announce", "measurement": m_new}))))?;

    println!("== 4. N takes over");
    if !nitro() {
        let x = Enc::start("X", &chain_addr, true)?;
        let nonce = a.raw(&json!({"cmd": "replica_challenge"}))?["nonce"].clone();
        x.raw(&json!({"cmd": "replica_offer", "nonce": nonce}))?;
        expect_refused("another N-code enclave opens the handover made for N", x.raw(&json!({"cmd": "ex_upgrade_import", "handover": h["handover"]})))?;
    }
    let mut bad = h["handover"].clone();
    let mut ct = hex_decode(bad["ct"].as_str().unwrap())?;
    ct[10] ^= 1;
    bad["ct"] = hex_encode(&ct).into();
    expect_refused("host flips one bit of the handover", n.raw(&json!({"cmd": "ex_upgrade_import", "handover": bad})))?;
    // that refusal used up N's offer: the host asks A again (A is retired, it may resend to N's code)
    let h = handover(&a, &n)?;
    let r = n.raw(&json!({"cmd": "ex_upgrade_import", "handover": h["handover"]}))?;
    println!("   N checked the announcement in its own chain ({} confirmations), holds the key {}..", r["confirmations"], &r["pool_pubkey"].as_str().unwrap()[..16]);
    expect_refused("Bob withdraws before N has its own KMS key", n.raw(&bob.signed(json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "script": bob.script()}))))?;
    let k = kms(&n)?;
    println!("   N wrapped a new snapshot key with KMS ({}), first snapshot sealed: {}", k["kms"]["arn"], k["snapshot"].is_object());
    let bob_after = sats(&n, &bob)?;
    println!("   Bob's balance on A {bob_before}, on N {bob_after}: {}", bob_before == bob_after);
    if bob_before != bob_after {
        bail!("balance changed in the handover");
    }
    let w = n.raw(&bob.signed(json!({"cmd": "ex_withdraw_btc", "sats": 100_000, "script": bob.script()})))?;
    let t = broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    println!("   Bob withdraws 100000 sats through N -> on chain in {t}");

    println!("== 5. old code cannot come back");
    if !nitro() {
        let r_old = Enc::start("R", &chain_addr, false)?;
        r_old.raw(&json!({"cmd": "ex_kms_restore", "snapshot": snap, "region": "dev"}))?;
        expect_refused("old code restored from A's last snapshot pays Bob", r_old.raw(&bob.signed(json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "script": bob.script()}))))?;
        let t2 = Enc::start("T2", &chain_addr, false)?;
        expect_refused("retired A hands over again, to old code", handover(&a, &t2))?;
    }
    let _ = snap;
    let s = n.raw(&json!({"cmd": "ex_summary"}))?;
    let mut on_chain = 0u64;
    for u in s["utxos"].as_array().unwrap() {
        let op = OutPoint::from_str(u["outpoint"].as_str().unwrap())?;
        let v: Value = serde_json::from_str(&cli(&["gettxout", &op.txid.to_string(), &op.vout.to_string()])?).context(format!("{op} spent"))?;
        on_chain += (v["value"].as_f64().unwrap() * 1e8).round() as u64;
    }
    println!("   books on N: held {} >= owed {}, on chain {on_chain} == held: {}", s["sats_held"], s["sats_owed"], on_chain == s["sats_held"].as_u64().unwrap());
    if on_chain != s["sats_held"].as_u64().unwrap() {
        bail!("books do not match the chain");
    }
    println!("all upgrade checks passed");
    Ok(())
}
