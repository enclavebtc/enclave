//! Host + demo: runs enclave processes, keeps the pool alive across a replica handover.
//!
//! 1. Enclave A makes the pool key; the dev locks the supply + BTC under it.
//! 2. Enclave B (same code) gets the key from A over an attested, encrypted channel.
//!    An enclave with modified code, and a replayed offer, are refused.
//! 3. A trade on A; B follows it from the chain.
//! 4. A is killed. Trading continues on B.

use std::collections::HashMap;
use std::process::{Child, Command};
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use rgb_lib::bitcoin::{
    absolute::LockTime,
    consensus::{deserialize, serialize},
    psbt::Psbt,
    transaction::Version,
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
};
use rgb_lib::wallet::{Online, RgbWalletOpsOffline, Wallet};
use rgb_lib::{ContractId, FileContent as _};
use enclave_core::pool::chain::{serve_host_chain, Bitcoind};
use enclave_core::pool::util::*;
use enclave_core::pool::wire;
use serde_json::{json, Value};

const DATA: &str = "data/ha";
const SUPPLY: u64 = 1_000_000;
const POOL_SATS: u64 = 1_000_000;

fn cli(args: &[&str]) -> Result<String> {
    let out = Command::new("bitcoin-cli").arg("-datadir=data/bitcoind").args(args).output()?;
    if !out.status.success() {
        bail!("bitcoin-cli {:?}: {}", args, String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}
fn mine(n: u32) -> Result<()> {
    cli(&["-rpcwallet=miner", "-generate", &n.to_string()])?;
    Ok(())
}
fn get_tx(txid: &Txid) -> Result<Transaction> {
    Ok(deserialize(&hex_decode(&cli(&["getrawtransaction", &txid.to_string()])?)?)?)
}
fn broadcast(tx: &Transaction) -> Result<Txid> {
    Ok(Txid::from_str(&cli(&["sendrawtransaction", &hex_encode(&serialize(tx))])?)?)
}
fn fund(key: &Key, sats: u64) -> Result<(OutPoint, u64)> {
    let btc = format!("{:.8}", sats as f64 / 1e8);
    let txid = Txid::from_str(&cli(&["-rpcwallet=miner", "sendtoaddress", &key.address().to_string(), &btc])?)?;
    mine(1)?;
    let tx = get_tx(&txid)?;
    let vout = tx.output.iter().position(|o| o.script_pubkey == key.script()).context("fund vout")?;
    Ok((OutPoint::new(txid, vout as u32), tx.output[vout].value.to_sat()))
}
fn free_addr() -> Result<String> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.to_string())
}

/// A running enclave process and where to reach it.
struct Enc {
    name: &'static str,
    addr: String,
    child: Child,
}
impl Enc {
    fn start(name: &'static str, chain_addr: &str, other_code: bool) -> Result<Self> {
        let addr = free_addr()?;
        let dir = format!("{DATA}/{name}");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let mut cmd = Command::new("target/release/pool_enclave");
        cmd.env("LEGACY_POOL", "1");
        cmd.env("CMD_ADDR", &addr).env("CHAIN_ADDR", chain_addr).env("DATA_DIR", &dir);
        if other_code {
            cmd.env("SIMULATE_OTHER_CODE", "1");
        }
        let child = cmd.stdout(std::process::Stdio::null()).spawn()?;
        let e = Enc { name, addr, child };
        for _ in 0..240 {
            if e.call(json!({"cmd": "info"})).is_ok() {
                return Ok(e);
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        bail!("enclave {name} did not start")
    }
    fn call(&self, req: Value) -> Result<Value> {
        let v = wire::call(&self.addr, &req)?;
        if let Some(e) = v["error"].as_str() {
            bail!("{e}");
        }
        Ok(v)
    }
}

fn replicate(from: &Enc, to: &Enc) -> Result<Value> {
    let nonce = from.call(json!({"cmd": "replica_challenge"}))?["nonce"].clone();
    let offer = to.call(json!({"cmd": "replica_offer", "nonce": nonce}))?;
    let sealed = from.call(json!({"cmd": "replica_export", "doc": offer}))?;
    to.call(json!({"cmd": "replica_import", "doc": sealed["doc"], "ct": sealed["ct"], "iv": sealed["iv"]}))
}

struct Trader {
    name: &'static str,
    key: Key,
    wallet: Wallet,
    online: Online,
    tokens_at: Option<(OutPoint, Vec<u8>, u64, u64)>, // utxo, history, blinding, amount
}
impl Trader {
    fn new(name: &'static str, byte: u8) -> Result<Self> {
        let mut wallet = new_wallet(&format!("{DATA}/trader-{name}"))?;
        let online = wallet.go_online(online_opts_at("http://127.0.0.1:18443"))?;
        Ok(Trader { name, key: Key::fixed(byte), wallet, online, tokens_at: None })
    }
    fn sign_send(&self, q: &Value, my: &[(usize, u64)]) -> Result<Txid> {
        let mut tx: Transaction = deserialize(&hex_decode(q["tx"].as_str().unwrap())?)?;
        for (i, v) in my {
            tx.input[*i].witness = self.key.sign(&tx, *i, *v);
        }
        let txid = broadcast(&tx)?;
        mine(1)?;
        Ok(txid)
    }
    fn buy(&mut self, e: &Enc, pay: u64) -> Result<(Txid, Value)> {
        let (utxo, value) = fund(&self.key, pay + 10_000)?;
        let q = e.call(json!({"cmd": "quote_buy", "inputs": [utxo.to_string()], "pay_sats": pay,
            "token_script": hex_encode(self.key.script().as_bytes()), "change_script": hex_encode(self.key.script().as_bytes())}))?;
        // check the token history before signing
        let tx: Transaction = deserialize(&hex_decode(q["tx"].as_str().unwrap())?)?;
        let f = format!("{DATA}/trader-{}/quote.rgb", self.name);
        std::fs::write(&f, hex_decode(q["history"].as_str().unwrap())?)?;
        let (_, got, _) = self.wallet.accept_transfer_consignment(
            self.online.clone(), f.into(), tx.compute_txid().to_string(), 1, q["blinding"].as_u64().unwrap())?;
        if fungible(&got) != q["tokens"].as_u64().unwrap() {
            bail!("quote does not pay what it says");
        }
        let txid = self.sign_send(&q, &[(1, value)])?;
        self.tokens_at = Some((OutPoint::new(txid, 1), hex_decode(q["history"].as_str().unwrap())?, q["blinding"].as_u64().unwrap(), fungible(&got)));
        println!("   {} pays {pay} sats via enclave {} -> {} tokens", self.name, e.name, fungible(&got));
        Ok((txid, q))
    }
    fn sell(&mut self, e: &Enc) -> Result<(Txid, Value)> {
        let (utxo, history, blinding, amount) = self.tokens_at.take().context("no tokens")?;
        let q = e.call(json!({"cmd": "quote_sell", "token_utxo": utxo.to_string(), "history": hex_encode(&history),
            "blinding": blinding, "payout_script": hex_encode(self.key.script().as_bytes())}))?;
        let txid = self.sign_send(&q, &[(1, SEAL_SATS)])?;
        println!("   {} sells {amount} tokens via enclave {} -> {} sats", self.name, e.name, q["sats"]);
        Ok((txid, q))
    }
}

fn show(e: &Enc, label: &str) -> Result<()> {
    let s = e.call(json!({"cmd": "state"}))?;
    println!("   pool {label} (enclave {}): {} sats, {} tokens", e.name, s["sats"], s["tokens"]);
    Ok(())
}

fn main() -> Result<()> {
    std::fs::create_dir_all(DATA)?;
    // the host answers the enclaves' chain questions from bitcoind (untrusted, verified inside)
    let chain_addr = serve_host_chain("127.0.0.1:0", Arc::new(Bitcoind))?;

    println!("== 0. enclave A boots and makes the pool key");
    let a = Enc::start("A", &chain_addr, false)?;
    let pubkey = a.call(json!({"cmd": "new_key"}))?["pool_pubkey"].as_str().unwrap().to_string();
    let nonce = hex_encode(&random_bytes::<16>());
    let v = enclave_core::pool::attest::verify(&a.call(json!({"cmd": "attest", "nonce": nonce}))?, enclave_core::pool::attest::now())?;
    if v.nonce != nonce.as_bytes() || v.user_data.as_deref().map(hex_encode).as_deref() != Some(pubkey.as_str()) {
        bail!("attestation does not cover this pool key");
    }
    println!("   attestation: measurement {}.., pool pubkey {} (signed: {})", &v.measurement[..16], pubkey, v.signed);
    let pool_script = pool_script_from_pubkey(&pubkey)?; // anyone can derive this

    println!("== 1. dev locks the whole supply + {POOL_SATS} sats under the attested key");
    let mut dev = new_wallet(&format!("{DATA}/dev"))?;
    let d_online = dev.go_online(online_opts_at("http://127.0.0.1:18443"))?;
    cli(&["-rpcwallet=miner", "sendtoaddress", &dev.get_address()?, "0.02"])?;
    mine(1)?;
    dev.create_utxos(d_online.clone(), false, Some(1), Some((POOL_SATS + TX_FEE) as u32), 2, false)?;
    let asset = dev.issue_asset_nia("POOLT".into(), "Pool Test Coin".into(), 0, vec![SUPPLY])?;
    let contract_id = ContractId::from_str(&asset.asset_id).map_err(|e| anyhow!("{e:?}"))?;
    let g = dev
        .list_unspents(Some(d_online.clone()), false, false)?
        .into_iter()
        .find(|u| u.rgb_allocations.iter().any(|a| a.asset_id.as_deref() == Some(&asset.asset_id)))
        .context("issued utxo")?
        .utxo;
    let g_txid = Txid::from_str(&g.outpoint.txid)?;
    let g_prev = get_tx(&g_txid)?;
    let lp = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn { previous_output: OutPoint::new(g_txid, g.outpoint.vout), sequence: Sequence::MAX, ..Default::default() }],
        output: vec![
            TxOut { value: Amount::from_sat(POOL_SATS), script_pubkey: pool_script.clone() },
            TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([]) },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(lp)?;
    psbt.inputs[0].witness_utxo = Some(g_prev.output[g.outpoint.vout as usize].clone());
    psbt.inputs[0].non_witness_utxo = Some(g_prev);
    let lp_blinding = random_u64();
    let t = dev.color_psbt_and_consume(&mut psbt, coloring(contract_id, HashMap::from([(0, SUPPLY)]), lp_blinding))?;
    let lp_file = format!("{DATA}/liquidity.rgb");
    t[0].save_file(&lp_file)?;
    let signed = dev.sign_psbt(psbt.to_string(), None)?;
    let lp_tx = Psbt::from_str(&dev.finalize_psbt(signed, None)?)?.extract_tx_unchecked_fee_rate();
    let lp_txid = broadcast(&lp_tx)?;
    mine(1)?;
    a.call(json!({"cmd": "adopt_pool", "outpoint": OutPoint::new(lp_txid, 0).to_string(),
                  "history": hex_encode(&std::fs::read(&lp_file)?), "blinding": lp_blinding}))?;
    show(&a, "start")?;

    println!("== 2. a trade on A");
    let mut x = Trader::new("X", 0x51)?;
    let mut y = Trader::new("Y", 0x52)?;
    let mut z = Trader::new("Z", 0x53)?;
    x.buy(&a, 100_000)?;
    show(&a, "after X buys")?;

    println!("== 3. copy the key to a second enclave");
    let c = Enc::start("C", &chain_addr, true)?;
    match replicate(&a, &c) {
        Ok(_) => println!("   {:<52} -> ACCEPTED (bad!)", "enclave C runs modified code, asks for the key"),
        Err(e) => println!("   {:<52} -> {e}", "enclave C runs modified code, asks for the key"),
    }
    let b = Enc::start("B", &chain_addr, false)?;
    let nonce = a.call(json!({"cmd": "replica_challenge"}))?["nonce"].clone();
    let offer = b.call(json!({"cmd": "replica_offer", "nonce": nonce}))?;
    let sealed = a.call(json!({"cmd": "replica_export", "doc": offer.clone()}))?;
    match a.call(json!({"cmd": "replica_export", "doc": offer})) {
        Ok(_) => println!("   {:<52} -> ACCEPTED (bad!)", "someone replays B's old offer to A"),
        Err(e) => println!("   {:<52} -> {e}", "someone replays B's old offer to A"),
    }
    let mut tampered = sealed.clone();
    let mut ct = hex_decode(sealed["ct"].as_str().unwrap())?;
    ct[0] ^= 1;
    tampered["ct"] = hex_encode(&ct).into();
    // B's offer is single-use too: a tampered package burns it, so B makes a fresh one below
    match b.call(json!({"cmd": "replica_import", "doc": tampered["doc"], "ct": tampered["ct"], "iv": tampered["iv"]})) {
        Ok(_) => println!("   {:<52} -> ACCEPTED (bad!)", "host flips one bit of the encrypted key"),
        Err(e) => println!("   {:<52} -> {e}", "host flips one bit of the encrypted key"),
    }
    let got = replicate(&a, &b)?;
    println!("   {:<52} -> B holds pool key {} ({} sats, {} tokens checked on chain)",
        "A sends the key to B (same code, fresh offer)", got["pool_pubkey"].as_str().unwrap(), got["sats"], got["tokens"]);
    assert_eq!(got["pool_pubkey"].as_str().unwrap(), pubkey);

    println!("== 4. trade on A after the copy; B follows it from the chain");
    let (txid, q) = y.buy(&a, 200_000)?;
    let f = b.call(json!({"cmd": "follow", "txid": txid.to_string(), "history": q["history"], "blinding": q["blinding"]}))?;
    println!("   B follows {txid}: {} sats, {} tokens", f["sats"], f["tokens"]);
    show(&a, "on A")?;
    show(&b, "on B")?;

    println!("== 5. enclave A dies (reboot, hardware, region outage)");
    let mut a = a;
    a.child.kill()?;
    a.child.wait()?;
    println!("   A is gone: {}", if a.call(json!({"cmd": "info"})).is_err() { "no answer" } else { "still answers (bad!)" });
    x.sell(&b)?;
    show(&b, "after X sells")?;
    z.buy(&b, 50_000)?;
    show(&b, "after Z buys")?;

    println!("== 6. a fresh wallet checks the pool on chain");
    let s = b.call(json!({"cmd": "state"}))?;
    let mut checker = new_wallet(&format!("{DATA}/checker"))?;
    let c_online = checker.go_online(online_opts_at("http://127.0.0.1:18443"))?;
    let (zu, zh, zb, zamt) = z.tokens_at.clone().unwrap();
    let zf = format!("{DATA}/z.rgb");
    std::fs::write(&zf, &zh)?;
    let (_, gz, _) = checker.accept_transfer_consignment(c_online, zf.into(), zu.txid.to_string(), zu.vout, zb)?;
    let op = OutPoint::from_str(s["outpoint"].as_str().unwrap())?;
    let txo = get_tx(&op.txid)?.output[op.vout as usize].clone();
    println!("   Z holds {} tokens (expected {zamt})", fungible(&gz));
    println!("   pool UTXO {op}: {} sats on chain, script = the attested key: {}", txo.value.to_sat(), txo.script_pubkey == pool_script);

    let mut b = b;
    let mut c = c;
    let _ = b.child.kill();
    let _ = c.child.kill();
    Ok(())
}
