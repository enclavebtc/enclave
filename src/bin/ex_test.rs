//! The exchange inside the enclave, end to end on regtest.
//!   0. the enclave boots and makes its key
//!   1. a creator launches a token: the whole supply goes to their deposit address
//!   2. users deposit BTC (credited only once proven in the enclave's verified chain)
//!   3. instant trades: no blocks between them
//!   4. cheats the host or a user might try
//!   5. withdrawals: tokens to the user's own RGB wallet, BTC to their address
//!   6. fee rates the user signs, and a bump (CPFP) for a withdrawal stuck at a low fee
//!   7. the books, checked against the chain
use std::collections::HashMap;
use std::process::{Child, Command};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use rgb_lib::bitcoin::{
    absolute::LockTime,
    consensus::{deserialize, serialize},
    psbt::Psbt,
    transaction::Version,
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
};
use rgb_lib::wallet::{Online, RgbWalletOpsOffline, RgbWalletOpsOnline, Wallet};
use rgb_lib::{ContractId, FileContent as _};
use enclave_core::pool::chain::{serve_host_chain, Bitcoind};
use enclave_core::pool::util::*;
use enclave_core::pool::wire;
use serde_json::{json, Value};

const DATA: &str = "data/ex";
const SUPPLY: u64 = 1_000_000_000;

fn cli(args: &[&str]) -> Result<String> {
    let out = Command::new("bitcoin-cli").arg("-datadir=data/bitcoind").args(args).output()?;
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
/// fee rate in sat/vB of a mempool tx alone, and of it with all its unconfirmed ancestors (what a miner sees)
fn mempool_rates(txid: &Txid) -> Result<(f64, f64)> {
    let v: Value = serde_json::from_str(&cli(&["getmempoolentry", &txid.to_string()])?)?;
    let f = |k: &str| (v["fees"][k].as_f64().unwrap() * 1e8).round();
    Ok((f("base") / v["vsize"].as_f64().unwrap(), f("ancestor") / v["ancestorsize"].as_f64().unwrap()))
}

/// The operator funds the first anchor: 10,000 sats to the enclave's main key.
fn fund_anchor(pool_pk: &str) -> Result<OutPoint> {
    let pk = rgb_lib::bitcoin::CompressedPublicKey::from_str(pool_pk)?;
    let script = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
    let addr = rgb_lib::bitcoin::Address::from_script(&script, rgb_lib::bitcoin::Network::Regtest)?;
    let txid = Txid::from_str(&cli(&["-rpcwallet=miner", "sendtoaddress", &addr.to_string(), "0.0001"])?)?;
    let vout = get_tx(&txid)?.output.iter().position(|o| o.script_pubkey == script).unwrap();
    mine(1)?;
    Ok(OutPoint::new(txid, vout as u32))
}

struct Enc {
    addr: String,
    child: Child,
}
impl Drop for Enc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Enc {
    fn start(chain_addr: &str) -> Result<Self> {
        Self::start_with(chain_addr, "enclave", &[])
    }
    fn start_with(chain_addr: &str, name: &str, env: &[(&str, &str)]) -> Result<Self> {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.to_string();
        let dir = format!("{DATA}/{name}");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let child = Command::new("target/release/pool_enclave")
            .env("CMD_ADDR", &addr).env("CHAIN_ADDR", chain_addr).env("DATA_DIR", &dir)
            .env("DEV_KMS_SECRET", "6465762d6b6d732d7374616e642d696e2d666f722d7465737473")
            .envs(env.iter().copied())
            .stdout(std::process::Stdio::null()).spawn()?;
        let e = Enc { addr, child };
        for _ in 0..240 {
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
}

/// A user: a signing key (their account), and an RGB wallet of their own for withdrawals.
struct User {
    key: Key,
    nonce: u64,
    wallet: Wallet,
    online: Online,
}
impl User {
    fn new(name: &str, byte: u8) -> Result<Self> {
        let dir = format!("{DATA}/user-{name}");
        let _ = std::fs::remove_dir_all(&dir);
        let mut wallet = new_wallet(&dir)?;
        let online = wallet.go_online(online_opts_at(&host_indexer()))?;
        Ok(User { key: Key::fixed(byte), nonce: 0, wallet, online })
    }
    fn signed(&mut self, mut req: Value) -> Value {
        self.nonce += 1;
        req["nonce"] = self.nonce.into();
        ex_sign(&self.key, req)
    }
    fn send(&mut self, e: &Enc, req: Value) -> Result<Value> {
        let r = self.signed(req);
        e.raw(&r)
    }
    fn pk(&self) -> String {
        self.key.pk.to_string()
    }
    fn deposit_btc(&self, e: &Enc, sats: u64) -> Result<OutPoint> {
        let d = e.raw(&json!({"cmd": "ex_deposit_address", "user": self.pk()}))?;
        let txid = Txid::from_str(&cli(&["-rpcwallet=miner", "sendtoaddress", d["address"].as_str().unwrap(), &format!("{:.8}", sats as f64 / 1e8)])?)?;
        let tx = get_tx(&txid)?;
        let script = ScriptBuf::from_bytes(hex_decode(d["script"].as_str().unwrap())?);
        Ok(OutPoint::new(txid, tx.output.iter().position(|o| o.script_pubkey == script).unwrap() as u32))
    }
    fn balance(&self, e: &Enc, cid: &str) -> Result<(u64, u64)> {
        let b = e.raw(&json!({"cmd": "ex_balance", "user": self.pk()}))?;
        Ok((b["sats"].as_u64().unwrap(), b["tokens"][cid].as_u64().unwrap_or(0)))
    }
}

fn expect_refused(what: &str, r: Result<Value>) -> Result<()> {
    match r {
        Ok(v) => bail!("{what}: ACCEPTED (bad!) {v}"),
        Err(e) => {
            println!("   {what:<58} -> {e}");
            Ok(())
        }
    }
}

/// Like expect_refused, and the refusal must be for the reason under test.
fn must_refuse(what: &str, r: Result<Value>, why: &str) -> Result<()> {
    match r {
        Ok(v) => bail!("{what}: ACCEPTED (bad!) {v}"),
        Err(e) if e.to_string().contains(why) => { println!("   {what:<58} -> {e}"); Ok(()) }
        Err(e) => bail!("{what}: refused, but not for the reason under test: {e}"),
    }
}

fn main() -> Result<()> {
    std::fs::create_dir_all(DATA)?;
    let _ = cli(&["loadwallet", "miner"]);
    let chain_addr = serve_host_chain("127.0.0.1:0", Arc::new(Bitcoind))?;

    println!("== 0. enclave boots and makes its key");
    let mut e = Enc::start(&chain_addr)?;
    let pk = e.raw(&json!({"cmd": "new_key"}))?["pool_pubkey"].as_str().unwrap().to_string();
    EX_POOL.set(pk.clone()).unwrap();
    println!("   enclave key {pk}");
    e.raw(&json!({"cmd": "ex_kms_init"}))?;
    let a = fund_anchor(&pk)?;
    expect_refused("any change before the anchor is set (no anchor-less state)", e.raw(&json!({"cmd": "ex_credit_btc", "user": pk, "outpoint": a.to_string()})))?;
    expect_refused("host sets a missing output as the anchor", e.raw(&json!({"cmd": "ex_set_anchor", "outpoint": format!("{}:9", a.txid)})))?;
    e.raw(&json!({"cmd": "ex_set_anchor", "outpoint": a.to_string()}))?;
    println!("   anchor {a}: every withdrawal will spend it and leave the next one");

    println!("== 1. Alice launches a token: whole supply to her deposit address");
    let mut alice = User::new("alice", 0x61)?;
    let mut bob = User::new("bob", 0x62)?;
    let mut carol = User::new("carol", 0x63)?;
    cli(&["-rpcwallet=miner", "sendtoaddress", &alice.wallet.get_address()?, "0.001"])?;
    mine(1)?;
    alice.wallet.create_utxos(alice.online.clone(), false, Some(1), Some((SEAL_SATS + TX_FEE) as u32), 2, false)?;
    let asset = alice.wallet.issue_asset_nia("TEST".into(), "Test Launch Coin".into(), 0, vec![SUPPLY])?;
    let cid = ContractId::from_str(&asset.asset_id).map_err(|e| anyhow!("{e:?}"))?;
    let cid_s = cid.to_string();
    let g = alice.wallet.list_unspents(Some(alice.online.clone()), false, false)?.into_iter()
        .find(|u| u.rgb_allocations.iter().any(|a| a.asset_id.as_deref() == Some(&asset.asset_id))).context("issued utxo")?.utxo;
    let g_txid = Txid::from_str(&g.outpoint.txid)?;
    let g_prev = get_tx(&g_txid)?;
    let dep = e.raw(&json!({"cmd": "ex_deposit_address", "user": alice.pk()}))?;
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn { previous_output: OutPoint::new(g_txid, g.outpoint.vout), sequence: Sequence::MAX, ..Default::default() }],
        output: vec![
            TxOut { value: Amount::from_sat(SEAL_SATS), script_pubkey: ScriptBuf::from_bytes(hex_decode(dep["script"].as_str().unwrap())?) },
            TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([]) },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx)?;
    psbt.inputs[0].witness_utxo = Some(g_prev.output[g.outpoint.vout as usize].clone());
    psbt.inputs[0].non_witness_utxo = Some(g_prev);
    let blinding = random_u64();
    let t = alice.wallet.color_psbt_and_consume(&mut psbt, coloring(cid, HashMap::from([(0, SUPPLY)]), blinding))?;
    let f = format!("{DATA}/launch.rgb");
    t[0].save_file(&f)?;
    let signed = alice.wallet.sign_psbt(psbt.to_string(), None)?;
    let launch_tx = Psbt::from_str(&alice.wallet.finalize_psbt(signed, None)?)?.extract_tx_unchecked_fee_rate();
    let launch_txid = broadcast_hex(&hex_encode(&serialize(&launch_tx)))?;
    let launch_req = json!({"cmd": "ex_launch", "outpoint": OutPoint::new(launch_txid, 0).to_string(), "ticker": "TEST",
        "history": hex_encode(&std::fs::read(&f)?), "blinding": blinding, "virtual_sats": 1_000_000});
    expect_refused("launch before the deposit tx is mined", alice.send(&e, launch_req.clone()))?;
    // the creator pays the issuing cost from her balance: signed with the launch
    let mut launch_req = launch_req;
    launch_req["launch_fee"] = json!(3_500);
    let aop = alice.deposit_btc(&e, 3_400)?;
    mine(1)?;
    must_refuse("launch costing more than the creator's balance (0 sats)", alice.send(&e, launch_req.clone()), "launching costs 3500")?;
    alice.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": aop.to_string()}))?;
    must_refuse("launch costing more than the creator's balance (3,400 sats)", alice.send(&e, launch_req.clone()), "launching costs 3500")?;
    let aop2 = alice.deposit_btc(&e, 600)?;
    mine(1)?;
    alice.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": aop2.to_string()}))?;
    let l = alice.send(&e, launch_req)?;
    let (left, _) = alice.balance(&e, &cid_s)?;
    println!("   market opened: {} TEST tokens, virtual reserve 1,000,000 sats; Alice paid {} sats to launch, {left} left",
        l["tokens"], l["launch_fee"]);
    assert_eq!((l["launch_fee"].as_u64(), left), (Some(3_500), 500));


    println!("== 1b. Mallory tries to launch while keeping tokens back");
    let mut mallory = User::new("mallory", 0x6d)?;
    {
        let dir = format!("{DATA}/user-mallory-all");
        let _ = std::fs::remove_dir_all(&dir);
        let mut w = enclave_core::pool::util::new_wallet_with(&dir, vec![rgb_lib::AssetSchema::Nia, rgb_lib::AssetSchema::Ifa, rgb_lib::AssetSchema::Cfa])?;
        mallory.online = w.go_online(online_opts_at(&host_indexer()))?;
        mallory.wallet = w;
    }
    cli(&["-rpcwallet=miner", "sendtoaddress", &mallory.wallet.get_address()?, "0.002"])?;
    mine(1)?;
    mallory.wallet.create_utxos(mallory.online.clone(), false, Some(8), Some((2 * SEAL_SATS + TX_FEE) as u32), 2, false)?;
    // send what one genesis allocation holds: `deposit` to Mallory's deposit address, the rest
    // (if any) to an output she keeps, then ask the enclave to open a market with it
    let rug = |m: &mut User, e: &Enc, asset_id: &str, deposit: Option<u64>| -> Result<Result<Value>> {
        let cid = ContractId::from_str(asset_id).map_err(|e| anyhow!("{e:?}"))?;
        let u = m.wallet.list_unspents(Some(m.online.clone()), false, false)?.into_iter()
            .find(|u| u.rgb_allocations.iter().any(|a| a.asset_id.as_deref() == Some(asset_id))).context("issued utxo")?;
        let held: u64 = u.rgb_allocations.iter().filter(|a| a.asset_id.as_deref() == Some(asset_id)).map(|a| match a.assignment {
            rgb_lib::Assignment::Fungible(v) => v, _ => 0 }).sum();
        let deposit = deposit.unwrap_or(held);
        let g_txid = Txid::from_str(&u.utxo.outpoint.txid)?;
        let g_prev = get_tx(&g_txid)?;
        let dep = e.raw(&json!({"cmd": "ex_deposit_address", "user": m.pk()}))?;
        let keep = ScriptBuf::from_bytes(hex_decode(&m.wallet.get_address().map(|a| {
            hex_encode(rgb_lib::bitcoin::Address::from_str(&a).unwrap().assume_checked().script_pubkey().as_bytes()) })?)?);
        let mut output = vec![TxOut { value: Amount::from_sat(SEAL_SATS), script_pubkey: ScriptBuf::from_bytes(hex_decode(dep["script"].as_str().unwrap())?) }];
        let mut map = HashMap::from([(0u32, deposit)]);
        if held > deposit {
            output.push(TxOut { value: Amount::from_sat(SEAL_SATS), script_pubkey: keep });
            map.insert(1, held - deposit);
        }
        output.push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([]) });
        let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, output,
            input: vec![TxIn { previous_output: OutPoint::new(g_txid, u.utxo.outpoint.vout), sequence: Sequence::MAX, ..Default::default() }] };
        let mut psbt = Psbt::from_unsigned_tx(tx)?;
        psbt.inputs[0].witness_utxo = Some(g_prev.output[u.utxo.outpoint.vout as usize].clone());
        psbt.inputs[0].non_witness_utxo = Some(g_prev);
        let blinding = random_u64();
        let t = m.wallet.color_psbt_and_consume(&mut psbt, coloring(cid, map, blinding))?;
        let f = format!("{DATA}/rug.rgb");
        t[0].save_file(&f)?;
        let signed = m.wallet.sign_psbt(psbt.to_string(), None)?;
        let tx = Psbt::from_str(&m.wallet.finalize_psbt(signed, None)?)?.extract_tx_unchecked_fee_rate();
        let txid = broadcast_hex(&hex_encode(&serialize(&tx)))?;
        mine(1)?;
        println!("   (one allocation held {held}, {deposit} sent to the enclave)");
        Ok(m.send(e, json!({"cmd": "ex_launch", "outpoint": OutPoint::new(txid, 0).to_string(), "ticker": "RUG",
            "history": hex_encode(&std::fs::read(&f)?), "blinding": blinding, "virtual_sats": 1_000_000})))
    };
    let ra = mallory.wallet.issue_asset_nia("RUG".into(), "Rug A".into(), 0, vec![SUPPLY])?;
    must_refuse("launch 1B issued, 900M deposited, 100M kept", rug(&mut mallory, &e, &ra.asset_id, Some(900_000_000))?, "deposits them all")?;
    let ra = mallory.wallet.issue_asset_nia("RUG".into(), "Rug B".into(), 0, vec![600_000_000, 400_000_000])?;
    must_refuse("launch 1B issued in two parts, only one deposited", rug(&mut mallory, &e, &ra.asset_id, None)?, "deposits them all")?;
    let ra = mallory.wallet.issue_asset_nia("RUG".into(), "Rug C".into(), 0, vec![2 * SUPPLY])?;
    must_refuse("launch 2B issued, all deposited", rug(&mut mallory, &e, &ra.asset_id, None)?, "exactly")?;
    let ra = mallory.wallet.issue_asset_nia("RUG".into(), "Rug D".into(), 0, vec![SUPPLY / 2])?;
    must_refuse("launch 500M issued, all deposited", rug(&mut mallory, &e, &ra.asset_id, None)?, "exactly")?;
    let ra = mallory.wallet.issue_asset_ifa("RUG".into(), "Rug E".into(), 0, vec![SUPPLY], vec![SUPPLY], None)?;
    must_refuse("launch an inflatable (IFA) token, more can be minted", rug(&mut mallory, &e, &ra.asset_id, None)?, "non-inflatable")?;
    let ra = mallory.wallet.issue_asset_cfa("Rug F".into(), None, 0, vec![SUPPLY], None)?;
    must_refuse("launch a CFA token (not NIA)", rug(&mut mallory, &e, &ra.asset_id, None)?, "non-inflatable")?;

    println!("== 2. Bob and Carol deposit BTC");
    let bop = bob.deposit_btc(&e, 1_000_000)?;
    let cop = carol.deposit_btc(&e, 1_000_000)?;
    expect_refused("credit Bob's deposit before it is mined", bob.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": bop.to_string()})))?;
    mine(1)?;
    expect_refused("Carol claims Bob's deposit as her own", carol.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": bop.to_string()})))?;
    expect_refused("host credits Bob's deposit without his signature", e.raw(&json!({"cmd": "ex_credit_btc", "user": bob.pk(), "outpoint": bop.to_string()})))?;
    bob.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": bop.to_string()}))?;
    carol.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": cop.to_string()}))?;
    expect_refused("credit Bob's deposit a second time", bob.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": bop.to_string()})))?;
    println!("   Bob {:?}, Carol {:?} (sats, tokens)", bob.balance(&e, &cid_s)?, carol.balance(&e, &cid_s)?);

    println!("== 3. instant trades, no block in between");
    let t0 = Instant::now();
    let mut n = 0;
    let r = bob.send(&e, json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 100_000}))?;
    println!("   Bob buys for 100000 sats -> {} TEST", r["got_tokens"]);
    n += 1;
    let r = carol.send(&e, json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 200_000}))?;
    println!("   Carol buys for 200000 sats -> {} TEST", r["got_tokens"]);
    n += 1;
    let bob_tokens = bob.balance(&e, &cid_s)?.1;
    let r = bob.send(&e, json!({"cmd": "ex_sell", "contract": cid_s, "tokens": bob_tokens / 2}))?;
    println!("   Bob sells {} TEST -> {} sats", bob_tokens / 2, r["got_sats"]);
    n += 1;
    for i in 0..47 {
        let who = if i % 2 == 0 { &mut bob } else { &mut carol };
        if i % 3 == 2 {
            let have = who.balance(&e, &cid_s)?.1;
            who.send(&e, json!({"cmd": "ex_sell", "contract": cid_s, "tokens": have / 10}))?;
        } else {
            who.send(&e, json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 5_000}))?;
        }
        n += 1;
    }
    let ms = t0.elapsed().as_millis();
    println!("   {n} trades in {ms} ms ({:.1} ms per trade), 0 blocks mined", ms as f64 / n as f64);
    let m = &e.raw(&json!({"cmd": "ex_markets"}))?[0];
    println!("   market: {} real sats, {} TEST in pool, price {} sats per million TEST", m["real_sats"], m["tokens"], m["price_sats_per_million"]);

    println!("== 3b. limit orders: they hold what they spend, fill when the price gets there, cancel any time");
    let cap_now = |e: &Enc| -> Result<u128> {
        let m = &e.raw(&json!({"cmd": "ex_markets"}))?[0];
        Ok((m["virtual_sats"].as_u64().unwrap() + m["real_sats"].as_u64().unwrap()) as u128 * 1_000_000_000 / m["tokens"].as_u64().unwrap() as u128)
    };
    let c0 = cap_now(&e)?;
    let (carol_sats0, _) = carol.balance(&e, &cid_s)?;
    must_refuse("limit buy at or above today's market cap", carol.send(&e, json!({"cmd": "ex_limit", "contract": cid_s, "side": "buy", "amount": 1_000, "cap": c0 as u64})), "buy at market")?;
    must_refuse("limit buy below the market's start", carol.send(&e, json!({"cmd": "ex_limit", "contract": cid_s, "side": "buy", "amount": 1_000, "cap": 999_999})), "never goes below")?;
    must_refuse("limit sell at or below today's market cap", carol.send(&e, json!({"cmd": "ex_limit", "contract": cid_s, "side": "sell", "amount": 1_000, "cap": c0 as u64})), "sell at market")?;
    must_refuse("limit buy of 1 sat, which could never buy anything", carol.send(&e, json!({"cmd": "ex_limit", "contract": cid_s, "side": "buy", "amount": 1, "cap": (c0 * 98 / 100) as u64})), "too small")?;
    must_refuse("limit sell of 1 token, which could never sell for anything", carol.send(&e, json!({"cmd": "ex_limit", "contract": cid_s, "side": "sell", "amount": 1, "cap": (c0 * 2) as u64})), "too small")?;
    must_refuse("limit buy holding more than the balance", carol.send(&e, json!({"cmd": "ex_limit", "contract": cid_s, "side": "buy", "amount": carol_sats0 + 1, "cap": (c0 * 98 / 100) as u64})), "cannot hold")?;
    let buy_cap = (c0 * 98 / 100) as u64;
    let o = carol.send(&e, json!({"cmd": "ex_limit", "contract": cid_s, "side": "buy", "amount": 50_000, "cap": buy_cap}))?;
    let oid = o["id"].as_u64().unwrap();
    assert_eq!(carol.balance(&e, &cid_s)?.0, carol_sats0 - 50_000);
    println!("   Carol: limit buy {oid}, 50,000 sats held, waits for market cap {buy_cap} (now {c0})");
    must_refuse("Bob cancels Carol's order", bob.send(&e, json!({"cmd": "ex_cancel", "id": oid})), "no open order")?;
    let bob_all = bob.balance(&e, &cid_s)?.1;
    let r = bob.send(&e, json!({"cmd": "ex_sell", "contract": cid_s, "tokens": bob_all}))?;
    let fills = r["filled"].as_array().unwrap();
    let c1 = cap_now(&e)?;
    assert!(fills.iter().any(|f| f["id"] == oid), "Carol's buy should fill: {r}");
    assert!(c1 <= buy_cap as u128, "a buy fill never takes the cap above its limit: {c1} > {buy_cap}");
    let f = fills.iter().find(|f| f["id"] == oid).unwrap();
    println!("   Bob sells all {bob_all} TEST; the price falls, Carol's order fills {} sats -> {} TEST (done {}), market cap now {c1}",
        f["sats"], f["tokens"], f["done"]);
    if f["done"] == false {
        let back = carol.send(&e, json!({"cmd": "ex_cancel", "id": oid}))?;
        println!("   Carol cancels the rest: {} sats back", back["returned"]);
    }
    let carol_tok = carol.balance(&e, &cid_s)?.1;
    let sell_cap = (c1 * 102 / 100) as u64;
    let o = carol.send(&e, json!({"cmd": "ex_limit", "contract": cid_s, "side": "sell", "amount": carol_tok / 2, "cap": sell_cap}))?;
    let sid = o["id"].as_u64().unwrap();
    assert_eq!(carol.balance(&e, &cid_s)?.1, carol_tok - carol_tok / 2);
    println!("   Carol: limit sell {sid}, {} TEST held, waits for market cap {sell_cap}", carol_tok / 2);
    let r = bob.send(&e, json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 100_000}))?;
    let c2 = cap_now(&e)?;
    let f = r["filled"].as_array().unwrap().iter().find(|f| f["id"] == sid).cloned().context("Carol's sell should fill")?;
    assert!(c2 >= sell_cap as u128, "a sell fill never takes the cap below its limit: {c2} < {sell_cap}");
    println!("   Bob buys for 100,000 sats; Carol's order sells {} TEST -> {} sats (done {}), market cap now {c2}", f["tokens"], f["sats"], f["done"]);
    let left = e.raw(&json!({"cmd": "ex_balance", "user": carol.pk()}))?["orders"].as_array().unwrap().len();
    if left > 0 {
        let back = carol.send(&e, json!({"cmd": "ex_cancel", "id": sid}))?;
        println!("   Carol cancels the rest: {} TEST back", back["returned"]);
    }
    must_refuse("cancel an order that is closed", carol.send(&e, json!({"cmd": "ex_cancel", "id": sid})), "no open order")?;
    let (s0, _) = carol.balance(&e, &cid_s)?;
    let o = carol.send(&e, json!({"cmd": "ex_limit", "contract": cid_s, "side": "buy", "amount": 12_345, "cap": 1_000_001}))?;
    carol.send(&e, json!({"cmd": "ex_cancel", "id": o["id"]}))?;
    assert_eq!(carol.balance(&e, &cid_s)?.0, s0);
    println!("   an order placed and cancelled gives back every sat it held; the books add up after every step");

    println!("== 3c. buyback: part of the platform fee buys the platform's coin, and the tokens are burned");
    let mut dev = User::new("dev", 0x64)?;
    e.raw(&json!({"cmd": "ex_set_upgrade_key", "pubkey": dev.pk()}))?;
    must_refuse("Bob sets the buyback coin", bob.send(&e, json!({"cmd": "ex_set_buyback", "contract": cid_s})), "not signed by the upgrade key")?;
    dev.send(&e, json!({"cmd": "ex_set_buyback", "contract": cid_s}))?;
    must_refuse("the platform sets the buyback coin a second time", dev.send(&e, json!({"cmd": "ex_set_buyback", "contract": cid_s})), "set already")?;
    let burned = |e: &Enc| -> Result<u64> { Ok(e.raw(&json!({"cmd": "ex_markets"}))?[0]["burned"].as_u64().unwrap_or(0)) };
    let mut buybacks = 0;
    for round in 0..3 {
        let r = carol.send(&e, json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 100_000}))?;
        let got = r["got_tokens"].as_u64().unwrap();
        let r2 = carol.send(&e, json!({"cmd": "ex_sell", "contract": cid_s, "tokens": got}))?;
        for b in [&r["buyback"], &r2["buyback"]].into_iter().filter(|b| b.is_object()) {
            buybacks += 1;
            println!("   round {round}: the buyback spends {} sats on {} TEST, burned now {}", b["sats"], b["tokens"], burned(&e)?);
        }
    }
    assert!(buybacks > 0 && burned(&e)? > 0, "the buyback should have bought");
    let st = e.raw(&json!({"cmd": "ex_status"}))?;
    assert!(st["buyback_waiting"].as_u64().unwrap() < 1_000);
    let mut steal = carol.signed(json!({"cmd": "ex_sell", "contract": cid_s, "tokens": 1}));
    steal["user"] = "01".into();
    expect_refused("anyone sells from the burn account", e.raw(&steal))?;
    let mut steal = carol.signed(json!({"cmd": "ex_withdraw_token", "contract": cid_s, "amount": 1}));
    steal["user"] = "01".into();
    expect_refused("anyone withdraws from the burn account", e.raw(&steal))?;

    println!("== 4. cheats");
    let mut forged = carol.signed(json!({"cmd": "ex_withdraw_btc", "sats": 100_000, "script": hex_encode(carol.key.script().as_bytes())}));
    forged["user"] = bob.pk().into();
    expect_refused("Carol signs a withdrawal from Bob's account", e.raw(&forged))?;
    let honest = bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000}));
    e.raw(&honest)?;
    expect_refused("host replays Bob's signed buy", e.raw(&honest))?;
    let mut edited = bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000}));
    edited["pay_sats"] = 900_000.into();
    expect_refused("host edits the amount in Bob's signed buy", e.raw(&edited))?;
    expect_refused("Bob withdraws more BTC than he has", bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 50_000_000, "script": hex_encode(bob.key.script().as_bytes())})))?;
    expect_refused("Carol sells more tokens than she has", carol.send(&e, json!({"cmd": "ex_sell", "contract": cid_s, "tokens": SUPPLY})))?;
    expect_refused("Alice sends no signature", e.raw(&json!({"cmd": "ex_withdraw_btc", "user": alice.pk(), "nonce": 99, "sats": 1000, "script": "00"})))?;

    println!("== 4b. hostile input: nothing crashes, nothing half-applies, nothing blocks the anchor chain");
    expect_refused("odd-length hex signature (used to panic the enclave)", e.raw(&json!({"cmd": "ex_buy", "user": bob.pk(), "nonce": 1_000, "sig": "abc", "contract": cid_s, "pay_sats": 1})))?;
    expect_refused("non-ASCII hex", e.raw(&json!({"cmd": "ex_buy", "user": bob.pk(), "nonce": 1_000, "sig": "\u{e9}\u{e9}", "contract": cid_s, "pay_sats": 1})))?;
    e.raw(&json!({"cmd": "ex_status"}))?;
    println!("   enclave still answers after both");
    let b0 = bob.balance(&e, &cid_s)?;
    expect_refused("Bob withdraws to a non-standard script (OP_TRUE)", bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "script": "51"})))?;
    expect_refused("Bob withdraws to a 1001-byte CHECKMULTISIG script (unmineable)", bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "script": "ae".repeat(1001)})))?;
    expect_refused("Bob withdraws tokens to a taproot script", bob.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "amount": 1, "script": format!("5120{}", "11".repeat(32))})))?;
    expect_refused("Bob withdraws 200 sats (Bitcoin will not relay dust)", bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 200, "script": hex_encode(bob.key.script().as_bytes())})))?;
    expect_refused("Bob buys with a malformed min_tokens", bob.send(&e, json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000, "min_tokens": "lots"})))?;
    if bob.balance(&e, &cid_s)? != b0 {
        bail!("a refused command changed Bob's balance");
    }
    println!("   Bob's balance unchanged by all refused commands: {b0:?}");
    let other = bob.signed(json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "script": hex_encode(bob.key.script().as_bytes()), "pool": format!("02{}", "ab".repeat(32))}));
    expect_refused("Bob's withdrawal signed for another deployment, replayed here", e.raw(&other))?;
    let mut unbound = bob.signed(json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "script": hex_encode(bob.key.script().as_bytes())}));
    unbound.as_object_mut().unwrap().remove("pool");
    expect_refused("a command with the pool field stripped", e.raw(&unbound))?;
    expect_refused("old single-pool command (signs outside the books)", e.raw(&json!({"cmd": "adopt_pool", "outpoint": a.to_string(), "history": "", "blinding": 0})))?;
    let tiny = bob.send(&e, json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 50}))?;
    println!("   a 50-sat buy pays a fee of {} sat (fees round up, no free trades)", tiny["fee"]);
    if tiny["fee"].as_u64() != Some(1) {
        bail!("tiny buy should pay a 1-sat fee");
    }

    println!("== 5. withdrawals to the users' own wallets");
    let (_, bt) = bob.balance(&e, &cid_s)?;
    let take = bt / 2;
    let w = bob.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "amount": take, "script": hex_encode(bob.key.script().as_bytes())}))?;
    let wtxid = broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    let f = format!("{DATA}/bob-withdraw.rgb");
    std::fs::write(&f, hex_decode(w["history"].as_str().unwrap())?)?;
    let (_, got, _) = bob.wallet.accept_transfer_consignment(bob.online.clone(), f.into(), wtxid.to_string(), 0, w["blinding"].as_u64().unwrap())?;
    println!("   Bob withdraws {take} TEST -> his own RGB wallet validates {} TEST on {wtxid}:0", fungible(&got));
    if fungible(&got) != take {
        bail!("token withdrawal amount mismatch");
    }
    let (_, ct) = carol.balance(&e, &cid_s)?;
    let w = carol.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "amount": ct, "script": hex_encode(carol.key.script().as_bytes())}))?;
    let ctxid = broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    let f = format!("{DATA}/carol-withdraw.rgb");
    std::fs::write(&f, hex_decode(w["history"].as_str().unwrap())?)?;
    let (_, got, _) = carol.wallet.accept_transfer_consignment(carol.online.clone(), f.into(), ctxid.to_string(), 0, w["blinding"].as_u64().unwrap())?;
    println!("   Carol withdraws all {ct} TEST -> her wallet validates {} TEST (spent the enclave's change from Bob's withdrawal)", fungible(&got));
    let (bs, _) = bob.balance(&e, &cid_s)?;
    let w = bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 300_000, "script": hex_encode(bob.key.script().as_bytes())}))?;
    let btxid = broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    let out = &get_tx(&btxid)?.output[0];
    println!("   Bob withdraws 300000 sats (balance was {bs}) -> on chain: {} sats to his address: {}", out.value.to_sat(), out.script_pubkey == bob.key.script());

    println!("== 5b. withdrawals to an RGB invoice, delivered through the wallet's proxy");
    // Dave's wallet is an ordinary RGB wallet (rgb-lib with its default taproot keys, as in Iris): it knows nothing of the
    // enclave, makes invoices, and receives through the proxy like from any other sender.
    const PROXY: &str = "rpc://127.0.0.1:3000/json-rpc";
    let dave_dir = format!("{DATA}/user-dave");
    let _ = std::fs::remove_dir_all(&dave_dir);
    let mut dave = new_wallet_taproot(&dave_dir)?;
    let dave_on = dave.go_online(online_opts_at(&host_indexer()))?;
    cli(&["-rpcwallet=miner", "sendtoaddress", &dave.get_address()?, "0.001"])?;
    mine(1)?;
    dave.create_utxos(dave_on.clone(), false, Some(3), None, 2, false)?;
    let soon = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() + 3600;
    // what the app's host does with the enclave's answer: relay the tx, hand the transfer to the proxy
    let deliver = |w: &Value| -> Result<Txid> {
        let txid = broadcast_hex(w["tx"].as_str().unwrap())?;
        let vout = w["vout"].as_u64().map(|v| v as u32);
        post_consignment(w["endpoints"][0].as_str().context("endpoint")?, w["recipient_id"].as_str().context("recipient")?,
                         &txid.to_string(), vout, &hex_decode(w["history"].as_str().unwrap())?)?;
        Ok(txid)
    };
    let settled = |d: &mut Wallet, on: &Online| -> Result<u64> {
        d.refresh(on.clone(), None, vec![], false)?;
        Ok(d.get_asset_balance(cid_s.clone())?.settled)
    };
    let (_, bt) = bob.balance(&e, &cid_s)?;
    let n1 = bt / 4;
    let inv = dave.blind_receive(None, rgb_lib::Assignment::Fungible(n1), soon, vec![PROXY.into()], 1)?;
    expect_refused("Bob withdraws to Dave's invoice, signing another amount",
        bob.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "invoice": inv.invoice, "amount": n1 + 1})))?;
    let mut swapped = bob.signed(json!({"cmd": "ex_withdraw_token", "contract": cid_s, "invoice": inv.invoice}));
    let other = dave.blind_receive(None, rgb_lib::Assignment::Fungible(n1), soon, vec![PROXY.into()], 1)?;
    swapped["invoice"] = other.invoice.clone().into();
    expect_refused("host swaps the invoice in Bob's signed withdrawal", e.raw(&swapped))?;
    let w = bob.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "invoice": inv.invoice}))?;
    let t1 = deliver(&w)?;
    expect_refused("Bob pays the same invoice a second time", bob.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "invoice": inv.invoice})))?;
    let seen = settled(&mut dave, &dave_on)?;
    mine(1)?;
    let got = settled(&mut dave, &dave_on)?;
    println!("   blinded UTXO invoice: Bob sends {n1} TEST, fee {} sats; Dave's wallet settles {got} TEST after one block (before: {seen}) [{t1}]", w["fee_sats"]);
    if got != n1 {
        bail!("Dave's wallet did not settle the blinded withdrawal");
    }
    let (_, bt) = bob.balance(&e, &cid_s)?;
    let n2 = bt / 3;
    let inv = dave.witness_receive(None, rgb_lib::Assignment::Any, soon, vec![PROXY.into()], 1)?;
    expect_refused("an invoice with no amount, and none signed", bob.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "invoice": inv.invoice})))?;
    let w = bob.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "invoice": inv.invoice, "amount": n2}))?;
    let t2 = deliver(&w)?;
    settled(&mut dave, &dave_on)?;
    mine(1)?;
    let got = settled(&mut dave, &dave_on)?;
    let wtx = get_tx(&t2)?;
    let first = wtx.output[0].script_pubkey.is_op_return() && wtx.output[w["vout"].as_u64().unwrap() as usize].script_pubkey.is_p2tr();
    println!("   witness invoice: Bob sends {n2} TEST to Dave's taproot output at vout {} (OP_RETURN first: {first}); Dave now settles {got} TEST [{t2}]", w["vout"]);
    if !first {
        bail!("expected a taproot output with the RGB commitment first");
    }
    if got != n1 + n2 {
        bail!("Dave's wallet did not settle the witness withdrawal");
    }
    let (_, left) = bob.balance(&e, &cid_s)?;
    let inv = dave.blind_receive(None, rgb_lib::Assignment::Fungible(left + 1), soon, vec![PROXY.into()], 1)?;
    expect_refused("an invoice for more than Bob holds", bob.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "invoice": inv.invoice})))?;
    expect_refused("not an invoice", bob.send(&e, json!({"cmd": "ex_withdraw_token", "contract": cid_s, "invoice": "rgb:nonsense", "amount": 1})))?;
    expect_refused("a proxy that is not one", post_consignment("http://127.0.0.1:3000/json-rpc", "x", &t2.to_string(), None, b"x").map(|_| json!(null)))?;

    println!("== 5c. deposits from an RGB wallet: Dave pays an invoice the enclave made for Bob");
    // the test is the host here: it makes the invoice, takes the transfer from the proxy, has the
    // enclave check it, acks, and once the tx is mined asks the enclave to credit it
    // an RGB wallet keeps one allocation per UTXO: room for change, the JUNK issue and its change
    cli(&["-rpcwallet=miner", "sendtoaddress", &dave.get_address()?, "0.001"])?;
    mine(1)?;
    dave.create_utxos(dave_on.clone(), false, Some(6), None, 2, false)?;
    mine(1)?;
    let (bs0, bt0) = bob.balance(&e, &cid_s)?;
    let give = (n1 + n2) / 2;
    let slot = 7u64;
    let inv = e.raw(&json!({"cmd": "ex_token_invoice", "user": bob.pk(), "slot": slot, "contract": cid_s, "endpoints": [PROXY]}))?;
    let data = rgb_lib::wallet::Invoice::new(inv["invoice"].as_str().unwrap().to_string())?.invoice_data();
    println!("   invoice for Bob's token deposit address #{slot}: {}..", &inv["invoice"].as_str().unwrap()[..60]);
    let pay = |d: &mut Wallet, on: &Online, rid: &str, amount: u64, asset: &str| -> Result<()> {
        let r = rgb_lib::wallet::Recipient { recipient_id: rid.to_string(), assignment: rgb_lib::Assignment::Fungible(amount), transport_endpoints: vec![PROXY.into()],
            witness_data: Some(rgb_lib::wallet::WitnessData { amount_sat: 1_000, blinding: None }) };
        d.send(on.clone(), HashMap::from([(asset.to_string(), vec![r])]), false, 2, 1, soon)?;
        Ok(())
    };
    // the host's part: take the transfer from the proxy, have the enclave check it, ack or nack
    let bob_pk = bob.pk();
    let host_take = |rid: &str, slot: u64| -> Result<(Value, String, u32, Vec<u8>)> {
        let (history, txid, vout) = proxy_get_consignment(PROXY, rid)?.context("no transfer at the proxy")?;
        let vout = vout.context("no vout")?;
        let check = e.raw(&json!({"cmd": "ex_check_token_deposit", "user": bob_pk, "slot": slot, "history": hex_encode(&history), "txid": txid, "vout": vout}));
        proxy_post_ack(PROXY, rid, check.is_ok())?;
        Ok((check.unwrap_or_else(|err| json!({"refused": err.to_string()})), txid, vout, history))
    };
    pay(&mut dave, &dave_on, &data.recipient_id, give, &cid_s)?;
    let (chk, txid, vout, history) = host_take(&data.recipient_id, slot)?;
    println!("   Dave's wallet hands the transfer to the proxy; the enclave checks it: {chk}; host acks");
    expect_refused("credit before the tx is mined", e.raw(&json!({"cmd": "ex_deposit_token", "user": bob.pk(), "slot": slot, "outpoint": format!("{txid}:{vout}"), "history": hex_encode(&history)})))?;
    dave.refresh(dave_on.clone(), None, vec![], false)?; // sees the ack, broadcasts
    mine(1)?;
    dave.refresh(dave_on.clone(), None, vec![], false)?;
    expect_refused("Bob credits the token output as plain BTC", bob.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": format!("{txid}:{vout}")})))?;
    let c = e.raw(&json!({"cmd": "ex_deposit_token", "user": bob.pk(), "slot": slot, "outpoint": format!("{txid}:{vout}"), "history": hex_encode(&history)}))?;
    let (bs1, bt1) = bob.balance(&e, &cid_s)?;
    println!("   mined: the enclave credits {} TEST to Bob (tokens {bt0} -> {bt1}, sats {bs0} -> {bs1}); Dave keeps {}", c["tokens"], dave.get_asset_balance(cid_s.clone())?.settled);
    if bt1 != bt0 + give || c["tokens"].as_u64() != Some(give) {
        bail!("the deposit from Dave's wallet was not credited in full");
    }
    expect_refused("the same deposit credited twice", e.raw(&json!({"cmd": "ex_deposit_token", "user": bob.pk(), "slot": slot, "outpoint": format!("{txid}:{vout}"), "history": hex_encode(&history)})))?;
    // a token with no market here: the enclave says no before Dave's wallet sends anything
    let junk = dave.issue_asset_nia("JUNK".into(), "Junk".into(), 0, vec![1_000])?;
    let inv2 = e.raw(&json!({"cmd": "ex_token_invoice", "user": bob.pk(), "slot": 8, "endpoints": [PROXY]}))?;
    let d2 = rgb_lib::wallet::Invoice::new(inv2["invoice"].as_str().unwrap().to_string())?.invoice_data();
    pay(&mut dave, &dave_on, &d2.recipient_id, 400, &junk.asset_id)?;
    let (chk, ..) = host_take(&d2.recipient_id, 8)?;
    dave.refresh(dave_on.clone(), None, vec![], false)?;
    let kept = dave.get_asset_balance(junk.asset_id.clone())?;
    println!("   Dave sends 400 of a token with no market: {}; host nacks; Dave's wallet still holds {} JUNK", chk["refused"], kept.settled);
    if chk["refused"].is_null() || kept.settled != 1_000 {
        bail!("a token with no market must be refused before the wallet sends it");
    }
    mine(1)?;

    println!("== 6. fee rates the user signs, and a bump for a stuck withdrawal");
    let cs = hex_encode(carol.key.script().as_bytes());
    expect_refused("Carol signs fee_rate 0", carol.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 20_000, "fee_rate": 0, "script": cs})))?;
    expect_refused("Carol signs fee_rate 10000 (fat finger)", carol.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 20_000, "fee_rate": 10_000, "script": cs})))?;
    let mut edited = carol.signed(json!({"cmd": "ex_withdraw_btc", "sats": 20_000, "fee_rate": 1, "script": cs}));
    edited["fee_rate"] = 400.into();
    expect_refused("host raises the fee rate Carol signed", e.raw(&edited))?;
    let c0 = carol.balance(&e, &cid_s)?.0;
    let w = carol.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 20_000, "fee_rate": 1, "script": cs}))?;
    let slow = broadcast_hex(w["tx"].as_str().unwrap())?;
    let (own, _) = mempool_rates(&slow)?;
    println!("   Carol withdraws 20000 sats at 1 sat/vB: fee {} sats, {} vB, mempool sees {own:.2} sat/vB", w["fee"], w["vsize"]);
    if own < 1.0 {
        bail!("withdrawal pays less than it was signed for");
    }
    expect_refused("bump to a rate the chain already pays", carol.send(&e, json!({"cmd": "ex_bump", "txid": slow.to_string(), "fee_rate": 1})))?;
    expect_refused("bump a tx that is not the enclave's", carol.send(&e, json!({"cmd": "ex_bump", "txid": bop.txid.to_string(), "fee_rate": 30})))?;
    let b = carol.send(&e, json!({"cmd": "ex_bump", "txid": slow.to_string(), "fee_rate": 30}))?;
    let child = broadcast_hex(b["tx"].as_str().unwrap())?;
    let (_, pkg) = mempool_rates(&child)?;
    println!("   fees rise, Carol bumps to 30 sat/vB: child pays {} sats, withdrawal + child together {pkg:.2} sat/vB", b["fee"]);
    if pkg < 30.0 {
        bail!("bump left the package under the signed rate");
    }
    let c1 = carol.balance(&e, &cid_s)?.0;
    let paid = 20_000 + w["fee"].as_u64().unwrap() + b["fee"].as_u64().unwrap();
    println!("   Carol's balance {c0} -> {c1}: she paid 20000 + both fees ({paid}): {}", c0 - c1 == paid);
    if c0 - c1 != paid {
        bail!("Carol was charged {} instead of {paid}", c0 - c1);
    }
    mine(1)?;
    expect_refused("bump a withdrawal already in a block", carol.send(&e, json!({"cmd": "ex_bump", "txid": slow.to_string(), "fee_rate": 50})))?;

    println!("== 6b. no limits of our own: small deposits, small withdrawals, many in a row");
    let before = bob.balance(&e, &cid_s)?.0;
    let dop = bob.deposit_btc(&e, 1_000)?;
    mine(1)?;
    bob.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": dop.to_string()}))?;
    if bob.balance(&e, &cid_s)?.0 != before + 1_000 {
        bail!("a 1,000-sat deposit was not credited in full");
    }
    println!("   a 1,000-sat deposit is credited");
    let bs = hex_encode(bob.key.script().as_bytes());
    let w = bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 1_000, "fee_rate": 2, "script": bs}))?;
    broadcast_hex(w["tx"].as_str().unwrap())?;
    println!("   a 1,000-sat withdrawal is accepted and relayed");
    let mut queued = vec![];
    for _ in 0..6 {
        let w = bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "fee_rate": 2, "script": bs}))?;
        queued.push(broadcast_hex(w["tx"].as_str().unwrap())?);
    }
    println!("   Bob has 7 withdrawals waiting for one block, none refused");
    let p = e.raw(&json!({"cmd": "ex_pending"}))?;
    let listed: Vec<String> = p.as_array().unwrap().iter().map(|x| x["txid"].as_str().unwrap().to_string()).collect();
    println!("   ex_pending lists {} waiting withdrawals, each with its signed tx: {}", listed.len(),
             queued.iter().all(|q| listed.contains(&q.to_string())) && p.as_array().unwrap().iter().all(|x| !x["tx"].as_str().unwrap().is_empty()));
    let cw = carol.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "fee_rate": 2, "script": cs}))?;
    broadcast_hex(cw["tx"].as_str().unwrap())?;
    println!("   Carol is not blocked by Bob's queue");
    mine(1)?;
    let w = bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "fee_rate": 2, "script": bs}))?;
    broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    println!("   after one block every one of them is confirmed");
    if !e.raw(&json!({"cmd": "ex_pending"}))?.as_array().unwrap().is_empty() {
        bail!("mined withdrawals still listed as pending");
    }

    println!("== 6d. a full chain: Bitcoin relays 25 waiting txs in a row; BTC withdrawals still go through");
    for u in [&mut bob, &mut carol] {
        let op = u.deposit_btc(&e, 300_000)?;
        mine(1)?;
        u.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": op.to_string()}))?;
    }
    let fill = |bob: &mut User, e: &Enc| -> Result<Txid> {
        let mut last = None;
        for _ in 0..25 {
            let w = bob.send(e, json!({"cmd": "ex_withdraw_btc", "sats": 2_000, "fee_rate": 2, "script": bs}))?;
            if !w["replaces"].is_null() {
                bail!("withdrawal replaced the last tx before the chain was full");
            }
            last = Some(broadcast_hex(w["tx"].as_str().unwrap())?);
        }
        Ok(last.unwrap())
    };
    let tip25 = fill(&mut bob, &e)?;
    println!("   Bob has 25 withdrawals waiting, all relayed by the node");
    let c0 = carol.balance(&e, &cid_s)?.0;
    let j1 = carol.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 3_000, "fee_rate": 2, "script": cs}))?;
    let v2 = broadcast_hex(j1["tx"].as_str().unwrap())?;
    let gone = cli(&["getmempoolentry", &tip25.to_string()]).is_err();
    println!("   Carol withdraws: it replaces the 25th tx ({} payouts), node takes it, old one gone: {}; she paid 3000 + {} fee",
             j1["payouts"], j1["replaces"].as_str() == Some(&tip25.to_string()) && gone, j1["fee"]);
    if j1["replaces"].as_str() != Some(&tip25.to_string()) || !gone {
        bail!("withdrawal on a full chain did not replace the last tx");
    }
    if c0 - carol.balance(&e, &cid_s)?.0 != 3_000 + j1["fee"].as_u64().unwrap() {
        bail!("Carol was charged something else than 3000 + the fee she was told");
    }
    let j2 = bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 2_500, "fee_rate": 2, "script": bs}))?;
    let v3 = broadcast_hex(j2["tx"].as_str().unwrap())?;
    println!("   Bob withdraws again: replaces Carol's version too ({} payouts), node takes it", j2["payouts"]);
    if j2["replaces"].as_str() != Some(&v2.to_string()) {
        bail!("second join did not replace the batch");
    }
    let bmp = carol.send(&e, json!({"cmd": "ex_bump", "txid": v3.to_string(), "fee_rate": 20}))?;
    let v4 = broadcast_hex(bmp["tx"].as_str().unwrap())?;
    let (_, pkg) = mempool_rates(&v4)?;
    println!("   Carol bumps the full chain to 20 sat/vB: the batch is replaced, whole chain {pkg:.2} sat/vB");
    if pkg < 20.0 {
        bail!("bump on a full chain left it under the rate");
    }
    expect_refused("a heartbeat while the replaced batch waits", e.raw(&json!({"cmd": "ex_heartbeat", "fee_rate": 2})))?;
    mine(1)?;
    let paid = get_tx(&v4)?;
    let to = |s: &ScriptBuf, v: u64| paid.output.iter().any(|o| &o.script_pubkey == s && o.value.to_sat() == v);
    println!("   one block later the batch is in it and pays Bob 2000 + 2500 and Carol 3000: {}",
             to(&bob.key.script(), 2_000) && to(&bob.key.script(), 2_500) && to(&carol.key.script(), 3_000));
    if !(to(&bob.key.script(), 2_000) && to(&bob.key.script(), 2_500) && to(&carol.key.script(), 3_000)) {
        bail!("the mined batch does not pay everyone in it");
    }
    let w = bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 2_000, "fee_rate": 2, "script": bs}))?;
    if !w["replaces"].is_null() {
        bail!("after the block a withdrawal should start a new chain");
    }
    broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    // an older version reaches a block instead (the host never relayed the newer one)
    fill(&mut bob, &e)?;
    let c0 = carol.balance(&e, &cid_s)?.0;
    let j = carol.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 3_000, "fee_rate": 2, "script": cs}))?;
    if j["replaces"].is_null() {
        bail!("expected a replacement");
    }
    let st = e.raw(&json!({"cmd": "ex_status"}))?;
    mine(1)?;
    let s = e.raw(&json!({"cmd": "ex_settle"}))?;
    let c1 = carol.balance(&e, &cid_s)?.0;
    println!("   the older version was mined instead: Carol gets her {} sats back ({c0} -> {} -> {c1}), rebatched {} -> {}",
             s["refunded"][0]["sats"], c0 - 3_000 - j["fee"].as_u64().unwrap(), st["rebatched"], s["rebatched"]);
    if c1 != c0 || s["refunded"].as_array().map_or(0, |a| a.len()) != 1 {
        bail!("a payout that never reached the chain was not given back");
    }
    let w = carol.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 3_000, "fee_rate": 2, "script": cs}))?;
    let again = broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    println!("   and her next withdrawal spends the right anchor and confirms: {}", get_tx(&again).is_ok());
    if !e.raw(&json!({"cmd": "ex_pending"}))?.as_array().unwrap().is_empty() {
        bail!("mined withdrawals still listed as pending");
    }

    println!("== 6c. the anchor heartbeat: rollbacks reach back at most 12 blocks, and quiet costs nothing");
    let buy = |bob: &mut User, e: &Enc| bob.send(e, json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000}));
    mine(1)?;
    expect_refused("heartbeat with nothing to anchor", e.raw(&json!({"cmd": "ex_heartbeat", "fee_rate": 2})))?;
    mine(12)?;
    buy(&mut bob, &e)?;
    println!("   12 quiet blocks, no heartbeat paid, and Bob still trades");
    expect_refused("heartbeat right after Bob's trade (not due)", e.raw(&json!({"cmd": "ex_heartbeat", "fee_rate": 2})))?;
    mine(12)?;
    expect_refused("Bob buys with his last trade 12 blocks unanchored", buy(&mut bob, &e))?;
    // the heartbeat fund: anyone pays in, nobody takes out, heartbeats spend it first
    let f = e.raw(&json!({"cmd": "ex_heartbeat_fund"}))?;
    let ftx = Txid::from_str(&cli(&["-rpcwallet=miner", "sendtoaddress", f["address"].as_str().unwrap(), "0.0002"])?)?;
    let fvout = get_tx(&ftx)?.output.iter().position(|o| hex_encode(o.script_pubkey.as_bytes()) == f["script"].as_str().unwrap()).unwrap();
    let fop = format!("{ftx}:{fvout}");
    expect_refused("credit the fund before the payment is in a block", e.raw(&json!({"cmd": "ex_fund_heartbeat", "outpoint": fop})))?;
    mine(1)?;
    let c = e.raw(&json!({"cmd": "ex_fund_heartbeat", "outpoint": fop}))?;
    println!("   heartbeat fund +{} sats, no signature needed (fund holds {})", c["credited_sats"], e.raw(&json!({"cmd": "ex_heartbeat_fund"}))?["sats"]);
    expect_refused("credit the same payment to the fund twice", e.raw(&json!({"cmd": "ex_fund_heartbeat", "outpoint": fop})))?;
    let bob_dep = bob.deposit_btc(&e, 6_000)?;
    mine(1)?;
    expect_refused("credit Bob's deposit to the fund", e.raw(&json!({"cmd": "ex_fund_heartbeat", "outpoint": bob_dep.to_string()})))?;
    expect_refused("withdraw from the fund", e.raw(&json!({"cmd": "ex_withdraw_btc", "pool": e.raw(&json!({"cmd": "info"}))?["pool_pubkey"], "user": "00", "sats": 5_000, "script": "0014".to_string() + &"11".repeat(20), "nonce": 1, "sig": "00".repeat(64)})))?;
    let hb = e.raw(&json!({"cmd": "ex_heartbeat", "fee_rate": 2}))?;
    println!("   heartbeat {} pays {} sats: {} from the fund, {} from the platform account, {} from the surplus; fund left {}",
             hb["txid"], hb["fee"], hb["from_fund"], hb["from_platform"], hb["from_surplus"], hb["fund_left"]);
    if hb["from_fund"] != hb["fee"] {
        bail!("the heartbeat did not pay from the fund first");
    }
    mine(1)?;
    expect_refused("Bob buys while the host holds the heartbeat back", buy(&mut bob, &e))?;
    broadcast_hex(hb["tx"].as_str().unwrap())?;
    mine(1)?;
    buy(&mut bob, &e)?;
    println!("   once the heartbeat is in a block, Bob trades again");

    println!("== 6e. cheap withdrawals fill the chain: the heartbeat still goes out, paid by the fund");
    let d = bob.deposit_btc(&e, 100_000)?;
    mine(1)?;
    bob.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": d.to_string()}))?;
    let tip = fill(&mut bob, &e)?;
    let quiet = cli(&["-rpcwallet=miner", "getnewaddress"])?;
    for _ in 0..7 {
        cli(&["generateblock", &quiet, "[]"])?;
    }
    if cli(&["getmempoolentry", &tip.to_string()]).is_err() {
        bail!("the empty blocks took the withdrawals along");
    }
    let fund0 = e.raw(&json!({"cmd": "ex_heartbeat_fund"}))?["sats"].as_u64().unwrap();
    let bob0 = bob.balance(&e, &cid_s)?.0;
    let hb = e.raw(&json!({"cmd": "ex_heartbeat", "fee_rate": 4}))?;
    let v = broadcast_hex(hb["tx"].as_str().unwrap())?;
    let (_, pkg) = mempool_rates(&v)?;
    let fund1 = e.raw(&json!({"cmd": "ex_heartbeat_fund"}))?["sats"].as_u64().unwrap();
    println!("   25 withdrawals at 2 sat/vB wait through 7 blocks; the heartbeat replaces the last one, whole chain now {pkg:.2} sat/vB, fund paid {} ({fund0} -> {fund1})", hb["fee"]);
    if hb["bumps"].as_str() != Some(&tip.to_string()) || hb["paid_by"] != "fund" || pkg < 4.0 {
        bail!("the heartbeat on a full chain did not bump it from the fund: {hb}");
    }
    if fund0 - fund1 != hb["fee"].as_u64().unwrap() || bob.balance(&e, &cid_s)?.0 != bob0 {
        bail!("the heartbeat bump was charged to someone else than the fund");
    }
    let j = bob.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": 2_000, "fee_rate": 4, "script": bs}))?;
    broadcast_hex(j["tx"].as_str().unwrap())?;
    if j["replaces"].as_str() != Some(&v.to_string()) {
        bail!("a BTC withdrawal after the heartbeat bump did not join the batch");
    }
    mine(1)?;
    buy(&mut bob, &e)?;
    if !e.raw(&json!({"cmd": "ex_pending"}))?.as_array().unwrap().is_empty() {
        bail!("mined withdrawals still listed as pending");
    }
    println!("   Bob still withdraws into the same batch, one block clears it all, and he trades");

    println!("== 7. the books");
    let s = e.raw(&json!({"cmd": "ex_summary"}))?;
    println!("   sats held {} >= owed {} (surplus {}: seal sats and dust)", s["sats_held"], s["sats_owed"], s["surplus_sats"]);
    println!("   TEST held {} == owed {}", s["tokens"][0]["tokens_held"], s["tokens"][0]["tokens_owed"]);
    let mut on_chain = 0u64;
    for u in s["utxos"].as_array().unwrap() {
        let op = OutPoint::from_str(u["outpoint"].as_str().unwrap())?;
        let o = cli(&["gettxout", &op.txid.to_string(), &op.vout.to_string()])?;
        let v: Value = serde_json::from_str(&o).context(format!("enclave UTXO {op} is not unspent on chain"))?;
        let sats = (v["value"].as_f64().unwrap() * 1e8).round() as u64;
        if sats != u["sats"].as_u64().unwrap() {
            bail!("enclave UTXO {op}: books say {} sats, chain says {sats}", u["sats"]);
        }
        on_chain += sats;
    }
    println!("   {} enclave UTXOs all unspent on chain, {on_chain} sats == books {}: {}", s["utxos"].as_array().unwrap().len(), s["sats_held"], on_chain == s["sats_held"].as_u64().unwrap());
    println!("   balances now: Bob {:?}, Carol {:?}", bob.balance(&e, &cid_s)?, carol.balance(&e, &cid_s)?);

    println!("== 8. wind-down: only what no account can claim leaves, everyone else is still served");
    // Carol paid in before it and claims only afterwards; her tokens from step 5 sit in her own wallet
    let late = carol.deposit_btc(&e, 50_000)?;
    mine(1)?;
    let info = |e: &Enc| -> Result<Value> { e.raw(&json!({"cmd": "ex_markets"})).map(|m| m[0].clone()) };
    let (bob0, carol0, m0) = (bob.balance(&e, &cid_s)?, carol.balance(&e, &cid_s)?, info(&e)?);
    let sum0 = e.raw(&json!({"cmd": "ex_summary"}))?;
    let ds = hex_encode(Key::fixed(0x77).script().as_bytes());
    must_refuse("Bob asks for the wind-down", bob.send(&e, json!({"cmd": "ex_wind_down", "script": ds, "fee_rate": 2})), "not signed by the upgrade key")?;
    let w = dev.send(&e, json!({"cmd": "ex_wind_down", "script": ds, "fee_rate": 2}))?;
    let wtx: Transaction = deserialize(&hex_decode(w["tx"].as_str().unwrap())?)?;
    if hex_encode(wtx.output[0].script_pubkey.as_bytes()) != ds || Some(wtx.output[0].value.to_sat()) != w["sats"].as_u64() {
        bail!("the wind-down does not pay what it says: {w}");
    }
    broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    let (m1, sum1) = (info(&e)?, e.raw(&json!({"cmd": "ex_summary"}))?);
    println!("   paid out {} sats, kept {} for accounts; owed {} -> {}, market reserve {} -> {}", w["sats"], w["kept_for_accounts"], sum0["sats_owed"], sum1["sats_owed"], m0["real_sats"], m1["real_sats"]);
    if (bob.balance(&e, &cid_s)?, carol.balance(&e, &cid_s)?) != (bob0, carol0) {
        bail!("the wind-down changed a user's balance");
    }
    if m0["price_sats_per_million"] != m1["price_sats_per_million"] || m0["tokens"] != m1["tokens"] {
        bail!("the wind-down moved the price: {m0} -> {m1}");
    }
    must_refuse("the platform asks again at once", dev.send(&e, json!({"cmd": "ex_wind_down", "script": ds, "fee_rate": 2})), "refused")?;
    carol.send(&e, json!({"cmd": "ex_credit_btc", "outpoint": late.to_string()}))?;
    println!("   Carol claims a deposit from before the wind-down: {:?}", carol.balance(&e, &cid_s)?);
    for (name, u) in [("Bob", &mut bob), ("Carol", &mut carol)] {
        let (_, tokens) = u.balance(&e, &cid_s)?;
        if tokens > 0 {
            u.send(&e, json!({"cmd": "ex_sell", "contract": cid_s, "tokens": tokens}))?;
        }
        let have = u.balance(&e, &cid_s)?.0;
        let x = u.send(&e, json!({"cmd": "ex_withdraw_btc", "sats": have - 1_000, "fee_rate": 1, "script": bs}))?;
        broadcast_hex(x["tx"].as_str().unwrap())?;
        mine(1)?;
        println!("   {name} sells {tokens} tokens and withdraws {} sats", have - 1_000);
    }

    println!("== 8b. full sweep: everything left, including an unclaimed deposit, goes out and the enclave retires");
    let late2 = bob.deposit_btc(&e, 12_345)?;
    mine(1)?;
    let before = e.raw(&json!({"cmd": "ex_summary"}))?;
    let held_before = before["sats_held"].as_u64().unwrap();
    must_refuse("Bob asks for the full sweep", bob.send(&e, json!({"cmd": "ex_sweep_all", "script": ds, "fee_rate": 2})), "not signed by the upgrade key")?;
    let deposits = json!([{"user": bob.pk(), "outpoint": late2.to_string()}]);
    let w2 = dev.send(&e, json!({"cmd": "ex_sweep_all", "script": ds, "fee_rate": 2, "deposits": deposits}))?;
    let wt2: Transaction = deserialize(&hex_decode(w2["tx"].as_str().unwrap())?)?;
    if hex_encode(wt2.output[0].script_pubkey.as_bytes()) != ds || Some(wt2.output[0].value.to_sat()) != w2["sats"].as_u64() {
        bail!("the full sweep does not pay what it says: {w2}");
    }
    if w2["sats"].as_u64().unwrap() + w2["fee"].as_u64().unwrap() != held_before + 12_345 {
        bail!("the full sweep did not take everything: paid {} + fee {} vs held {} + deposit 12345", w2["sats"], w2["fee"], held_before);
    }
    broadcast_hex(w2["tx"].as_str().unwrap())?;
    mine(1)?;
    let after = e.raw(&json!({"cmd": "ex_summary"}))?;
    let st = e.raw(&json!({"cmd": "ex_status"}))?;
    println!("   paid out {} sats (fee {}), inputs {} incl. deposit {}; left held {} owed {} tokens {}; retired {}",
        w2["sats"], w2["fee"], w2["inputs"], w2["deposits"], after["sats_held"], after["sats_owed"], after["tokens"], st["retired"]);
    if after["sats_held"].as_u64() != Some(0) || after["sats_owed"].as_u64() != Some(0) || !after["tokens"].as_array().unwrap().is_empty() || st["retired"].as_bool() != Some(true) {
        bail!("the full sweep left something behind: {after} {st}");
    }
    let snap = e.raw(&json!({"cmd": "ex_snapshot"}))?;
    if snap["snapshot"]["seq"].as_u64().is_none() {
        bail!("a retired enclave cannot give its snapshot for a restart: {snap}");
    }
    let e2 = Enc::start_with(&chain_addr, "enclave-retired", &[])?;
    let restored = e2.raw(&json!({"cmd": "ex_kms_restore", "snapshot": snap["snapshot"]}))?;
    let st2 = e2.raw(&json!({"cmd": "ex_status"}))?;
    if restored["pool_pubkey"].as_str().is_none() || st2["retired"].as_bool() != Some(true) || !st2["anchor"].is_null() {
        bail!("retired snapshot did not restore: {restored} {st2}");
    }
    println!("   snapshot retired bisa dipulihkan: seq {} retired {}", st2["seq"], st2["retired"]);
    must_refuse("another command after the full sweep", dev.send(&e, json!({"cmd": "ex_sweep_all", "script": ds, "fee_rate": 2})), "handed over to new code")?;

    println!("== 9. a host that hides new blocks: the enclave stops crediting and trading");
    // on mainnet a tip older than 3 hours stops it; here 5 seconds, on a second enclave
    let s = Enc::start_with(&chain_addr, "enclave-stale", &[("REGTEST_MAX_TIP_AGE", "5")])?;
    let spk = s.raw(&json!({"cmd": "new_key"}))?["pool_pubkey"].as_str().unwrap().to_string();
    let a = fund_anchor(&spk)?;
    s.raw(&json!({"cmd": "ex_set_anchor", "outpoint": a.to_string()}))?;
    let d1 = bob.deposit_btc(&s, 20_000)?;
    mine(1)?;
    bob.send(&s, json!({"cmd": "ex_credit_btc", "outpoint": d1.to_string(), "pool": spk}))?;
    println!("   fresh tip: Bob's deposit is credited");
    let d2 = bob.deposit_btc(&s, 20_000)?;
    mine(1)?;
    // wait until the newest block is more than 5 seconds old by its own timestamp
    let tip_time = |_: ()| -> Result<u64> {
        let h: Value = serde_json::from_str(&cli(&["getblockheader", &cli(&["getbestblockhash"])?])?)?;
        Ok(h["time"].as_u64().unwrap())
    };
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let t = tip_time(())?;
    while now() <= t + 7 {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let must = |what: &str, r: Result<Value>, why: &str| -> Result<()> {
        match r {
            Ok(v) => bail!("{what}: ACCEPTED (bad!) {v}"),
            Err(e) if e.to_string().contains(why) => { println!("   {what:<58} -> {e}"); Ok(()) }
            Err(e) => bail!("{what}: refused, but not for the reason under test: {e}"),
        }
    };
    must("credit a deposit while the tip is stale", bob.send(&s, json!({"cmd": "ex_credit_btc", "outpoint": d2.to_string(), "pool": spk})), "seen no new block")?;
    must("buy while the tip is stale", bob.send(&s, json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000, "pool": spk})), "seen no new block")?;
    mine(1)?;
    bob.send(&s, json!({"cmd": "ex_credit_btc", "outpoint": d2.to_string(), "pool": spk}))?;
    println!("   a new block arrives: the same deposit is credited");
    drop(s);

    println!("all exchange checks passed");
    let _ = e.child.kill();
    Ok(())
}
