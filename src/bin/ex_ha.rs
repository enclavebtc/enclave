//! The exchange ledger survives an enclave dying. Regtest.
//!   0. leader A, replicas B and C (same code, attested handshake)
//!   1. every change on A is held until B and C confirm they hold the sealed snapshot
//!   2. what the host might try: talk to a replica directly, withhold acks, change or replay snapshots, forge acks
//!   3. the host says A died; B is promoted only with a majority vote, and keeps every balance;
//!      a token withdrawal on B rebuilds RGB state from history
//!   4. A was in fact still running: it can no longer release anything (no double spend)
//!   5. a replacement enclave D joins, the group is back to three
//!   7. KMS: a fork and a full loss. The host restores a fresh enclave from a kept snapshot (KMS
//!      unwraps the snapshot key; a dev stand-in here, real KMS on Nitro). Bitcoin, through the
//!      anchor every withdrawal spends, lets only one history of withdrawals exist.
use std::collections::HashMap;
use std::process::{Child, Command};
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use rgb_lib::bitcoin::{
    absolute::LockTime,
    consensus::{deserialize, serialize},
    psbt::Psbt,
    secp256k1::{Message, Secp256k1, SecretKey},
    transaction::Version,
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
};
use rgb_lib::wallet::{Online, RgbWalletOpsOffline, Wallet};
use rgb_lib::{ContractId, FileContent as _};
use enclave_core::pool::chain::{serve_host_chain, Bitcoind};
use enclave_core::pool::util::*;
use enclave_core::pool::wire;
use serde_json::{json, Value};

const DATA: &str = "data/exha";
const SUPPLY: u64 = 1_000_000_000;
const DEV_KMS_SECRET: &str = "6465762d6b6d732d7374616e642d696e2d666f722d7465737473";

/// Open a snapshot sealed under the dev KMS stand-in (tests only: the test knows the dev secret,
/// as no host knows the real KMS key). Returns the books and the snapshot key.
fn dev_open(snap: &Value) -> Result<(Value, Vec<u8>)> {
    use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Key as AeadKey, Nonce};
    use rgb_lib::bitcoin::hashes::{sha256, Hash};
    let dk = if snap["kms"]["kind"] == "tdx" {
        // simulated dstack: the test asks the stand-in agent, as only code of this app could
        enclave_core::pool::tdx::get_key("enclave/snapshot/v1", None)?.0.to_vec()
    } else {
        let k = sha256::Hash::hash(&hex_decode(DEV_KMS_SECRET)?).to_byte_array();
        let blob = hex_decode(snap["kms"]["blob"].as_str().context("no blob")?)?;
        let (iv, ct) = blob.split_at(12);
        ChaCha20Poly1305::new(AeadKey::from_slice(&k)).decrypt(Nonce::from_slice(iv), ct).map_err(|_| anyhow!("dev blob"))?
    };
    let ct = hex_decode(snap["ct"].as_str().context("no ct")?)?;
    let pt = ChaCha20Poly1305::new(AeadKey::from_slice(&dk[..32]))
        .decrypt(Nonce::from_slice(&hex_decode(snap["iv"].as_str().context("no iv")?)?), ct.as_ref()).map_err(|_| anyhow!("snapshot"))?;
    Ok((serde_json::from_slice(&pt)?, dk))
}
/// Seal changed books back into the snapshot, as only someone holding the snapshot key could.
fn dev_seal(snap: &Value, dk: &[u8], books: &Value) -> Result<Value> {
    use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Key as AeadKey, Nonce};
    let iv = random_bytes::<12>();
    let ct = ChaCha20Poly1305::new(AeadKey::from_slice(&dk[..32])).encrypt(Nonce::from_slice(&iv), books.to_string().as_bytes()).map_err(|_| anyhow!("seal"))?;
    let mut s = snap.clone();
    s["iv"] = hex_encode(&iv).into();
    s["ct"] = hex_encode(&ct).into();
    Ok(s)
}
fn refused_for(what: &str, r: Result<Value>, why: &str) -> Result<()> {
    match r {
        Ok(v) => bail!("{what}: ACCEPTED (bad!) {v}"),
        Err(e) if e.to_string().contains(why) => {
            println!("   {what:<60} -> {e}");
            Ok(())
        }
        Err(e) => bail!("{what}: refused, but not for the reason under test: {e}"),
    }
}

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
/// fee rate in sat/vB of a mempool tx alone, and of it with all its unconfirmed ancestors (what a miner sees)
fn mempool_rates(txid: &Txid) -> Result<(f64, f64)> {
    let v: Value = serde_json::from_str(&cli(&["getmempoolentry", &txid.to_string()])?)?;
    let f = |k: &str| (v["fees"][k].as_f64().unwrap() * 1e8).round();
    Ok((f("base") / v["vsize"].as_f64().unwrap(), f("ancestor") / v["ancestorsize"].as_f64().unwrap()))
}
fn broadcast_hex(hex: &str) -> Result<Txid> {
    Ok(Txid::from_str(&cli(&["sendrawtransaction", hex])?)?)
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
        self.kill();
    }
}
impl Enc {
    fn start(name: &'static str, chain_addr: &str) -> Result<Self> {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.to_string();
        let dir = format!("{DATA}/enclave-{name}");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let child = Command::new("target/release/pool_enclave")
            .env("CMD_ADDR", &addr).env("CHAIN_ADDR", chain_addr).env("DATA_DIR", &dir)
            .env("DEV_KMS_SECRET", "6465762d6b6d732d7374616e642d696e2d666f722d7465737473")
            .stdout(std::process::Stdio::null()).spawn()?;
        let e = Enc { addr, child };
        for _ in 0..240 {
            if wire::call(&e.addr, &json!({"cmd": "info"})).is_ok() {
                return Ok(e);
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        bail!("enclave {name} did not start")
    }
    fn raw(&self, req: &Value) -> Result<Value> {
        let v = wire::call(&self.addr, req)?;
        if let Some(e) = v["error"].as_str() {
            bail!("{e}");
        }
        Ok(v)
    }
    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The untrusted host's job: send to the leader, carry each sealed snapshot to the replicas,
/// carry their acks back, store snapshots on disk.
struct Host {
    encs: HashMap<&'static str, Enc>,
    leader: &'static str,
    replicas: Vec<&'static str>,
}
impl Host {
    fn e(&self, n: &str) -> &Enc {
        &self.encs[n]
    }
    /// Deliver a held change to every replica and its acks back, until the leader releases the result.
    fn settle(&self, r: Value) -> Result<Value> {
        if let Some(snap) = r.get("snapshot") {
            std::fs::write(format!("{DATA}/snapshots/{}-{}.json", snap["epoch"], snap["seq"]), snap.to_string())?;
        }
        if r["held"].as_bool() != Some(true) {
            return Ok(r);
        }
        let snap = &r["snapshot"];
        let mut out = Value::Null;
        for n in &self.replicas {
            let a = self.e(n).raw(&json!({"cmd": "ex_restore", "epoch": snap["epoch"], "seq": snap["seq"], "iv": snap["iv"], "ct": snap["ct"]}))?;
            out = self.e(self.leader).raw(&json!({"cmd": "ex_ack", "ack": a["ack"]}))?;
        }
        let released = out["released"].clone();
        if let Some(e) = released["error"].as_str() {
            bail!("{e}");
        }
        Ok(released)
    }
    fn exec(&self, req: &Value) -> Result<Value> {
        let r = self.e(self.leader).raw(req)?;
        self.settle(r)
    }
    /// Attested handshake: `to` becomes a replica of the leader, then every replica learns the new group.
    fn add_replica(&mut self, to: &'static str) -> Result<()> {
        let (from, peer) = (self.e(self.leader), self.e(to));
        let nonce = from.raw(&json!({"cmd": "replica_challenge"}))?["nonce"].clone();
        let offer = peer.raw(&json!({"cmd": "replica_offer", "nonce": nonce}))?;
        let sealed = from.raw(&json!({"cmd": "replica_export", "doc": offer}))?;
        let got = peer.raw(&json!({"cmd": "replica_import", "doc": sealed["doc"], "ct": sealed["ct"], "iv": sealed["iv"]}))?;
        let r = from.raw(&json!({"cmd": "ex_ack", "ack": got["ack"]}))?;
        self.replicas.push(to);
        self.settle(r)?;
        Ok(())
    }
    fn status(&self, n: &str) -> Result<Value> {
        self.e(n).raw(&json!({"cmd": "ex_status"}))
    }
}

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
    fn pk(&self) -> String {
        self.key.pk.to_string()
    }
    fn script(&self) -> String {
        hex_encode(self.key.script().as_bytes())
    }
}
fn balance(e: &Enc, u: &User, cid: &str) -> Result<(u64, u64)> {
    let b = e.raw(&json!({"cmd": "ex_balance", "user": u.pk()}))?;
    Ok((b["sats"].as_u64().unwrap(), b["tokens"][cid].as_u64().unwrap_or(0)))
}
fn refused(what: &str, r: Result<Value>) -> Result<()> {
    match r {
        Ok(v) => bail!("{what}: ACCEPTED (bad!) {v}"),
        Err(e) => {
            println!("   {what:<60} -> {e}");
            Ok(())
        }
    }
}

fn main() -> Result<()> {
    let _ = std::fs::remove_dir_all(format!("{DATA}/snapshots"));
    std::fs::create_dir_all(format!("{DATA}/snapshots"))?;
    let _ = cli(&["loadwallet", "miner"]);
    let chain_addr = serve_host_chain("127.0.0.1:0", Arc::new(Bitcoind))?;

    println!("== 0. leader A, replicas B and C");
    let mut host = Host { encs: HashMap::new(), leader: "A", replicas: vec![] };
    for n in ["A", "B", "C"] {
        host.encs.insert(n, Enc::start(n, &chain_addr)?);
    }
    let pk = host.e("A").raw(&json!({"cmd": "new_key"}))?["pool_pubkey"].as_str().unwrap().to_string();
    EX_POOL.set(pk.clone()).unwrap();
    let k = host.e("A").raw(&json!({"cmd": "ex_kms_init", "region": "dev"}))?;
    println!("   snapshot key wrapped by KMS ({}), blob kept by the host", k["kms"]["arn"]);
    let anchor = fund_anchor(&pk)?;
    host.exec(&json!({"cmd": "ex_set_anchor", "outpoint": anchor.to_string()}))?;
    host.add_replica("B")?;
    host.add_replica("C")?;
    for n in ["A", "B", "C"] {
        let st = host.status(n)?;
        println!("   {n}: leader {}, term {}, group of {}", !st["follower"].as_bool().unwrap(), st["epoch"], st["group"]);
    }

    println!("== 1. launch, deposits, trades: each change confirmed by B and C before A answers");
    let mut alice = User::new("alice", 0x71)?;
    let mut bob = User::new("bob", 0x72)?;
    let mut carol = User::new("carol", 0x73)?;
    cli(&["-rpcwallet=miner", "sendtoaddress", &alice.wallet.get_address()?, "0.001"])?;
    mine(1)?;
    alice.wallet.create_utxos(alice.online.clone(), false, Some(1), Some((SEAL_SATS + TX_FEE) as u32), 2, false)?;
    let asset = alice.wallet.issue_asset_nia("HA".into(), "Replicated Coin".into(), 0, vec![SUPPLY])?;
    let cid = ContractId::from_str(&asset.asset_id).map_err(|e| anyhow!("{e:?}"))?;
    let cid_s = cid.to_string();
    let g = alice.wallet.list_unspents(Some(alice.online.clone()), false, false)?.into_iter()
        .find(|u| u.rgb_allocations.iter().any(|x| x.asset_id.as_deref() == Some(&asset.asset_id))).context("issued utxo")?.utxo;
    let g_txid = Txid::from_str(&g.outpoint.txid)?;
    let g_prev = get_tx(&g_txid)?;
    let dep = host.e("A").raw(&json!({"cmd": "ex_deposit_address", "user": alice.pk()}))?;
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
    mine(1)?;
    host.exec(&alice.signed(json!({"cmd": "ex_launch", "outpoint": OutPoint::new(launch_txid, 0).to_string(), "ticker": "HA",
        "history": hex_encode(&std::fs::read(&f)?), "blinding": blinding, "virtual_sats": 1_000_000})))?;
    for u in [&mut bob, &mut carol] {
        let d = host.e("A").raw(&json!({"cmd": "ex_deposit_address", "user": u.pk()}))?;
        let txid = Txid::from_str(&cli(&["-rpcwallet=miner", "sendtoaddress", d["address"].as_str().unwrap(), "0.01"])?)?;
        mine(1)?;
        let script = ScriptBuf::from_bytes(hex_decode(d["script"].as_str().unwrap())?);
        let vout = get_tx(&txid)?.output.iter().position(|o| o.script_pubkey == script).unwrap();
        host.exec(&u.signed(json!({"cmd": "ex_credit_btc", "outpoint": OutPoint::new(txid, vout as u32).to_string()})))?;
    }
    let t0 = std::time::Instant::now();
    host.exec(&bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 150_000})))?;
    host.exec(&carol.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 250_000})))?;
    for i in 0..18 {
        let u = if i % 2 == 0 { &mut bob } else { &mut carol };
        host.exec(&u.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 3_000})))?;
    }
    let ms = t0.elapsed().as_millis();
    println!("   20 trades, each confirmed by B and C first: {ms} ms ({:.1} ms per trade)", ms as f64 / 20.0);
    let before = (balance(&host.e("A"), &bob, &cid_s)?, balance(&host.e("A"), &carol, &cid_s)?);
    let on_b = (balance(host.e("B"), &bob, &cid_s)?, balance(host.e("B"), &carol, &cid_s)?);
    let on_c = (balance(host.e("C"), &bob, &cid_s)?, balance(host.e("C"), &carol, &cid_s)?);
    println!("   balances on A {:?}", before);
    println!("   on B and C the same: {}", before == on_b && before == on_c);
    if before != on_b || before != on_c {
        bail!("replica differs");
    }

    println!("== 2. what the host might try");
    refused("send a trade straight to replica B", host.e("B").raw(&bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000}))))?;
    let held = host.e("A").raw(&carol.signed(json!({"cmd": "ex_withdraw_btc", "sats": 50_000, "script": carol.script()})))?;
    let pre_seq = held["seq"].as_u64().unwrap() - 1;
    println!("   {:<60} -> held: {}, signed tx in answer: {}", "withdrawal on A before the replicas confirm", held["held"], held.get("tx").is_some());
    refused("next command while replicas have not confirmed", host.e("A").raw(&bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000}))))?;
    let snap = held["snapshot"].clone();
    let restore = |n: &str, sn: &Value| host.e(n).raw(&json!({"cmd": "ex_restore", "epoch": sn["epoch"], "seq": sn["seq"], "iv": sn["iv"], "ct": sn["ct"]}));
    let mut bad = snap.clone();
    let mut ct = hex_decode(bad["ct"].as_str().unwrap())?;
    ct[10] ^= 1;
    bad["ct"] = hex_encode(&ct).into();
    refused("change one byte of the snapshot sent to B", restore("B", &bad))?;
    let mut relabel = snap.clone();
    relabel["epoch"] = 5.into();
    refused("relabel the snapshot as a later term", restore("B", &relabel))?;
    let sk = SecretKey::from_slice(&random_bytes::<32>())?;
    let fake_sig = Secp256k1::new().sign_ecdsa(&Message::from_digest([7u8; 32]), &sk);
    refused("forge an ack with another key", host.e("A").raw(&json!({"cmd": "ex_ack", "ack": {"member": sk.public_key(&Secp256k1::new()).to_string(),
        "epoch": snap["epoch"], "seq": snap["seq"], "sig": hex_encode(&fake_sig.serialize_compact())}})))?;
    let ack_b = restore("B", &snap)?;
    let r = host.e("A").raw(&json!({"cmd": "ex_ack", "ack": ack_b["ack"]}))?;
    println!("   {:<60} -> released: {}, still waiting for {}", "only B confirms", r.get("released").is_some(), r["waiting"]);
    refused("replay B's ack as if it were C's", host.e("A").raw(&json!({"cmd": "ex_ack", "ack": ack_b["ack"]})).and_then(|v| {
        if v.get("released").is_some() { Ok(v) } else { bail!("not released: {}", v) }
    }))?;
    let ack_c = restore("C", &snap)?;
    let rel = host.e("A").raw(&json!({"cmd": "ex_ack", "ack": ack_c["ack"]}))?;
    println!("   {:<60} -> signed tx released: {}", "C confirms too; A releases the withdrawal", rel["released"].get("tx").is_some());
    broadcast_hex(rel["released"]["tx"].as_str().unwrap())?;
    mine(1)?;
    let old: Value = serde_json::from_str(&std::fs::read_to_string(format!("{DATA}/snapshots/0-5.json"))?)?;
    refused("replay old snapshot 0/5 to B (rollback)", restore("B", &old))?;

    println!("== 3. the host says A died; B wants to take over");
    let before = (balance(host.e("A"), &bob, &cid_s)?, balance(host.e("A"), &carol, &cid_s)?);
    let b_id = host.status("B")?["id"].as_str().unwrap().to_string();
    let c_id = host.status("C")?["id"].as_str().unwrap().to_string();
    refused("promote B with no votes (1 of 3)", host.e("B").raw(&json!({"cmd": "ex_promote", "epoch": 1, "votes": []})))?;
    let fake_vote = json!({"voter": c_id, "epoch": 1, "sig": hex_encode(&fake_sig.serialize_compact())});
    refused("promote B with a vote the host made up for C", host.e("B").raw(&json!({"cmd": "ex_promote", "epoch": 1, "votes": [fake_vote]})))?;
    let vote_c = host.e("C").raw(&json!({"cmd": "ex_vote", "epoch": 1, "candidate": b_id}))?;
    refused("C, having voted for B in term 1, tries to lead term 1 itself", host.e("B").raw(&json!({"cmd": "ex_vote", "epoch": 1, "candidate": c_id})).and_then(|v| {
        host.e("C").raw(&json!({"cmd": "ex_promote", "epoch": 1, "votes": [v]}))
    }))?;
    let r = host.e("B").raw(&json!({"cmd": "ex_promote", "epoch": 2, "votes": [vote_c.clone()]}));
    refused("use C's term-1 vote for term 2", r)?;
    let p = host.e("B").raw(&json!({"cmd": "ex_promote", "epoch": 1, "votes": [vote_c]}));
    // B voted for C in term 1 above (the cheat attempt), so B cannot lead term 1: go to term 2 cleanly
    let p = match p {
        Ok(v) => v,
        Err(e) => {
            println!("   {:<60} -> {e}", "B cannot lead term 1 after voting in it");
            let v2 = host.e("C").raw(&json!({"cmd": "ex_vote", "epoch": 2, "candidate": b_id}))?;
            host.e("B").raw(&json!({"cmd": "ex_promote", "epoch": 2, "votes": [v2]}))?
        }
    };
    let old_leader = host.leader;
    host.leader = "B";
    host.replicas = vec!["C"];
    let p = host.settle(p)?;
    println!("   B promoted with C's vote (2 of 3): leader of term {}, group of {}", p["epoch"], p["group"]);
    let after = (balance(host.e("B"), &bob, &cid_s)?, balance(host.e("B"), &carol, &cid_s)?);
    println!("   balances on B {:?}  same as A had: {}", after, after == before);
    if after != before {
        bail!("balances lost in failover");
    }
    let r = host.exec(&bob.signed(json!({"cmd": "ex_sell", "contract": cid_s, "tokens": after.0 .1 / 4})))?;
    println!("   Bob sells on B -> {} sats (confirmed by C)", r["got_sats"]);
    let (_, bt) = balance(host.e("B"), &bob, &cid_s)?;
    let w = host.exec(&bob.signed(json!({"cmd": "ex_withdraw_token", "contract": cid_s, "amount": bt, "script": bob.script()})))?;
    let wtxid = broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    let f = format!("{DATA}/bob-withdraw.rgb");
    std::fs::write(&f, hex_decode(w["history"].as_str().unwrap())?)?;
    let (_, got, _) = bob.wallet.accept_transfer_consignment(bob.online.clone(), f.into(), wtxid.to_string(), 0, w["blinding"].as_u64().unwrap())?;
    println!("   Bob withdraws {bt} HA through B (B rebuilt its RGB state from history) -> his wallet validates {}", fungible(&got));
    if fungible(&got) != bt {
        bail!("withdrawal mismatch");
    }
    let rc = host.e("C").raw(&json!({"cmd": "ex_receipt", "user": bob.pk()}))?;
    println!("   C also keeps Bob's last withdrawal receipt, in case B dies before Bob gets it: {}", rc["tx"] == w["tx"]);

    println!("== 4. A was in fact still running");
    let a = host.e(old_leader);
    let stale = a.raw(&carol.signed(json!({"cmd": "ex_withdraw_btc", "sats": 100_000, "script": carol.script()})))?;
    println!("   {:<60} -> held: {}, tx in answer: {}", "A takes Carol's withdrawal (it still thinks it leads)", stale["held"], stale.get("tx").is_some());
    let sn = &stale["snapshot"];
    refused("host carries A's snapshot to C", host.e("C").raw(&json!({"cmd": "ex_restore", "epoch": sn["epoch"], "seq": sn["seq"], "iv": sn["iv"], "ct": sn["ct"]})))?;
    refused("host carries A's snapshot to B", host.e("B").raw(&json!({"cmd": "ex_restore", "epoch": sn["epoch"], "seq": sn["seq"], "iv": sn["iv"], "ct": sn["ct"]})))?;
    refused("host forges an ack from C for A", a.raw(&json!({"cmd": "ex_ack", "ack": {"member": c_id, "epoch": 0, "seq": sn["seq"], "sig": hex_encode(&fake_sig.serialize_compact())}})))?;
    println!("   A can never release that withdrawal: no double spend");
    host.encs.get_mut(old_leader).unwrap().kill();

    println!("== 5. a replacement D joins; the group is three again");
    host.encs.insert("D", Enc::start("D", &chain_addr)?);
    host.add_replica("D")?;
    let st = host.status("B")?;
    println!("   B leads term {}, group of {}; D same balances: {}", st["epoch"], st["group"],
        balance(host.e("D"), &bob, &cid_s)? == balance(host.e("B"), &bob, &cid_s)?);
    host.exec(&carol.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 2_000})))?;
    println!("   next trade confirmed by C and D");

    println!("== 6. the books on B, against the chain");
    let s = host.e("B").raw(&json!({"cmd": "ex_summary"}))?;
    let mut on_chain = 0u64;
    for u in s["utxos"].as_array().unwrap() {
        let op = OutPoint::from_str(u["outpoint"].as_str().unwrap())?;
        let o = cli(&["gettxout", &op.txid.to_string(), &op.vout.to_string()])?;
        let v: Value = serde_json::from_str(&o).context(format!("enclave UTXO {op} is spent or missing"))?;
        on_chain += (v["value"].as_f64().unwrap() * 1e8).round() as u64;
    }
    println!("   sats held {} >= owed {}; on chain {on_chain} == held: {}", s["sats_held"], s["sats_owed"], on_chain == s["sats_held"].as_u64().unwrap());
    println!("   HA held {} == owed {}", s["tokens"][0]["tokens_held"], s["tokens"][0]["tokens_owed"]);
    let n = std::fs::read_dir(format!("{DATA}/snapshots"))?.count();
    println!("   host stored {n} sealed snapshots (it can keep them, not read or change them)");
    println!("== 7. KMS restore, fork and rollback");
    let latest = || -> Result<Value> {
        let mut best: Option<(u64, u64, Value)> = None;
        for f in std::fs::read_dir(format!("{DATA}/snapshots"))? {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(f?.path())?)?;
            let key = (v["epoch"].as_u64().unwrap(), v["seq"].as_u64().unwrap());
            if best.as_ref().map_or(true, |b| key > (b.0, b.1)) {
                best = Some((key.0, key.1, v));
            }
        }
        Ok(best.unwrap().2)
    };
    let restore_into = |name: &'static str, snap: &Value| -> Result<(Enc, Value)> {
        let e = Enc::start(name, &chain_addr)?;
        let r = e.raw(&json!({"cmd": "ex_kms_restore", "snapshot": snap, "region": "dev"}))?;
        Ok((e, r))
    };
    // a. fork: the host restores E from the latest snapshot while B still leads
    let snap = latest()?;
    let (e, r) = restore_into("E", &snap)?;
    println!("   E restored from snapshot {}/{} while B still runs: E leads term {}", snap["epoch"], snap["seq"], r["epoch"]);
    let w1 = host.exec(&carol.signed(json!({"cmd": "ex_withdraw_btc", "sats": 20_000, "script": carol.script()})))?;
    let w2 = e.raw(&carol.signed(json!({"cmd": "ex_withdraw_btc", "sats": 25_000, "script": carol.script()})))?;
    broadcast_hex(w1["tx"].as_str().unwrap())?;
    println!("   B pays Carol 20000 sats: {}", w1["txid"]);
    refused("fork E pays Carol 25000 more (same anchor)", broadcast_hex(w2["tx"].as_str().unwrap()).map(|t| json!(t.to_string())))?;
    mine(1)?;
    refused("...and after a block", broadcast_hex(w2["tx"].as_str().unwrap()).map(|t| json!(t.to_string())))?;
    println!("   both spend the same anchor: Bitcoin keeps one (whichever wins, its ledger is the one that counts), Carol is paid once");
    drop(e);

    // a withdrawal at 1 sat/vB that misses the next blocks: it is in the snapshots as pending
    let slow = host.exec(&carol.signed(json!({"cmd": "ex_withdraw_btc", "sats": 15_000, "fee_rate": 1, "script": carol.script()})))?;
    broadcast_hex(slow["tx"].as_str().unwrap())?;

    // b. full loss: every enclave is gone; G comes back from the latest snapshot alone
    let before = (balance(host.e("B"), &bob, &cid_s)?, balance(host.e("B"), &carol, &cid_s)?);
    for (_, mut x) in host.encs.drain() {
        x.kill();
    }
    let snap = latest()?;
    let (g, r) = restore_into("G", &snap)?;
    let after = (balance(&g, &bob, &cid_s)?, balance(&g, &carol, &cid_s)?);
    println!("   all enclaves gone; G restored from {}/{} (term {}), same balances: {}", snap["epoch"], snap["seq"], r["epoch"], after == before);
    if after != before {
        bail!("restore lost balances");
    }
    let b = g.raw(&carol.signed(json!({"cmd": "ex_bump", "txid": slow["txid"], "fee_rate": 30})))?;
    let child = broadcast_hex(b["tx"].as_str().unwrap())?;
    let (_, pkg) = mempool_rates(&child)?;
    println!("   Carol's 1 sat/vB withdrawal from B, still unconfirmed, bumped through G: together {pkg:.2} sat/vB");
    if pkg < 30.0 {
        bail!("bump after restore left the package under the signed rate");
    }
    let w = g.raw(&bob.signed(json!({"cmd": "ex_withdraw_btc", "sats": 10_000, "script": bob.script()})))?;
    let clean = w["snapshot"].clone(); // G's books right after this withdrawal, for the rewind loop (e)
    let t = broadcast_hex(w["tx"].as_str().unwrap())?;
    mine(1)?;
    println!("   Bob withdraws 10000 sats through G -> on chain in {t}");

    // c. rollback: the host restores H from an old snapshot, from before Carol's first withdrawal
    let old: Value = serde_json::from_str(&std::fs::read_to_string(format!("{DATA}/snapshots/0-{pre_seq}.json"))?)?;
    let (h, _) = restore_into("H", &old)?;
    println!("   H restored from old snapshot 0/{pre_seq}: Carol's balance there {:?}", balance(&h, &carol, &cid_s)?);
    let w = h.raw(&carol.signed(json!({"cmd": "ex_withdraw_btc", "sats": 60_000, "script": carol.script()})))?;
    refused("Carol withdraws again through rolled-back H", broadcast_hex(w["tx"].as_str().unwrap()).map(|t| json!(t.to_string())))?;

    // d. the host tampers with what it stores
    let mut bad = latest()?;
    if bad["kms"]["kind"] == "tdx" {
        bad["kms"]["arn"] = "dstack-app:00".into();
        refused("restore with another dstack app named", restore_into("I", &bad).map(|x| x.1))?;
    } else {
        let mut blob = hex_decode(bad["kms"]["blob"].as_str().unwrap())?;
        blob[20] ^= 1;
        bad["kms"]["blob"] = hex_encode(&blob).into();
        refused("restore with a changed KMS blob", restore_into("I", &bad).map(|x| x.1))?;
    }
    let mut bad = latest()?;
    bad["kms"] = old["kms"].clone();
    bad["seq"] = 999.into();
    refused("restore with a relabeled snapshot", restore_into("J", &bad).map(|x| x.1))?;
    refused("restore into an enclave that already has a key", g.raw(&json!({"cmd": "ex_kms_restore", "snapshot": latest()?, "region": "dev"})))?;
    let s = g.raw(&json!({"cmd": "ex_summary"}))?;
    let mut on_chain = 0u64;
    for u in s["utxos"].as_array().unwrap() {
        let op = OutPoint::from_str(u["outpoint"].as_str().unwrap())?;
        let v: Value = serde_json::from_str(&cli(&["gettxout", &op.txid.to_string(), &op.vout.to_string()])?).context(format!("{op} spent"))?;
        on_chain += (v["value"].as_f64().unwrap() * 1e8).round() as u64;
    }
    println!("   books on G: held {} >= owed {}, on chain {on_chain} == held: {}", s["sats_held"], s["sats_owed"], on_chain == s["sats_held"].as_u64().unwrap());
    // e. the rewind loop: the host keeps an old snapshot and starts from it over and over, each time
    // throwing away the trades made since. A start from a snapshot with an old anchor trades only
    // after a new anchor spend is in a block, which kills that snapshot for good.
    mine(20)?;
    refused("heartbeat after 20 quiet blocks (nothing to anchor)", g.raw(&json!({"cmd": "ex_heartbeat", "fee_rate": 2})))?;
    g.raw(&bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000})))?;
    println!("   Bob buys on G after 20 quiet blocks; no heartbeat was paid");
    let (k, _) = restore_into("K", &clean)?;
    refused("Bob buys on K, rewound to before his trade", k.raw(&bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000}))))?;
    let hb = k.raw(&json!({"cmd": "ex_heartbeat", "fee_rate": 2}))?;
    broadcast_hex(hb["tx"].as_str().unwrap())?;
    mine(1)?;
    k.raw(&bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000})))?;
    println!("   K trades only after its heartbeat is in a block: the snapshot it came from is dead now");
    let (k2, _) = restore_into("K2", &clean)?;
    refused("the same old snapshot started once more", k2.raw(&bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000}))))?;
    let hb2 = k2.raw(&json!({"cmd": "ex_heartbeat", "fee_rate": 2}))?;
    refused("...and its heartbeat, spending an anchor already spent", broadcast_hex(hb2["tx"].as_str().unwrap()).map(|t| json!(t.to_string())))?;
    if hb2["txid"] == hb["txid"] {
        bail!("two copies of one snapshot signed the same heartbeat");
    }
    mine(1)?;
    refused("...so that copy never trades again", k2.raw(&bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000}))))?;

    // f. the books and the enclave's RGB records disagree on how many tokens some outputs hold (a
    // bug, never seen; here forced by editing the books with the dev key). A token withdrawal must
    // stop before it signs anything, or the extra tokens would be burned.
    let snap = k.raw(&bob.signed(json!({"cmd": "ex_buy", "contract": cid_s, "pay_sats": 1_000})))?["snapshot"].clone();
    let (mut books, dk) = dev_open(&snap)?;
    let mut n = 0;
    for t in books["tok"].as_array_mut().context("no tok")? {
        if t["cid"].as_str() == Some(cid_s.as_str()) {
            t["amount"] = (t["amount"].as_u64().unwrap() - 1).into();
            n += 1;
        }
    }
    refused_for("restore books whose token outputs hold less than they owe", restore_into("L0", &dev_seal(&snap, &dk, &books)?).map(|x| x.1), "BOOKS BROKEN")?;
    // the same, with the market owed n fewer: the books add up, only the RGB records disagree
    for m in books["markets"].as_array_mut().context("no markets")? {
        if m["cid"].as_str() == Some(cid_s.as_str()) {
            m["tokens"] = (m["tokens"].as_u64().unwrap() - n).into();
        }
    }
    let (l, _) = restore_into("L", &dev_seal(&snap, &dk, &books)?)?;
    let b0 = balance(&l, &bob, &cid_s)?;
    println!("   L restored from books that say each of {n} token outputs holds 1 token less than it does");
    refused_for("Bob withdraws tokens through L", l.raw(&bob.signed(json!({"cmd": "ex_withdraw_token", "contract": cid_s, "amount": b0.1, "script": bob.script()}))),
                "hold more of this token on these inputs than its books")?;
    if balance(&l, &bob, &cid_s)? != b0 {
        bail!("refused withdrawal changed Bob's balance");
    }
    println!("   nothing signed, Bob's balance on L unchanged");
    drop(l);

    // g. after a restart the host serves a different chain, forked below the block the snapshot
    // saved as its floor. Nothing on that fork is believed, however long it is.
    let tip: u64 = cli(&["getblockcount"])?.parse()?;
    let real = cli(&["getblockhash", &(tip - 9).to_string()])?; // the floor is tip - 6
    cli(&["invalidateblock", &real])?;
    // (a top-up of the heartbeat fund: unlike Bob's own deposit it is not held back by the
    // restart pause, so only the floor stands in the way)
    let d = k.raw(&json!({"cmd": "ex_heartbeat_fund"}))?;
    let ftx = Txid::from_str(&cli(&["-rpcwallet=miner", "sendtoaddress", d["address"].as_str().unwrap(), "0.0003"])?)?;
    let script = ScriptBuf::from_bytes(hex_decode(d["script"].as_str().unwrap())?);
    let fop = OutPoint::new(ftx, get_tx(&ftx)?.output.iter().position(|o| o.script_pubkey == script).unwrap() as u32);
    mine(15)?;
    let (m, _) = restore_into("M", &snap)?;
    println!("   host forks 9 blocks back and mines 15 on the fork, with a heartbeat-fund top-up in it");
    refused_for("credit the top-up that exists only on the fork", m.raw(&json!({"cmd": "ex_fund_heartbeat", "outpoint": fop.to_string()})), "not proven")?;
    let fork = cli(&["getblockhash", &(tip - 9).to_string()])?;
    cli(&["invalidateblock", &fork])?;
    cli(&["reconsiderblock", &real])?;
    mine(6)?; // the real chain must outgrow the fork: the enclave, like any node, follows the most work
    let d2 = cli(&["-rpcwallet=miner", "sendtoaddress", d["address"].as_str().unwrap(), "0.0003"])?;
    let d2 = Txid::from_str(&d2)?;
    let op2 = OutPoint::new(d2, get_tx(&d2)?.output.iter().position(|o| o.script_pubkey == script).unwrap() as u32);
    mine(1)?;
    m.raw(&json!({"cmd": "ex_fund_heartbeat", "outpoint": op2.to_string()}))?;
    println!("   the real chain is back: M credits a top-up mined on it");
    drop(m);

    let (mut k, mut k2) = (k, k2);
    k.kill();
    k2.kill();

    let (mut g, mut h) = (g, h);
    g.kill();
    h.kill();
    println!("all replication checks passed");
    for (_, mut e) in host.encs.drain() {
        e.kill();
    }
    Ok(())
}
