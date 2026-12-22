//! Trade against an enclave that is already running (on AWS Nitro, through the parent's bridge).
//! The dev locks supply + sats under the attested pool key, then traders buy and sell.
//! Env: ENCLAVE_ADDR (127.0.0.1:7100), BTC_CLI ("bitcoin-cli -datadir=data/bitcoind"),
//!      DATA_DIR (data/trade), REQUIRE_SIGNED=1 to insist on an AWS-signed attestation.
//! With ENCLAVE_CTL (a script: start-b, start-b-debug, stop-a, stop-b) and B_ADDR (127.0.0.1:7101)
//! it also copies the key to a second enclave, kills the first, and keeps trading.
use std::collections::HashMap;
use std::process::Command;
use std::str::FromStr;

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
use enclave_core::pool::{attest, util::*, wire};
use serde_json::{json, Value};

const SUPPLY: u64 = 1_000_000;
const POOL_SATS: u64 = 1_000_000;

fn data() -> String {
    std::env::var("DATA_DIR").unwrap_or("data/trade".into())
}
fn cli(args: &[&str]) -> Result<String> {
    let base = std::env::var("BTC_CLI").unwrap_or("bitcoin-cli -datadir=data/bitcoind".into());
    let mut parts = base.split_whitespace();
    let out = Command::new(parts.next().unwrap()).args(parts).args(args).output()?;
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

struct Enc {
    name: &'static str,
    addr: String,
}
impl Enc {
    fn call(&self, req: Value) -> Result<Value> {
        let v = wire::call(&self.addr, &req)?;
        if let Some(e) = v["error"].as_str() {
            bail!("{e}");
        }
        Ok(v)
    }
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
        let mut wallet = new_wallet(&format!("{}/trader-{name}", data()))?;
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
        let f = format!("{}/trader-{}/quote.rgb", data(), self.name);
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
    let dir = data();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let a = Enc { name: "AWS", addr: std::env::var("ENCLAVE_ADDR").unwrap_or("127.0.0.1:7100".into()) };

    println!("== 0. check the enclave before giving it anything");
    let info = a.call(json!({"cmd": "info"}))?;
    if info["pool_pubkey"].is_null() {
        a.call(json!({"cmd": "new_key"}))?;
    }
    let nonce = hex_encode(&random_bytes::<16>());
    let v = attest::verify(&a.call(json!({"cmd": "attest", "nonce": nonce}))?, attest::now())?;
    if std::env::var("REQUIRE_SIGNED").is_ok() && !v.signed {
        bail!("refused: attestation not signed by AWS Nitro");
    }
    if v.nonce != nonce.as_bytes() {
        bail!("refused: stale attestation");
    }
    let pubkey = hex_encode(&v.user_data.context("enclave has no pool key")?);
    println!("   attestation signed by AWS: {}, PCR0 {}.., chain tip seen by enclave {}", v.signed,
        &v.measurement[..16], info["tip"]);
    println!("   pool key (from the attestation) {pubkey}");
    let pool_script = pool_script_from_pubkey(&pubkey)?;

    println!("== 1. dev locks the whole supply + {POOL_SATS} sats under the attested key");
    let mut dev = new_wallet(&format!("{}/dev", data()))?;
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
    let lp_file = format!("{}/liquidity.rgb", data());
    t[0].save_file(&lp_file)?;
    let signed = dev.sign_psbt(psbt.to_string(), None)?;
    let lp_tx = Psbt::from_str(&dev.finalize_psbt(signed, None)?)?.extract_tx_unchecked_fee_rate();
    let lp_txid = broadcast(&lp_tx)?;
    mine(1)?;
    a.call(json!({"cmd": "adopt_pool", "outpoint": OutPoint::new(lp_txid, 0).to_string(),
                  "history": hex_encode(&std::fs::read(&lp_file)?), "blinding": lp_blinding}))?;
    show(&a, "start")?;


    println!("== 2. trades");
    let mut x = Trader::new("X", 0x51)?;
    let mut y = Trader::new("Y", 0x52)?;
    let mut z = Trader::new("Z", 0x53)?;
    x.buy(&a, 100_000)?;
    show(&a, "after X buys")?;
    y.buy(&a, 200_000)?;
    show(&a, "after Y buys")?;
    let sold = x.tokens_at.clone();
    x.sell(&a)?;
    show(&a, "after X sells")?;
    z.buy(&a, 50_000)?;
    show(&a, "after Z buys")?;

    println!("== 3. cheats");
    let (su, sh, sb, _) = sold.unwrap();
    match a.call(json!({"cmd": "quote_sell", "token_utxo": su.to_string(), "history": hex_encode(&sh),
        "blinding": sb, "payout_script": hex_encode(x.key.script().as_bytes())})) {
        Ok(_) => println!("   X sells the same tokens again -> ACCEPTED (bad!)"),
        Err(e) => println!("   X sells the same tokens again -> {e}"),
    }
    let (utxo, value) = fund(&y.key, 60_000)?;
    let q = a.call(json!({"cmd": "quote_buy", "inputs": [utxo.to_string()], "pay_sats": 50_000,
        "token_script": hex_encode(y.key.script().as_bytes()), "change_script": hex_encode(y.key.script().as_bytes())}))?;
    let mut tx: Transaction = deserialize(&hex_decode(q["tx"].as_str().unwrap())?)?;
    tx.output[0].value = tx.output[0].value - Amount::from_sat(40_000); // pay the pool less than quoted
    tx.input[1].witness = y.key.sign(&tx, 1, value);
    match broadcast(&tx) {
        Ok(t) => println!("   Y edits a signed quote to pay the pool less -> CONFIRMED {t} (bad!)"),
        Err(e) => println!("   Y edits a signed quote to pay the pool less -> node refuses: {}", e.to_string().lines().last().unwrap_or("")),
    }

    // optional: copy the key to a second enclave, then lose the first one
    let b;
    let mut active = &a;
    if let Ok(ctl) = std::env::var("ENCLAVE_CTL") {
        let run = |arg: &str| -> Result<()> {
            if !Command::new("bash").arg(&ctl).arg(arg).status()?.success() {
                bail!("{ctl} {arg} failed");
            }
            Ok(())
        };
        let wait = |e: &Enc| -> Result<()> {
            for _ in 0..120 {
                if e.call(json!({"cmd": "info"})).is_ok() {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            bail!("enclave {} did not answer", e.name)
        };
        let report = |label: &str, r: Result<Value>| match r {
            Ok(_) => println!("   {label:<56} -> ACCEPTED (bad!)"),
            Err(e) => println!("   {label:<56} -> {e}"),
        };
        let challenge = || -> Result<Value> { Ok(a.call(json!({"cmd": "replica_challenge"}))?["nonce"].clone()) };
        b = Enc { name: "B", addr: std::env::var("B_ADDR").unwrap_or("127.0.0.1:7101".into()) };

        println!("== 5. copy the pool key to a second enclave");
        run("start-b-debug")?;
        wait(&b)?;
        let offer = b.call(json!({"cmd": "replica_offer", "nonce": challenge()?}))?;
        report("same image, started in debug mode, asks for the key", a.call(json!({"cmd": "replica_export", "doc": offer})));
        run("stop-b")?;
        run("start-b")?;
        wait(&b)?;

        let n = challenge()?;
        let forged = json!({"mode": "dev-unsigned", "measurement": a.call(json!({"cmd": "info"}))?["measurement"], "debug": false,
            "nonce": hex_encode(n.as_str().unwrap().as_bytes()), "public_key": hex_encode(&Key::fixed(0x77).pk.to_bytes()), "user_data": null});
        match a.call(json!({"cmd": "replica_export", "doc": forged})) {
            Ok(_) if !v.signed => println!("   {:<56} -> accepted (local run: no hardware, nothing to tell them apart)", "host forges an unsigned offer claiming A's code"),
            r => report("host forges an unsigned offer claiming A's code", r),
        }

        let offer = b.call(json!({"cmd": "replica_offer", "nonce": challenge()?}))?;
        let sealed = a.call(json!({"cmd": "replica_export", "doc": offer.clone()}))?;
        report("host replays B's offer to A", a.call(json!({"cmd": "replica_export", "doc": offer})));
        let mut ct = hex_decode(sealed["ct"].as_str().unwrap())?;
        ct[0] ^= 1;
        report("host flips one bit of the encrypted key",
            b.call(json!({"cmd": "replica_import", "doc": sealed["doc"], "ct": hex_encode(&ct), "iv": sealed["iv"]})));

        let offer = b.call(json!({"cmd": "replica_offer", "nonce": challenge()?}))?;
        let sealed = a.call(json!({"cmd": "replica_export", "doc": offer}))?;
        let got = b.call(json!({"cmd": "replica_import", "doc": sealed["doc"], "ct": sealed["ct"], "iv": sealed["iv"]}))?;
        println!("   {:<56} -> B holds {} ({} sats, {} tokens checked on chain)",
            "A sends the key to B (same PCRs, fresh offer)", got["pool_pubkey"].as_str().unwrap(), got["sats"], got["tokens"]);
        let nb = hex_encode(&random_bytes::<16>());
        let vb = attest::verify(&b.call(json!({"cmd": "attest", "nonce": nb}))?, attest::now())?;
        let same = vb.signed == v.signed && vb.measurement == v.measurement && vb.nonce == nb.as_bytes()
            && vb.user_data.as_deref().map(hex_encode).as_deref() == Some(pubkey.as_str());
        println!("   trader checks B: signed by AWS {}, same PCRs and same pool key: {same}", vb.signed);
        if !same {
            bail!("B's attestation does not match A's");
        }

        println!("== 6. trade on A, B follows it; then A dies");
        let (txid, q) = y.buy(&a, 30_000)?;
        let f = b.call(json!({"cmd": "follow", "txid": txid.to_string(), "history": q["history"], "blinding": q["blinding"]}))?;
        println!("   B follows {txid}: {} sats, {} tokens", f["sats"], f["tokens"]);
        run("stop-a")?;
        println!("   A is gone: {}", if a.call(json!({"cmd": "info"})).is_err() { "no answer" } else { "still answers (bad!)" });
        z.sell(&b)?;
        show(&b, "after Z sells")?;
        z.buy(&b, 20_000)?;
        show(&b, "after Z buys")?;
        active = &b;
    }

    println!("== 7. a fresh wallet checks the pool on chain");
    let s = active.call(json!({"cmd": "state"}))?;
    let mut checker = new_wallet(&format!("{dir}/checker"))?;
    let c_online = checker.go_online(online_opts_at("http://127.0.0.1:18443"))?;
    let (zu, zh, zb, zamt) = z.tokens_at.clone().unwrap();
    let zf = format!("{dir}/z.rgb");
    std::fs::write(&zf, &zh)?;
    let (_, gz, _) = checker.accept_transfer_consignment(c_online, zf.into(), zu.txid.to_string(), zu.vout, zb)?;
    let op = OutPoint::from_str(s["outpoint"].as_str().unwrap())?;
    let txo = get_tx(&op.txid)?.output[op.vout as usize].clone();
    println!("   Z holds {} tokens (expected {zamt})", fungible(&gz));
    println!("   pool UTXO {op}: {} sats on chain, script = the attested key: {}", txo.value.to_sat(), txo.script_pubkey == pool_script);
    Ok(())
}
