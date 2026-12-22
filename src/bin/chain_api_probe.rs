//! Checks the public chain APIs of a network against what the exchange needs. First each API by
//! itself, every kind of lookup; then, through all of them together, the enclave's own header
//! chain from its checkpoint and a proof of a real transaction, exactly as the enclave does it.
//! Reads only public data. Run: BITCOIN_NETWORK=signet|mainnet target/release/chain_api_probe
//! (CHAIN_API=url,url to check other APIs than the built-in list).
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use rgb_lib::bitcoin::{block::Header, consensus::deserialize, Address, MerkleBlock, Transaction, Txid};
use enclave_core::pool::chain::{public_apis, Chain, Esplora, Source};
use enclave_core::pool::util::{hex_decode, network};
use serde_json::{json, Value};

fn each(e: &Esplora) -> Result<String, String> {
    let q = |m: &str, p: Value| e.rpc(m, p.as_array().unwrap()).map_err(|x| format!("{m}: {}", x.1));
    let tip = q("getblockcount", json!([]))?.as_u64().ok_or("no tip")?;
    let h = tip - 8;
    let hash = q("getblockhash", json!([h]))?.as_str().unwrap_or("").to_string();
    let hdr: Header = deserialize(&hex_decode(q("getblockheader", json!([hash, false]))?.as_str().unwrap_or("")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    if hdr.block_hash().to_string() != hash {
        return Err("the header does not hash to its block hash".into());
    }
    let blk = q("getblock", json!([hash, 1]))?;
    let txids = blk["tx"].as_array().ok_or("no txids")?;
    let txid = txids.last().and_then(|t| t.as_str()).ok_or("empty block")?.to_string();
    let info = q("getrawtransaction", json!([txid, true]))?;
    let tx: Transaction = deserialize(&hex_decode(info["hex"].as_str().unwrap_or("")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    if tx.compute_txid().to_string() != txid || info["blockhash"] != hash.as_str() || info["confirmations"].as_u64() != Some(9) {
        return Err(format!("raw tx: blockhash {} confirmations {}", info["blockhash"], info["confirmations"]));
    }
    let mb: MerkleBlock = deserialize(&hex_decode(q("gettxoutproof", json!([[txid], hash]))?.as_str().unwrap_or("")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let (mut m, mut i) = (vec![], vec![]);
    mb.extract_matches(&mut m, &mut i).map_err(|e| format!("merkle proof: {e:?}"))?;
    if mb.header != hdr || !m.contains(&Txid::from_str(&txid).unwrap()) {
        return Err("the merkle proof is for another block or tx".into());
    }
    // outputs of the block's last few txs: unspent ones give their value, spent ones null; the
    // first unspent one that pays an address must show up in that address's list
    let (mut unspent, mut by_address) = (0, String::from("no unspent output with an address among those looked at"));
    'find: for id in txids.iter().rev().take(6).filter_map(|t| t.as_str()) {
        let t: Transaction = deserialize(&hex_decode(q("getrawtransaction", json!([id]))?.as_str().unwrap_or("")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        for (n, o) in t.output.iter().enumerate().take(3) {
            let out = q("gettxout", json!([id, n, true]))?;
            if out.is_null() {
                continue;
            }
            if (out["value"].as_f64().unwrap_or(-1.0) * 1e8).round() as u64 != o.value.to_sat() {
                return Err(format!("gettxout {id}:{n}: value {}", out["value"]));
            }
            unspent += 1;
            if let Ok(a) = Address::from_script(&o.script_pubkey, network()) {
                let list = q("addressutxos", json!([a.to_string()]))?;
                let found = list.as_array().is_some_and(|l| l.iter().any(|u| u["txid"] == id && u["vout"] == n && u["value"] == o.value.to_sat() && u["confirmations"] == 9));
                if !found {
                    return Err(format!("address lookup of {a} does not list the unspent output {id}:{n}"));
                }
                by_address = format!("address lookup finds it among {}", list.as_array().map_or(0, |l| l.len()));
                break 'find;
            }
        }
    }
    let st = q("txstatus", json!([txid]))?;
    let none = q("txstatus", json!(["00000000000000000000000000000000000000000000000000000000000000aa"]))?;
    if st["confirmed"] != true || none["known"] != false {
        return Err(format!("tx status: {st}, of an unknown tx: {none}"));
    }
    let fee = q("estimatesmartfee", json!([6]))?["feerate"].as_f64().unwrap_or(0.0) * 1e5;
    let pool = q("getmempoolinfo", json!([]))?["size"].as_u64().unwrap_or(0);
    Ok(format!("tip {tip}, block {h} with {} txs, proof ok, {unspent} unspent outputs checked, {by_address}, fee {fee:.1} sat/vB, mempool {pool}", txids.len()))
}

fn main() -> anyhow::Result<()> {
    let net = std::env::var("BITCOIN_NETWORK").unwrap_or_default();
    let list = std::env::var("CHAIN_API").unwrap_or_else(|_| public_apis(&net).to_string());
    let mut bad = 0;
    for one in list.split(',') {
        let t = Instant::now();
        match each(&Esplora::new(one)) {
            Ok(s) => println!("PASS {one} ({:.1} s): {s}", t.elapsed().as_secs_f32()),
            Err(e) => {
                bad += 1;
                println!("FAIL {one}: {e}");
            }
        }
    }
    // all of them, as the server uses them: the enclave's header chain and one proven transaction
    let all: Arc<dyn Source> = Arc::new(Esplora::new(&list));
    let t = Instant::now();
    let mut chain = Chain::new(all.clone())?;
    chain.sync()?;
    let secs = t.elapsed().as_secs_f32();
    let tip = chain.tip();
    let host_tip = all.rpc("getblockcount", &[]).map_err(|e| anyhow::anyhow!("{}", e.1))?.as_u64().unwrap_or(0) as u32;
    let at = tip.saturating_sub(chain.min_conf().max(6));
    let hash = chain.header(at).map(|h| h.block_hash().to_string()).unwrap_or_default();
    let blk = all.rpc("getblock", &[hash.into(), 1.into()]).map_err(|e| anyhow::anyhow!("{}", e.1))?;
    let txid = Txid::from_str(blk["tx"].as_array().and_then(|t| t.last()).and_then(|t| t.as_str()).unwrap_or(""))?;
    let proven = chain.proven(txid).map(|p| p.0);
    let ok = tip == host_tip && proven == Some(at);
    println!("{} the enclave's own chain: from its checkpoint to block {tip} (the APIs say {host_tip}) in {secs:.0} s; tx {} of block {at} proven: {}",
             if ok { "PASS" } else { "FAIL" }, &txid.to_string()[..12], proven.is_some());
    if bad > 0 || !ok {
        std::process::exit(1);
    }
    Ok(())
}
