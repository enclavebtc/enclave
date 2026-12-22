//! Checks the enclave's header rules against a lying host.
//!   part 1: real mainnet headers (tests/fixtures/mainnet-headers.txt) across a difficulty
//!           retarget, then the host edits them in ways that would let it fake a payment.
//!   part 2: headers mined here at regtest difficulty, for the time and most-work rules
//!           (mainnet work cannot be produced on a laptop).
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use rgb_lib::bitcoin::{
    block::{Header, Version},
    consensus::{deserialize, serialize},
    constants::genesis_block,
    hashes::Hash,
    BlockHash, CompactTarget, Network, TxMerkleNode,
};
use enclave_core::pool::chain::{net, Chain, Esplora, Net, RpcResult, Source};
use enclave_core::pool::util::{hex_decode, hex_encode};
use serde_json::Value;

/// A host that serves whatever headers it is told to.
struct Host {
    base: u32,
    hdrs: Mutex<Vec<Header>>,
}
impl Host {
    fn new(base: u32, hdrs: Vec<Header>) -> Arc<Self> {
        Arc::new(Host { base, hdrs: Mutex::new(hdrs) })
    }
    fn set(&self, hdrs: Vec<Header>) {
        *self.hdrs.lock().unwrap() = hdrs;
    }
}
impl Source for Host {
    fn rpc(&self, method: &str, p: &[Value]) -> RpcResult {
        let hdrs = self.hdrs.lock().unwrap();
        match method {
            "getblockcount" => Ok((self.base + hdrs.len() as u32 - 1).into()),
            "getblockhash" => {
                let h = p[0].as_u64().unwrap() as u32;
                hdrs.get((h - self.base) as usize).map(|x| x.block_hash().to_string().into()).ok_or((-8, "out of range".into()))
            }
            "getblockheader" => {
                let want = BlockHash::from_str(p[0].as_str().unwrap()).unwrap();
                hdrs.iter().find(|x| x.block_hash() == want).map(|x| hex_encode(&serialize(x)).into()).ok_or((-5, "not found".into()))
            }
            _ => Err((-32601, "no".into())),
        }
    }
}

fn mainnet() -> Net {
    std::env::set_var("BITCOIN_NETWORK", "mainnet");
    let n = net();
    std::env::remove_var("BITCOIN_NETWORK");
    n
}
fn regtest() -> Net {
    net()
}

fn expect(what: &str, ok: bool, detail: String) -> Result<()> {
    println!("   {what:<62} -> {detail}");
    if !ok {
        bail!("FAILED: {what}");
    }
    Ok(())
}
fn rejection(c: &Chain) -> String {
    c.last_rejection.clone().unwrap_or_else(|| "nothing rejected".into())
}

/// Re-link headers after `from` so the chain stays connected (used for regtest headers,
/// which are cheap to re-mine).
fn mine(prev: &Header, time: u32) -> Header {
    let mut h = Header {
        version: Version::from_consensus(0x2000_0000),
        prev_blockhash: prev.block_hash(),
        merkle_root: TxMerkleNode::all_zeros(),
        time,
        bits: prev.bits,
        nonce: 0,
    };
    while h.validate_pow(h.target()).is_err() {
        h.nonce += 1;
    }
    h
}
fn extend(chain: &mut Vec<Header>, n: usize, step: u32) {
    for _ in 0..n {
        let last = *chain.last().unwrap();
        chain.push(mine(&last, last.time + step));
    }
}

fn main() -> Result<()> {
    // ---------------- part 1: mainnet ----------------
    let text = std::fs::read_to_string("tests/fixtures/mainnet-headers.txt")?;
    let mut real: Vec<Header> = vec![];
    let mut first = None;
    for line in text.lines() {
        let (h, hex) = line.split_once(' ').unwrap();
        first.get_or_insert(h.parse::<u32>()?);
        real.push(deserialize(&hex_decode(hex)?)?);
    }
    let base = first.unwrap();
    let top = base + real.len() as u32 - 1;
    let at = |h: u32| (h - base) as usize;
    let n = mainnet();
    let (cp, retarget) = (n.checkpoint.0, n.checkpoint.0 + 2016);
    println!("== 1. real mainnet headers {base}..{top} (checkpoint {cp}, retarget at {retarget})");

    let host = Host::new(base, real.clone());
    let c = Chain::with_net(host.clone(), mainnet())?;
    let (before, after) = (real[at(retarget - 1)].bits, real[at(retarget)].bits);
    expect(
        "honest host: all headers accepted, retarget recomputed",
        c.tip() == top && c.last_rejection.is_none() && before != after,
        format!("tip {}, bits {:#x} -> {:#x} at {retarget}", c.tip(), before.to_consensus(), after.to_consensus()),
    )?;
    expect("a tx needs this many confirmations", c.min_conf() == 3, format!("{}", c.min_conf()))?;

    // host keeps the old difficulty after the retarget
    let mut fake = real.clone();
    fake[at(retarget)].bits = before;
    host.set(fake);
    let c = Chain::with_net(host.clone(), mainnet())?;
    expect("host skips the retarget (keeps old difficulty)", c.tip() == retarget - 1, rejection(&c))?;

    // host appends cheap headers: valid work at the easiest target, the way a host would fake
    // the block that "contains" a payment
    let mut fake = real[..=at(980_000)].to_vec();
    let mut prev = fake[fake.len() - 1];
    for _ in 0..10 {
        let mut h = Header { bits: CompactTarget::from_consensus(0x207f_ffff), ..prev };
        h.prev_blockhash = prev.block_hash();
        h.time = prev.time + 600;
        h.nonce = 0;
        while h.validate_pow(h.target()).is_err() {
            h.nonce += 1;
        }
        fake.push(h);
        prev = h;
    }
    host.set(fake);
    let c = Chain::with_net(host.clone(), mainnet())?;
    expect("host forks at 980000 with 10 cheap headers", c.tip() == 980_000, rejection(&c))?;

    // host edits a header (e.g. its merkle root, to slip in a tx) without redoing the work
    let mut fake = real.clone();
    fake[at(980_100)].merkle_root = TxMerkleNode::all_zeros();
    for h in at(980_101)..fake.len() {
        fake[h].prev_blockhash = fake[h - 1].block_hash();
    }
    host.set(fake);
    let c = Chain::with_net(host.clone(), mainnet())?;
    expect("host edits header 980100 (merkle root)", c.tip() == 980_099, rejection(&c))?;

    // host serves a different chain at the checkpoint height
    let mut fake = real.clone();
    fake[at(cp)].nonce ^= 1;
    host.set(fake);
    let r = Chain::with_net(host.clone(), mainnet());
    expect("host serves another block at the checkpoint", r.is_err(), r.err().map(|e| e.to_string()).unwrap_or_default())?;

    // ---------------- part 2: rules that need cheap headers ----------------
    println!("== 2. regtest-difficulty headers mined here");
    let g = genesis_block(Network::Regtest).header;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as u32;
    let mut honest = vec![g];
    let start = now - 100 * 600;
    honest.push(mine(&g, start));
    extend(&mut honest, 29, 600);
    let host = Host::new(0, honest.clone());
    let c = Chain::with_net(host.clone(), regtest())?;
    expect("honest regtest chain", c.tip() == 30 && c.last_rejection.is_none(), format!("tip {}", c.tip()))?;

    // time not after the median of the last 11
    let mut fake = honest.clone();
    let mtp = {
        let mut t: Vec<u32> = fake[20..31].iter().map(|h| h.time).collect();
        t.sort();
        t[5]
    };
    let bad = mine(&fake[30], mtp);
    fake.push(bad);
    host.set(fake);
    let mut c = Chain::with_net(host.clone(), regtest())?;
    c.sync()?;
    expect("header 31 dated at the median time of the last 11", c.tip() == 30, rejection(&c))?;

    // time too far in the future
    let mut fake = honest.clone();
    fake.push(mine(&fake[30], now + 3 * 3600));
    host.set(fake);
    let c = Chain::with_net(host.clone(), regtest())?;
    expect("header 31 dated 3 hours ahead", c.tip() == 30, rejection(&c))?;

    // reorg: a fork with more work wins, a fork with less does not
    host.set(honest.clone());
    let mut c = Chain::with_net(host.clone(), regtest())?;
    let mut short = honest[..=25].to_vec();
    short.push(mine(&short[25], short[25].time + 7));
    extend(&mut short, 1, 600); // tip 27 < 30
    host.set(short);
    c.sync()?;
    expect("host switches to a fork with less work (tip 27)", c.tip() == 30, format!("enclave keeps tip {}", c.tip()))?;
    let mut long = honest[..=25].to_vec();
    long.push(mine(&long[25], long[25].time + 7));
    extend(&mut long, 9, 600); // tip 35
    let new_tip = long[35].block_hash();
    host.set(long);
    c.sync()?;
    expect(
        "host switches to a fork with more work (tip 35)",
        c.tip() == 35 && c.header(35).map(|h| h.block_hash()) == Some(new_tip),
        format!("enclave follows, tip {}", c.tip()),
    )?;

    if let Ok(url) = std::env::var("LIVE_ESPLORA") {
        live(&url)?;
    }
    println!("all chain rule checks passed");
    Ok(())
}

/// A host that answers from live mainnet data, but can claim a tx sits in another block.
struct Liar {
    inner: Esplora,
    move_tx_to: Mutex<Option<String>>,
}
impl Source for Liar {
    fn rpc(&self, method: &str, p: &[Value]) -> RpcResult {
        let mut v = self.inner.rpc(method, p)?;
        if let Some(other) = self.move_tx_to.lock().unwrap().clone() {
            if method == "getrawtransaction" {
                v["blockhash"] = other.into();
            }
            if method == "gettxoutproof" {
                return self.inner.rpc("gettxoutproof", &[p[0].clone(), Value::Null]).map(|_| {
                    // proof built for the other block's first tx: valid block, wrong tx
                    let first = self.inner.rpc("getblock", &[p[1].clone(), 1.into()]).unwrap()["tx"][0].clone();
                    self.inner.rpc("gettxoutproof", &[serde_json::json!([first]), p[1].clone()]).unwrap()
                });
            }
        }
        Ok(v)
    }
}

/// Part 3: the live mainnet chain, through an untrusted host that reads a public API.
fn live(url: &str) -> Result<()> {
    println!("== 3. live mainnet via {url} (untrusted host)");
    let host = Arc::new(Liar { inner: Esplora::new(url), move_tx_to: Mutex::new(None) });
    let t0 = std::time::Instant::now();
    let c = Chain::with_net(host.clone(), mainnet())?;
    let tip = c.tip();
    expect(
        "enclave syncs checkpoint -> live tip",
        c.last_rejection.is_none(),
        format!("tip {tip}, {} headers verified in {:.0?}", tip - 977_760, t0.elapsed()),
    )?;
    let txid_in = |h: u32| -> Result<String> {
        let hash = c.header(h).unwrap().block_hash().to_string();
        Ok(host.inner.rpc("getblock", &[hash.into(), 1.into()]).map_err(|e| anyhow::anyhow!(e.1))?["tx"][1].as_str().unwrap().to_string())
    };
    let deep = txid_in(tip - 10)?;
    let fresh = txid_in(tip)?;
    let deep_id = rgb_lib::bitcoin::Txid::from_str(&deep)?;
    let ok = c.proven(deep_id);
    expect(
        "real tx 11 blocks deep, with merkle proof",
        ok.as_ref().map(|x| x.0) == Some(tip - 10),
        format!("{}.. accepted at height {}", &deep[..16], ok.map(|x| x.0).unwrap_or(0)),
    )?;
    let r = c.proven(rgb_lib::bitcoin::Txid::from_str(&fresh)?);
    expect("real tx in the tip block (1 confirmation)", r.is_none(), format!("{}.. not yet: needs {}", &fresh[..16], c.min_conf()))?;
    // the exact edge: one block short is refused, just deep enough is taken
    let short = txid_in(tip + 2 - c.min_conf())?;
    let r = c.proven(rgb_lib::bitcoin::Txid::from_str(&short)?);
    expect("real tx one confirmation short", r.is_none(), format!("{}.. refused at {} deep", &short[..16], c.min_conf() - 1))?;
    let edge = txid_in(tip + 1 - c.min_conf())?;
    let r = c.proven(rgb_lib::bitcoin::Txid::from_str(&edge)?);
    expect("real tx exactly deep enough", r.is_some(), format!("{}.. accepted at {} deep", &edge[..16], c.min_conf()))?;
    *host.move_tx_to.lock().unwrap() = Some(c.header(tip - 20).unwrap().block_hash().to_string());
    let r = c.proven(deep_id);
    expect("host claims the tx sits in another real block", r.is_none(), "refused: proof does not contain the tx".into())?;
    Ok(())
}
