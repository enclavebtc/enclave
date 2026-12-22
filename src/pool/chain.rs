//! The enclave's own header chain, and a JSON-RPC endpoint (inside the enclave) through which
//! rgb-lib reads the chain. Chain data comes from the untrusted host; every answer that matters
//! is checked against headers the enclave verified itself.
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Result};
use rgb_lib::bitcoin::{
    block::Header,
    consensus::{deserialize, serialize},
    params::Params,
    BlockHash, CompactTarget, MerkleBlock, Transaction, TxMerkleNode, Txid, Work,
};
use serde_json::Value;

use rgb_lib::bitcoin::hashes::Hash;

use super::util::{hex_decode, hex_encode};
use super::wire;

pub type RpcResult = std::result::Result<Value, (i64, String)>;

/// Where chain data comes from. Never trusted.
pub trait Source: Send + Sync {
    fn rpc(&self, method: &str, params: &[Value]) -> RpcResult;
}

fn base64(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            o.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    o
}

/// Plain JSON-RPC call to the host's bitcoind (used on the host).
/// Env: BITCOIND_RPC (host:port, default regtest 127.0.0.1:18443), BITCOIND_USERPASS (user:pass).
pub fn bitcoind(method: &str, params: &[Value]) -> RpcResult {
    // a request bitcoind never answers must not stall every enclave behind it: time out, retry
    let mut last = (-1, String::new());
    for _ in 0..3 {
        match bitcoind_once(method, params) {
            Err((-1, m)) => last = (-1, m),
            r => return r,
        }
    }
    Err(last)
}
thread_local! {
    /// this thread's keep-alive connection to bitcoind
    static RPC: std::cell::RefCell<Option<std::io::BufReader<std::net::TcpStream>>> = const { std::cell::RefCell::new(None) };
}
fn bitcoind_once(method: &str, params: &[Value]) -> RpcResult {
    use std::io::BufRead;
    let addr = std::env::var("BITCOIND_RPC").unwrap_or("127.0.0.1:18443".into());
    let auth = base64(std::env::var("BITCOIND_USERPASS").unwrap_or("rgbtest:rgbtest".into()).as_bytes());
    let body = serde_json::json!({"jsonrpc": "1.0", "id": 1, "method": method, "params": params}).to_string();
    let io = |e: std::io::Error| (-1, e.to_string());
    RPC.with(|c| {
        let mut c = c.borrow_mut();
        if c.is_none() {
            let s = std::net::TcpStream::connect(&addr).map_err(io)?;
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(15)));
            let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(15)));
            *c = Some(std::io::BufReader::new(s));
        }
        let r = (|| -> Result<(Value, bool), (i64, String)> {
            let conn = c.as_mut().unwrap();
            let req = format!(
                "POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            conn.get_mut().write_all(req.as_bytes()).map_err(io)?;
            // status line and headers; bitcoind always sends Content-Length
            let (mut len, mut close, mut line) = (None, false, String::new());
            loop {
                line.clear();
                if conn.read_line(&mut line).map_err(io)? == 0 {
                    return Err((-1, "bitcoind closed the connection".into()));
                }
                let l = line.trim_end().to_ascii_lowercase();
                if l.is_empty() {
                    break;
                }
                if let Some(v) = l.strip_prefix("content-length:") {
                    len = v.trim().parse::<usize>().ok();
                }
                close |= l == "connection: close";
            }
            let mut buf = vec![0u8; len.ok_or((-1, "no content-length".to_string()))?];
            std::io::Read::read_exact(conn, &mut buf).map_err(io)?;
            let v: Value = serde_json::from_slice(&buf).map_err(|e| (-1, e.to_string()))?;
            Ok((v, close))
        })();
        match r {
            Ok((v, close)) => {
                if close {
                    *c = None;
                }
                if !v["error"].is_null() {
                    return Err((v["error"]["code"].as_i64().unwrap_or(-1), v["error"]["message"].as_str().unwrap_or("?").to_string()));
                }
                Ok(v["result"].clone())
            }
            Err(e) => {
                *c = None;
                Err(e)
            }
        }
    })
}

/// The host side: answers the enclave's chain questions from bitcoind.
pub struct Bitcoind;
impl Source for Bitcoind {
    fn rpc(&self, method: &str, params: &[Value]) -> RpcResult {
        bitcoind(method, params)
    }
}

/// The public chain APIs of a network (Esplora / mempool.space style), in the order they are
/// asked. `#script` marks one that looks up addresses by script hash only.
pub fn public_apis(network: &str) -> &'static str {
    match network {
        "mainnet" => "https://mempool.space/api,https://mempool.bitaroo.net/api,https://btcscan.org/api,https://blockstream.info/api,https://mempool.emzy.de/api#script",
        "signet" => "https://mempool.space/signet/api,https://blockstream.info/signet/api,https://mempool.emzy.de/signet/api#script",
        _ => "",
    }
}

/// The host side without a full node: answers from public Esplora / mempool.space APIs. Several
/// can be given; when one does not answer, the next is asked and becomes the first choice.
/// Untrusted like any host: the enclave checks headers, work and merkle proofs itself. What it
/// costs is availability: while no API answers, nothing new is seen or sent.
pub struct Esplora {
    /// base URL, and whether it looks up addresses by script hash only
    backends: Vec<(String, bool)>,
    preferred: std::sync::atomic::AtomicUsize,
    /// seconds an answer that can change (the tip, an unsettled tx, the mempool) is reused.
    /// CHAIN_API_TTL, default 15; tests that mine a block and look at once set 0.
    ttl: u64,
    cache: Mutex<EsploraCache>,
}
#[derive(Default)]
struct EsploraCache {
    tip: Option<(u32, std::time::Instant)>,
    hash_at: HashMap<u32, String>,
    /// the newest few heights, which a reorg can still change: reused for `ttl` only
    recent: HashMap<u32, (String, std::time::Instant)>,
    header: HashMap<String, String>,
    /// raw transactions by id (they never change)
    tx_hex: HashMap<String, String>,
    /// a tx's status (Null: not known to the network). Kept for good once 6 blocks deep, else `ttl`.
    status: HashMap<String, (Value, Option<std::time::Instant>)>,
    /// when each unconfirmed tx was first seen here (unix seconds)
    first_seen: HashMap<String, u64>,
    fee: Option<(f64, std::time::Instant)>,
    mempool: Option<(u64, std::time::Instant)>,
    /// set when no API answered: for a short while nothing is asked, so callers fail fast
    down: Option<std::time::Instant>,
}
enum Http {
    Ok(String),
    /// 400 or 404: the API answered, and the answer is no
    Missing(String),
    Fail(String),
}
fn http(url: &str, body: Option<&str>) -> Http {
    use std::process::{Command, Stdio};
    let mut c = Command::new("curl");
    c.args(["-sS", "--connect-timeout", "5", "--max-time", "12", "-w", "\n%{http_code}"]);
    if body.is_some() {
        c.args(["-H", "content-type: text/plain", "--data-binary", "@-"]);
    }
    c.arg(url).stdin(if body.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match c.spawn() {
        Ok(x) => x,
        Err(e) => return Http::Fail(format!("curl: {e}")),
    };
    if let (Some(b), Some(mut i)) = (body, child.stdin.take()) {
        let _ = i.write_all(b.as_bytes());
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => return Http::Fail(format!("curl: {e}")),
    };
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", text.as_str()));
    match code.trim() {
        "200" => Http::Ok(body.trim().to_string()),
        "400" | "404" => Http::Missing(body.trim().chars().take(300).collect()),
        c => Http::Fail(format!("HTTP {c} {}", String::from_utf8_lossy(&out.stderr).trim())),
    }
}
type Rpc<T> = std::result::Result<T, (i64, String)>;
const NO_TX: &str = "No such mempool or blockchain transaction";
impl Esplora {
    /// `list`: base URLs separated by commas (`#script` after one that has no lookups by
    /// address), or "public" for the built-in list of BITCOIN_NETWORK.
    pub fn new(list: &str) -> Self {
        let list = if list.trim() == "public" { public_apis(&std::env::var("BITCOIN_NETWORK").unwrap_or_default()) } else { list };
        let backends: Vec<(String, bool)> = list.split(',').map(str::trim).filter(|s| !s.is_empty())
            .map(|s| match s.strip_suffix("#script") {
                Some(b) => (b.trim_end_matches('/').to_string(), true),
                None => (s.trim_end_matches('/').to_string(), false),
            }).collect();
        assert!(!backends.is_empty(), "no chain API given (a list of URLs, or \"public\" on mainnet and signet)");
        let ttl = std::env::var("CHAIN_API_TTL").ok().and_then(|v| v.parse().ok()).unwrap_or(15);
        Esplora { backends, preferred: Default::default(), ttl, cache: Mutex::new(EsploraCache::default()) }
    }
    pub fn names(&self) -> String {
        self.backends.iter().map(|(b, _)| b.as_str()).collect::<Vec<_>>().join(", ")
    }
    /// One request, to the first API that answers. `path` gets whether the API asked looks up by
    /// script hash. A "no" (400/404) from two APIs is the answer; a POST is offered to every one.
    fn ask(&self, path: impl Fn(bool) -> String, body: Option<&str>) -> Rpc<String> {
        self.ask_each(path, body, false)
    }
    /// `every`: a "no" only means that API does not have this route (/v1/... exists on
    /// mempool.space-style APIs alone), so each one is tried.
    fn ask_each(&self, path: impl Fn(bool) -> String, body: Option<&str>, every: bool) -> Rpc<String> {
        use std::sync::atomic::Ordering::Relaxed;
        if self.cache.lock().unwrap().down.is_some_and(|t| t.elapsed().as_secs() < 20) {
            return Err((-1, "no chain API is answering".into()));
        }
        let n = self.backends.len();
        let first = self.preferred.load(Relaxed) % n;
        let (mut missing, mut misses, mut last) = (None, 0, String::new());
        for k in 0..n {
            let i = (first + k) % n;
            let (base, by_script) = &self.backends[i];
            match http(&format!("{base}{}", path(*by_script)), body) {
                Http::Ok(s) => {
                    if k > 0 && misses == 0 {
                        eprintln!("chain API: {base} answers, the ones before it did not ({last})");
                        self.preferred.store(i, Relaxed);
                    }
                    return Ok(s);
                }
                Http::Missing(m) => {
                    misses += 1;
                    let known = m.contains("already");
                    missing.get_or_insert(m);
                    if known || (body.is_none() && !every && misses >= 2) {
                        break;
                    }
                }
                Http::Fail(e) => last = format!("{base}: {e}"),
            }
        }
        match missing {
            Some(m) => Err((-5, m)),
            None => {
                self.cache.lock().unwrap().down = Some(std::time::Instant::now());
                Err((-1, format!("no chain API answered ({last})")))
            }
        }
    }
    fn get(&self, path: &str) -> Rpc<String> {
        self.ask(|_| path.to_string(), None)
    }
    fn json(&self, path: &str) -> RpcResult {
        serde_json::from_str(&self.get(path)?).map_err(|e| (-1, format!("{path}: {e}")))
    }
    fn tip(&self) -> Rpc<u32> {
        if let Some((t, at)) = self.cache.lock().unwrap().tip {
            if at.elapsed().as_secs() < self.ttl {
                return Ok(t);
            }
        }
        let t: u32 = self.get("/blocks/tip/height")?.parse().map_err(|_| (-1, "bad tip".to_string()))?;
        self.cache.lock().unwrap().tip = Some((t, std::time::Instant::now()));
        Ok(t)
    }
    /// 15 headers per request (mempool.space /v1/blocks), rebuilt from their fields and
    /// checked against the hash the API gives. APIs without it are asked header by header.
    fn fill(&self, h: u32) -> Rpc<()> {
        let tip = self.tip()?;
        let top = (h + 14).min(tip);
        let text = self.ask_each(|_| format!("/v1/blocks/{top}"), None, true)?;
        let blocks: Value = serde_json::from_str(&text).map_err(|e| (-1, format!("blocks: {e}")))?;
        let mut c = self.cache.lock().unwrap();
        if c.hash_at.len() > 50_000 {
            c.hash_at.clear();
            c.header.clear();
        }
        for b in blocks.as_array().into_iter().flatten() {
            let field = |k: &str| b[k].as_str().and_then(|x| BlockHash::from_str(x).ok());
            let hdr = Header {
                version: rgb_lib::bitcoin::block::Version::from_consensus(b["version"].as_i64().unwrap_or(0) as i32),
                prev_blockhash: field("previousblockhash").unwrap_or(BlockHash::all_zeros()),
                merkle_root: b["merkle_root"].as_str().and_then(|x| TxMerkleNode::from_str(x).ok()).unwrap_or(TxMerkleNode::all_zeros()),
                time: b["timestamp"].as_u64().unwrap_or(0) as u32,
                bits: CompactTarget::from_consensus(b["bits"].as_u64().unwrap_or(0) as u32),
                nonce: b["nonce"].as_u64().unwrap_or(0) as u32,
            };
            let id = b["id"].as_str().unwrap_or("").to_string();
            let height = b["height"].as_u64().unwrap_or(0) as u32;
            if hdr.block_hash().to_string() != id || height + 6 > tip {
                continue;
            }
            c.hash_at.insert(height, id.clone());
            c.header.insert(id, hex_encode(&serialize(&hdr)));
        }
        Ok(())
    }
    fn tx_hex(&self, txid: &str) -> Rpc<String> {
        if let Some(h) = self.cache.lock().unwrap().tx_hex.get(txid) {
            return Ok(h.clone());
        }
        let hex = match self.get(&format!("/tx/{txid}/hex")) {
            Err((-5, _)) => return Err((-5, NO_TX.into())),
            r => r?,
        };
        let mut c = self.cache.lock().unwrap();
        if c.tx_hex.len() > 2_000 {
            c.tx_hex.clear();
        }
        c.tx_hex.insert(txid.to_string(), hex.clone());
        Ok(hex)
    }
    /// {"confirmed", "block_height", "block_hash"} as the API gives it, or Null for a tx the
    /// network does not know (never seen, or dropped from the mempool).
    fn status(&self, txid: &str) -> RpcResult {
        if let Some((v, at)) = self.cache.lock().unwrap().status.get(txid) {
            if at.is_none_or(|t| t.elapsed().as_secs() < self.ttl) {
                return Ok(v.clone());
            }
        }
        let st = match self.json(&format!("/tx/{txid}")) {
            Ok(v) => v["status"].clone(),
            Err((-5, _)) => Value::Null,
            Err(e) => return Err(e),
        };
        let deep = match st["block_height"].as_u64() {
            Some(h) if st["confirmed"] == true => (self.tip()? as u64).saturating_sub(h) + 1 >= 6,
            _ => false,
        };
        let mut c = self.cache.lock().unwrap();
        if c.status.len() > 20_000 {
            c.status.clear();
            c.first_seen.clear();
        }
        if st["confirmed"] == false {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            c.first_seen.entry(txid.to_string()).or_insert(now);
        }
        c.status.insert(txid.to_string(), (st.clone(), (!deep).then(std::time::Instant::now)));
        Ok(st)
    }
    fn confirmations(&self, st: &Value) -> Rpc<u64> {
        Ok(match st["block_height"].as_u64() {
            Some(h) if st["confirmed"] == true => (self.tip()? as u64).saturating_sub(h) + 1,
            _ => 0,
        })
    }
}
impl Source for Esplora {
    fn rpc(&self, method: &str, p: &[Value]) -> RpcResult {
        let arg = |i: usize| p.get(i).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let verbose = |i: usize| p.get(i).map(|v| v.as_bool() != Some(false) && v.as_u64() != Some(0)).unwrap_or(true);
        match method {
            "getblockcount" => Ok(self.tip()?.into()),
            "getbestblockhash" => Ok(self.get("/blocks/tip/hash")?.into()),
            "getblockhash" => {
                let h = p.first().and_then(|v| v.as_u64()).ok_or((-8, "bad height".to_string()))? as u32;
                // Only blocks 6 deep are remembered: the newest few can still be replaced (a reorg),
                // and the enclave must be told the chain as it is now, so those are asked each time.
                let known = {
                    let c = self.cache.lock().unwrap();
                    c.tip.filter(|(t, _)| h + 6 <= *t).and_then(|_| c.hash_at.get(&h).cloned())
                };
                if let Some(x) = known {
                    return Ok(x.into());
                }
                let tip = self.tip()?;
                if h > tip {
                    return Err((-8, "Block height out of range".into()));
                }
                if h + 6 <= tip {
                    let _ = self.fill(h);
                    if let Some(x) = self.cache.lock().unwrap().hash_at.get(&h).cloned() {
                        return Ok(x.into());
                    }
                }
                if let Some((x, at)) = self.cache.lock().unwrap().recent.get(&h) {
                    if at.elapsed().as_secs() < self.ttl {
                        return Ok(x.clone().into());
                    }
                }
                let x = self.get(&format!("/block-height/{h}"))?;
                let mut c = self.cache.lock().unwrap();
                c.recent.retain(|k, _| k + 12 > tip);
                c.recent.insert(h, (x.clone(), std::time::Instant::now()));
                Ok(x.into())
            }
            "getblockheader" if !verbose(1) => {
                let hash = arg(0);
                let cached = self.cache.lock().unwrap().header.get(&hash).cloned();
                Ok(match cached {
                    Some(x) => x,
                    None => {
                        // a header never changes for its hash (the enclave checks that it hashes to it)
                        let x = self.get(&format!("/block/{hash}/header"))?;
                        self.cache.lock().unwrap().header.insert(hash, x.clone());
                        x
                    }
                }
                .into())
            }
            "getblockheader" | "getblock" => {
                let hash = arg(0);
                let b = self.json(&format!("/block/{hash}"))?;
                let mut v = serde_json::json!({
                    "hash": b["id"], "height": b["height"], "version": b["version"], "merkleroot": b["merkle_root"],
                    "time": b["timestamp"], "mediantime": b["mediantime"], "nonce": b["nonce"],
                    "bits": format!("{:08x}", b["bits"].as_u64().unwrap_or(0)), "previousblockhash": b["previousblockhash"],
                    "nTx": b["tx_count"],
                });
                if method == "getblock" {
                    v["tx"] = self.json(&format!("/block/{hash}/txids"))?;
                }
                Ok(v)
            }
            "getrawtransaction" => {
                let txid = arg(0);
                let hex = self.tx_hex(&txid)?;
                // bitcoind's default here is the raw transaction
                if !p.get(1).is_some_and(|v| v.as_bool() == Some(true) || v.as_u64().is_some_and(|n| n > 0)) {
                    return Ok(hex.into());
                }
                let st = self.status(&txid)?;
                let mut v = serde_json::json!({"txid": txid, "hex": hex, "confirmations": self.confirmations(&st)?});
                if st["confirmed"] == true {
                    v["blockhash"] = st["block_hash"].clone();
                }
                Ok(v)
            }
            // not bitcoind's: what the network knows of a tx, in one answer
            "txstatus" => {
                let txid = arg(0);
                let st = self.status(&txid)?;
                let seen = self.cache.lock().unwrap().first_seen.get(&txid).copied();
                Ok(serde_json::json!({"known": !st.is_null(), "confirmed": st["confirmed"] == true,
                                      "confirmations": self.confirmations(&st)?, "time": seen}))
            }
            "getmempoolentry" => {
                let txid = arg(0);
                let st = self.status(&txid)?;
                if st.is_null() || st["confirmed"] == true {
                    return Err((-5, "Transaction not in mempool".into()));
                }
                Ok(serde_json::json!({"time": self.cache.lock().unwrap().first_seen.get(&txid).copied()}))
            }
            "gettxoutproof" => {
                let txid = p.first().and_then(|a| a[0].as_str()).unwrap_or("").to_string();
                Ok(self.get(&format!("/tx/{txid}/merkleblock-proof"))?.into())
            }
            // an unspent output (the mempool counts, as with bitcoind's include_mempool), else null
            "gettxout" => {
                let (txid, vout) = (arg(0), p.get(1).and_then(|v| v.as_u64()).unwrap_or(0));
                let hex = match self.tx_hex(&txid) {
                    Err((-5, _)) => return Ok(Value::Null),
                    r => r?,
                };
                let tx: Transaction = hex_decode(&hex).ok().and_then(|b| deserialize(&b).ok()).ok_or((-1, "bad transaction from the chain API".to_string()))?;
                let Some(out) = tx.output.get(vout as usize) else { return Ok(Value::Null) };
                let st = self.status(&txid)?;
                if st.is_null() || self.json(&format!("/tx/{txid}/outspend/{vout}"))?["spent"] == true {
                    return Ok(Value::Null);
                }
                Ok(serde_json::json!({"value": out.value.to_sat() as f64 / 1e8, "confirmations": self.confirmations(&st)?,
                                      "scriptPubKey": {"hex": hex_encode(out.script_pubkey.as_bytes())}}))
            }
            // not bitcoind's: the unspent outputs of one address, the mempool included
            "addressutxos" => {
                let addr = arg(0);
                let script = rgb_lib::bitcoin::Address::from_str(&addr).map_err(|e| (-5, format!("{addr}: {e}")))?.assume_checked().script_pubkey();
                let by_hash = hex_encode(&rgb_lib::bitcoin::hashes::sha256::Hash::hash(script.as_bytes()).to_byte_array());
                let text = self.ask(|by_script| if by_script { format!("/scripthash/{by_hash}/utxo") } else { format!("/address/{addr}/utxo") }, None)?;
                let list: Value = serde_json::from_str(&text).map_err(|e| (-1, format!("utxos of {addr}: {e}")))?;
                let mut out = vec![];
                for u in list.as_array().ok_or((-1, format!("utxos of {addr}: not a list")))? {
                    out.push(serde_json::json!({"txid": u["txid"], "vout": u["vout"], "value": u["value"],
                                                "confirmations": self.confirmations(&u["status"])?, "script": hex_encode(script.as_bytes())}));
                }
                Ok(out.into())
            }
            "sendrawtransaction" => {
                let hex = arg(0);
                match self.ask(|_| "/tx".to_string(), Some(&hex)) {
                    Ok(txid) => Ok(txid.into()),
                    // in the mempool or in a block already: sent, as far as the caller cares
                    Err((-5, m)) if m.contains("already") => {
                        let tx: Transaction = hex_decode(&hex).ok().and_then(|b| deserialize(&b).ok()).ok_or((-22, "TX decode failed".to_string()))?;
                        Ok(tx.compute_txid().to_string().into())
                    }
                    Err((-5, m)) => Err((-26, m)),
                    Err(e) => Err(e),
                }
            }
            "getblockchaininfo" => {
                let tip = self.tip()?;
                let chain = match std::env::var("BITCOIN_NETWORK").as_deref() {
                    Ok("mainnet") => "main",
                    Ok("signet") => "signet",
                    _ => "regtest",
                };
                Ok(serde_json::json!({"chain": chain, "blocks": tip, "headers": tip, "initialblockdownload": false}))
            }
            "getnetworkinfo" => Ok(serde_json::json!({"version": 320100, "subversion": "/Satoshi:32.1.0/", "relayfee": 0.00001})),
            "estimatesmartfee" => {
                let cached = self.cache.lock().unwrap().fee.filter(|(_, at)| at.elapsed().as_secs() < 4 * self.ttl).map(|(f, _)| f);
                let sat_vb = match cached {
                    Some(f) => f,
                    None => {
                        let f = match self.ask_each(|_| "/v1/fees/recommended".to_string(), None, true).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
                            Some(f) => f["halfHourFee"].as_f64(),
                            // plain Esplora: sat/vB by confirmation target
                            None => self.json("/fee-estimates").ok().and_then(|f| ["6", "5", "4", "3", "2"].iter().find_map(|k| f[*k].as_f64())),
                        }
                        .ok_or((-1, "no fee estimate from the chain APIs".to_string()))?;
                        self.cache.lock().unwrap().fee = Some((f, std::time::Instant::now()));
                        f
                    }
                };
                Ok(serde_json::json!({"feerate": sat_vb * 1e-5, "blocks": p.first().cloned().unwrap_or(6.into())}))
            }
            "uptime" => Ok(0.into()),
            "getmempoolinfo" => {
                let cached = self.cache.lock().unwrap().mempool.filter(|(_, at)| at.elapsed().as_secs() < self.ttl).map(|(n, _)| n);
                let size = match cached {
                    Some(n) => n,
                    None => {
                        let n = self.json("/mempool")?["count"].as_u64().unwrap_or(0);
                        self.cache.lock().unwrap().mempool = Some((n, std::time::Instant::now()));
                        n
                    }
                };
                Ok(serde_json::json!({"loaded": true, "size": size}))
            }
            _ => Err((-32601, format!("{method} not served by the chain APIs"))),
        }
    }
}
pub fn serve_host_chain(addr: &str, src: Arc<dyn Source>) -> Result<String> {
    wire::serve(
        addr,
        Arc::new(move |req: Value| {
            let params = req["params"].as_array().cloned().unwrap_or_default();
            match src.rpc(req["method"].as_str().unwrap_or(""), &params) {
                Ok(v) => serde_json::json!({"result": v}),
                Err((c, m)) => serde_json::json!({"error": {"code": c, "message": m}}),
            }
        }),
    )
}

/// The enclave side: asks the host over the wire.
pub struct Remote(pub String);
impl Source for Remote {
    fn rpc(&self, method: &str, params: &[Value]) -> RpcResult {
        let v = wire::call_keep(&self.0, &serde_json::json!({"method": method, "params": params})).map_err(|e| (-1, e.to_string()))?;
        if !v["error"].is_null() {
            return Err((v["error"]["code"].as_i64().unwrap_or(-1), v["error"]["message"].as_str().unwrap_or("?").to_string()));
        }
        Ok(v["result"].clone())
    }
}

/// Which chain the enclave follows. Fixed in the image (env BITCOIN_NETWORK in the Dockerfile),
/// so it is part of the measurement.
pub struct Net {
    pub params: Params,
    /// height and hash the enclave trusts without checking; must start a 2016-block period
    pub checkpoint: (u32, &'static str),
    /// depth a tx needs before the enclave believes it
    pub min_conf: u32,
    /// blocks between announcing new code on chain and handing the key over to it
    pub upgrade_delay: u32,
    /// deposits are credited only while the newest block is at most this old (seconds): a host
    /// that hides new blocks cannot keep the enclave on a stale view
    pub max_tip_age: Option<u64>,
    /// the anchor is re-spent every `.0` blocks (heartbeat); at `.1` blocks old, trading stops
    /// until it is. A host can restore an older snapshot only until the anchor it holds is spent
    /// in a block, so this caps how far back any rollback can reach.
    pub heartbeat: (u32, u32),
    /// Sats every BTC deposit pays into the heartbeat fund: about what spending its output costs
    /// later (68 vB at 5 sat/vB). The enclave holds each deposit as its own output, and whoever
    /// withdraws pays for the outputs their withdrawal spends; without this, thousands of tiny
    /// deposits could leave the pool as dust that costs more to move than it holds. A deposit
    /// of this much or less is not taken at all.
    pub deposit_fee: u64,
}
pub fn net() -> Net {
    match std::env::var("BITCOIN_NETWORK").as_deref() {
        Ok(other) if !matches!(other, "mainnet" | "signet" | "regtest") => panic!("BITCOIN_NETWORK must be mainnet, signet or regtest, not {other:?}"),
        Ok("mainnet") => Net {
            params: Params::MAINNET,
            checkpoint: (977_760, "0000000000000000000141189eb49e8b217f8e8dc9871358c4661d9f13f345cc"),
            // about half an hour: undoing 3 blocks means outmining the network for 3 block rewards.
            // The saved floor stays 6 deep whatever this is (floor_mark).
            min_conf: 3,
            // two weeks of blocks (2 x 1,008): time to sell and withdraw, short enough to ship fixes
            upgrade_delay: 2016,
            max_tip_age: Some(3 * 3600),
            heartbeat: (6, 12),
            deposit_fee: 340,
        },
        // the public test network: a trial of the mainnet setup with worthless coins. Its blocks
        // are signed by a known key, not mined: anyone who could sign could feed the enclave
        // blocks, so nothing of value ever goes on signet.
        Ok("signet") => Net {
            params: Params::SIGNET,
            checkpoint: (332_640, "00000005874330b029e85f36e6b8dc72e0618e635151a713de222c1eb2c70ccf"),
            min_conf: 1,
            // short, so a handover can be tried
            upgrade_delay: 1008,
            max_tip_age: Some(3 * 3600),
            heartbeat: (6, 12),
            deposit_fee: 340,
        },
        _ => Net {
            params: Params::REGTEST,
            checkpoint: (0, "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"),
            min_conf: 1,
            // short on regtest only, so the handover itself can be tested
            upgrade_delay: 1008,
            // off on regtest (tests mine in bursts); a test may turn it on to check the stale-tip gate
            max_tip_age: std::env::var("REGTEST_MAX_TIP_AGE").ok().and_then(|v| v.parse().ok()),
            heartbeat: (6, 12),
            // off on regtest (the tests count exact balances); REGTEST_DEPOSIT_FEE turns it on
            deposit_fee: std::env::var("REGTEST_DEPOSIT_FEE").ok().and_then(|v| v.parse().ok()).unwrap_or(0),
        },
    }
}
/// A header may be at most this far ahead of the enclave's clock (consensus: 2 hours).
const MAX_FUTURE_SECS: u64 = 2 * 60 * 60;

pub struct Chain {
    src: Arc<dyn Source>,
    net: Net,
    /// height of headers[0] (the checkpoint)
    base: u32,
    headers: Vec<Header>,
    /// up to 10 headers before the checkpoint, linked to it by hash: for the median-time rule
    prior: Vec<Header>,
    index: HashMap<BlockHash, u32>,
    /// tx count per block, learned from coinbase proofs
    ntx: std::sync::Mutex<HashMap<BlockHash, u32>>,
    /// a block the enclave saw before it last saved its books: after a restart only a chain that
    /// holds it counts, so a host cannot start it on a cheaper chain of its own from the checkpoint
    pub floor: Option<(u32, BlockHash)>,
    pub last_rejection: Option<String>,
}

fn as_hex(v: RpcResult) -> Result<Vec<u8>> {
    let v = v.map_err(|e| anyhow!("host: {}", e.1))?;
    hex_decode(v.as_str().ok_or_else(|| anyhow!("host: not hex"))?)
}

impl Chain {
    pub fn new(src: Arc<dyn Source>) -> Result<Self> {
        Self::with_net(src, net())
    }
    pub fn with_net(src: Arc<dyn Source>, net: Net) -> Result<Self> {
        let (base, hash) = net.checkpoint;
        if !net.params.no_pow_retargeting && base as u64 % net.params.difficulty_adjustment_interval() != 0 {
            bail!("checkpoint must start a difficulty period");
        }
        let h0 = src.rpc("getblockhash", &[base.into()]).map_err(|e| anyhow!("{}", e.1))?;
        let cp: Header = deserialize(&as_hex(src.rpc("getblockheader", &[h0, false.into()]))?)?;
        if cp.block_hash().to_string() != hash {
            bail!("host serves a different chain");
        }
        // the 10 headers before the checkpoint are fixed by it (each hash is in the next header)
        let mut prior = vec![];
        let mut want = cp.prev_blockhash;
        while prior.len() < 10 && base as usize > prior.len() {
            let hdr: Header = deserialize(&as_hex(src.rpc("getblockheader", &[want.to_string().into(), false.into()]))?)?;
            if hdr.block_hash() != want {
                bail!("host returned a header that does not link to the checkpoint");
            }
            want = hdr.prev_blockhash;
            prior.insert(0, hdr);
        }
        let mut c = Chain { src, net, base, headers: vec![cp], prior, index: HashMap::new(), ntx: Default::default(), floor: None, last_rejection: None };
        c.index.insert(cp.block_hash(), base);
        c.sync()?;
        Ok(c)
    }
    pub fn tip(&self) -> u32 {
        self.base + self.headers.len() as u32 - 1
    }
    /// Seconds since the newest verified block was made (by its own timestamp).
    pub fn tip_age(&self) -> Option<u64> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        Some(now.saturating_sub(self.header(self.tip())?.time as u64))
    }
    pub fn net(&self) -> &Net {
        &self.net
    }
    pub fn min_conf(&self) -> u32 {
        self.net.min_conf
    }
    /// Verified header at height `h`.
    pub fn header(&self, h: u32) -> Option<&Header> {
        self.headers.get(h.checked_sub(self.base)? as usize)
    }
    pub fn source(&self) -> &dyn Source {
        &*self.src
    }
    fn host_header(&self, h: u32) -> Result<Header> {
        let hash = self.src.rpc("getblockhash", &[h.into()]).map_err(|e| anyhow!("{}", e.1))?;
        Ok(deserialize(&as_hex(self.src.rpc("getblockheader", &[hash, false.into()]))?)?)
    }
    /// Header at `h` as seen from a candidate branch that leaves our chain after `fork`.
    fn seen(&self, h: u32, fork: u32, branch: &[Header]) -> Option<Header> {
        if h > fork {
            return branch.get((h - fork - 1) as usize).copied();
        }
        if h >= self.base {
            return self.header(h).copied();
        }
        let back = (self.base - h) as usize;
        self.prior.len().checked_sub(back).map(|i| self.prior[i])
    }
    /// Consensus checks for the header at height `h`: links, carries the difficulty the rules
    /// demand at this height, has that much work, and has a sane timestamp.
    fn check(&self, hdr: &Header, h: u32, fork: u32, branch: &[Header]) -> std::result::Result<(), String> {
        let prev = self.seen(h - 1, fork, branch).ok_or("no previous header")?;
        if hdr.prev_blockhash != prev.block_hash() {
            return Err("does not link to the previous header".into());
        }
        let p = &self.net.params;
        let interval = p.difficulty_adjustment_interval() as u32;
        let want = if p.no_pow_retargeting || h % interval != 0 {
            prev.bits
        } else {
            let first = self.seen(h - interval, fork, branch).ok_or("period start unknown")?;
            CompactTarget::from_header_difficulty_adjustment(first, prev, p)
        };
        if hdr.bits != want {
            return Err(format!("difficulty bits {:#x}, the rules demand {:#x}", hdr.bits.to_consensus(), want.to_consensus()));
        }
        hdr.validate_pow(hdr.target()).map_err(|_| "proof of work is invalid".to_string())?;
        let mut times: Vec<u32> = (1..=11).filter_map(|k| h.checked_sub(k).and_then(|x| self.seen(x, fork, branch))).map(|x| x.time).collect();
        times.sort_unstable();
        if let Some(mtp) = times.get(times.len() / 2) {
            if hdr.time <= *mtp {
                return Err(format!("time {} is not after the median of the last 11 blocks ({mtp})", hdr.time));
            }
        }
        if hdr.time as u64 > super::attest::now() + MAX_FUTURE_SECS {
            return Err(format!("time {} is more than 2 hours in the future", hdr.time));
        }
        Ok(())
    }
    /// Pull new headers. Keeps only headers that pass `check`; switches to another branch only
    /// if it carries more total work than what it replaces.
    pub fn sync(&mut self) -> Result<()> {
        let n = self.src.rpc("getblockcount", &[]).map_err(|e| anyhow!("{}", e.1))?.as_u64().unwrap_or(0) as u32;
        if n < self.base {
            // the host's node is behind our checkpoint (still syncing, or lying): nothing to learn
            return Ok(());
        }
        let mut fork = self.tip().min(n);
        while fork > self.base && self.host_header(fork)?.block_hash() != self.header(fork).unwrap().block_hash() {
            fork -= 1;
        }
        let mut branch: Vec<Header> = vec![];
        for h in fork + 1..=n {
            let hdr = self.host_header(h)?;
            if let Err(e) = self.check(&hdr, h, fork, &branch) {
                self.last_rejection = Some(format!("header at height {h} rejected: {e}"));
                break;
            }
            branch.push(hdr);
        }
        let old_work = self.headers[(fork - self.base) as usize + 1..].iter().fold(Work::from_be_bytes([0; 32]), |w, x| w + x.work());
        let new_work = branch.iter().fold(Work::from_be_bytes([0; 32]), |w, x| w + x.work());
        if !branch.is_empty() && new_work > old_work {
            for old in self.headers.drain((fork - self.base) as usize + 1..) {
                self.index.remove(&old.block_hash());
            }
            for hdr in branch {
                self.index.insert(hdr.block_hash(), self.base + self.headers.len() as u32);
                self.headers.push(hdr);
            }
        }
        Ok(())
    }
    /// The tx and its height, only with a merkle proof against a verified header at least
    /// min_conf deep.
    pub fn proven(&self, txid: Txid) -> Option<(u32, Transaction, Value)> {
        if let Some(age) = self.net.max_tip_age {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
            if self.header(self.tip())?.time as u64 + age < now {
                return None;
            }
        }
        let p = self.included(txid)?;
        (self.tip() - p.0 + 1 >= self.net.min_conf).then_some(p)
    }
    /// Height of the block that holds `txid` in our verified chain, at any depth (for bookkeeping
    /// only: what still waits in the mempool; never for crediting anything).
    pub fn mined(&self, txid: Txid) -> Option<u32> {
        self.included(txid).map(|p| p.0)
    }
    /// The block's tx count, from a proof of its coinbase: a real coinbase can only sit at the far
    /// left of a tree of the true depth, so this pins the depth every other proof must have (a
    /// 64-byte tx could otherwise pass as an inner node and a fake tx as a leaf below it).
    fn tx_count(&self, bh: BlockHash, h: u32) -> Option<u32> {
        if let Some(n) = self.ntx.lock().unwrap().get(&bh) {
            return Some(*n);
        }
        let blk = self.src.rpc("getblock", &[bh.to_string().into(), 1.into()]).ok()?;
        let cb = Txid::from_str(blk["tx"].get(0)?.as_str()?).ok()?;
        let info = self.src.rpc("getrawtransaction", &[cb.to_string().into(), true.into(), bh.to_string().into()]).ok()?;
        let tx: Transaction = deserialize(&hex_decode(info["hex"].as_str()?).ok()?).ok()?;
        if tx.compute_txid() != cb || !tx.is_coinbase() {
            return None;
        }
        let proof = self.src.rpc("gettxoutproof", &[serde_json::json!([cb.to_string()]), bh.to_string().into()]).ok()?;
        let mb: MerkleBlock = deserialize(&hex_decode(proof.as_str()?).ok()?).ok()?;
        if Some(&mb.header) != self.header(h) {
            return None;
        }
        let (mut matches, mut idx) = (vec![], vec![]);
        mb.extract_matches(&mut matches, &mut idx).ok()?;
        if matches != [cb] || idx != [0] {
            return None;
        }
        let n = mb.txn.num_transactions();
        self.ntx.lock().unwrap().insert(bh, n);
        Some(n)
    }
    /// The floor to save now: a block deep enough that no honest reorg removes it, never lower
    /// than the floor already held.
    pub fn floor_mark(&self) -> Option<(u32, BlockHash)> {
        // a chain that does not hold the floor we have (a fork the host serves) never moves it:
        // otherwise a rollback that saves and reloads the state would carry the floor onto the fork
        if let Some((h, hash)) = self.floor {
            if self.header(h).map(|x| x.block_hash()) != Some(hash) {
                return self.floor;
            }
        }
        let h = self.tip().checked_sub(self.net.min_conf.max(6))?;
        let mark = (h >= self.base).then(|| (h, self.header(h).unwrap().block_hash()));
        match (mark, self.floor) {
            (Some(m), Some(f)) if f.0 > m.0 => Some(f),
            (Some(m), _) => Some(m),
            (None, f) => f,
        }
    }
    fn included(&self, txid: Txid) -> Option<(u32, Transaction, Value)> {
        if let Some((h, hash)) = self.floor {
            if self.header(h).map(|x| x.block_hash()) != Some(hash) {
                return None;
            }
        }
        let info = self.src.rpc("getrawtransaction", &[txid.to_string().into(), true.into()]).ok()?;
        let tx: Transaction = deserialize(&hex_decode(info["hex"].as_str()?).ok()?).ok()?;
        if tx.compute_txid() != txid {
            return None;
        }
        let bh = BlockHash::from_str(info["blockhash"].as_str()?).ok()?;
        let h = *self.index.get(&bh)?;
        let proof = self.src.rpc("gettxoutproof", &[serde_json::json!([txid.to_string()]), bh.to_string().into()]).ok()?;
        let mb: MerkleBlock = deserialize(&hex_decode(proof.as_str()?).ok()?).ok()?;
        if Some(&mb.header) != self.header(h) {
            return None;
        }
        let (mut matches, mut idx) = (vec![], vec![]);
        mb.extract_matches(&mut matches, &mut idx).ok()?; // also checks the root against the header
        if !matches.contains(&txid) || Some(mb.txn.num_transactions()) != self.tx_count(bh, h) {
            return None;
        }
        Some((h, tx, info))
    }
    /// The tx itself, checked against its id.
    pub fn raw_tx(&self, txid: Txid) -> Result<Transaction> {
        let tx: Transaction = deserialize(&as_hex(self.src.rpc("getrawtransaction", &[txid.to_string().into()]))?)?;
        if tx.compute_txid() != txid {
            bail!("host returned a different tx");
        }
        Ok(tx)
    }

    /// One Esplora GET from rgb-lib (RGB 0.11.1 builds reach the chain this way), answered from
    /// verified data only: block hashes from verified headers, a tx only when it hashes to the
    /// asked id, "confirmed" only with a merkle proof against a verified header, deep enough.
    fn esplora(&mut self, path: &str) -> (u16, &'static str, Vec<u8>) {
        let text = |s: String| (200, "text/plain", s.into_bytes());
        let not_found = || (404, "text/plain", b"not found".to_vec());
        if let Err(e) = self.sync() {
            return (503, "text/plain", e.to_string().into_bytes());
        }
        let txid = |s: &str| Txid::from_str(s).ok();
        let parts: Vec<&str> = path.split('?').next().unwrap_or("").trim_start_matches('/').split('/').collect();
        match parts.as_slice() {
            ["blocks", "tip", "height"] => text(self.tip().to_string()),
            ["blocks", "tip", "hash"] => text(self.headers.last().unwrap().block_hash().to_string()),
            // genesis is a constant of the network (rgb-lib asks for it to check the chain)
            ["block-height", "0"] => text(rgb_lib::bitcoin::constants::genesis_block(&self.net.params).block_hash().to_string()),
            ["block-height", h] => match h.parse::<u32>().ok().and_then(|h| self.header(h)) {
                Some(hdr) => text(hdr.block_hash().to_string()),
                None => not_found(),
            },
            ["block", hash, "header"] => match BlockHash::from_str(hash).ok().and_then(|b| self.index.get(&b).copied()).and_then(|h| self.header(h)) {
                Some(hdr) => text(hex_encode(&serialize(hdr))),
                None => not_found(),
            },
            ["tx", id, "raw"] => match txid(id).and_then(|t| self.raw_tx(t).ok()) {
                Some(tx) => (200, "application/octet-stream", serialize(&tx)),
                None => not_found(),
            },
            ["tx", id, "status"] => {
                let Some(t) = txid(id) else { return not_found() };
                let v = match self.proven(t) {
                    Some((h, _, _)) => {
                        let hdr = self.header(h).unwrap();
                        serde_json::json!({"confirmed": true, "block_height": h, "block_hash": hdr.block_hash().to_string(), "block_time": hdr.time})
                    }
                    None => serde_json::json!({"confirmed": false}),
                };
                (200, "application/json", v.to_string().into_bytes())
            }
            // fees are the host's business: the enclave never builds a tx from rgb-lib's estimate
            ["fee-estimates"] => (200, "application/json", b"{}".to_vec()),
            _ => {
                eprintln!("   [enclave esplora] refused unknown path {path}");
                (404, "text/plain", format!("{path} not available inside the enclave").into_bytes())
            }
        }
    }
    /// One JSON-RPC call from rgb-lib, answered from verified data only.
    fn answer(&mut self, method: &str, p: &[Value]) -> RpcResult {
        let not_found = || Err((-5, "No such mempool or blockchain transaction".to_string()));
        self.sync().map_err(|e| (-1, e.to_string()))?;
        let at = |hash: &str| BlockHash::from_str(hash).ok().and_then(|b| self.index.get(&b).copied());
        match method {
            "getblockcount" => Ok(self.tip().into()),
            "getbestblockhash" => Ok(self.headers.last().unwrap().block_hash().to_string().into()),
            // genesis is a constant of the network (rgb-lib asks for it to check the chain)
            "getblockhash" if p[0].as_u64() == Some(0) => {
                Ok(rgb_lib::bitcoin::constants::genesis_block(&self.net.params).block_hash().to_string().into())
            }
            "getblockhash" => match u32::try_from(p[0].as_u64().unwrap_or(u64::MAX)).ok().and_then(|h| self.header(h)) {
                Some(hdr) => Ok(hdr.block_hash().to_string().into()),
                None => Err((-8, "Block height out of range".into())),
            },
            "getblockheader" | "getblock" => {
                let Some(h) = at(p[0].as_str().unwrap_or("")) else {
                    return Err((-5, "Block not found".into()));
                };
                let hdr = *self.header(h).unwrap();
                if method == "getblockheader" && p.get(1).and_then(|v| v.as_bool()) == Some(false) {
                    return Ok(hex_encode(&serialize(&hdr)).into());
                }
                let mut v = self.src.rpc(method, p)?;
                if v["hash"].as_str() != Some(&hdr.block_hash().to_string()) {
                    return Err((-1, "host answered for another block".into()));
                }
                if method == "getblock" {
                    let txids: Option<Vec<Txid>> =
                        v["tx"].as_array().map(|a| a.iter().filter_map(|t| t.as_str().and_then(|s| Txid::from_str(s).ok())).collect());
                    let root = txids.and_then(|t| {
                        rgb_lib::bitcoin::merkle_tree::calculate_root(t.into_iter().map(|t| TxMerkleNode::from_raw_hash(t.to_raw_hash())))
                    });
                    if root != Some(hdr.merkle_root) {
                        return Err((-1, "block tx list does not match the verified header".into()));
                    }
                }
                v["height"] = h.into();
                v["confirmations"] = (self.tip() - h + 1).into();
                v["nextblockhash"] = self.header(h + 1).map(|n| n.block_hash().to_string()).into();
                Ok(v)
            }
            "getrawtransaction" => {
                let Some(txid) = p[0].as_str().and_then(|s| Txid::from_str(s).ok()) else { return not_found() };
                if p.get(1).and_then(|v| v.as_bool()) != Some(true) {
                    return self.raw_tx(txid).map(|t| hex_encode(&serialize(&t)).into()).or_else(|_| not_found());
                }
                let Some((h, _, mut v)) = self.proven(txid) else { return not_found() };
                let hdr = *self.header(h).unwrap();
                v["blockhash"] = hdr.block_hash().to_string().into();
                v["confirmations"] = (self.tip() - h + 1).into();
                v["blocktime"] = hdr.time.into();
                v["time"] = hdr.time.into();
                v["in_active_chain"] = true.into();
                Ok(v)
            }
            "getindexinfo" => Ok(serde_json::json!({"txindex": {"synced": true, "best_block_height": self.tip()}})),
            "getblockchaininfo" | "getnetworkinfo" | "estimatesmartfee" | "uptime" | "getmempoolinfo" => self.src.rpc(method, p),
            _ => {
                eprintln!("   [enclave rpc] refused unknown method {method}");
                Err((-32601, format!("method {method} not available inside the enclave")))
            }
        }
    }
}

fn handle_http(stream: std::net::TcpStream, chain: &Mutex<Chain>) -> Result<()> {
    let mut r = BufReader::new(stream.try_clone()?);
    let mut w = stream;
    loop {
        let mut len = 0usize;
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let mut first = line.split_whitespace();
        let (method, path) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("/").to_string());
        loop {
            line.clear();
            r.read_line(&mut line)?;
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse()?;
            }
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body)?;
        if method == "GET" {
            let (code, ty, out) = chain.lock().unwrap().esplora(&path);
            let reason = match code { 200 => "OK", 404 => "Not Found", _ => "Service Unavailable" };
            write!(w, "HTTP/1.1 {code} {reason}\r\nContent-Type: {ty}\r\nContent-Length: {}\r\n\r\n", out.len())?;
            w.write_all(&out)?;
            continue;
        }
        let req: Value = serde_json::from_slice(&body)?;
        let one = |q: &Value| {
            let params = q["params"].as_array().cloned().unwrap_or_default();
            match chain.lock().unwrap().answer(q["method"].as_str().unwrap_or(""), &params) {
                Ok(v) => serde_json::json!({"result": v, "error": null, "id": q["id"]}),
                Err((code, msg)) => serde_json::json!({"result": null, "error": {"code": code, "message": msg}, "id": q["id"]}),
            }
        };
        let resp = match &req {
            Value::Array(a) => Value::Array(a.iter().map(one).collect()),
            q => one(q),
        }
        .to_string();
        write!(w, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp}", resp.len())?;
    }
}

/// Endpoint inside the enclave, backed by verified headers. Returns its URL.
pub fn serve_verified(chain: Arc<Mutex<Chain>>) -> Result<String> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", l.local_addr()?);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let c = chain.clone();
            std::thread::spawn(move || handle_http(s, &c));
        }
    });
    Ok(url)
}
