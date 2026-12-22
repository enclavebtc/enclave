//! The code that runs inside the enclave. It holds the pool key and nothing outside can read it.
//! Its only inputs are the commands below; none of them moves pool funds except a trade that
//! keeps x*y=k, and none of them reveals the key except `replica_export`, which hands it only to
//! an enclave that proves it runs this exact code.
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key as AeadKey, Nonce,
};
use rgb_lib::bitcoin::{
    absolute::LockTime,
    consensus::serialize,
    hashes::{sha256, Hash},
    psbt::Psbt,
    secp256k1::{ecdh::SharedSecret, PublicKey, Secp256k1, SecretKey},
    transaction::Version,
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
};
use rgb_lib::wallet::{Online, Wallet};
use rgb_lib::{ConsignmentExt, ContractId, FileContent as _, RgbTransfer};
use serde_json::{json, Value};

use super::attest::{self, Platform};
use super::chain::{self, Chain, Remote};
use super::util::*;

mod exchange;

#[derive(Clone)]
pub struct PoolState {
    pub outpoint: OutPoint,
    pub sats: u64,
    pub tokens: u64,
    /// RGB history (consignment) proving `tokens` on `outpoint`, and its blinding
    pub history: Vec<u8>,
    pub blinding: u64,
}
impl PoolState {
    fn to_json(&self) -> Value {
        json!({"outpoint": self.outpoint.to_string(), "sats": self.sats, "tokens": self.tokens,
               "history": hex_encode(&self.history), "blinding": self.blinding})
    }
    fn from_json(v: &Value) -> Result<Self> {
        Ok(PoolState {
            outpoint: OutPoint::from_str(v["outpoint"].as_str().context("outpoint")?)?,
            sats: v["sats"].as_u64().context("sats")?,
            tokens: v["tokens"].as_u64().context("tokens")?,
            history: hex_decode(v["history"].as_str().context("history")?)?,
            blinding: v["blinding"].as_u64().context("blinding")?,
        })
    }
}

struct Pending {
    txid: Txid,
    state: PoolState,
    ours: bool, // colored by this enclave (its stash already knows the transition)
}

pub struct Enclave {
    dir: String,
    platform: Platform,
    key: Option<Key>,
    chain: Arc<Mutex<Chain>>,
    wallet: Wallet,
    online: Online,
    contract_id: Option<ContractId>,
    pool: Option<PoolState>,
    pending: Vec<Pending>,
    n: u32,
    challenge: Option<String>,
    replica_eph: Option<SecretKey>,
    ex: exchange::Ledger,
}

fn s(v: &Value, k: &str) -> Result<String> {
    Ok(v[k].as_str().ok_or_else(|| anyhow!("missing {k}"))?.to_string())
}
fn u(v: &Value, k: &str) -> Result<u64> {
    v[k].as_u64().ok_or_else(|| anyhow!("missing {k}"))
}
fn aead_key(shared: &SharedSecret) -> AeadKey {
    let mut b = shared.secret_bytes().to_vec();
    b.extend_from_slice(b"pool-replica-v1");
    *AeadKey::from_slice(sha256::Hash::hash(&b).as_byte_array())
}

impl Enclave {
    pub fn boot(dir: &str, chain_addr: &str, platform: Platform) -> Result<Self> {
        let chain = Arc::new(Mutex::new(Chain::new(Arc::new(Remote(chain_addr.to_string())))?));
        // rgb-lib inside the enclave reads the chain only through the verifying endpoint
        let url = chain::serve_verified(chain.clone())?;
        let mut wallet = new_wallet(&format!("{dir}/wallet"))?;
        let online = wallet.go_online(online_opts_at(&url))?;
        Ok(Enclave {
            dir: dir.into(),
            platform,
            key: None,
            chain,
            wallet,
            online,
            contract_id: None,
            pool: None,
            pending: vec![],
            n: 0,
            challenge: None,
            replica_eph: None,
            ex: Default::default(),
        })
    }

    /// Entry point for every command from the host.
    pub fn handle(&mut self, req: Value) -> Value {
        match self.dispatch(&req) {
            Ok(v) => v,
            Err(e) => json!({"error": e.to_string()}),
        }
    }

    fn dispatch(&mut self, r: &Value) -> Result<Value> {
        match r["cmd"].as_str().unwrap_or("") {
            "info" => {
                let mut c = self.chain.lock().unwrap();
                let _ = c.sync();
                // where random bytes come from here (asks for some, so the answer is about now)
                let _ = random_bytes::<8>();
                let random = random_source();
                Ok(json!({"measurement": self.platform.measurement(), "signed": self.platform.signed(), "tip": c.tip(),
                          "pool_pubkey": self.key.as_ref().map(|k| k.pk.to_string()),
                          "random": random}))
            }
            "new_key" => {
                if self.key.is_some() {
                    bail!("refused: key already exists");
                }
                self.key = Some(Key::from_secret(SecretKey::from_slice(&random_bytes::<32>())?));
                Ok(json!({"pool_pubkey": self.key.as_ref().unwrap().pk.to_string()}))
            }
            // the gateway asks without Intel's TCB data and attaches its own copy: the fetch would
            // otherwise run here, with every trade and withdrawal waiting behind it
            "attest" if r["collateral"] == false => {
                let pool_pk = self.key.as_ref().map(|k| k.pk.to_bytes().to_vec());
                self.platform.document_with(s(r, "nonce")?.as_bytes(), None, pool_pk, false)
            }
            "attest" => self.attest(&s(r, "nonce")?, None),
            // the old single-pool commands sign with the same key as the exchange, outside its books:
            // only the legacy test harness turns them on (LEGACY_POOL=1 is never set in the image)
            "adopt_pool" | "state" | "quote_buy" | "quote_sell" | "follow" if std::env::var("LEGACY_POOL").as_deref() != Ok("1") => {
                bail!("refused: the single-pool commands are off in this build")
            }
            "adopt_pool" => self.adopt_pool(r),
            "state" => {
                self.sync()?;
                let p = self.pool.as_ref().context("no pool")?;
                Ok(json!({"outpoint": p.outpoint.to_string(), "sats": p.sats, "tokens": p.tokens}))
            }
            "quote_buy" => self.quote_buy(r),
            "quote_sell" => self.quote_sell(r),
            "follow" => self.follow(r),
            "replica_challenge" => {
                let n = hex_encode(&random_bytes::<32>());
                self.challenge = Some(n.clone());
                Ok(json!({"nonce": n}))
            }
            "replica_offer" => self.replica_offer(r),
            "replica_export" => self.replica_export(r),
            "replica_import" => self.replica_import(r),
            c if c.starts_with("ex_") => self.ex_dispatch(c, r),
            c => bail!("unknown command {c}"),
        }
    }

    // ---------- attestation ----------

    /// Attestation document binding `nonce`, an optional one-time key, and the pool key (user_data).
    /// On Nitro it is signed through the AWS Nitro root and carries PCR0..2; see attest.rs.
    fn attest(&self, nonce: &str, eph_pub: Option<String>) -> Result<Value> {
        let eph = eph_pub.map(|h| hex_decode(&h)).transpose()?;
        let pool_pk = self.key.as_ref().map(|k| k.pk.to_bytes().to_vec());
        self.platform.document(nonce.as_bytes(), eph, pool_pk)
    }
    /// The peer must be signed the same way we are (Nitro only trusts Nitro), run the same code
    /// (same PCR0..2), and answer our fresh nonce. Returns its one-time key.
    fn verify_peer(&self, doc: &Value, nonce: &str) -> Result<PublicKey> {
        let v = attest::verify(doc, attest::now())?;
        if v.signed != self.platform.signed() {
            bail!("refused: attestation not signed the way ours is");
        }
        if v.measurement != self.platform.measurement() {
            bail!("refused: the other enclave runs different code (measurement {}..)", &v.measurement[..16.min(v.measurement.len())]);
        }
        if v.nonce != nonce.as_bytes() {
            bail!("refused: attestation is not fresh (nonce mismatch)");
        }
        Ok(PublicKey::from_slice(&v.public_key.context("no one-time key in attestation")?)?)
    }

    // ---------- chain helpers ----------

    fn proven(&self, txid: Txid) -> Option<Transaction> {
        let mut c = self.chain.lock().unwrap();
        c.sync().ok()?;
        c.proven(txid).map(|(_, tx, _)| tx)
    }
    /// In a block of our verified chain, at any depth.
    fn mined(&self, txid: Txid) -> bool {
        let mut c = self.chain.lock().unwrap();
        let _ = c.sync();
        c.mined(txid).is_some()
    }
    fn raw_tx(&self, txid: Txid) -> Result<Transaction> {
        self.chain.lock().unwrap().raw_tx(txid)
    }
    /// Asked of the host. A lie here only makes the trade tx invalid, it cannot move funds.
    fn host_says_unspent(&self, op: &OutPoint) -> bool {
        let c = self.chain.lock().unwrap();
        matches!(c.source().rpc("gettxout", &[op.txid.to_string().into(), op.vout.into()]), Ok(v) if !v.is_null())
    }
    fn file(&mut self, bytes: &[u8]) -> Result<String> {
        self.n += 1;
        let f = format!("{}/in{}.rgb", self.dir, self.n);
        std::fs::write(&f, bytes)?;
        Ok(f)
    }
    /// Validate an RGB history against the verified chain and return the tokens it puts on `op`.
    fn absorb(&mut self, history: &[u8], op: OutPoint, blinding: u64) -> Result<u64> {
        let f = self.file(history)?;
        let consignment = RgbTransfer::load_file(&f).map_err(|e| anyhow!("{e:?}"))?;
        let cid = consignment.contract_id();
        if self.contract_id.is_some_and(|c| c != cid) {
            bail!("refused: tokens are from a different contract, not this pool's coin");
        }
        let (_, got, _) = self
            .wallet
            .accept_transfer_consignment(self.online.clone(), f.into(), op.txid.to_string(), op.vout, blinding)
            .map_err(|e| anyhow!("refused: token history fails against the verified chain ({e})"))?;
        self.contract_id.get_or_insert(cid);
        Ok(fungible(&got))
    }

    // ---------- pool ----------

    fn adopt_pool(&mut self, r: &Value) -> Result<Value> {
        let key = self.key.as_ref().context("no key")?;
        if self.pool.is_some() {
            bail!("refused: pool already exists");
        }
        let op = OutPoint::from_str(&s(r, "outpoint")?)?;
        let tx = self.proven(op.txid).context("refused: liquidity tx not proven in the verified chain")?;
        let txo = tx.output.get(op.vout as usize).context("no such output")?.clone();
        if txo.script_pubkey != key.script() {
            bail!("refused: output is not locked to the enclave key");
        }
        let history = hex_decode(&s(r, "history")?)?;
        let blinding = u(r, "blinding")?;
        let tokens = self.absorb(&history, op, blinding)?;
        if tokens == 0 {
            bail!("refused: no tokens on the pool output");
        }
        self.pool = Some(PoolState { outpoint: op, sats: txo.value.to_sat(), tokens, history, blinding });
        Ok(json!({"sats": txo.value.to_sat(), "tokens": tokens}))
    }

    /// The pool moves only when one of the known quotes is proven in the verified chain.
    fn sync(&mut self) -> Result<()> {
        let Some(i) = self.pending.iter().position(|p| self.proven(p.txid).is_some()) else { return Ok(()) };
        let p = self.pending.swap_remove(i);
        if !p.ours {
            // a quote signed by another replica: learn its RGB transition from the history
            let got = self.absorb(&p.state.history, p.state.outpoint, p.state.blinding)?;
            if got != p.state.tokens {
                bail!("replica quote history does not match its state");
            }
        }
        self.pool = Some(p.state);
        self.pending.clear();
        Ok(())
    }

    /// Adopt a confirmed trade signed by another replica of this enclave.
    fn follow(&mut self, r: &Value) -> Result<Value> {
        self.sync()?;
        let pool = self.pool.clone().context("no pool")?;
        let txid = Txid::from_str(&s(r, "txid")?)?;
        let tx = self.proven(txid).context("refused: trade not proven in the verified chain")?;
        let key = self.key.as_ref().context("no key")?;
        if tx.input.first().map(|i| i.previous_output) != Some(pool.outpoint) || tx.output.first().map(|o| &o.script_pubkey) != Some(&key.script()) {
            bail!("refused: tx does not spend the pool into the pool");
        }
        let op = OutPoint::new(txid, 0);
        let history = hex_decode(&s(r, "history")?)?;
        let blinding = u(r, "blinding")?;
        let tokens = self.absorb(&history, op, blinding)?;
        let sats = tx.output[0].value.to_sat();
        self.pool = Some(PoolState { outpoint: op, sats, tokens, history, blinding });
        self.pending.clear();
        Ok(json!({"sats": sats, "tokens": tokens}))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(&mut self, tx: Transaction, prevouts: Vec<TxOut>, tokens_map: HashMap<u32, u64>, new_sats: u64, new_tokens: u64, tokens: u64, sats: u64) -> Result<Value> {
        let pool = self.pool.clone().unwrap();
        let contract_id = self.contract_id.unwrap();
        let mut psbt = Psbt::from_unsigned_tx(tx)?;
        for (i, p) in prevouts.into_iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(p);
        }
        let blinding = random_u64();
        let transfers = self.wallet.color_psbt_and_consume(&mut psbt, coloring(contract_id, tokens_map.clone(), blinding))?;
        self.n += 1;
        let f = format!("{}/trade{}.rgb", self.dir, self.n);
        transfers[0].save_file(&f)?;
        let history = std::fs::read(&f)?;
        let mut tx = psbt.unsigned_tx.clone();

        let key = self.key.as_ref().unwrap();
        let out0 = &tx.output[0];
        let k_old = pool.sats as u128 * pool.tokens as u128;
        let k_new = new_sats as u128 * new_tokens as u128;
        if out0.script_pubkey != key.script()
            || out0.value.to_sat() != new_sats
            || tokens_map.get(&0) != Some(&new_tokens)
            || k_new < k_old
            || tx.input[0].previous_output != pool.outpoint
        {
            bail!("refused: tx would break the pool invariant");
        }
        tx.input[0].witness = key.sign(&tx, 0, pool.sats);
        let txid = tx.compute_txid();
        let state = PoolState { outpoint: OutPoint::new(txid, 0), sats: new_sats, tokens: new_tokens, history: history.clone(), blinding };
        self.pending.push(Pending { txid, state, ours: true });
        Ok(json!({"tx": hex_encode(&serialize(&tx)), "history": hex_encode(&history), "blinding": blinding,
                  "tokens": tokens, "sats": sats}))
    }

    fn quote_buy(&mut self, r: &Value) -> Result<Value> {
        self.sync()?;
        let pool = self.pool.clone().context("no pool")?;
        let pay = u(r, "pay_sats")?;
        let (x, y) = (pool.sats as u128, pool.tokens as u128);
        let eff = pay as u128 * (10_000 - FEE_BPS) / 10_000;
        let dy = (y * eff / (x + eff)) as u64;
        let min = r["min_tokens"].as_u64().unwrap_or(0);
        if dy == 0 || dy < min {
            bail!("refused: x*y=k gives {dy} tokens, trader wants at least {min}");
        }
        let key_script = self.key.as_ref().context("no key")?.script();
        let mut prevouts = vec![TxOut { value: Amount::from_sat(pool.sats), script_pubkey: key_script.clone() }];
        let mut inputs = vec![];
        let mut in_total = 0u64;
        for op in r["inputs"].as_array().context("inputs")? {
            let op = OutPoint::from_str(op.as_str().context("input")?)?;
            if op == pool.outpoint || !self.host_says_unspent(&op) {
                bail!("refused: bad trader input {op}");
            }
            let o = self.raw_tx(op.txid)?.output.get(op.vout as usize).context("no such output")?.clone();
            in_total += o.value.to_sat();
            prevouts.push(o);
            inputs.push(op);
        }
        let change = in_total.checked_sub(pay + SEAL_SATS + TX_FEE).context("refused: trader inputs too small")?;
        let token_script = ScriptBuf::from_bytes(hex_decode(&s(r, "token_script")?)?);
        let change_script = ScriptBuf::from_bytes(hex_decode(&s(r, "change_script")?)?);
        let (new_sats, new_tokens) = (pool.sats + pay, pool.tokens - dy);
        let mut input = vec![TxIn { previous_output: pool.outpoint, sequence: Sequence::MAX, ..Default::default() }];
        input.extend(inputs.iter().map(|op| TxIn { previous_output: *op, sequence: Sequence::MAX, ..Default::default() }));
        let mut output = vec![
            TxOut { value: Amount::from_sat(new_sats), script_pubkey: key_script },
            TxOut { value: Amount::from_sat(SEAL_SATS), script_pubkey: token_script },
        ];
        if change >= DUST {
            output.push(TxOut { value: Amount::from_sat(change), script_pubkey: change_script });
        }
        output.push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([]) });
        let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output };
        self.finish(tx, prevouts, HashMap::from([(0, new_tokens), (1, dy)]), new_sats, new_tokens, dy, pay)
    }

    fn quote_sell(&mut self, r: &Value) -> Result<Value> {
        self.sync()?;
        let pool = self.pool.clone().context("no pool")?;
        let token_utxo = OutPoint::from_str(&s(r, "token_utxo")?)?;
        if token_utxo == pool.outpoint || !self.host_says_unspent(&token_utxo) {
            bail!("refused: token UTXO already spent");
        }
        let dy = self.absorb(&hex_decode(&s(r, "history")?)?, token_utxo, u(r, "blinding")?)?;
        if dy == 0 {
            bail!("refused: the history shows 0 tokens on {token_utxo}");
        }
        if self.proven(token_utxo.txid).is_none() {
            bail!("refused: the token UTXO's tx is not proven in the verified chain");
        }
        let (x, y) = (pool.sats as u128, pool.tokens as u128);
        let eff = dy as u128 * (10_000 - FEE_BPS) / 10_000;
        let dx = (x * eff / (y + eff)) as u64;
        let min = r["min_sats"].as_u64().unwrap_or(0);
        if dx < min || pool.sats - dx < DUST {
            bail!("refused: x*y=k gives {dx} sats, trader wants at least {min}");
        }
        let token_txo = self.raw_tx(token_utxo.txid)?.output.get(token_utxo.vout as usize).context("no such output")?.clone();
        let payout = (dx + token_txo.value.to_sat()).checked_sub(TX_FEE).filter(|p| *p >= DUST).context("refused: payout below dust")?;
        let key_script = self.key.as_ref().context("no key")?.script();
        let (new_sats, new_tokens) = (pool.sats - dx, pool.tokens + dy);
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![
                TxIn { previous_output: pool.outpoint, sequence: Sequence::MAX, ..Default::default() },
                TxIn { previous_output: token_utxo, sequence: Sequence::MAX, ..Default::default() },
            ],
            output: vec![
                TxOut { value: Amount::from_sat(new_sats), script_pubkey: key_script.clone() },
                TxOut { value: Amount::from_sat(payout), script_pubkey: ScriptBuf::from_bytes(hex_decode(&s(r, "payout_script")?)?) },
                TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return([]) },
            ],
        };
        let prevouts = vec![TxOut { value: Amount::from_sat(pool.sats), script_pubkey: key_script }, token_txo];
        self.finish(tx, prevouts, HashMap::from([(0, new_tokens)]), new_sats, new_tokens, dy, dx)
    }

    // ---------- replication: copy the key to an enclave running the same code ----------

    /// New, empty enclave: make a one-time key pair and attest to it.
    fn replica_offer(&mut self, r: &Value) -> Result<Value> {
        if self.key.is_some() {
            bail!("refused: this enclave already holds a key");
        }
        let eph = SecretKey::from_slice(&random_bytes::<32>())?;
        let eph_pub = eph.public_key(&Secp256k1::new()).to_string();
        self.replica_eph = Some(eph);
        self.attest(&s(r, "nonce")?, Some(eph_pub))
    }

    /// Enclave holding the key: send it, encrypted, only to an attested twin.
    fn replica_export(&mut self, r: &Value) -> Result<Value> {
        let challenge = self.challenge.take().context("refused: no open challenge")?;
        let peer = self.verify_peer(&r["doc"], &challenge)?;
        self.sync()?;
        let ex = self.ex_export(peer)?;
        let key = self.key.as_ref().context("no key")?;
        let payload = json!({
            "sk": hex_encode(&key.sk.secret_bytes()),
            "pool": self.pool.as_ref().map(|p| p.to_json()),
            "pending": self.pending.iter().map(|p| json!({"txid": p.txid.to_string(), "state": p.state.to_json()})).collect::<Vec<_>>(),
            "ex": ex,
        })
        .to_string();
        let eph = SecretKey::from_slice(&random_bytes::<32>())?;
        let eph_pub = eph.public_key(&Secp256k1::new());
        let iv = random_bytes::<12>();
        let ct = ChaCha20Poly1305::new(&aead_key(&SharedSecret::new(&peer, &eph)))
            .encrypt(Nonce::from_slice(&iv), payload.as_bytes())
            .map_err(|_| anyhow!("encrypt"))?;
        // our own attestation, bound to the peer's one-time key, so the peer knows who sent it
        Ok(json!({"doc": self.attest(&peer.to_string(), Some(eph_pub.to_string()))?,
                  "ct": hex_encode(&ct), "iv": hex_encode(&iv)}))
    }

    /// New enclave: check the sender is a twin, decrypt, and check the pool against the chain.
    fn replica_import(&mut self, r: &Value) -> Result<Value> {
        let eph = self.replica_eph.take().context("refused: no open offer")?;
        let my_pub = eph.public_key(&Secp256k1::new()).to_string();
        let peer = self.verify_peer(&r["doc"], &my_pub)?;
        let pt = ChaCha20Poly1305::new(&aead_key(&SharedSecret::new(&peer, &eph)))
            .decrypt(nonce12(&hex_decode(&s(r, "iv")?)?)?, hex_decode(&s(r, "ct")?)?.as_ref())
            .map_err(|_| anyhow!("refused: ciphertext does not decrypt"))?;
        let v: Value = serde_json::from_slice(&pt)?;
        let key = Key::from_secret(SecretKey::from_slice(&hex_decode(&s(&v, "sk")?)?)?);
        self.key = Some(Key::from_secret(key.sk));
        let ack = if v["ex"].is_object() { Some(self.ex_import(&v["ex"], eph)?) } else { None };
        if v["pool"].is_null() {
            return Ok(json!({"pool_pubkey": key.pk.to_string(), "ack": ack, "seq": self.ex.seq}));
        }
        let pool = PoolState::from_json(&v["pool"])?;
        // the pool must really be on chain under this key
        let tx = self.proven(pool.outpoint.txid).context("refused: pool tx not proven")?;
        let txo = tx.output.get(pool.outpoint.vout as usize).context("no such output")?;
        if txo.script_pubkey != key.script() || txo.value.to_sat() != pool.sats {
            bail!("refused: pool state does not match the chain");
        }
        let tokens = self.absorb(&pool.history, pool.outpoint, pool.blinding)?;
        if tokens != pool.tokens {
            bail!("refused: pool history does not match its state");
        }
        let mut pending = vec![];
        for p in v["pending"].as_array().cloned().unwrap_or_default() {
            pending.push(Pending { txid: Txid::from_str(&s(&p, "txid")?)?, state: PoolState::from_json(&p["state"])?, ours: false });
        }
        self.key = Some(key);
        self.pool = Some(pool.clone());
        self.pending = pending;
        Ok(json!({"pool_pubkey": self.key.as_ref().unwrap().pk.to_string(), "sats": pool.sats, "tokens": pool.tokens, "ack": ack}))
    }
}

/// Run the enclave: serve commands on `cmd_addr`, read the chain from the host at `chain_addr`.
pub fn run(cmd_addr: &str, chain_addr: &str, dir: &str) -> Result<()> {
    // inside Nitro the vsock bridge starts next to us: wait until the host's chain service answers
    for i in 0.. {
        match super::wire::call(chain_addr, &json!({"method": "getblockcount", "params": []})) {
            Ok(_) => break,
            Err(e) if i >= 60 => bail!("chain service at {chain_addr} unreachable: {e}"),
            Err(_) => std::thread::sleep(std::time::Duration::from_secs(1)),
        }
    }
    let e = Arc::new(Mutex::new(Enclave::boot(dir, chain_addr, Platform::detect()?)?));
    let bound = super::wire::serve(cmd_addr, Arc::new(move |req| e.lock().unwrap().handle(req)))?;
    println!("enclave ready on {bound}");
    loop {
        std::thread::park();
    }
}
