//! Exchange inside the enclave (1% fee per trade: half to the coin creator, half to the platform): balances live here, trades are instant ledger moves,
//! and only deposits and withdrawals touch the chain. Funds sit on keys only this enclave has;
//! the dev, the host and the AWS account owner cannot move them or edit a balance.
//!
//! Every command that spends a user's balance must be signed by that user's key (`ex_sign`),
//! with a nonce higher than the last one, so the host can neither forge nor replay it.
//!
//! Custody:
//!   - each user has a deposit address: the enclave key tweaked by sha256(enclave pk, user pk)
//!   - BTC and RGB tokens sent there are credited once the tx is proven in the verified chain
//!   - withdrawals are built and signed here and paid from the enclave's own UTXOs
//!
//! Upgrades (new code = new PCRs):
//!   1. the dev's upgrade key signs `ex_upgrade_announce`; the enclave itself puts the new code's
//!      measurement on chain, in a tx that spends the anchor, so it cannot be hidden
//!   2. the new code then waits `upgrade_delay` blocks (two weeks on mainnet, set in the image,
//!      so part of the measurement); anyone who does not want it sells and withdraws meanwhile
//!   3. after that, and only to an enclave attested to run exactly the announced code, the leader
//!      hands over the key and the books and retires; the new enclave checks the announcement
//!      in its own verified chain, then wraps a fresh snapshot key with a KMS key bound to it
//!
//! Invariants checked after every command (ex_summary shows them):
//!   sats:   user balances + market reserves  <=  BTC held on chain by the enclave
//!   tokens: user balances + market inventory ==  tokens held on chain, per contract
use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

use anyhow::{anyhow, bail, Context, Result};
use rgb_lib::bitcoin::{
    absolute::LockTime,
    consensus::serialize,
    hashes::{sha256, Hash},
    psbt::Psbt,
    secp256k1::{ecdsa::Signature, Message, PublicKey, Scalar, Secp256k1},
    transaction::Version,
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
};
use rgb_lib::bitcoin::secp256k1::{ecdh::SharedSecret, SecretKey};
use rgb_lib::bitcoin::script::PushBytesBuf;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key as AeadKey, Nonce,
};
use rgb_lib::{ConsignmentExt, ContractId, FileContent as _, RgbTransfer};
use serde_json::{json, Value};

use super::{s, u, Enclave};
use crate::pool::util::*;

/// dstack GetKey path of the snapshot key. Same app id, same key: after a restart, on another
/// machine, and for new code the app's Ethereum contract has allowed.
/// Mainnet has a path of its own, so a build for a test network that is ever allowed under the
/// same app id asks for another key and cannot open the mainnet books.
fn tdx_snapshot_key() -> &'static str {
    if network() == rgb_lib::bitcoin::Network::Bitcoin { "enclave/snapshot/v1/mainnet" } else { "enclave/snapshot/v1" }
}

/// Bounds for a new market's virtual sats reserve (sets the starting price).
const MIN_VIRTUAL: u64 = 100_000;
const MAX_VIRTUAL: u64 = 100_000_000;

struct Market {
    ticker: String,
    creator: String,
    /// virtual sats: price support only, never paid out
    virt: u64,
    /// real sats paid in by buyers (after fees); sells are paid from this
    real: u64,
    tokens: u64,
    /// sats paid to the creator from this market's fees so far
    fees: u64,
}

#[derive(Clone)]
struct BtcUtxo {
    op: OutPoint,
    value: u64,
    /// deposit key of this user, or the enclave key (None)
    owner: Option<String>,
    confirmed: bool,
}

/// A withdrawal (or bump) not yet in a block. Each spends the one before it through the anchor.
struct Pending {
    txid: Txid,
    vsize: u64,
    fee: u64,
    /// who asked for it (a cap per user keeps anyone from filling the chain), and the signed tx,
    /// so it can always be handed out again (ex_pending)
    user: String,
    tx: String,
    /// height of the oldest change this tx protects: once it is in a block, every snapshot from
    /// before it holds a spent anchor, so those changes can no longer be rolled back
    exposed: Option<u32>,
    /// set on BTC withdrawals: what a replacement that pays one more person needs (see `rebatch`)
    batch: Option<Batch>,
}

/// A BTC payout tx that can be replaced (RBF) by one paying the same people and one more.
#[derive(Clone)]
struct Batch {
    ins: Vec<BtcUtxo>,
    /// outputs before the anchor change (which is always last)
    pays: Vec<TxOut>,
    /// who changed this tx and what it cost them, in order: each payout added (payout plus the fee
    /// it added) and each bump of it
    joins: Vec<(String, u64)>,
    /// versions this one replaced, oldest first. Only one version can reach a block: if an older one
    /// does, the people added after it were not paid and get their sats back.
    older: Vec<Older>,
}
#[derive(Clone)]
struct Older {
    txid: Txid,
    /// how many of `pays`, `ins` and `joins` it had, and its anchor change
    npays: usize,
    nins: usize,
    njoins: usize,
    change: u64,
}

struct TokUtxo {
    op: OutPoint,
    cid: ContractId,
    amount: u64,
    seal_sats: u64,
    owner: Option<String>,
    confirmed: bool,
    /// RGB history proving `amount` on `op`, and its blinding: lets a replica rebuild its stash
    history: Vec<u8>,
    blinding: u64,
}

/// A limit order: it holds what it will spend (sats for a buy, tokens for a sell) out of its
/// owner's balance and fills when the market cap reaches `cap`, in parts if the whole order would
/// push the price past it. Its owner can cancel it at any time and gets back what is left.
#[derive(Clone)]
struct Order {
    user: String,
    cid: ContractId,
    buy: bool,
    /// still held and waiting: sats for a buy, tokens for a sell
    amount: u64,
    /// the market cap in sats it waits for: a buy fills at or below it, a sell at or above it
    cap: u64,
    /// what it has got so far
    got_sats: u64,
    got_tokens: u64,
}

/// Open orders one account may have at a time. Not a limit on money: an order can be cancelled at
/// any time and what it holds goes straight back to the balance.
const MAX_OPEN_ORDERS: usize = 20;
/// Most order fills one trade may set off (each one moves the price and can set off another).
const MAX_FILLS: usize = 200;

/// Market cap in sats for `x` sats (virtual and real) against `y` tokens: the price of one token
/// times every token there is.
fn cap_of(x: u128, y: u128) -> u128 {
    x * LAUNCH_SUPPLY as u128 / y.max(1)
}
/// A buy of `pay` sats: (fee, tokens out, market cap after), changing nothing.
fn quote_buy(m: &Market, pay: u64) -> (u64, u64, u128) {
    let (x, y) = ((m.virt + m.real) as u128, m.tokens as u128);
    let fee = (pay as u128 * FEE_BPS).div_ceil(10_000) as u64;
    let eff = (pay - fee) as u128;
    let dy = (y * eff / (x + eff)) as u64;
    (fee, dy, cap_of(x + eff, y - dy as u128))
}
/// A sale of `dy` tokens: (sats it takes from the market, fee, market cap after), changing nothing.
fn quote_sell(m: &Market, dy: u64) -> (u64, u64, u128) {
    let (x, y) = ((m.virt + m.real) as u128, m.tokens as u128);
    let gross = (x * dy as u128 / (y + dy as u128)) as u64;
    let fee = (gross as u128 * FEE_BPS).div_ceil(10_000) as u64;
    (gross, fee, cap_of(x - gross as u128, y + dy as u128))
}
/// The largest n in 1..=hi for which ok(n) holds, when ok holds up to some point and not after.
fn most(hi: u64, ok: impl Fn(u64) -> bool) -> Option<u64> {
    if hi == 0 || !ok(1) {
        return None;
    }
    if ok(hi) {
        return Some(hi);
    }
    let (mut lo, mut hi) = (1, hi);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if ok(mid) { lo = mid } else { hi = mid }
    }
    Some(lo)
}
fn order_json(id: u64, o: &Order) -> Value {
    json!({"id": id, "user": o.user, "contract": o.cid.to_string(), "side": if o.buy { "buy" } else { "sell" }, "amount": o.amount,
           "cap": o.cap, "got_sats": o.got_sats, "got_tokens": o.got_tokens})
}

#[derive(Default)]
pub struct Ledger {
    nonces: HashMap<String, u64>,
    sats: HashMap<String, u64>,
    tokens: HashMap<(String, ContractId), u64>,
    markets: HashMap<ContractId, Market>,
    /// open limit orders by id (oldest first), and the last id given out
    orders: BTreeMap<u64, Order>,
    order_seq: u64,
    btc: Vec<BtcUtxo>,
    tok: Vec<TokUtxo>,
    credited: HashSet<OutPoint>,
    /// recipient ids of RGB invoices already paid: an invoice takes one transfer (its proxy keeps
    /// one consignment per id), so a second payment would land where the wallet never looks
    paid: HashSet<String>,
    /// per creator: the launch fee they paid ahead, held here until their coin's market opens (then
    /// it is the platform's) or the host gives it back because the coin could not be issued
    launch_paid: HashMap<String, u64>,

    /// last result per user of a withdrawal, kept in the state so a new leader can hand it out again
    receipts: HashMap<String, Value>,
    /// Every withdrawal spends this UTXO and makes its change the next one. Bitcoin then lets only
    /// one history of withdrawals exist: an enclave restored from an old or forked snapshot signs
    /// withdrawals that spend an anchor already spent, and they are invalid.
    anchor: Option<BtcUtxo>,
    /// chain height when the current anchor was made
    anchor_made: u32,
    /// height of the first change since the anchor was last spent (None: nothing to protect)
    dirty_since: Option<u32>,
    /// not kept in snapshots: started from a snapshot whose anchor was already old, so trading
    /// waits until a new anchor spend is in a block (see `heartbeat_ok`)
    restored: Option<OutPoint>,
    /// not kept in snapshots: height of the last heartbeat
    last_beat: u32,
    /// not kept in snapshots: the first heartbeat this enclave signed after `restored`; trading
    /// resumes only once that very tx is in a block
    restored_beat: Option<Txid>,
    /// the unconfirmed part of the anchor chain, oldest first: what a bump has to pay for
    chain: Vec<Pending>,
    /// withdrawals given back because an older version of their batch tx reached a block (last 200)
    refunded: Vec<Value>,
    /// the KMS key that wraps the snapshot key, and the wrapped key (CiphertextBlob)
    kms: Option<Value>,
    /// the dev's key for announcing upgrades (set once), and its last nonce
    upgrade_key: Option<PublicKey>,
    /// the platform's own coin: part of every platform fee buys it back and burns it (set once)
    buyback: Option<ContractId>,
    upgrade_nonce: u64,
    /// announced new code: its measurement, and the tx that put it on chain
    upgrade: Option<(String, Txid)>,
    /// handed over to new code: takes no more changes
    retired: bool,
    /// just took over from old code: wrap a new snapshot key with KMS before anything else
    rewrap: bool,

    // ---- persistence and replication (not part of the books) ----
    /// snapshot key: made here, shared only with attested replicas
    pub(super) seal: Option<[u8; 32]>,
    /// number of state changes so far; snapshots and acks carry it
    pub(super) seq: u64,
    /// sha256 of the sealed snapshot at `seq`
    last_ct_hash: [u8; 32],
    /// a replica only follows the leader's snapshots until promoted
    pub(super) follower: bool,
    /// this enclave's identity in the group: signs acks and votes, never leaves the enclave
    id: Option<SecretKey>,
    /// leadership term. A replica that voted for term e refuses anything from an older term.
    epoch: u64,
    voted: u64,
    /// every enclave of the group, the leader included; the leader waits for all the others
    group: Vec<PublicKey>,
    pending_members: Vec<PublicKey>,
    acked: HashSet<String>,
    held: Option<Value>,
    /// token UTXOs whose RGB history this enclave's stash already holds
    absorbed: HashSet<OutPoint>,
}

/// the anchor never drops below this
const ANCHOR_MIN: u64 = 1000;
/// How far behind the chain's clock the number of an account's very first command may be (ms).
/// Block times run up to 2 hours off and the tip may be 3 hours old: 12 hours leaves room.
const FIRST_NONCE_AGE_MS: u64 = 12 * 3600 * 1000;

/// Fee rates a user may sign for, in sat/vB. A request without one gets the default.
const MIN_FEE_RATE: u64 = 1;
const MAX_FEE_RATE: u64 = 500;
const DEFAULT_FEE_RATE: u64 = 2;
/// Bitcoin Core relays at most 25 unconfirmed txs in one chain. Each withdrawal spends the one
/// before it (through the anchor), so the 25th place is kept for BTC withdrawals: once the chain is
/// full, a new one replaces that last tx with one that pays one more person, so BTC withdrawals
/// never stop to wait for a block. Other txs (token withdrawals, heartbeats, bumps) use places 1..24.
const CHAIN_LIMIT: usize = 25;
const MAX_CHAIN: usize = CHAIN_LIMIT - 1;
/// fee a replacement must add per vB of its own size (Bitcoin Core's -incrementalrelayfee, taken
/// at the old 1 sat/vB default so every node relays it)
const INCREMENTAL_RATE: u64 = 1;
/// payouts in one batch tx: about 43 vB each, so the tx stays far below the standard size limit
const MAX_BATCH: usize = 200;

/// Blocks between an upgrade announcement and the handover: two weeks on mainnet.
pub fn upgrade_delay() -> u32 {
    crate::pool::chain::net().upgrade_delay
}
const UPGRADE_TAG: &[u8] = b"ENCLAVE-UPGRADE";

/// The heartbeat fund's account id. Not a public key (those are 66 hex digits), so no signature can
/// ever claim it: what is paid in is spent only on heartbeat fees. It is valid hex, so it has a
/// deposit address of its own like any user.
const FUND: &str = "00";
/// The burn account: buyback tokens go here and never leave. Like FUND it is no public key, so no
/// signature can ever withdraw, sell or move what it holds.
const BURN: &str = "01";
/// Share of the platform's half of every trading fee spent on buying back the platform's own coin
/// (once set): 50% of 0.5%, so 0.25% of every trade.
const BUYBACK_PCT: u64 = 50;
/// The buyback buys once this many sats have gathered, so each buy is worth its fee.
const BUYBACK_MIN: u64 = 1_000;
const MUTATING: &[&str] = &["ex_set_anchor", "ex_heartbeat", "ex_fund_heartbeat", "ex_credit_btc", "ex_deposit_token", "ex_launch", "ex_buy", "ex_sell", "ex_withdraw_btc", "ex_withdraw_token", "ex_bump",
                              "ex_limit", "ex_cancel", "ex_settle", "ex_launch_pay", "ex_launch_settle", "ex_set_upgrade_key", "ex_set_buyback", "ex_wind_down", "ex_sweep_all", "ex_upgrade_announce", "ex_upgrade_cancel"];

/// Most inputs one withdrawal may spend (keeps every tx far below standardness limits).
const MAX_INPUTS: usize = 200;
/// Every coin has the same supply, all of it in the market from the first trade.
pub const LAUNCH_SUPPLY: u64 = 1_000_000_000;
// No minimum withdrawal, no per-user queue: a limit on a money path can strand
// someone's sats. Only Bitcoin's own rules apply (dust outputs do not relay; at most 25 unconfirmed
// txs in a row).
/// Largest RGB history accepted in a deposit.
const MAX_HISTORY: usize = 8 << 20;

/// An optional whole number: absent or null means 0; anything else that is not one is refused.
fn opt_u64(r: &Value, k: &str) -> Result<u64> {
    match r.get(k) {
        None | Some(Value::Null) => Ok(0),
        Some(v) => v.as_u64().with_context(|| format!("refused: {k} must be a whole number")),
    }
}
/// Where a withdrawal pays: only standard output types, so the tx always relays and can always be
/// mined (a huge or odd script would block every withdrawal after it, since they chain). Tokens
/// never go to taproot: rgb-lib shifts its outputs for a taproot output and would misplace them.
fn payout_script(r: &Value, tokens: bool) -> Result<ScriptBuf> {
    let sc = ScriptBuf::from_bytes(hex_decode(&s(r, "script")?)?);
    if sc.is_p2pkh() || sc.is_p2sh() || sc.is_p2wpkh() || sc.is_p2wsh() || (!tokens && sc.is_p2tr()) {
        return Ok(sc);
    }
    bail!("refused: pay to a standard address (P2PKH, P2SH, P2WPKH or P2WSH{})", if tokens { "" } else { ", or P2TR" })
}

/// Where withdrawn tokens go: a script of the user's own, or an RGB invoice from any RGB 0.11.1
/// wallet (Iris, Bitmask, Tribe, ...): a blinded UTXO of theirs, or an output to their script.
enum TokenDest {
    Script(ScriptBuf),
    Blinded { recipient_id: String, endpoints: Vec<String> },
    Witness { script: ScriptBuf, recipient_id: String, endpoints: Vec<String> },
}
impl TokenDest {
    /// The output the user's tokens sit on, if this tx makes one.
    fn script(&self) -> Option<&ScriptBuf> {
        match self {
            TokenDest::Script(s) | TokenDest::Witness { script: s, .. } => Some(s),
            TokenDest::Blinded { .. } => None,
        }
    }
}
/// The destination and amount of a token withdrawal. The invoice is part of what the user signed,
/// so the host cannot swap it; the amount it fixes (if any) must match the signed amount.
fn token_dest(r: &Value, cid: ContractId) -> Result<(TokenDest, u64)> {
    let Some(inv) = r.get("invoice").and_then(|v| v.as_str()) else {
        return Ok((TokenDest::Script(payout_script(r, true)?), u(r, "amount")?));
    };
    let inv = rgb_lib::wallet::Invoice::new(inv.trim().to_string()).map_err(|e| anyhow!("refused: not an RGB invoice ({e})"))?;
    let d = inv.invoice_data();
    if d.network != bitcoin_network() {
        bail!("refused: this invoice is for {:?}, the exchange runs on {:?}", d.network, bitcoin_network());
    }
    if let Some(a) = &d.asset_id {
        if *a != cid.to_string() {
            bail!("refused: this invoice asks for another token ({a})");
        }
    }
    if d.asset_schema.is_some_and(|s| s != rgb_lib::AssetSchema::Nia) {
        bail!("refused: this invoice asks for another kind of asset ({:?})", d.asset_schema.unwrap());
    }
    let amount = match (d.assignment, r.get("amount").and_then(|v| v.as_u64())) {
        (rgb_lib::Assignment::Fungible(n), Some(a)) if a != n => bail!("refused: the invoice asks for {n} tokens, the request says {a}"),
        (rgb_lib::Assignment::Fungible(n), _) => n,
        (rgb_lib::Assignment::Any, Some(a)) => a,
        (rgb_lib::Assignment::Any, None) => bail!("refused: the invoice names no amount, say how many tokens"),
        (other, _) => bail!("refused: this invoice does not ask for a token amount ({other:?})"),
    };
    if d.expiration_timestamp.is_some_and(|t| t <= crate::pool::attest::now()) {
        bail!("refused: this invoice has expired, make a new one in the wallet");
    }
    let endpoints: Vec<String> =
        d.transport_endpoints.iter().filter(|e| e.starts_with("rpc://") || e.starts_with("rpcs://")).cloned().collect();
    if endpoints.is_empty() {
        bail!("refused: the invoice names no RGB proxy (rpc:// or rpcs://) to deliver the transfer to");
    }
    let recipient_id = d.recipient_id;
    match rgb_lib::utils::script_buf_from_recipient_id(recipient_id.clone()) {
        Ok(None) => Ok((TokenDest::Blinded { recipient_id, endpoints }, amount)),
        Ok(Some(sc)) if sc.is_p2pkh() || sc.is_p2sh() || sc.is_p2wpkh() || sc.is_p2wsh() || sc.is_p2tr() => {
            Ok((TokenDest::Witness { script: sc, recipient_id, endpoints }, amount))
        }
        Ok(Some(_)) => bail!("refused: the invoice pays to a non-standard script"),
        Err(e) => bail!("refused: bad recipient in the invoice ({e})"),
    }
}
/// The outputs of a token transfer, in RGB's order: when any output is taproot the OP_RETURN
/// commitment goes first (rgb-lib then counts vouts from after it). Returns the outputs and the
/// vouts of the user's seal, our seal for the rest, and the change.
fn token_outputs(user: Option<&ScriptBuf>, ours: &ScriptBuf, rest: bool, change: u64, opret: ScriptBuf)
    -> (Vec<TxOut>, Option<u32>, Option<u32>, u32) {
    let mut o = vec![];
    let mut push = |o: &mut Vec<TxOut>, value: u64, script: &ScriptBuf| {
        o.push(TxOut { value: Amount::from_sat(value), script_pubkey: script.clone() });
        o.len() as u32 - 1
    };
    let first = user.is_some_and(|s| s.is_p2tr()) || ours.is_p2tr();
    if first {
        o.push(TxOut { value: Amount::ZERO, script_pubkey: opret.clone() });
    }
    let u = user.map(|s| push(&mut o, SEAL_SATS, s));
    let r = rest.then(|| push(&mut o, SEAL_SATS, ours));
    let c = push(&mut o, change, ours);
    if !first {
        o.push(TxOut { value: Amount::ZERO, script_pubkey: opret });
    }
    (o, u, r, c)
}
/// The vout rgb-lib wants in a coloring map (it skips a leading OP_RETURN by itself).
fn map_vout(outs: &[TxOut], vout: u32) -> u32 {
    if outs[0].script_pubkey.is_op_return() { vout - 1 } else { vout }
}

fn output_of(psbt: &Psbt) -> Vec<TxOut> {
    psbt.unsigned_tx.output.clone()
}
fn cid_of(r: &Value) -> Result<ContractId> {
    ContractId::from_str(&s(r, "contract")?).map_err(|e| anyhow!("bad contract id: {e:?}"))
}
fn user_pk(r: &Value) -> Result<PublicKey> {
    Ok(PublicKey::from_str(&s(r, "user")?)?)
}
/// The fee rate the user signed for (sat/vB). The host cannot change it: it is part of the signature.
fn fee_rate(r: &Value) -> Result<u64> {
    let rate = match r.get("fee_rate") {
        None | Some(Value::Null) => DEFAULT_FEE_RATE,
        Some(v) => v.as_u64().context("refused: fee_rate must be a whole number of sat/vB")?,
    };
    if !(MIN_FEE_RATE..=MAX_FEE_RATE).contains(&rate) {
        bail!("refused: fee_rate {rate} sat/vB is outside {MIN_FEE_RATE}..={MAX_FEE_RATE}");
    }
    Ok(rate)
}
/// Upper bound on the vsize of a tx with `n_in` P2WPKH inputs and these outputs
/// (68 vB per input assumes the longest signature, so the real tx is never bigger).
fn vsize_bound(n_in: usize, outs: &[TxOut]) -> u64 {
    11 + 68 * n_in as u64 + outs.iter().map(|o| serialize(o).len() as u64).sum::<u64>()
}
fn batch_json(b: &Batch) -> Value {
    json!({
        "ins": b.ins.iter().map(|i| json!({"op": i.op.to_string(), "value": i.value, "owner": i.owner})).collect::<Vec<_>>(),
        "pays": b.pays.iter().map(|o| json!([hex_encode(o.script_pubkey.as_bytes()), o.value.to_sat()])).collect::<Vec<_>>(),
        "joins": b.joins,
        "older": b.older.iter().map(|o| json!([o.txid.to_string(), o.npays, o.nins, o.njoins, o.change])).collect::<Vec<_>>(),
    })
}
fn batch_from(v: &Value) -> Result<Batch> {
    let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    let n = |x: &Value| x.as_u64().context("bad batch");
    Ok(Batch {
        ins: list("ins").iter().map(|i| Ok(BtcUtxo { op: OutPoint::from_str(i["op"].as_str().unwrap_or(""))?, value: n(&i["value"])?,
                                                     owner: i["owner"].as_str().map(String::from), confirmed: true })).collect::<Result<_>>()?,
        pays: list("pays").iter().map(|o| Ok(TxOut { script_pubkey: ScriptBuf::from_bytes(hex_decode(o[0].as_str().unwrap_or(""))?), value: Amount::from_sat(n(&o[1])?) }))
            .collect::<Result<_>>()?,
        joins: list("joins").iter().map(|j| Ok((j[0].as_str().context("bad batch")?.to_string(), n(&j[1])?))).collect::<Result<_>>()?,
        older: list("older").iter().map(|o| Ok(Older { txid: Txid::from_str(o[0].as_str().unwrap_or(""))?, npays: n(&o[1])? as usize, nins: n(&o[2])? as usize, njoins: n(&o[3])? as usize, change: n(&o[4])? }))
            .collect::<Result<_>>()?,
    })
}
/// RBF signal: a batch tx may be replaced by a bigger one
const SEQ_RBF: Sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;

/// OP_RETURN naming new code: the tag and sha256 of its measurement (PCR0||PCR1||PCR2 on Nitro).
pub fn upgrade_script(measurement: &str) -> Result<ScriptBuf> {
    let mut d = UPGRADE_TAG.to_vec();
    d.extend(sha256::Hash::hash(&hex_decode(measurement)?).to_byte_array());
    Ok(ScriptBuf::new_op_return(PushBytesBuf::try_from(d).map_err(|_| anyhow!("op_return too long"))?))
}

impl Enclave {
    pub(super) fn ex_dispatch(&mut self, cmd: &str, r: &Value) -> Result<Value> {
        if cmd == "ex_kms_restore" {
            return self.ex_kms_restore(r);
        }
        if cmd == "ex_upgrade_import" {
            return self.ex_upgrade_import(r);
        }
        self.key.as_ref().context("no enclave key yet (new_key)")?;
        if self.ex.seal.is_none() && !self.ex.follower {
            self.ex.seal = Some(random_bytes::<32>());
        }
        if self.ex.group.is_empty() && !self.ex.follower {
            let me = self.ex_me();
            self.ex.group = vec![me];
        }
        if MUTATING.contains(&cmd) {
            if self.ex.follower {
                bail!("refused: this enclave is a replica; only the leader takes commands");
            }
            if self.ex.held.is_some() {
                bail!("refused: waiting for the replicas to confirm change {}", self.ex.seq);
            }
            if self.ex.retired {
                bail!("refused: this enclave handed over to new code; use the new enclave");
            }
            if self.ex.rewrap {
                bail!("refused: wrap the snapshot key with a KMS key bound to this code first (ex_kms_init)");
            }
            if self.platform.signed() && self.ex.kms.is_none() {
                bail!("refused: bind the snapshot key to KMS first (ex_kms_init)");
            }
            // No state, and so no snapshot, exists without an anchor: a snapshot without one could be
            // restored later next to a fresh anchor and pay the same deposits out a second time.
            if cmd != "ex_set_anchor" && self.ex.anchor.is_none() {
                bail!("refused: set the anchor first (ex_set_anchor)");
            }
            // A command applies whole or not at all: on any error, including books that stop adding
            // up, the state goes back to what it was. Only the nonce it used stays spent, so a
            // refused signed command can never be replayed later.
            if matches!(cmd, "ex_buy" | "ex_sell" | "ex_launch" | "ex_launch_pay" | "ex_credit_btc" | "ex_deposit_token") {
                self.heartbeat_ok()?;
            }
            // asked every minute by the host: a heartbeat that is not due yet is refused here,
            // before it could cost a snapshot
            if cmd == "ex_heartbeat" {
                self.heartbeat_due()?;
            }
            let before = self.ex_state();
            let (restored, restored_beat) = (self.ex.restored, self.ex.restored_beat);
            let anchor_before = self.ex.anchor.as_ref().map(|a| a.op);
            let dev_before = self.ex.upgrade_nonce;
            let result = match self.ex_command(cmd, r) {
                Ok(v) => v,
                Err(e) => {
                    // the one nonce this command may have spent: its signer's
                    let spent = r["user"].as_str().and_then(|u| self.ex.nonces.get(u).map(|n| (u.to_string(), *n)));
                    let dev = self.ex.upgrade_nonce;
                    self.ex_load(&before)?;
                    self.ex.restored = restored;
                    self.ex.restored_beat = restored_beat;
                    self.ex.upgrade_nonce = dev;
                    // It stays spent only for an account that exists here (one that has signed
                    // something that took effect, or holds anything). A key the books do not know
                    // leaves nothing behind: otherwise anyone could grow the state without end,
                    // 85 bytes per made-up key, for free. Such a key's refused command cannot come
                    // back later either: an account's first command must be recent (`authorize`).
                    let mut kept = false;
                    if let Some((u, n)) = spent {
                        if self.ex.nonces.get(&u).copied().unwrap_or(0) < n && (self.ex.nonces.contains_key(&u) || self.has_account(&u)) {
                            self.ex.nonces.insert(u, n);
                            kept = true;
                        }
                    }
                    if cmd == "ex_set_anchor" {
                        return Err(e);
                    }
                    if !kept && dev == dev_before {
                        // nothing changed: no new state to seal
                        return Ok(json!({"error": e.to_string()}));
                    }
                    json!({"error": e.to_string()})
                }
            };
            if result.get("error").is_none() {
                if self.ex.anchor.as_ref().map(|a| a.op) != anchor_before {
                    self.ex.anchor_made = self.tip_now();
                } else if self.ex.dirty_since.is_none() && cmd != "ex_fund_heartbeat" {
                    // the first change since the anchor was spent starts the heartbeat clock
                    self.ex.dirty_since = Some(self.tip_now());
                }
            }
            if (cmd.starts_with("ex_withdraw") || cmd == "ex_bump") && result.get("error").is_none() {
                self.ex.receipts.insert(s(r, "user")?, result.clone());
            }
            return self.ex_commit(result);
        }
        match cmd {
            "ex_ack" => self.ex_ack(r),
            "ex_restore" => self.ex_restore(r),
            "ex_vote" => self.ex_vote(r),
            "ex_promote" => self.ex_promote(r),
            "ex_kms_init" => self.ex_kms_init(r),
            "ex_upgrade_export" => self.ex_upgrade_export(r),
            "ex_pending" => Ok(json!(self.ex.chain.iter().filter(|p| !self.mined(p.txid)).map(|p| json!({"txid": p.txid.to_string(), "tx": p.tx, "fee": p.fee})).collect::<Vec<_>>())),
            "ex_receipt" => {
                if self.ex.held.is_some() {
                    bail!("refused: the last change is waiting for the replicas");
                }
                Ok(self.ex.receipts.get(&s(r, "user")?).cloned().unwrap_or(Value::Null))
            }
            // a receive invoice for any RGB wallet: tokens to the user's token deposit address `slot`
            "ex_token_invoice" => {
                let user = user_pk(r)?.to_string();
                let slot = u(r, "slot")?;
                let script = self.token_deposit_key(&user, slot)?.script();
                let endpoints: Vec<String> = r["endpoints"].as_array().into_iter().flatten().filter_map(|e| e.as_str().map(String::from)).collect();
                let contract = r.get("contract").and_then(|c| c.as_str()).map(ContractId::from_str).transpose().map_err(|e| anyhow!("bad contract id: {e:?}"))?;
                if let Some(c) = contract {
                    if !self.ex.markets.contains_key(&c) {
                        bail!("refused: no market for this token");
                    }
                }
                let expiry = (crate::pool::attest::now() + u(r, "valid_secs").unwrap_or(3 * 86_400)) as i64;
                let invoice = rgb_lib::wallet::rust_only::witness_invoice(script.clone(), bitcoin_network(), contract, r["amount"].as_u64(), endpoints, expiry)
                    .map_err(|e| anyhow!("refused: cannot make the invoice ({e})"))?;
                Ok(json!({"invoice": invoice, "script": hex_encode(script.as_bytes()), "slot": slot,
                          "recipient_id": rgb_lib::utils::recipient_id_from_script_buf(script, bitcoin_network())}))
            }
            // before the user's wallet sends: is this a transfer the enclave will credit? (the
            // host acks or nacks it at the proxy; a nack keeps the wallet from broadcasting)
            "ex_check_token_deposit" => {
                let user = user_pk(r)?.to_string();
                let script = self.token_deposit_key(&user, u(r, "slot")?)?.script();
                let history = hex_decode(&s(r, "history")?)?;
                if history.len() > MAX_HISTORY {
                    bail!("refused: token history is over {} MB", MAX_HISTORY >> 20);
                }
                let cid = self.contract_of(&history)?;
                if !self.ex.markets.contains_key(&cid) {
                    bail!("refused: no market for this token here, it would be stuck");
                }
                let f = self.file(&history)?;
                let t = RgbTransfer::load_file(&f).map_err(|e| anyhow!("refused: not an RGB history ({e:?})"));
                let _ = std::fs::remove_file(&f);
                let (txid, vout) = (s(r, "txid")?, u(r, "vout")? as u32);
                let paid = rgb_lib::wallet::rust_only::witness_seal_blinding(&t?, &txid, vout).map_err(|e| anyhow!("refused: {e}"))?;
                let Some((_, amount)) = paid.filter(|p| p.1 > 0) else { bail!("refused: this transfer pays no tokens to output {vout}") };
                // the output itself, when the tx is already out (the wallet may broadcast first)
                if let Ok(tx) = self.chain.lock().unwrap().raw_tx(Txid::from_str(&txid)?) {
                    if tx.output.get(vout as usize).map(|o| &o.script_pubkey) != Some(&script) {
                        bail!("refused: output {vout} is not this deposit address");
                    }
                }
                Ok(json!({"contract": cid.to_string(), "tokens": amount}))
            }
            "ex_status" => Ok(json!({"id": self.ex_me().to_string(), "epoch": self.ex.epoch, "seq": self.ex.seq,
                                     "follower": self.ex.follower, "group": self.ex.group.len(), "waiting": self.ex.held.is_some(),
                                     "kms_key": self.ex.kms.as_ref().map(|k| k["arn"].clone()),
                                     "anchor": self.ex.anchor.as_ref().map(|a| a.op.to_string()),
                                     "measurement": self.platform.measurement(), "retired": self.ex.retired,
                                     "upgrade_key": self.ex.upgrade_key.map(|k| k.to_string()), "upgrade": self.upgrade_status(),
                                     "buyback": self.ex.buyback.map(|c| c.to_string()), "buyback_waiting": self.ex.sats.get(BURN).copied().unwrap_or(0),
                                     // for the host's monitoring: how far the heartbeat is behind
                                     "tip": self.tip_now(), "exposed_since": self.exposure(), "heartbeat": self.chain.lock().unwrap().net().heartbeat,
                                     "restored": self.ex.restored.is_some() && !self.ex.restored_beat.is_some_and(|t| self.mined(t)), "rebatched": self.tip_rebatched(),
                                     // this code takes the launch fee ahead of issuing (ex_launch_pay)
                                     "launch_pay": true, "deposit_fee": self.chain.lock().unwrap().net().deposit_fee})),
            // The sealed state as it is now; nothing changes. For a host whose disk fell behind: its
            // write failed, or it stopped between our answer and its write. The host sees a sealed
            // snapshot after every change anyway, so this gives it nothing new.
            "ex_snapshot" => {
                if self.ex.anchor.is_none() && !self.ex.retired {
                    bail!("refused: there is no snapshot before the anchor is set");
                }
                // with replicas the sealed bytes are what they acknowledge: no second sealing there
                if self.ex.follower || self.ex.held.is_some() || !self.ex_members().is_empty() {
                    bail!("refused: only an enclave without replicas gives its snapshot again");
                }
                Ok(json!({"snapshot": self.ex_seal()?}))
            }
            // The gateway's own records (accounts, deliveries, launches, the coin issuer's key) are
            // copied off the machine too, sealed under a key of their own derived from the snapshot
            // key: only this app's enclave opens them, and a sealed record is never taken for a
            // snapshot. Only the gateway can ask (users reach a fixed list of commands).
            "ex_seal_data" => {
                let k = self.gateway_data_key()?;
                let iv = random_bytes::<12>();
                let ct = ChaCha20Poly1305::new(AeadKey::from_slice(&k))
                    .encrypt(Nonce::from_slice(&iv), s(r, "data")?.as_bytes())
                    .map_err(|_| anyhow!("encrypt"))?;
                Ok(json!({"v": 1, "iv": hex_encode(&iv), "ct": hex_encode(&ct)}))
            }
            "ex_open_data" => {
                let k = self.gateway_data_key()?;
                let pt = ChaCha20Poly1305::new(AeadKey::from_slice(&k))
                    .decrypt(nonce12(&hex_decode(&s(r, "iv")?)?)?, hex_decode(&s(r, "ct")?)?.as_ref())
                    .map_err(|_| anyhow!("refused: the gateway's records do not decrypt (changed, or sealed by another app)"))?;
                Ok(json!({"data": String::from_utf8(pt).context("records are text")?}))
            }
            // withdrawals given back because an older version of their batch reached a block
            "ex_refunds" => Ok(json!(self.ex.refunded)),
            _ => self.ex_command(cmd, r),
        }
    }

    /// Seal the new state. With replicas, the result stays inside until every one of them holds it.
    fn ex_commit(&mut self, result: Value) -> Result<Value> {
        self.ex.seq += 1;
        let snap = self.ex_seal()?;
        if self.ex_members().is_empty() {
            let mut out = result;
            out["snapshot"] = snap;
            return Ok(out);
        }
        self.ex.held = Some(result);
        self.ex.acked.clear();
        Ok(json!({"held": true, "seq": self.ex.seq, "snapshot": snap}))
    }
    fn ex_me(&mut self) -> PublicKey {
        let sk = *self.ex.id.get_or_insert_with(|| SecretKey::from_slice(&random_bytes::<32>()).expect("key"));
        sk.public_key(&Secp256k1::new())
    }
    fn ex_members(&self) -> Vec<PublicKey> {
        let me = self.ex.id.map(|k| k.public_key(&Secp256k1::new()));
        self.ex.group.iter().filter(|m| Some(**m) != me).cloned().collect()
    }

    fn ex_command(&mut self, cmd: &str, r: &Value) -> Result<Value> {
        let out = match cmd {
            "ex_set_anchor" => self.ex_set_anchor(r),
            "ex_deposit_address" => {
                let user = user_pk(r)?.to_string();
                Ok(json!({"address": self.deposit_key(&user)?.address().to_string(),
                          "script": hex_encode(self.deposit_key(&user)?.script().as_bytes())}))
            }
            "ex_credit_btc" => self.ex_credit_btc(r),
            "ex_deposit_token" => self.ex_deposit_token(r, false),
            "ex_launch" => self.ex_deposit_token(r, true),
            "ex_launch_pay" => self.ex_launch_pay(r),
            "ex_launch_settle" => self.ex_launch_settle(r),
            "ex_buy" => self.ex_trade(r, true),
            "ex_sell" => self.ex_trade(r, false),
            "ex_limit" => self.ex_limit(r),
            "ex_cancel" => self.ex_cancel(r),
            "ex_withdraw_btc" => self.ex_withdraw_btc(r),
            "ex_withdraw_token" => self.ex_withdraw_token(r),
            "ex_bump" => self.ex_bump(r),
            // the host asks after each block while a replaced batch waits (ex_status "rebatched"):
            // if an older version of it was mined, the people added later get their sats back now
            "ex_settle" => {
                let before = self.ex.refunded.clone();
                self.refresh_confirmations();
                let new: Vec<Value> = self.ex.refunded.iter().filter(|x| !before.contains(x)).cloned().collect();
                Ok(json!({"refunded": new, "rebatched": self.tip_rebatched(), "pending": self.ex.chain.len()}))
            }
            "ex_heartbeat" => self.ex_heartbeat(r),
            "ex_fund_heartbeat" => {
                let op = OutPoint::from_str(&s(r, "outpoint")?)?;
                self.credit(FUND.to_string(), op)
            }
            "ex_set_upgrade_key" => self.ex_set_upgrade_key(r),
            "ex_set_buyback" => self.ex_set_buyback(r),
            "ex_wind_down" => self.ex_wind_down(r),
            "ex_sweep_all" => self.ex_sweep_all(r),
            "ex_upgrade_announce" => self.ex_upgrade_announce(r),
            "ex_upgrade_cancel" => {
                self.authorize_dev(r)?;
                let was = self.ex.upgrade.take().context("refused: no upgrade announced")?;
                Ok(json!({"cancelled": was.0}))
            }
            "ex_balance" => {
                let user = user_pk(r)?.to_string();
                let toks: serde_json::Map<String, Value> = self
                    .ex
                    .tokens
                    .iter()
                    .filter(|((u, _), n)| *u == user && **n > 0)
                    .map(|((_, c), n)| (c.to_string(), (*n).into()))
                    .collect();
                let orders: Vec<Value> = self.ex.orders.iter().filter(|(_, o)| o.user == user).map(|(id, o)| order_json(*id, o)).collect();
                Ok(json!({"sats": self.ex.sats.get(&user).copied().unwrap_or(0), "tokens": toks, "orders": orders}))
            }
            "ex_markets" => Ok(Value::Array(
                self.ex
                    .markets
                    .iter()
                    .map(|(c, m)| json!({"contract": c.to_string(), "ticker": m.ticker, "creator": m.creator,
                        "virtual_sats": m.virt, "real_sats": m.real, "tokens": m.tokens, "creator_fees": m.fees,
                        "burned": self.ex.tokens.get(&(BURN.to_string(), *c)).copied().unwrap_or(0),
                        "price_sats_per_million": ((m.virt + m.real) as u128 * 1_000_000 / m.tokens.max(1) as u128) as u64}))
                    .collect(),
            )),
            "ex_orders" => {
                let cid = cid_of(r)?;
                Ok(Value::Array(self.ex.orders.iter().filter(|(_, o)| o.cid == cid).map(|(id, o)| order_json(*id, o)).collect()))
            }
            "ex_summary" => self.ex_summary(),
            "ex_heartbeat_fund" => {
                let k = self.deposit_key(FUND)?;
                Ok(json!({"address": k.address().to_string(), "script": hex_encode(k.script().as_bytes()),
                          "sats": self.ex.sats.get(FUND).copied().unwrap_or(0)}))
            }
            c => bail!("unknown command {c}"),
        }?;
        // refuse to go on if the books ever stop adding up
        self.ex_summary()?;
        Ok(out)
    }

    // ---------- keys and signatures ----------

    fn deposit_key(&self, user: &str) -> Result<Key> {
        let main = self.key.as_ref().context("no key")?;
        let tweak = sha256::Hash::hash(&[b"rgb-ex-deposit".as_slice(), &main.pk.to_bytes(), &hex_decode(user)?].concat());
        let sk = main.sk.add_tweak(&Scalar::from_be_bytes(tweak.to_byte_array())?)?;
        Ok(Key::from_secret(sk))
    }
    /// Where a user's tokens come in from an RGB wallet: one address per `slot` (the browser picks
    /// a random one per invoice), since an invoice's proxy takes one transfer. Never offered for BTC.
    fn token_deposit_key(&self, user: &str, slot: u64) -> Result<Key> {
        let main = self.key.as_ref().context("no key")?;
        let tweak = sha256::Hash::hash(&[b"rgb-ex-token-deposit".as_slice(), &main.pk.to_bytes(), &hex_decode(user)?, &slot.to_be_bytes()].concat());
        let sk = main.sk.add_tweak(&Scalar::from_be_bytes(tweak.to_byte_array())?)?;
        Ok(Key::from_secret(sk))
    }
    fn key_of(&self, owner: &Option<String>) -> Result<Key> {
        match owner {
            // "t:<user>:<slot>": a token deposit address
            Some(u) if u.starts_with("t:") => {
                let mut p = u[2..].split(':');
                let (user, slot) = (p.next().unwrap_or(""), p.next().and_then(|s| s.parse().ok()).context("bad owner")?);
                self.token_deposit_key(user, slot)
            }
            Some(u) => self.deposit_key(u),
            None => Ok(Key::from_secret(self.key.as_ref().unwrap().sk)),
        }
    }
    /// The user's signature over the command, and a fresh nonce. Returns the user id.
    /// A signed command names the enclave key it is for: a signature made for one deployment
    /// (another network, another operator running the same code) is worthless on any other.
    fn bound_here(&self, r: &Value) -> Result<()> {
        let main = self.key_of(&None)?.pk.to_string();
        if r["pool"].as_str() != Some(main.as_str()) {
            bail!("refused: this command was signed for another enclave (pool {})", r["pool"]);
        }
        Ok(())
    }
    fn authorize(&mut self, r: &Value) -> Result<String> {
        self.bound_here(r)?;
        let pk = user_pk(r)?;
        let sig = Signature::from_compact(&hex_decode(&s(r, "sig")?)?).map_err(|_| anyhow!("refused: bad signature encoding"))?;
        Secp256k1::new()
            .verify_ecdsa(&Message::from_digest(ex_message(r)), &sig, &pk)
            .map_err(|_| anyhow!("refused: signature does not match this user"))?;
        let user = pk.to_string();
        let nonce = u(r, "nonce")?;
        match self.ex.nonces.get(&user) {
            Some(last) if nonce <= *last => bail!("refused: nonce already used (replay)"),
            Some(_) => {}
            // The first command of an account: nothing is remembered about a key that never did
            // anything here, so a command it signed long ago and that was refused then must not
            // work now. Its number has to be a recent time (ms since 1970, what wallets use),
            // measured against the chain the enclave verifies.
            None => {
                let c = self.chain.lock().unwrap();
                // (regtest tests number their commands 1, 2, 3; REGTEST_FIRST_NONCE=1 turns the rule on there)
                if network() != rgb_lib::bitcoin::Network::Regtest || std::env::var("REGTEST_FIRST_NONCE").is_ok() {
                    let tip_ms = c.header(c.tip()).map(|h| h.time as u64).unwrap_or(0) * 1000;
                    if nonce < tip_ms.saturating_sub(FIRST_NONCE_AGE_MS) {
                        bail!("refused: this request was signed too long ago; sign it again (its number must be the current time in ms)");
                    }
                }
            }
        }
        self.ex.nonces.insert(user.clone(), nonce);
        Ok(user)
    }
    /// Does the exchange hold or owe anything in this account's name?
    fn has_account(&self, user: &str) -> bool {
        self.ex.sats.get(user).is_some_and(|v| *v > 0)
            || self.ex.launch_paid.contains_key(user)
            || self.ex.tokens.iter().any(|((u, _), n)| u == user && *n > 0)
            || self.ex.orders.values().any(|o| o.user == user)
            || self.ex.markets.values().any(|m| m.creator == user)
    }

    // ---------- launch fee ----------

    /// Signed by the creator, before their coin is issued on Bitcoin: `fee` sats leave their
    /// balance and are held here. Issuing costs the host real sats (two transactions and the sats
    /// on the token's output), so it is paid first; a launch signed later cannot name its own fee.
    /// When the coin's market opens the held fee becomes the platform's.
    fn ex_launch_pay(&mut self, r: &Value) -> Result<Value> {
        let user = self.authorize(r)?;
        let fee = u(r, "fee")?;
        if self.ex.launch_paid.contains_key(&user) {
            bail!("refused: you already paid for a launch that is not finished");
        }
        let have = self.ex.sats.get(&user).copied().unwrap_or(0);
        if fee == 0 || fee > have {
            bail!("refused: balance {have} sats, launching costs {fee} sats");
        }
        *self.ex.sats.get_mut(&user).expect("checked above") -= fee;
        self.ex.launch_paid.insert(user.clone(), fee);
        Ok(json!({"paid": fee, "balance": self.ex.sats[&user]}))
    }
    /// The host, for a paid launch that will not open a market: `refund` gives the fee back (the
    /// coin could not be issued), otherwise it goes to the platform (the coin was issued and its
    /// creator dropped it). Not signed: it can only move what the creator signed away, to one of
    /// those two places.
    fn ex_launch_settle(&mut self, r: &Value) -> Result<Value> {
        let user = user_pk(r)?.to_string();
        let fee = self.ex.launch_paid.remove(&user).context("refused: no paid launch for this account")?;
        let refund = r["refund"].as_bool().context("refused: refund must be true or false")?;
        if refund {
            *self.ex.sats.entry(user).or_default() += fee;
        } else if let Some(k) = self.ex.upgrade_key {
            *self.ex.sats.entry(k.to_string()).or_default() += fee;
        }
        Ok(json!({"fee": fee, "refunded": refund}))
    }

    // ---------- deposits ----------

    /// Signed by the owner: only they say an output is plain BTC. The host cannot credit an
    /// output that carries tokens as BTC (spending it as BTC would burn the tokens).
    fn ex_credit_btc(&mut self, r: &Value) -> Result<Value> {
        let user = self.authorize(r)?;
        let op = OutPoint::from_str(&s(r, "outpoint")?)?;
        self.credit(user, op)
    }
    /// Credit a confirmed payment to `user`'s deposit address. For the heartbeat fund (FUND) anyone
    /// may ask: the sats can only go to heartbeat fees.
    fn credit(&mut self, user: String, op: OutPoint) -> Result<Value> {
        if self.ex.credited.contains(&op) {
            bail!("refused: this deposit was already credited");
        }
        let tx = self.proven(op.txid).context("refused: deposit tx not proven in the verified chain (wait for confirmations)")?;
        if tx.is_coinbase() {
            bail!("refused: coinbase outputs cannot be deposited (they cannot be spent for 100 blocks)");
        }
        let txo = tx.output.get(op.vout as usize).context("no such output")?;
        if txo.script_pubkey != self.deposit_key(&user)?.script() {
            bail!("refused: output is not this user's deposit address");
        }
        let v = txo.value.to_sat();
        // every deposit but the heartbeat fund's own pays the deposit fee into that fund; one too
        // small to pay it stays where it is and never becomes one of the pool's outputs
        let fee = if user == FUND { 0 } else { self.chain.lock().unwrap().net().deposit_fee };
        if fee > 0 && v <= fee {
            bail!("refused: this deposit is {v} sats; every deposit pays {fee} sats toward the network cost of moving it later, so it must be more than that");
        }
        self.ex.credited.insert(op);
        self.ex.btc.push(BtcUtxo { op, value: v, owner: Some(user.clone()), confirmed: true });
        *self.ex.sats.entry(user.clone()).or_default() += v - fee;
        if fee > 0 {
            *self.ex.sats.entry(FUND.to_string()).or_default() += fee;
        }
        Ok(json!({"credited_sats": v - fee, "deposit_fee": fee, "balance": self.ex.sats[&user]}))
    }

    /// RGB history for `op`, validated against the verified chain. Any contract.
    fn absorb_any(&mut self, history: &[u8], op: OutPoint, blinding: u64) -> Result<(ContractId, u64)> {
        let f = self.file(history)?;
        let cid = RgbTransfer::load_file(&f).map_err(|e| anyhow!("{e:?}"));
        let got = cid.as_ref().ok().map(|_| {
            self.wallet.accept_transfer_consignment(self.online.clone(), f.clone().into(), op.txid.to_string(), op.vout, blinding)
        });
        let _ = std::fs::remove_file(&f);
        let cid = cid?.contract_id();
        let (_, got, _) = got.unwrap().map_err(|e| anyhow!("refused: token history fails against the verified chain ({e})"))?;
        Ok((cid, fungible(&got)))
    }
    /// Every token a contract will ever have: only non-inflatable (NIA) contracts qualify, and
    /// their supply is what genesis assigned. (The history itself was already validated.)
    fn whole_supply(&mut self, history: &[u8]) -> Result<u64> {
        let f = self.file(history)?;
        let t = RgbTransfer::load_file(&f).map_err(|e| anyhow!("refused: not an RGB history ({e:?})"));
        let _ = std::fs::remove_file(&f);
        let g = &t?.genesis;
        if rgb_lib::AssetSchema::from_schema_id(g.schema_id).ok() != Some(rgb_lib::AssetSchema::Nia) {
            bail!("refused: only non-inflatable (NIA) tokens can launch a market");
        }
        g.assignments.values().flat_map(|a| a.as_fungible())
            .map(|a| a.as_revealed().map(|(_, v)| v.as_u64()).context("refused: genesis hides part of its supply"))
            .try_fold(0u64, |s, v| s.checked_add(v?).context("supply overflow"))
    }
    /// The contract a history is for, without accepting it.
    fn contract_of(&mut self, history: &[u8]) -> Result<ContractId> {
        let f = self.file(history)?;
        let c = RgbTransfer::load_file(&f).map(|t| t.contract_id()).map_err(|e| anyhow!("refused: not an RGB history ({e:?})"));
        let _ = std::fs::remove_file(&f);
        c
    }

    /// Tokens sent to the user's deposit address. With `launch`, they open a new market
    /// (signed by the creator); otherwise they are credited to the user's balance.
    fn ex_deposit_token(&mut self, r: &Value, launch: bool) -> Result<Value> {
        let user = if launch { self.authorize(r)? } else { user_pk(r)?.to_string() };
        let op = OutPoint::from_str(&s(r, "outpoint")?)?;
        if self.ex.credited.contains(&op) {
            bail!("refused: this deposit was already credited");
        }
        let tx = self.proven(op.txid).context("refused: deposit tx not proven in the verified chain (wait for confirmations)")?;
        let txo = tx.output.get(op.vout as usize).context("no such output")?.clone();
        // tokens from an RGB wallet come to a token deposit address (`slot`); our own launch flow
        // pays the plain deposit address
        let slot = if launch { None } else { r.get("slot").and_then(|v| v.as_u64()) };
        let owner = match slot {
            Some(n) => format!("t:{user}:{n}"),
            None => user.clone(),
        };
        if txo.script_pubkey != self.key_of(&Some(owner.clone()))?.script() {
            bail!("refused: output is not this user's deposit address");
        }
        if tx.is_coinbase() {
            bail!("refused: coinbase outputs cannot be deposited");
        }
        let history = hex_decode(&s(r, "history")?)?;
        if history.len() > MAX_HISTORY {
            bail!("refused: token history is over {} MB", MAX_HISTORY >> 20);
        }
        // every check that does not need the stash comes first: a refused deposit leaves the
        // stash untouched, so it never learns of tokens the books do not hold
        let cid = self.contract_of(&history)?;
        let virt = if launch { u(r, "virtual_sats")? } else { 0 };
        if launch {
            if self.ex.markets.contains_key(&cid) {
                bail!("refused: this token already has a market");
            }
            if !(MIN_VIRTUAL..=MAX_VIRTUAL).contains(&virt) {
                bail!("refused: virtual_sats must be {MIN_VIRTUAL}..{MAX_VIRTUAL}");
            }
            s(r, "ticker")?;
            // the creator pays what issuing the coin cost (signed with the launch, like the rest)
            let fee = opt_u64(r, "launch_fee")?;
            let have = self.ex.sats.get(&user).copied().unwrap_or(0);
            if fee > have {
                bail!("refused: balance {have} sats, launching costs {fee} sats");
            }
        } else if !self.ex.markets.contains_key(&cid) {
            bail!("refused: no market for this token");
        }
        // the market gets every token there will ever be: a non-inflatable token whose genesis made
        // exactly LAUNCH_SUPPLY (read from the history alone, so other tokens never reach the stash)
        let supply = if launch { Some(self.whole_supply(&history)?) } else { None };
        if let Some(supply) = supply.filter(|s| *s != LAUNCH_SUPPLY) {
            bail!("refused: a launch issues exactly {LAUNCH_SUPPLY} tokens and deposits them all ({supply} issued)");
        }
        // a wallet paying a witness invoice picks the seal's blinding; it is in the history
        let blinding = match r.get("blinding").and_then(|b| b.as_u64()) {
            Some(b) => b,
            None => {
                let f = self.file(&history)?;
                let t = RgbTransfer::load_file(&f).map_err(|e| anyhow!("refused: not an RGB history ({e:?})"));
                let _ = std::fs::remove_file(&f);
                rgb_lib::wallet::rust_only::witness_seal_blinding(&t?, &op.txid.to_string(), op.vout)
                    .map_err(|e| anyhow!("refused: {e}"))?
                    .context("refused: this history pays no tokens to that output")?.0
            }
        };
        let (cid2, amount) = self.absorb_any(&history, op, blinding)?;
        if cid2 != cid || amount == 0 {
            bail!("refused: no tokens on this output");
        }
        if launch {
            // ...and all of it is here: nothing kept back
            if amount != LAUNCH_SUPPLY {
                bail!("refused: a launch issues exactly {LAUNCH_SUPPLY} tokens and deposits them all ({LAUNCH_SUPPLY} issued, {amount} deposited)");
            }
            let ticker: String = s(r, "ticker")?.chars().take(12).collect();
            self.ex.markets.insert(cid, Market { ticker, creator: user.clone(), virt, real: 0, tokens: amount, fees: 0 });
            // the fee paid ahead (ex_launch_pay) is the platform's now
            if let Some(paid) = self.ex.launch_paid.remove(&user) {
                match self.ex.upgrade_key {
                    Some(k) => *self.ex.sats.entry(k.to_string()).or_default() += paid,
                    None => self.ex.markets.get_mut(&cid).unwrap().real += paid,
                }
            }
            // a fee named in the launch itself (older clients): from the creator to the platform
            let fee = opt_u64(r, "launch_fee")?;
            if fee > 0 {
                *self.ex.sats.get_mut(&user).expect("checked above") -= fee;
                match self.ex.upgrade_key {
                    Some(k) => *self.ex.sats.entry(k.to_string()).or_default() += fee,
                    None => self.ex.markets.get_mut(&cid).unwrap().real += fee,
                }
            }
        } else {
            *self.ex.tokens.entry((user.clone(), cid)).or_default() += amount;
        }
        self.ex.credited.insert(op);
        // the seal's sats are the enclave's (nobody is credited for them)
        self.ex.absorbed.insert(op);
        self.ex.tok.push(TokUtxo { op, cid, amount, seal_sats: txo.value.to_sat(), owner: Some(owner), confirmed: true, history, blinding });
        Ok(json!({"contract": cid.to_string(), "tokens": amount, "market": launch, "launch_fee": if launch { opt_u64(r, "launch_fee")? } else { 0 }}))
    }

    // ---------- trades: instant, ledger only ----------

    fn ex_trade(&mut self, r: &Value, buy: bool) -> Result<Value> {
        let user = self.authorize(r)?;
        let cid = cid_of(r)?;
        let (amount, min) = if buy { (u(r, "pay_sats")?, opt_u64(r, "min_tokens")?) } else { (u(r, "tokens")?, opt_u64(r, "min_sats")?) };
        let mut out = self.trade(&user, cid, buy, amount, min)?;
        // the price moved: limit orders it reached fill now, in the same change
        out["filled"] = Value::Array(self.match_orders(cid));
        if let Some(b) = self.run_buyback() {
            out["buyback"] = b;
        }
        Ok(out)
    }

    /// Spends what the buyback gathered on the platform's coin, at the market price like any buy,
    /// and keeps the tokens in the burn account for good. Once per command, so it cannot loop.
    fn run_buyback(&mut self) -> Option<Value> {
        let cid = self.ex.buyback?;
        let pot = self.ex.sats.get(BURN).copied().unwrap_or(0);
        if pot < BUYBACK_MIN || !self.ex.markets.contains_key(&cid) {
            return None;
        }
        let t = self.trade(BURN, cid, true, pot, 0).ok()?;
        let filled = self.match_orders(cid);
        Some(json!({"contract": cid.to_string(), "sats": pot, "tokens": t["got_tokens"], "fee": t["fee"], "filled": filled}))
    }

    /// Set once, by the platform key: the coin the buyback buys and burns. Only an upgrade can change it.
    fn ex_set_buyback(&mut self, r: &Value) -> Result<Value> {
        self.authorize_dev(r)?;
        if let Some(c) = self.ex.buyback {
            bail!("refused: the buyback coin is set already ({c})");
        }
        let cid = cid_of(r)?;
        if !self.ex.markets.contains_key(&cid) {
            bail!("refused: no market for that coin");
        }
        self.ex.buyback = Some(cid);
        Ok(json!({"buyback": cid.to_string()}))
    }

    /// Pays out what no account has a claim to: the platform account, the sats waiting for the
    /// buyback, the part of each market's reserve that only burned tokens could have claimed, and
    /// the surplus. Everything owed stays here: balances, open orders, launch fees, and the sats
    /// every token outside the market can be sold for, also when it sits in an outside RGB wallet.
    /// The enclave keeps running, so a deposit nobody claimed yet can still be claimed and
    /// withdrawn, and this can be asked again later for what has come free since.
    fn ex_wind_down(&mut self, r: &Value) -> Result<Value> {
        self.authorize_dev(r)?;
        let rate = fee_rate(r)?;
        let script = payout_script(r, false)?;
        self.refresh_confirmations();
        let kept = self.ex.release_unowed()?;
        let anchor = self.ex.anchor.take().context("refused: no anchor UTXO yet (ex_set_anchor)")?;
        let held = anchor.value + self.ex.btc.iter().map(|b| b.value).sum::<u64>();
        self.ex.btc.sort_by(|a, b| b.value.cmp(&a.value));
        let n = self.ex.btc.len().min(MAX_INPUTS - 1);
        let ins: Vec<BtcUtxo> = std::iter::once(anchor).chain(self.ex.btc.drain(..n)).collect();
        let total: u64 = ins.iter().map(|b| b.value).sum();
        let main = self.key_of(&None)?;
        let outs = [TxOut { value: Amount::ZERO, script_pubkey: script.clone() }, TxOut { value: Amount::ZERO, script_pubkey: main.script() }];
        let fee = rate * vsize_bound(ins.len(), &outs);
        // `held` counts plain BTC only, not the sats that token outputs sit on
        let pay = wind_down_pay(held, kept, total, fee)?;
        let dust = script.minimal_non_dust().to_sat();
        if pay < dust {
            bail!("refused: only {pay} sats are free, below Bitcoin's dust limit ({dust} sats)");
        }
        let change = total - fee - pay;
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ins.iter().map(|b| TxIn { previous_output: b.op, sequence: SEQ_RBF, ..Default::default() }).collect(),
            output: vec![TxOut { value: Amount::from_sat(pay), script_pubkey: script }, TxOut { value: Amount::from_sat(change), script_pubkey: main.script() }],
        };
        self.sign_inputs(&mut tx, &ins.iter().map(|b| (b.owner.clone(), b.value)).collect::<Vec<_>>())?;
        let txid = tx.compute_txid();
        let vsize = tx.vsize() as u64;
        self.ex.anchor = Some(BtcUtxo { op: OutPoint::new(txid, 1), value: change, owner: None, confirmed: false });
        let exposed = self.ex.dirty_since.take();
        self.ex.chain.push(Pending { exposed, txid, vsize, fee, user: String::new(), tx: hex_encode(&serialize(&tx)), batch: None });
        Ok(json!({"tx": hex_encode(&serialize(&tx)), "txid": txid.to_string(), "sats": pay, "fee": fee, "fee_rate": rate,
                  "vsize": vsize, "inputs": ins.len(), "kept_for_accounts": kept, "anchor": change}))
    }

    /// Full wind-down: signed by the platform key, pays out EVERY sat the enclave can spend to
    /// one address and retires the enclave. Unlike `ex_wind_down`, this does not keep balances,
    /// open orders, launch fees or market reserves; it also spends token UTXOs and any unclaimed
    /// deposits listed in `deposits` (each one checked on chain against its owner's deposit
    /// address). Only for closing an enclave where every account belongs to the same owner.
    fn ex_sweep_all(&mut self, r: &Value) -> Result<Value> {
        self.authorize_dev(r)?;
        let rate = fee_rate(r)?;
        let script = payout_script(r, false)?;
        self.refresh_confirmations();
        if !self.ex.chain.is_empty() {
            bail!("refused: wait for {} pending transaction(s) to confirm first", self.ex.chain.len());
        }
        if self.ex.btc.iter().any(|b| !b.confirmed) || self.ex.tok.iter().any(|t| !t.confirmed) {
            bail!("refused: wait for the enclave's BTC and token UTXOs to confirm first");
        }
        let anchor = self.ex.anchor.take().context("refused: no anchor UTXO yet (ex_set_anchor)")?;
        let mut extra: Vec<BtcUtxo> = vec![];
        if let Some(deps) = r.get("deposits").and_then(|v| v.as_array()) {
            if deps.len() > 1_000 {
                bail!("refused: too many deposits in one sweep (limit 1000)");
            }
            let mut seen: HashSet<OutPoint> = HashSet::new();
            for d in deps {
                let user = s(d, "user")?;
                PublicKey::from_str(&user).map_err(|_| anyhow!("refused: bad account key in deposits"))?;
                let op = OutPoint::from_str(&s(d, "outpoint")?)?;
                if !seen.insert(op) {
                    continue;
                }
                if self.ex.credited.contains(&op)
                    || op == anchor.op
                    || self.ex.btc.iter().any(|b| b.op == op)
                    || self.ex.tok.iter().any(|t| t.op == op)
                {
                    continue;
                }
                let tx = self.proven(op.txid).with_context(|| format!("refused: deposit {op} is not proven in the verified chain (wait for confirmations)"))?;
                if tx.is_coinbase() {
                    bail!("refused: coinbase output {op} cannot be swept");
                }
                let txo = tx.output.get(op.vout as usize).with_context(|| format!("refused: deposit {op} has no such output"))?;
                if txo.script_pubkey != self.deposit_key(&user)?.script() {
                    bail!("refused: deposit {op} is not the deposit address of {user}");
                }
                extra.push(BtcUtxo { op, value: txo.value.to_sat(), owner: Some(user), confirmed: true });
            }
        }
        let deposit_count = extra.len();
        let deposit_sats: u64 = extra.iter().map(|b| b.value).sum();
        let mut ins: Vec<BtcUtxo> = Vec::new();
        ins.push(anchor);
        ins.extend(self.ex.btc.drain(..));
        for t in self.ex.tok.drain(..) {
            ins.push(BtcUtxo { op: t.op, value: t.seal_sats, owner: t.owner, confirmed: true });
        }
        ins.extend(extra);
        if ins.len() > MAX_INPUTS {
            bail!("refused: {} UTXOs is more than one sweep transaction can hold ({MAX_INPUTS})", ins.len());
        }
        let total: u64 = ins.iter().map(|b| b.value).sum();
        let outs = [TxOut { value: Amount::ZERO, script_pubkey: script.clone() }];
        let fee = rate * vsize_bound(ins.len(), &outs);
        let pay = total.checked_sub(fee).context("refused: the sats held do not cover the miner fee")?;
        let dust = script.minimal_non_dust().to_sat();
        if pay < dust {
            bail!("refused: payout {pay} sats is below Bitcoin's dust limit ({dust} sats)");
        }
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ins.iter().map(|b| TxIn { previous_output: b.op, sequence: SEQ_RBF, ..Default::default() }).collect(),
            output: vec![TxOut { value: Amount::from_sat(pay), script_pubkey: script }],
        };
        self.sign_inputs(&mut tx, &ins.iter().map(|b| (b.owner.clone(), b.value)).collect::<Vec<_>>())?;
        let txid = tx.compute_txid();
        let vsize = tx.vsize() as u64;
        let hex = hex_encode(&serialize(&tx));
        // The whole books are paid out: nothing stays owed or claimable.
        self.ex.anchor = None;
        self.ex.btc.clear();
        self.ex.tok.clear();
        self.ex.sats.clear();
        self.ex.tokens.clear();
        self.ex.markets.clear();
        self.ex.orders.clear();
        self.ex.launch_paid.clear();
        self.ex.credited.clear();
        self.ex.paid.clear();
        self.ex.receipts.clear();
        self.ex.chain.clear();
        self.ex.dirty_since = None;
        self.ex.retired = true;
        self.ex.chain.push(Pending { exposed: None, txid, vsize, fee, user: String::new(), tx: hex.clone(), batch: None });
        Ok(json!({"tx": hex, "txid": txid.to_string(), "sats": pay, "fee": fee, "fee_rate": rate,
                  "vsize": vsize, "inputs": ins.len(), "deposits": deposit_count, "deposit_sats": deposit_sats, "retired": true}))
    }

    /// A trade at the market price for `user`: every check comes before any change, so a refusal
    /// changes nothing.
    fn trade(&mut self, user: &str, cid: ContractId, buy: bool, amount: u64, min: u64) -> Result<Value> {
        let user = user.to_string();
        let m = self.ex.markets.get(&cid).context("refused: no such market")?;
        if buy {
            let pay = amount;
            let have = self.ex.sats.get(&user).copied().unwrap_or(0);
            if pay == 0 || pay > have {
                bail!("refused: balance {have} sats, cannot pay {pay}");
            }
            let (fee, dy, _) = quote_buy(m, pay);
            if dy == 0 || dy < min {
                bail!("refused: would get {dy} tokens, below the minimum asked");
            }
            let m = self.ex.markets.get_mut(&cid).unwrap();
            m.real += pay - fee;
            m.tokens -= dy;
            *self.ex.sats.get_mut(&user).unwrap() -= pay;
            *self.ex.tokens.entry((user.clone(), cid)).or_default() += dy;
            let (to_creator, to_platform) = self.pay_fee(cid, fee);
            Ok(json!({"paid_sats": pay, "got_tokens": dy, "fee": fee, "creator_fee": to_creator, "platform_fee": to_platform}))
        } else {
            let dy = amount;
            let have = self.ex.tokens.get(&(user.clone(), cid)).copied().unwrap_or(0);
            if dy == 0 || dy > have {
                bail!("refused: balance {have} tokens, cannot sell {dy}");
            }
            let (gross, fee, _) = quote_sell(m, dy);
            let dx = gross.saturating_sub(fee);
            if dx == 0 || dx < min {
                bail!("refused: would get {dx} sats, below the minimum asked");
            }
            let m = self.ex.markets.get_mut(&cid).unwrap();
            if gross > m.real {
                bail!("refused: the market holds only {} real sats", m.real);
            }
            m.real -= gross;
            m.tokens += dy;
            *self.ex.tokens.get_mut(&(user.clone(), cid)).unwrap() -= dy;
            *self.ex.sats.entry(user).or_default() += dx;
            let (to_creator, to_platform) = self.pay_fee(cid, fee);
            Ok(json!({"sold_tokens": dy, "got_sats": dx, "fee": fee, "creator_fee": to_creator, "platform_fee": to_platform}))
        }
    }

    // ---------- limit orders ----------

    fn ex_limit(&mut self, r: &Value) -> Result<Value> {
        let user = self.authorize(r)?;
        let cid = cid_of(r)?;
        let buy = match s(r, "side")?.as_str() {
            "buy" => true,
            "sell" => false,
            x => bail!("refused: side must be buy or sell, not {x}"),
        };
        let (amount, cap) = (u(r, "amount")?, u(r, "cap")?);
        let m = self.ex.markets.get(&cid).context("refused: no such market")?;
        let now = cap_of((m.virt + m.real) as u128, m.tokens as u128);
        if amount == 0 {
            bail!("refused: an order needs an amount");
        }
        if buy && cap as u128 >= now {
            bail!("refused: a limit buy waits for a lower market cap than now ({now} sats): buy at market instead");
        }
        if buy && cap < m.virt {
            bail!("refused: this market cap never goes below its start of {} sats", m.virt);
        }
        if !buy && cap as u128 <= now {
            bail!("refused: a limit sell waits for a higher market cap than now ({now} sats): sell at market instead");
        }
        // an order that gets nothing even at its own price would wait for ever
        let worth = if buy { amount as u128 } else { amount as u128 * cap as u128 / LAUNCH_SUPPLY as u128 };
        let fee = (worth * FEE_BPS).div_ceil(10_000);
        let gets = if buy { (worth - fee.min(worth)) * LAUNCH_SUPPLY as u128 / (cap as u128).max(1) } else { worth.saturating_sub(fee) };
        if gets == 0 {
            bail!("refused: this order is too small to {} anything at a market cap of {cap} sats", if buy { "buy" } else { "sell for" });
        }
        if self.ex.orders.values().filter(|o| o.user == user).count() >= MAX_OPEN_ORDERS {
            bail!("refused: {MAX_OPEN_ORDERS} open orders already; cancel one first");
        }
        // what the order will spend leaves the balance now and waits in the order
        if buy {
            let have = self.ex.sats.get(&user).copied().unwrap_or(0);
            if amount > have {
                bail!("refused: balance {have} sats, cannot hold {amount}");
            }
            *self.ex.sats.get_mut(&user).unwrap() -= amount;
        } else {
            let have = self.ex.tokens.get(&(user.clone(), cid)).copied().unwrap_or(0);
            if amount > have {
                bail!("refused: balance {have} tokens, cannot hold {amount}");
            }
            *self.ex.tokens.get_mut(&(user.clone(), cid)).unwrap() -= amount;
        }
        self.ex.order_seq += 1;
        let id = self.ex.order_seq;
        let o = Order { user, cid, buy, amount, cap, got_sats: 0, got_tokens: 0 };
        let out = order_json(id, &o);
        self.ex.orders.insert(id, o);
        Ok(out)
    }

    /// Hands back what an order still holds and closes it.
    fn close_order(&mut self, id: u64) -> Option<Order> {
        let o = self.ex.orders.remove(&id)?;
        if o.amount > 0 {
            if o.buy {
                *self.ex.sats.entry(o.user.clone()).or_default() += o.amount;
            } else {
                *self.ex.tokens.entry((o.user.clone(), o.cid)).or_default() += o.amount;
            }
        }
        Some(o)
    }

    fn ex_cancel(&mut self, r: &Value) -> Result<Value> {
        let user = self.authorize(r)?;
        let id = u(r, "id")?;
        if self.ex.orders.get(&id).is_none_or(|o| o.user != user) {
            bail!("refused: no open order {id} of yours");
        }
        let o = self.close_order(id).expect("checked above");
        Ok(json!({"cancelled": id, "returned": o.amount, "side": if o.buy { "buy" } else { "sell" }, "contract": o.cid.to_string()}))
    }

    /// Fills, oldest first, the orders of market `cid` whose cap the price has reached, each as far
    /// as its cap allows. One fill moves the price and can open the way for another, so this goes on
    /// until nothing more fills (at most MAX_FILLS times).
    fn match_orders(&mut self, cid: ContractId) -> Vec<Value> {
        let mut fills = vec![];
        let mut tried = HashSet::new();
        while fills.len() < MAX_FILLS {
            let Some(m) = self.ex.markets.get(&cid) else { break };
            let now = cap_of((m.virt + m.real) as u128, m.tokens as u128);
            let next = self.ex.orders.iter()
                .find(|(id, o)| o.cid == cid && !tried.contains(*id) && if o.buy { now <= o.cap as u128 } else { now >= o.cap as u128 })
                .map(|(id, _)| *id);
            let Some(id) = next else { break };
            match self.fill_some(id) {
                Some(f) => {
                    fills.push(f);
                    tried.clear();
                }
                None => {
                    tried.insert(id);
                }
            }
        }
        fills
    }

    /// Fills as much of order `id` as its cap allows: a buy never takes the market cap above it and
    /// a sell never below. The part that fills is handed to its owner and traded like any trade of
    /// theirs; the rest keeps waiting. None if nothing could be filled.
    fn fill_some(&mut self, id: u64) -> Option<Value> {
        let o = self.ex.orders.get(&id)?.clone();
        let size = {
            let m = self.ex.markets.get(&o.cid)?;
            let cap = o.cap as u128;
            if o.buy {
                most(o.amount, |n| quote_buy(m, n).2 <= cap).filter(|n| quote_buy(m, *n).1 > 0)?
            } else {
                most(o.amount, |n| { let (gross, _, after) = quote_sell(m, n); after >= cap && gross <= m.real })
                    .filter(|n| { let (gross, fee, _) = quote_sell(m, *n); gross > fee })?
            }
        };
        let key = (o.user.clone(), o.cid);
        if o.buy {
            *self.ex.sats.entry(o.user.clone()).or_default() += size;
        } else {
            *self.ex.tokens.entry(key.clone()).or_default() += size;
        }
        let t = match self.trade(&o.user, o.cid, o.buy, size, 0) {
            Ok(t) => t,
            Err(_) => {
                // nothing changed: take the part back into the order and leave it waiting
                if o.buy {
                    *self.ex.sats.get_mut(&o.user).unwrap() -= size;
                } else {
                    *self.ex.tokens.get_mut(&key).unwrap() -= size;
                }
                return None;
            }
        };
        let (sats, tokens) = if o.buy { (size, t["got_tokens"].as_u64().unwrap_or(0)) } else { (t["got_sats"].as_u64().unwrap_or(0), size) };
        let ord = self.ex.orders.get_mut(&id).unwrap();
        ord.amount -= size;
        ord.got_sats += sats;
        ord.got_tokens += tokens;
        // done once nothing is left, or what is left would get nothing at today's price: it goes back
        let m = self.ex.markets.get(&o.cid).unwrap();
        let done = ord.amount == 0
            || if o.buy { quote_buy(m, ord.amount).1 == 0 } else { let (g, f, _) = quote_sell(m, ord.amount); g <= f };
        let mut f = order_json(id, ord);
        f["sats"] = sats.into();
        f["tokens"] = tokens.into();
        f["done"] = done.into();
        if done {
            self.close_order(id);
        }
        Some(f)
    }

    /// The 1% trading fee: half to the coin's creator, half to the platform account (the dev's
    /// upgrade key, a normal account it withdraws from by signing). Without an upgrade key the
    /// platform half stays in the market. Both are balances inside the books, so the checks hold.
    fn pay_fee(&mut self, cid: ContractId, fee: u64) -> (u64, u64) {
        let m = self.ex.markets.get_mut(&cid).expect("market");
        let creator = m.creator.clone();
        let to_creator = fee / 2;
        let to_platform = fee - to_creator;
        m.fees += to_creator;
        *self.ex.sats.entry(creator).or_default() += to_creator;
        match self.ex.upgrade_key {
            Some(k) => {
                // once the platform coin is set, part of the platform's half buys it back
                let burn = if self.ex.buyback.is_some() { to_platform * BUYBACK_PCT / 100 } else { 0 };
                *self.ex.sats.entry(k.to_string()).or_default() += to_platform - burn;
                if burn > 0 {
                    *self.ex.sats.entry(BURN.to_string()).or_default() += burn;
                }
            }
            None => self.ex.markets.get_mut(&cid).unwrap().real += to_platform,
        }
        (to_creator, to_platform)
    }

    // ---------- withdrawals: signed here, paid from the enclave's UTXOs ----------

    fn refresh_confirmations(&mut self) {
        let unconf: Vec<Txid> = self.ex.btc.iter().filter(|b| !b.confirmed).map(|b| b.op.txid)
            .chain(self.ex.tok.iter().filter(|t| !t.confirmed).map(|t| t.op.txid)).collect();
        let proven: HashSet<Txid> = unconf.into_iter().filter(|t| self.proven(*t).is_some()).collect();
        for b in &mut self.ex.btc {
            b.confirmed |= proven.contains(&b.op.txid);
        }
        for t in &mut self.ex.tok {
            t.confirmed |= proven.contains(&t.op.txid);
        }
        if self.tip_rebatched() {
            self.settle_older_batch();
        }
        // a tx in a block (any depth) takes every one before it in the chain out of the mempool too
        if let Some(i) = self.ex.chain.iter().rposition(|p| self.mined(p.txid)) {
            self.ex.chain.drain(..=i);
        }
    }
    fn chain_room(&self) -> Result<()> {
        if self.ex.chain.len() >= MAX_CHAIN || self.tip_rebatched() {
            bail!("refused: {} withdrawals are waiting for a block (Bitcoin relays at most 25 in a row); BTC withdrawals still go through, this one can go after the next block", self.ex.chain.len());
        }
        Ok(())
    }
    /// The last pending tx was already replaced by a bigger batch: an older version of it could still
    /// reach a block instead, so nothing may spend this version's anchor until one of them does.
    fn tip_rebatched(&self) -> bool {
        self.ex.chain.last().and_then(|p| p.batch.as_ref()).is_some_and(|b| !b.older.is_empty())
    }
    /// BTC withdrawals and bumps change the last tx instead of adding one after it.
    fn must_rebatch(&self) -> bool {
        self.ex.chain.len() >= CHAIN_LIMIT || self.tip_rebatched()
    }
    /// An older version of a replaced batch reached a block instead of the newest: the people added
    /// after it were not paid, so they get back what it cost them; inputs it did not use are ours again.
    fn settle_older_batch(&mut self) {
        let Some(p) = self.ex.chain.last() else { return };
        let Some(b) = p.batch.clone() else { return };
        let Some(o) = b.older.iter().find(|o| self.mined(o.txid)).cloned() else { return };
        for (user, cost) in &b.joins[o.njoins..] {
            *self.ex.sats.entry(user.clone()).or_default() += cost;
        }
        self.ex.btc.extend(b.ins[o.nins..].iter().cloned());
        self.ex.anchor = Some(BtcUtxo { op: OutPoint::new(o.txid, o.npays as u32), value: o.change, owner: None, confirmed: true });
        let replaced = p.txid.to_string();
        self.ex.chain.clear();
        self.ex.refunded.extend(b.joins[o.njoins..].iter().map(|(u, c)| json!({"user": u, "sats": c, "replaced": replaced, "mined": o.txid.to_string()})));
        let over = self.ex.refunded.len().saturating_sub(200);
        self.ex.refunded.drain(..over);
    }
    /// Take confirmed BTC UTXOs (largest first) until `have` plus their value covers `need(n)`,
    /// n being how many were taken: every extra input makes the tx, and so its fee, bigger.
    fn take_btc(&mut self, have: u64, need: impl Fn(usize) -> u64) -> Result<Vec<BtcUtxo>> {
        self.ex.btc.sort_by(|a, b| b.confirmed.cmp(&a.confirmed).then(b.value.cmp(&a.value)));
        let (mut sum, mut n) = (have, 0);
        while sum < need(n) {
            if n >= MAX_INPUTS {
                bail!("refused: this needs more than {MAX_INPUTS} inputs; withdraw less at a time");
            }
            let b = self.ex.btc.get(n).filter(|b| b.confirmed).context("refused: the enclave's confirmed BTC is still settling, try again after the next block")?;
            sum += b.value;
            n += 1;
        }
        Ok(self.ex.btc.drain(..n).collect())
    }
    fn sign_inputs(&self, tx: &mut Transaction, owners: &[(Option<String>, u64)]) -> Result<()> {
        for (i, (owner, value)) in owners.iter().enumerate() {
            tx.input[i].witness = self.key_of(owner)?.sign(tx, i, *value);
        }
        Ok(())
    }

    /// BTC out to any address, at the fee rate the user signed for. The user pays the fee.
    fn ex_withdraw_btc(&mut self, r: &Value) -> Result<Value> {
        let user = self.authorize(r)?;
        let sats = u(r, "sats")?;
        let rate = fee_rate(r)?;
        let script = payout_script(r, false)?;
        let have = self.ex.sats.get(&user).copied().unwrap_or(0);
        let main = self.key_of(&None)?;
        let outs = [TxOut { value: Amount::from_sat(sats), script_pubkey: script.clone() },
                    TxOut { value: Amount::ZERO, script_pubkey: main.script() }];
        // inputs: the anchor plus n more
        let fee_for = |n: usize| rate * vsize_bound(1 + n, &outs);
        let dust = script.minimal_non_dust().to_sat();
        if sats < dust {
            bail!("refused: Bitcoin does not relay a payment under {dust} sats to this kind of address");
        }
        if sats.saturating_add(fee_for(0)) > have {
            bail!("refused: balance {have} sats, withdrawal needs {} (incl. {} fee at {rate} sat/vB)", sats.saturating_add(fee_for(0)), fee_for(0));
        }
        self.refresh_confirmations();
        if self.must_rebatch() {
            return self.rebatch(&user, have, Some(TxOut { value: Amount::from_sat(sats), script_pubkey: script }), rate);
        }
        let anchor = self.ex.anchor.take().context("refused: no anchor UTXO yet (ex_set_anchor)")?;
        // the anchor pays too; whatever is left (at least ANCHOR_MIN) becomes the next anchor
        let extra = match self.take_btc(anchor.value, |n| sats + fee_for(n) + ANCHOR_MIN) {
            Ok(b) => b,
            Err(e) => {
                self.ex.anchor = Some(anchor);
                return Err(e);
            }
        };
        let fee = fee_for(extra.len());
        let debit = sats + fee;
        if debit > have {
            self.ex.anchor = Some(anchor);
            self.ex.btc.extend(extra);
            bail!("refused: balance {have} sats, withdrawal needs {debit} (incl. {fee} fee at {rate} sat/vB)");
        }
        let ins: Vec<BtcUtxo> = std::iter::once(anchor).chain(extra).collect();
        let total: u64 = ins.iter().map(|b| b.value).sum();
        let change = total - debit; // >= ANCHOR_MIN
        let pay = TxOut { value: Amount::from_sat(sats), script_pubkey: script };
        let output = vec![pay.clone(), TxOut { value: Amount::from_sat(change), script_pubkey: main.script() }];
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ins.iter().map(|b| TxIn { previous_output: b.op, sequence: SEQ_RBF, ..Default::default() }).collect(),
            output,
        };
        self.sign_inputs(&mut tx, &ins.iter().map(|b| (b.owner.clone(), b.value)).collect::<Vec<_>>())?;
        let txid = tx.compute_txid();
        let vsize = tx.vsize() as u64;
        self.ex.anchor = Some(BtcUtxo { op: OutPoint::new(txid, 1), value: change, owner: None, confirmed: false });
        let exposed = self.ex.dirty_since.take();
        let batch = Batch { ins, pays: vec![pay], joins: vec![(user.clone(), debit)], older: vec![] };
        self.ex.chain.push(Pending { exposed, txid, vsize, fee, user: user.clone(), tx: hex_encode(&serialize(&tx)), batch: Some(batch) });
        *self.ex.sats.get_mut(&user).unwrap() -= debit;
        Ok(json!({"tx": hex_encode(&serialize(&tx)), "txid": txid.to_string(), "sats": sats, "fee": fee, "fee_rate": rate, "vsize": vsize}))
    }

    /// Replace the last pending tx (a BTC withdrawal batch that nothing spends yet) by one that also
    /// pays `add`, or, with `add` None, by the same one at a higher fee (a bump). Relay rules: the new
    /// tx pays more than the old by at least INCREMENTAL_RATE per vB of its whole size, and at least
    /// the old fee rate on the bytes it adds; a withdrawal pays its own `rate` on those bytes, a bump
    /// makes the whole chain reach `rate`. The asker pays the difference, nobody else.
    fn rebatch(&mut self, user: &str, have: u64, add: Option<TxOut>, rate: u64) -> Result<Value> {
        let p = self.ex.chain.last().context("refused: no withdrawal is waiting")?;
        let b = p.batch.clone().context("refused: the last waiting tx is not a BTC withdrawal; try again after the next block")?;
        if add.is_some() && b.pays.len() >= MAX_BATCH {
            bail!("refused: {MAX_BATCH} withdrawals are waiting in one tx already; try again after the next block");
        }
        let (old_txid, old_fee, old_vsize, old_exposed) = (p.txid, p.fee, p.vsize.max(1), p.exposed);
        let (rest_v, rest_f) = self.ex.chain[..self.ex.chain.len() - 1].iter().fold((0, 0), |(v, f), p| (v + p.vsize, f + p.fee));
        let cur = self.ex.anchor.take().context("refused: no anchor UTXO yet (ex_set_anchor)")?;
        if cur.op.txid != old_txid {
            self.ex.anchor = Some(cur);
            bail!("refused: the anchor is not the last waiting tx's");
        }
        let main = self.key_of(&None)?;
        let mut pays = b.pays.clone();
        pays.extend(add.clone());
        let mut outs = pays.clone();
        outs.push(TxOut { value: Amount::ZERO, script_pubkey: main.script() });
        let paid_out: u64 = pays.iter().map(|o| o.value.to_sat()).sum();
        let add_sats = add.as_ref().map_or(0, |a| a.value.to_sat());
        let bump = add.is_none();
        let fee_for = |n: usize| {
            let v = vsize_bound(b.ins.len() + n, &outs);
            let added = v.saturating_sub(old_vsize);
            let mut f = old_fee + INCREMENTAL_RATE * v;
            f = f.max(old_fee + (old_fee * added).div_ceil(old_vsize));
            f = f.max(old_fee + rate * added);
            if bump {
                f = f.max((rate * (rest_v + v)).saturating_sub(rest_f));
            }
            f
        };
        let have_in: u64 = b.ins.iter().map(|i| i.value).sum();
        let extra = match self.take_btc(have_in, |n| paid_out + fee_for(n) + ANCHOR_MIN) {
            Ok(x) => x,
            Err(e) => {
                self.ex.anchor = Some(cur);
                return Err(e);
            }
        };
        let fee = fee_for(extra.len());
        let cost = add_sats + fee - old_fee;
        if cost > have {
            self.ex.anchor = Some(cur);
            self.ex.btc.extend(extra);
            bail!("refused: balance {have} sats, this needs {cost} ({} fee: the waiting tx is replaced by a bigger one)", fee - old_fee);
        }
        let ins: Vec<BtcUtxo> = b.ins.iter().cloned().chain(extra).collect();
        let change = ins.iter().map(|i| i.value).sum::<u64>() - paid_out - fee;
        let mut output = pays.clone();
        output.push(TxOut { value: Amount::from_sat(change), script_pubkey: main.script() });
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ins.iter().map(|i| TxIn { previous_output: i.op, sequence: SEQ_RBF, ..Default::default() }).collect(),
            output,
        };
        self.sign_inputs(&mut tx, &ins.iter().map(|i| (i.owner.clone(), i.value)).collect::<Vec<_>>())?;
        let txid = tx.compute_txid();
        let vsize = tx.vsize() as u64;
        let mut older = b.older.clone();
        older.push(Older { txid: old_txid, npays: b.pays.len(), nins: b.ins.len(), njoins: b.joins.len(), change: cur.value });
        let mut joins = b.joins.clone();
        joins.push((user.to_string(), cost));
        let exposed = [old_exposed, self.ex.dirty_since.take()].into_iter().flatten().min();
        let hex = hex_encode(&serialize(&tx));
        *self.ex.chain.last_mut().unwrap() = Pending { exposed, txid, vsize, fee, user: user.to_string(), tx: hex.clone(),
                                                       batch: Some(Batch { ins, pays: pays.clone(), joins, older }) };
        self.ex.anchor = Some(BtcUtxo { op: OutPoint::new(txid, pays.len() as u32), value: change, owner: None, confirmed: false });
        *self.ex.sats.get_mut(user).unwrap() -= cost;
        let mut out = json!({"tx": hex, "txid": txid.to_string(), "replaces": old_txid.to_string(), "fee": cost - add_sats, "fee_rate": rate,
                             "vsize": vsize, "batch_fee": fee, "payouts": pays.len(), "pending": self.ex.chain.len()});
        if bump {
            out["bumps"] = old_txid.to_string().into();
        } else {
            out["sats"] = add_sats.into();
        }
        Ok(out)
    }

    /// Speed up a stuck withdrawal (CPFP). Every pending withdrawal spends the one before it
    /// through the anchor, so a child spending the anchor pulls the whole chain along: it pays
    /// enough that the chain and the child together reach `fee_rate`. The user pays for it.
    fn ex_bump(&mut self, r: &Value) -> Result<Value> {
        let user = self.authorize(r)?;
        let txid = Txid::from_str(&s(r, "txid")?)?;
        let rate = fee_rate(r)?;
        let have = self.ex.sats.get(&user).copied().unwrap_or(0);
        self.refresh_confirmations();
        if !self.ex.chain.iter().any(|p| p.txid == txid) {
            bail!("refused: {txid} is not a pending withdrawal of this enclave (already in a block?)");
        }
        let (sum_v, sum_f) = self.ex.chain.iter().fold((0, 0), |(v, f), p| (v + p.vsize, f + p.fee));
        if sum_f >= rate * sum_v {
            bail!("refused: the pending withdrawals already pay {:.1} sat/vB", sum_f as f64 / sum_v as f64);
        }
        // the last place in the chain is for BTC withdrawals: there a bump replaces the batch tx
        if self.ex.chain.len() >= MAX_CHAIN || self.tip_rebatched() {
            return self.rebatch(&user, have, None, rate);
        }
        let main = self.key_of(&None)?;
        let outs = [TxOut { value: Amount::ZERO, script_pubkey: main.script() }];
        let fee_for = |n: usize| rate * (sum_v + vsize_bound(1 + n, &outs)) - sum_f;
        if fee_for(0) > have {
            bail!("refused: balance {have} sats, the bump costs {} sats", fee_for(0));
        }
        let anchor = self.ex.anchor.take().context("refused: no anchor UTXO yet (ex_set_anchor)")?;
        let extra = match self.take_btc(anchor.value, |n| fee_for(n) + ANCHOR_MIN) {
            Ok(b) => b,
            Err(e) => {
                self.ex.anchor = Some(anchor);
                return Err(e);
            }
        };
        let fee = fee_for(extra.len());
        if fee > have {
            self.ex.anchor = Some(anchor);
            self.ex.btc.extend(extra);
            bail!("refused: balance {have} sats, the bump costs {fee} sats");
        }
        let ins: Vec<BtcUtxo> = std::iter::once(anchor).chain(extra).collect();
        let change = ins.iter().map(|b| b.value).sum::<u64>() - fee;
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ins.iter().map(|b| TxIn { previous_output: b.op, sequence: Sequence::MAX, ..Default::default() }).collect(),
            output: vec![TxOut { value: Amount::from_sat(change), script_pubkey: main.script() }],
        };
        self.sign_inputs(&mut tx, &ins.iter().map(|b| (b.owner.clone(), b.value)).collect::<Vec<_>>())?;
        let child = tx.compute_txid();
        let vsize = tx.vsize() as u64;
        self.ex.anchor = Some(BtcUtxo { op: OutPoint::new(child, 0), value: change, owner: None, confirmed: false });
        let exposed = self.ex.dirty_since.take();
        self.ex.chain.push(Pending { exposed, txid: child, vsize, fee, user: user.clone(), tx: hex_encode(&serialize(&tx)), batch: None });
        *self.ex.sats.get_mut(&user).unwrap() -= fee;
        let (pv, pf) = (sum_v + vsize, sum_f + fee);
        Ok(json!({"tx": hex_encode(&serialize(&tx)), "txid": child.to_string(), "bumps": txid.to_string(), "fee": fee,
                  "fee_rate": rate, "package_vsize": pv, "package_fee": pf, "pending": self.ex.chain.len()}))
    }

    /// Tokens out to the user's own RGB wallet: they get a tx to broadcast and the RGB history
    /// for output 0 (accept it with the returned blinding once the tx confirms).
    fn ex_withdraw_token(&mut self, r: &Value) -> Result<Value> {
        let user = self.authorize(r)?;
        let cid = cid_of(r)?;
        let (dest, amount) = token_dest(r, cid)?;
        if let TokenDest::Blinded { recipient_id, .. } | TokenDest::Witness { recipient_id, .. } = &dest {
            if self.ex.paid.contains(recipient_id) {
                bail!("refused: this invoice was already paid; make a new one in the wallet");
            }
        }
        let rate = fee_rate(r)?;
        let have_t = self.ex.tokens.get(&(user.clone(), cid)).copied().unwrap_or(0);
        let have_s = self.ex.sats.get(&user).copied().unwrap_or(0);
        if amount == 0 || amount > have_t {
            bail!("refused: balance {have_t} tokens, cannot withdraw {amount}");
        }
        let main = self.key_of(&None)?;
        // the user pays for the output their tokens sit on, when this tx makes one
        let user_seal = if dest.script().is_some() { SEAL_SATS } else { 0 };
        let outs = |rest: bool| token_outputs(dest.script(), &main.script(), rest, 0, ScriptBuf::new_op_return([0u8; 32])).0;
        // a guess with one token input and the anchor, to refuse early
        let guess = user_seal + rate * vsize_bound(2, &outs(true));
        if guess > have_s {
            bail!("refused: withdrawing tokens costs about {guess} sats (fee at {rate} sat/vB), balance {have_s}");
        }
        self.refresh_confirmations();
        self.chain_room()?;
        // token UTXOs of this contract, confirmed, enough to cover `amount`
        let mut picked = vec![];
        let mut got = 0;
        let mut i = 0;
        while got < amount && i < self.ex.tok.len() {
            if self.ex.tok[i].cid == cid && self.ex.tok[i].confirmed {
                let t = self.ex.tok.remove(i);
                got += t.amount;
                picked.push(t);
            } else {
                i += 1;
            }
        }
        if got < amount {
            self.ex.tok.extend(picked);
            bail!("refused: the enclave's tokens are still settling, try again after the next block");
        }
        for t in &picked {
            if !self.ex.absorbed.contains(&t.op) {
                let (h, op, b) = (t.history.clone(), t.op, t.blinding);
                if let Err(e) = self.absorb_any(&h, op, b) {
                    self.ex.tok.extend(picked);
                    return Err(e);
                }
                self.ex.absorbed.insert(op);
            }
        }
        let rest = got - amount;
        let seals_in: u64 = picked.iter().map(|t| t.seal_sats).sum();
        let seals_out = user_seal + if rest > 0 { SEAL_SATS } else { 0 };
        let outs_est = outs(rest > 0);
        // inputs: the token UTXOs, the anchor, and n more
        let fee_for = |n: usize| rate * vsize_bound(picked.len() + 1 + n, &outs_est);
        let Some(anchor) = self.ex.anchor.take() else {
            self.ex.tok.extend(picked);
            bail!("refused: no anchor UTXO yet (ex_set_anchor)");
        };
        // the change becomes the next anchor: keep it above dust
        let btc_in = match self.take_btc(seals_in + anchor.value, |n| seals_out + fee_for(n) + ANCHOR_MIN) {
            Ok(mut b) => {
                b.insert(0, anchor.clone());
                b
            }
            Err(e) => {
                self.ex.tok.extend(picked);
                self.ex.anchor = Some(anchor);
                return Err(e);
            }
        };
        let tx_fee = fee_for(btc_in.len() - 1);
        // the user pays for their own seal, and for ours too when the seals spent cannot cover it
        let fee = user_seal + tx_fee + if rest > 0 { SEAL_SATS.saturating_sub(seals_in) } else { 0 };
        if fee > have_s {
            self.ex.tok.extend(picked);
            self.ex.anchor = Some(btc_in[0].clone());
            self.ex.btc.extend(btc_in.into_iter().skip(1));
            bail!("refused: withdrawing tokens costs {fee} sats (seal + fee at {rate} sat/vB), balance {have_s}");
        }
        let need_out = seals_out + tx_fee;
        let total = seals_in + btc_in.iter().map(|b| b.value).sum::<u64>();
        let change = total - need_out;

        let (output, user_vout, rest_vout, change_vout) =
            token_outputs(dest.script(), &main.script(), rest > 0, change, ScriptBuf::new_op_return([]));
        let mut map = HashMap::new();
        if let Some(v) = user_vout {
            map.insert(map_vout(&output, v), amount);
        }
        if let Some(v) = rest_vout {
            map.insert(map_vout(&output, v), rest);
        }
        let blinded = match &dest {
            TokenDest::Blinded { recipient_id, .. } => HashMap::from([(cid, vec![(recipient_id.clone(), amount)])]),
            _ => HashMap::new(),
        };
        let mut owners: Vec<(Option<String>, u64)> = picked.iter().map(|t| (t.owner.clone(), t.seal_sats)).collect();
        owners.extend(btc_in.iter().map(|b| (b.owner.clone(), b.value)));
        let input = picked.iter().map(|t| t.op).chain(btc_in.iter().map(|b| b.op))
            .map(|op| TxIn { previous_output: op, sequence: Sequence::MAX, ..Default::default() }).collect();
        let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output };

        let mut psbt = Psbt::from_unsigned_tx(tx)?;
        for (i, (owner, value)) in owners.iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(TxOut { value: Amount::from_sat(*value), script_pubkey: self.key_of(owner)?.script() });
        }
        let blinding = random_u64();
        // The stash must hold exactly what the books say on these inputs: asking for one token more
        // than the books hold has to fail. If it does not, an input carries tokens the books never
        // credited, and the transition would not balance: everything it moves would be lost.
        let mut probe = psbt.clone();
        let over = HashMap::from([(map_vout(&output_of(&psbt), change_vout), got + 1)]);
        match self.wallet.color_psbt(&mut probe, coloring(cid, over, blinding)) {
            Err(e) if format!("{e:?}").contains("greater than available") => {}
            _ => {
                self.ex.tok.extend(picked);
                self.ex.anchor = Some(btc_in[0].clone());
                self.ex.btc.extend(btc_in.into_iter().skip(1));
                bail!("refused: the enclave's RGB records hold more of this token on these inputs than its books; nothing was sent");
            }
        }
        let colored = self.wallet.color_psbt_and_consume_blinded(&mut psbt, coloring(cid, map, blinding), blinded);
        let transfers = match colored {
            Ok(t) => t,
            Err(e) => {
                self.ex.tok.extend(picked);
                self.ex.anchor = Some(btc_in[0].clone());
                self.ex.btc.extend(btc_in.into_iter().skip(1));
                bail!("coloring failed: {e}");
            }
        };
        self.n += 1;
        let f = format!("{}/withdraw{}.rgb", self.dir, self.n);
        transfers[0].save_file(&f)?;
        let history = std::fs::read(&f);
        let _ = std::fs::remove_file(&f);
        let history = history?;
        let mut tx = psbt.unsigned_tx.clone();
        self.sign_inputs(&mut tx, &owners)?;
        let txid = tx.compute_txid();
        if let Some(v) = rest_vout {
            self.ex.absorbed.insert(OutPoint::new(txid, v)); // our own transition: the stash knows it
            self.ex.tok.push(TokUtxo { op: OutPoint::new(txid, v), cid, amount: rest, seal_sats: SEAL_SATS, owner: None, confirmed: false,
                                       history: history.clone(), blinding });
        }
        self.ex.anchor = Some(BtcUtxo { op: OutPoint::new(txid, change_vout), value: change, owner: None, confirmed: false });
        let exposed = self.ex.dirty_since.take();
        self.ex.chain.push(Pending { exposed, txid, vsize: tx.vsize() as u64, fee: tx_fee, user: user.clone(), tx: hex_encode(&serialize(&tx)), batch: None });
        *self.ex.tokens.get_mut(&(user.clone(), cid)).unwrap() -= amount;
        *self.ex.sats.get_mut(&user).unwrap() -= fee;
        // for an invoice, the host posts `history` (the consignment) to the invoice's proxy
        if let TokenDest::Blinded { recipient_id, .. } | TokenDest::Witness { recipient_id, .. } = &dest {
            self.ex.paid.insert(recipient_id.clone());
        }
        let (recipient_id, endpoints) = match &dest {
            TokenDest::Blinded { recipient_id, endpoints } | TokenDest::Witness { recipient_id, endpoints, .. } => {
                (Some(recipient_id.clone()), endpoints.clone())
            }
            TokenDest::Script(_) => (None, vec![]),
        };
        Ok(json!({"tx": hex_encode(&serialize(&tx)), "txid": txid.to_string(), "vout": user_vout, "amount": amount,
                  "history": hex_encode(&history), "blinding": blinding, "fee_sats": fee, "fee": tx_fee, "fee_rate": rate,
                  "recipient_id": recipient_id, "endpoints": endpoints}))
    }


    // ---------- persistence and replication ----------

    fn ex_state(&self) -> Value {
        let op = |o: &OutPoint| o.to_string();
        json!({
            "seq": self.ex.seq,
            "nonces": self.ex.nonces,
            "sats": self.ex.sats,
            "tokens": self.ex.tokens.iter().map(|((u, c), n)| json!([u, c.to_string(), n])).collect::<Vec<_>>(),
            "markets": self.ex.markets.iter().map(|(c, m)| json!({"cid": c.to_string(), "ticker": m.ticker, "creator": m.creator,
                "virt": m.virt, "real": m.real, "tokens": m.tokens, "fees": m.fees})).collect::<Vec<_>>(),
            "orders": self.ex.orders.iter().map(|(id, o)| order_json(*id, o)).collect::<Vec<_>>(),
            "order_seq": self.ex.order_seq,
            "btc": self.ex.btc.iter().map(|b| json!({"op": op(&b.op), "value": b.value, "owner": b.owner, "confirmed": b.confirmed})).collect::<Vec<_>>(),
            "tok": self.ex.tok.iter().map(|t| json!({"op": op(&t.op), "cid": t.cid.to_string(), "amount": t.amount, "seal_sats": t.seal_sats,
                "owner": t.owner, "confirmed": t.confirmed, "history": hex_encode(&t.history), "blinding": t.blinding})).collect::<Vec<_>>(),
            "credited": self.ex.credited.iter().map(op).collect::<Vec<_>>(),
            "paid": self.ex.paid,
            "launch_paid": self.ex.launch_paid,
            "receipts": self.ex.receipts,
            "anchor": self.ex.anchor.as_ref().map(|a| json!({"op": op(&a.op), "value": a.value})),
            "upgrade_key": self.ex.upgrade_key.map(|k| k.to_string()),
            "upgrade_nonce": self.ex.upgrade_nonce,
            "buyback": self.ex.buyback.map(|c| c.to_string()),
            "anchor_made": self.ex.anchor_made,
            "dirty_since": self.ex.dirty_since,
            "upgrade": self.ex.upgrade.as_ref().map(|(m, t)| json!([m, t.to_string()])),
            "retired": self.ex.retired,
            "chain": self.ex.chain.iter().map(|p| json!([p.txid.to_string(), p.vsize, p.fee, p.user, p.tx, p.exposed, p.batch.as_ref().map(batch_json)])).collect::<Vec<_>>(),
            "refunded": self.ex.refunded,
            "kms": self.ex.kms,
            "sk": self.key.as_ref().map(|k| hex_encode(&k.sk.secret_bytes())),
            "epoch": self.ex.epoch,
            "group": self.ex.group.iter().map(|g| g.to_string()).collect::<Vec<_>>(),
            "floor": self.chain.lock().unwrap().floor_mark().map(|(h, b)| json!([h, b.to_string()])),
        })
    }
    fn ex_load(&mut self, v: &Value) -> Result<()> {
        let cid = |x: &Value| ContractId::from_str(x.as_str().unwrap_or("")).map_err(|e| anyhow!("bad contract id: {e:?}"));
        let op = |x: &Value| OutPoint::from_str(x.as_str().unwrap_or("")).map_err(|e| anyhow!("bad outpoint: {e}"));
        let owner = |x: &Value| x.as_str().map(String::from);
        let arr = |k: &str| v[k].as_array().cloned().unwrap_or_default();
        if let Some(f) = v["floor"].as_array() {
            let h = f.first().and_then(|x| x.as_u64()).context("bad floor")? as u32;
            let b = rgb_lib::bitcoin::BlockHash::from_str(f.get(1).and_then(|x| x.as_str()).unwrap_or("")).context("bad floor")?;
            let mut c = self.chain.lock().unwrap();
            if c.floor.is_none_or(|old| old.0 < h) {
                c.floor = Some((h, b));
            }
        }
        let map_u64 = |k: &str| -> HashMap<String, u64> {
            v[k].as_object().map(|o| o.iter().map(|(a, b)| (a.clone(), b.as_u64().unwrap_or(0))).collect()).unwrap_or_default()
        };
        let mut tokens = HashMap::new();
        for t in arr("tokens") {
            tokens.insert((t[0].as_str().unwrap_or("").to_string(), cid(&t[1])?), t[2].as_u64().unwrap_or(0));
        }
        let mut markets = HashMap::new();
        for m in arr("markets") {
            markets.insert(cid(&m["cid"])?, Market { ticker: s(&m, "ticker")?, creator: s(&m, "creator")?, virt: u(&m, "virt")?, real: u(&m, "real")?, tokens: u(&m, "tokens")?, fees: m["fees"].as_u64().unwrap_or(0) });
        }
        let mut orders = BTreeMap::new();
        for o in arr("orders") {
            orders.insert(u(&o, "id")?, Order { user: s(&o, "user")?, cid: cid(&o["contract"])?, buy: s(&o, "side")? == "buy", amount: u(&o, "amount")?,
                cap: u(&o, "cap")?, got_sats: u(&o, "got_sats")?, got_tokens: u(&o, "got_tokens")? });
        }
        let mut btc = vec![];
        for b in arr("btc") {
            btc.push(BtcUtxo { op: op(&b["op"])?, value: u(&b, "value")?, owner: owner(&b["owner"]), confirmed: b["confirmed"].as_bool().unwrap_or(false) });
        }
        let mut tok = vec![];
        for t in arr("tok") {
            tok.push(TokUtxo { op: op(&t["op"])?, cid: cid(&t["cid"])?, amount: u(&t, "amount")?, seal_sats: u(&t, "seal_sats")?, owner: owner(&t["owner"]),
                confirmed: t["confirmed"].as_bool().unwrap_or(false), history: hex_decode(&s(&t, "history")?)?, blinding: u(&t, "blinding")? });
        }
        let mut credited = HashSet::new();
        for c in arr("credited") {
            credited.insert(op(&c)?);
        }
        self.ex.nonces = map_u64("nonces");
        self.ex.sats = map_u64("sats");
        self.ex.tokens = tokens;
        self.ex.markets = markets;
        self.ex.orders = orders;
        self.ex.order_seq = v["order_seq"].as_u64().unwrap_or(0);
        self.ex.btc = btc;
        self.ex.tok = tok;
        self.ex.credited = credited;
        self.ex.paid = arr("paid").iter().filter_map(|p| p.as_str().map(String::from)).collect();
        self.ex.launch_paid = map_u64("launch_paid");
        let mut group = vec![];
        for g in arr("group") {
            group.push(PublicKey::from_str(g.as_str().unwrap_or(""))?);
        }
        self.ex.receipts = v["receipts"].as_object().map(|o| o.iter().map(|(a, b)| (a.clone(), b.clone())).collect()).unwrap_or_default();
        self.ex.group = group;
        self.ex.anchor = match &v["anchor"] {
            Value::Null if u(v, "seq")? > 0 && !v["retired"].as_bool().unwrap_or(false) => bail!("refused: these books have changes but no anchor"),
            Value::Null => None,
            a => Some(BtcUtxo { op: op(&a["op"])?, value: u(a, "value")?, owner: None, confirmed: false }),
        };
        self.ex.chain = arr("chain").iter()
            .map(|p| Ok(Pending { exposed: p[5].as_u64().map(|h| h as u32), txid: Txid::from_str(p[0].as_str().unwrap_or(""))?, vsize: p[1].as_u64().unwrap_or(0), fee: p[2].as_u64().unwrap_or(0),
                                  user: p[3].as_str().unwrap_or("").to_string(), tx: p[4].as_str().unwrap_or("").to_string(),
                                  batch: match &p[6] { Value::Null => None, b => Some(batch_from(b)?) } }))
            .collect::<Result<_>>()?;
        self.ex.refunded = arr("refunded");
        self.ex.kms = Some(v["kms"].clone()).filter(|k| !k.is_null());
        self.ex.upgrade_key = v["upgrade_key"].as_str().map(PublicKey::from_str).transpose()?;
        self.ex.upgrade_nonce = v["upgrade_nonce"].as_u64().unwrap_or(0);
        self.ex.buyback = v["buyback"].as_str().map(|c| ContractId::from_str(c).map_err(|e| anyhow!("bad buyback coin: {e:?}"))).transpose()?;
        self.ex.anchor_made = match v["anchor_made"].as_u64() {
            Some(h) => h as u32,
            None => self.tip_now(), // snapshots from before the heartbeat
        };
        self.ex.dirty_since = v["dirty_since"].as_u64().map(|h| h as u32);
        // Any start from a snapshot may be a rewind: the host can keep an old one and start from it
        // again and again. When its anchor is old, trading waits for a new anchor spend to be in a
        // block, which kills that snapshot and every one before it.
        let every = self.chain.lock().unwrap().net().heartbeat.0;
        self.ex.restored = self.ex.anchor.as_ref().map(|a| a.op).filter(|_| self.tip_now() >= self.ex.anchor_made + every);
        self.ex.restored_beat = None;
        self.ex.upgrade = match &v["upgrade"] {
            Value::Null => None,
            x => Some((x[0].as_str().unwrap_or("").to_string(), Txid::from_str(x[1].as_str().unwrap_or(""))?)),
        };
        self.ex.retired = v["retired"].as_bool().unwrap_or(false);
        // books that do not add up are refused here, before this enclave takes their key, not at
        // the first command after
        self.ex_summary().map_err(|e| anyhow!("refused: these books do not add up ({e})"))?;
        let sk = SecretKey::from_slice(&hex_decode(&s(v, "sk")?)?)?;
        match &self.key {
            None => self.key = Some(Key::from_secret(sk)),
            Some(k) if k.sk == sk => {}
            Some(_) => bail!("refused: snapshot belongs to another enclave key"),
        }
        self.ex.epoch = u(v, "epoch")?;
        self.ex.seq = u(v, "seq")?;
        // our stash does not yet hold these histories; they are absorbed when first spent
        self.ex.absorbed.clear();
        Ok(())
    }
    /// The whole state, sealed with the snapshot key. The host stores it; it cannot read or change it.
    fn ex_seal(&mut self) -> Result<Value> {
        let k = self.ex.seal.context("no snapshot key")?;
        let iv = random_bytes::<12>();
        let ct = ChaCha20Poly1305::new(AeadKey::from_slice(&k))
            .encrypt(Nonce::from_slice(&iv), self.ex_state().to_string().as_bytes())
            .map_err(|_| anyhow!("encrypt"))?;
        self.ex.last_ct_hash = sha256::Hash::hash(&ct).to_byte_array();
        Ok(json!({"epoch": self.ex.epoch, "seq": self.ex.seq, "iv": hex_encode(&iv), "ct": hex_encode(&ct), "kms": self.ex.kms}))
    }
    fn gateway_data_key(&self) -> Result<[u8; 32]> {
        let k = self.ex.seal.context("refused: no snapshot key yet")?;
        Ok(sha256::Hash::hash(&[b"enclave-gateway-data-v1".as_slice(), &k].concat()).to_byte_array())
    }
    fn ex_unseal(&self, snap: &Value) -> Result<(Value, [u8; 32])> {
        let k = self.ex.seal.context("no snapshot key")?;
        let ct = hex_decode(&s(snap, "ct")?)?;
        let pt = ChaCha20Poly1305::new(AeadKey::from_slice(&k))
            .decrypt(nonce12(&hex_decode(&s(snap, "iv")?)?)?, ct.as_ref())
            .map_err(|_| anyhow!("refused: snapshot does not decrypt (changed, or sealed by another enclave)"))?;
        let v: Value = serde_json::from_slice(&pt)?;
        if v["seq"].as_u64() != snap["seq"].as_u64() || v["epoch"].as_u64() != snap["epoch"].as_u64() {
            bail!("refused: snapshot label does not match its sealed content");
        }
        Ok((v, sha256::Hash::hash(&ct).to_byte_array()))
    }
    fn ack_msg(epoch: u64, seq: u64, ct_hash: &[u8; 32]) -> [u8; 32] {
        sha256::Hash::hash(&[b"rgb-ex-ack".as_slice(), &epoch.to_be_bytes(), &seq.to_be_bytes(), ct_hash].concat()).to_byte_array()
    }
    fn vote_msg(epoch: u64, candidate: &PublicKey) -> [u8; 32] {
        sha256::Hash::hash(&[b"rgb-ex-vote".as_slice(), &epoch.to_be_bytes(), &candidate.serialize()].concat()).to_byte_array()
    }
    fn ex_sign_id(&mut self, msg: [u8; 32]) -> (PublicKey, String) {
        let me = self.ex_me();
        let sig = Secp256k1::new().sign_ecdsa(&Message::from_digest(msg), &self.ex.id.unwrap());
        (me, hex_encode(&sig.serialize_compact()))
    }
    fn ex_my_ack(&mut self) -> Value {
        let (me, sig) = self.ex_sign_id(Self::ack_msg(self.ex.epoch, self.ex.seq, &self.ex.last_ct_hash));
        json!({"member": me.to_string(), "epoch": self.ex.epoch, "seq": self.ex.seq, "sig": sig})
    }
    fn verify_id(msg: [u8; 32], who: &PublicKey, sig: &str) -> Result<()> {
        let sig = Signature::from_compact(&hex_decode(sig)?).map_err(|_| anyhow!("bad signature"))?;
        Secp256k1::new().verify_ecdsa(&Message::from_digest(msg), &sig, who).map_err(|_| anyhow!("bad signature"))
    }

    /// Replica: take the leader's next snapshot. Never an older one, never one from a term we voted past.
    fn ex_restore(&mut self, r: &Value) -> Result<Value> {
        if !self.ex.follower {
            bail!("refused: the leader does not take snapshots");
        }
        let (epoch, seq) = (u(r, "epoch")?, u(r, "seq")?);
        if epoch < self.ex.voted {
            bail!("refused: snapshot from term {epoch}, we voted for term {}: that leader was replaced", self.ex.voted);
        }
        if (epoch, seq) <= (self.ex.epoch, self.ex.seq) {
            bail!("refused: snapshot {epoch}/{seq} is not newer than ours ({}/{}): rollback", self.ex.epoch, self.ex.seq);
        }
        let (v, h) = self.ex_unseal(r)?;
        self.ex_load(&v)?;
        self.ex.last_ct_hash = h;
        Ok(json!({"ack": self.ex_my_ack()}))
    }

    /// Leader: a replica confirms it holds change `seq`. When all have, the held result goes out.
    fn ex_ack(&mut self, r: &Value) -> Result<Value> {
        let a = if r["ack"].is_object() { &r["ack"] } else { r };
        let member = PublicKey::from_str(&s(a, "member")?)?;
        let (epoch, seq) = (u(a, "epoch")?, u(a, "seq")?);
        if self.ex.follower {
            bail!("refused: not the leader");
        }
        if (epoch, seq) != (self.ex.epoch, self.ex.seq) {
            bail!("refused: ack for {epoch}/{seq}, we are at {}/{}", self.ex.epoch, self.ex.seq);
        }
        Self::verify_id(Self::ack_msg(epoch, seq, &self.ex.last_ct_hash), &member, &s(a, "sig")?)
            .map_err(|_| anyhow!("refused: ack not signed by that replica for this snapshot"))?;
        if let Some(i) = self.ex.pending_members.iter().position(|m| *m == member) {
            // a new replica holds the state: from now on it is in the group, and every replica learns that
            self.ex.pending_members.remove(i);
            self.ex.group.push(member);
            return self.ex_commit(json!({"joined": member.to_string(), "group": self.ex.group.len()}));
        }
        if !self.ex_members().contains(&member) {
            bail!("refused: not a replica of this enclave");
        }
        self.ex.acked.insert(member.to_string());
        let members = self.ex_members();
        if members.iter().all(|m| self.ex.acked.contains(&m.to_string())) {
            if let Some(out) = self.ex.held.take() {
                return Ok(json!({"released": out}));
            }
        }
        Ok(json!({"waiting": members.iter().filter(|m| !self.ex.acked.contains(&m.to_string())).count()}))
    }

    /// Any enclave: vote for `candidate` to lead term `epoch`. One vote per term; after voting
    /// we refuse snapshots from older terms, so an old leader that is still running stalls.
    fn ex_vote(&mut self, r: &Value) -> Result<Value> {
        let epoch = u(r, "epoch")?;
        let candidate = PublicKey::from_str(&s(r, "candidate")?)?;
        if epoch <= self.ex.voted || epoch <= self.ex.epoch {
            bail!("refused: already voted in term {} (asked for {epoch})", self.ex.voted.max(self.ex.epoch));
        }
        if candidate == self.ex_me() {
            bail!("refused: ask the others, not the candidate");
        }
        if !self.ex.follower {
            // a leader asked to vote steps down; its unreleased result is dropped, never sent
            self.ex.follower = true;
            self.ex.held = None;
        }
        self.ex.voted = epoch;
        let (me, sig) = self.ex_sign_id(Self::vote_msg(epoch, &candidate));
        Ok(json!({"voter": me.to_string(), "epoch": epoch, "sig": sig}))
    }

    /// Replica: become leader of term `epoch` with votes from a majority of the group (counting itself).
    fn ex_promote(&mut self, r: &Value) -> Result<Value> {
        let epoch = u(r, "epoch")?;
        if !self.ex.follower {
            bail!("refused: already the leader");
        }
        if epoch <= self.ex.voted || epoch <= self.ex.epoch {
            bail!("refused: term {epoch} is not newer than {}", self.ex.voted.max(self.ex.epoch));
        }
        let me = self.ex_me();
        if !self.ex.group.contains(&me) {
            bail!("refused: this enclave is not a member of the group yet");
        }
        let mut voters: Vec<PublicKey> = vec![];
        for v in r["votes"].as_array().cloned().unwrap_or_default() {
            let voter = PublicKey::from_str(&s(&v, "voter")?)?;
            if !self.ex.group.contains(&voter) || voter == me || voters.contains(&voter) || u(&v, "epoch")? != epoch {
                continue;
            }
            if Self::verify_id(Self::vote_msg(epoch, &me), &voter, &s(&v, "sig")?).is_ok() {
                voters.push(voter);
            }
        }
        let n = self.ex.group.len();
        if (voters.len() + 1) * 2 <= n {
            bail!("refused: {} of {n} enclaves agree, a majority is needed", voters.len() + 1);
        }
        self.ex.voted = epoch;
        self.ex.epoch = epoch;
        self.ex.follower = false;
        self.ex.group = std::iter::once(me).chain(voters).collect();
        self.ex.pending_members.clear();
        self.ex.held = None;
        // the new group and term go to the voters as a change like any other
        self.ex_commit(json!({"leader": me.to_string(), "epoch": epoch, "group": self.ex.group.len()}))
    }

    /// Part of replica_export: the state and snapshot key for an attested twin.
    pub(super) fn ex_export(&mut self, peer: PublicKey) -> Result<Value> {
        if self.ex.follower {
            bail!("refused: only the leader adds replicas");
        }
        if self.ex.held.is_some() {
            bail!("refused: a change is waiting for replicas; try again");
        }
        if self.ex.seal.is_none() {
            self.ex.seal = Some(random_bytes::<32>());
        }
        if self.ex.group.is_empty() {
            let me = self.ex_me();
            self.ex.group = vec![me];
        }
        let snap = self.ex_seal()?;
        self.ex.pending_members.push(peer);
        Ok(json!({"seal": hex_encode(&self.ex.seal.unwrap()), "snapshot": snap}))
    }
    /// Part of replica_import: become a replica of the sender, under the identity it was attested with.
    pub(super) fn ex_import(&mut self, v: &Value, my_key: SecretKey) -> Result<Value> {
        self.ex.seal = Some(bytes32(&hex_decode(&s(v, "seal")?)?)?);
        self.ex.follower = true;
        self.ex.id = Some(my_key);
        let (state, h) = self.ex_unseal(&v["snapshot"])?;
        self.ex_load(&state)?;
        self.ex.last_ct_hash = h;
        Ok(self.ex_my_ack())
    }


    // ---------- anchor and KMS ----------

    /// The operator sends a small amount to the enclave's main address; it becomes the first anchor.
    fn ex_set_anchor(&mut self, r: &Value) -> Result<Value> {
        if self.ex.anchor.is_some() {
            bail!("refused: the anchor is already set");
        }
        let op = OutPoint::from_str(&s(r, "outpoint")?)?;
        if self.ex.credited.contains(&op) {
            bail!("refused: output already used");
        }
        let tx = self.proven(op.txid).context("refused: anchor tx not proven in the verified chain")?;
        let txo = tx.output.get(op.vout as usize).context("no such output")?;
        if txo.script_pubkey != self.key_of(&None)?.script() || txo.value.to_sat() < ANCHOR_MIN {
            bail!("refused: the anchor must pay at least 1000 sats to the enclave's main key");
        }
        self.ex.credited.insert(op);
        self.ex.anchor = Some(BtcUtxo { op, value: txo.value.to_sat(), owner: None, confirmed: true });
        Ok(json!({"anchor": op.to_string()}))
    }

    /// Raw attestation document binding `spki` (KMS encrypts its answer to that key).
    fn attest_for_kms(&self, spki: &[u8]) -> Result<Vec<u8>> {
        let d = self.platform.document(&random_bytes::<32>(), Some(spki.to_vec()), None)?;
        hex_decode(d["doc"].as_str().context("not a Nitro attestation")?)
    }
    /// On Nitro: real KMS, through the vsock bridge. Off Nitro: a stand-in keyed by DEV_KMS_SECRET,
    /// so tests can run the same flows; its blobs are refused on Nitro.
    fn kms_client(&self, r: &Value) -> Result<Option<(crate::pool::kms::Kms, String)>> {
        if !self.platform.signed() || self.platform.tdx().is_some() {
            return Ok(None);
        }
        let kms = crate::pool::kms::Kms {
            region: s(r, "region")?,
            addr: std::env::var("KMS_ADDR").unwrap_or_else(|_| "127.0.0.1:8443".into()),
            creds: crate::pool::kms::Creds::from_json(&r["creds"])?,
        };
        let pcr0 = self.platform.measurement()[..96].to_string();
        Ok(Some((kms, pcr0)))
    }
    fn dev_kms() -> Result<ChaCha20Poly1305> {
        let k = hex_decode(&std::env::var("DEV_KMS_SECRET").context("dev run: set DEV_KMS_SECRET")?)?;
        Ok(ChaCha20Poly1305::new(AeadKey::from_slice(&sha256::Hash::hash(&k).to_byte_array())))
    }

    /// Leader, before its first change and before any replica: wrap the snapshot key with KMS.
    fn ex_kms_init(&mut self, r: &Value) -> Result<Value> {
        if self.ex.follower || (self.ex.seq != 0 && !self.ex.rewrap) || self.ex.group.len() > 1 || !self.ex.pending_members.is_empty() || self.ex.kms.is_some() {
            bail!("refused: set up KMS on the leader before its first change and before replicas join");
        }
        let (dk, info) = match (self.platform.tdx(), self.kms_client(r)?) {
            (Some(rt), _) => {
                // dstack: the KMS derives this key for our app id only, after checking our quote;
                // which code may run as this app is decided on Ethereum, behind a timelock
                if self.platform.signed() && !rt.kms() {
                    bail!("refused: this TD's keys do not come from a KMS (local or no key provider)");
                }
                // the KMS epochs of this key go into the label: after a key rotation at the KMS a
                // plain call gives another key, and the restore asks for this one by its epochs
                let (dk, (root_epoch, app_epoch)) = crate::pool::tdx::get_key(tdx_snapshot_key(), None)?;
                (dk.to_vec(), json!({"kind": "tdx", "region": "dstack", "arn": format!("dstack-app:{}", hex_encode(&rt.app_id)), "blob": "",
                                     "root_epoch": root_epoch, "app_epoch": app_epoch}))
            }
            (None, Some((kms, pcr0))) => {
                let arn = crate::pool::kms::open_key(&kms, &s(r, "key_id")?, &pcr0)?;
                let (dk, blob) = crate::pool::kms::generate_data_key(&kms, &arn, &|spki| self.attest_for_kms(spki))?;
                // again after use: a policy or grant swapped in between the check and the call shows up here
                if crate::pool::kms::open_key(&kms, &arn, &pcr0)? != arn {
                    bail!("refused: KMS key changed while the data key was made");
                }
                (dk, json!({"kind": "aws", "region": kms.region, "arn": arn, "blob": hex_encode(&blob)}))
            }
            (None, None) => {
                let dk = random_bytes::<32>().to_vec();
                let iv = random_bytes::<12>();
                let ct = Self::dev_kms()?.encrypt(Nonce::from_slice(&iv), dk.as_ref()).map_err(|_| anyhow!("encrypt"))?;
                (dk, json!({"kind": "dev", "region": "dev", "arn": "dev-stand-in", "blob": hex_encode(&[iv.as_slice(), &ct].concat())}))
            }
        };
        self.ex.seal = Some(bytes32(&dk)?);
        self.ex.kms = Some(info.clone());
        if std::mem::take(&mut self.ex.rewrap) {
            // first snapshot under the new code's KMS key
            return self.ex_commit(json!({"kms": info}));
        }
        Ok(json!({"kms": info}))
    }

    /// A fresh enclave, after every enclave of the group is gone: unwrap the snapshot key through
    /// KMS, load the latest snapshot the host kept, and lead a new term. A stale or forked snapshot
    /// gains nothing: its withdrawals spend an anchor that is already spent.
    fn ex_kms_restore(&mut self, r: &Value) -> Result<Value> {
        if self.key.is_some() || self.ex.seal.is_some() || self.ex.follower {
            bail!("refused: restore only into a fresh enclave (no key yet)");
        }
        let snap = &r["snapshot"];
        let label = snap["kms"].clone();
        let blob = hex_decode(&s(&label, "blob")?)?;
        let dk = match (self.platform.tdx().is_some(), label["kind"].as_str()) {
            (true, Some("tdx")) => {
                let rt = self.platform.tdx().unwrap();
                if label["arn"] != format!("dstack-app:{}", hex_encode(&rt.app_id)) {
                    bail!("refused: the snapshot was sealed by another dstack app");
                }
                // as at first start: no books under a key that one machine keeps or nobody keeps
                if self.platform.signed() && !rt.kms() {
                    bail!("refused: this TD's keys do not come from a KMS (local or no key provider)");
                }
                // The key of the epochs the label names, when it names any and they still answer;
                // else the current one. A wrong key opens nothing, so the label needs no trust.
                let named = match (label["root_epoch"].as_u64(), label["app_epoch"].as_u64()) {
                    (Some(r), Some(a)) => crate::pool::tdx::get_key(tdx_snapshot_key(), Some((r, a))).ok(),
                    _ => None,
                };
                let fits = |k: &[u8; 32]| {
                    hex_decode(snap["ct"].as_str().unwrap_or("")).ok().zip(hex_decode(snap["iv"].as_str().unwrap_or("")).ok()).is_some_and(|(ct, iv)| {
                        iv.len() == 12 && ChaCha20Poly1305::new(AeadKey::from_slice(k)).decrypt(Nonce::from_slice(&iv), ct.as_ref()).is_ok()
                    })
                };
                match named {
                    Some((k, _)) if fits(&k) => k.to_vec(),
                    _ => crate::pool::tdx::get_key(tdx_snapshot_key(), None)?.0.to_vec(),
                }
            }
            (true, _) | (false, Some("tdx")) => bail!("refused: snapshot key was wrapped for another platform"),
            (false, kind) => match (self.kms_client(r)?, kind) {
            (Some((kms, pcr0)), Some("aws")) => {
                let arn = crate::pool::kms::open_key(&kms, &s(&label, "arn")?, &pcr0)?;
                if arn != s(&label, "arn")? {
                    bail!("refused: KMS key is not the one the snapshot names");
                }
                let dk = crate::pool::kms::decrypt(&kms, &arn, &blob, &|spki| self.attest_for_kms(spki))?;
                if crate::pool::kms::open_key(&kms, &arn, &pcr0)? != arn {
                    bail!("refused: KMS key changed while the snapshot key was unwrapped");
                }
                dk
            }
            (None, Some("dev")) => {
                let (iv, ct) = blob.split_at(12.min(blob.len()));
                Self::dev_kms()?.decrypt(nonce12(iv)?, ct).map_err(|_| anyhow!("refused: dev blob does not open"))?
            }
            _ => bail!("refused: snapshot key was wrapped for another platform"),
            },
        };
        self.ex.seal = Some(bytes32(dk.get(..32).context("short data key")?)?);
        let (v, h) = match self.ex_unseal(snap) {
            Ok(x) => x,
            Err(e) => {
                self.ex.seal = None;
                return Err(e);
            }
        };
        if v["kms"]["blob"] != label["blob"] {
            self.ex.seal = None;
            bail!("refused: the snapshot's own record of its KMS key does not match its label");
        }
        self.ex_load(&v)?;
        self.ex.last_ct_hash = h;
        let me = self.ex_me();
        self.ex.epoch += 1;
        self.ex.voted = self.ex.epoch;
        self.ex.group = vec![me];
        self.ex.pending_members.clear();
        self.ex.held = None;
        let restored = self.ex.seq;
        self.ex_commit(json!({"restored_seq": restored, "epoch": self.ex.epoch,
                              "pool_pubkey": self.key.as_ref().unwrap().pk.to_string()}))
    }

    // ---------- upgrades ----------

    /// Confirmations of `txid` in the enclave's own verified chain (0 if not proven).
    fn depth(&self, txid: Txid) -> u32 {
        let mut c = self.chain.lock().unwrap();
        let _ = c.sync();
        c.proven(txid).map(|(h, _, _)| c.tip() + 1 - h).unwrap_or(0)
    }
    fn upgrade_status(&self) -> Value {
        match &self.ex.upgrade {
            None => Value::Null,
            Some((m, txid)) => {
                let d = self.depth(*txid);
                json!({"measurement": m, "txid": txid.to_string(), "confirmations": d, "blocks_left": upgrade_delay().saturating_sub(d)})
            }
        }
    }
    /// The dev's signature (same message format as users'), with a fresh nonce.
    fn authorize_dev(&mut self, r: &Value) -> Result<()> {
        self.bound_here(r)?;
        let pk = self.ex.upgrade_key.context("refused: no upgrade key set yet")?;
        let sig = Signature::from_compact(&hex_decode(&s(r, "sig")?)?).map_err(|_| anyhow!("refused: bad signature encoding"))?;
        Secp256k1::new()
            .verify_ecdsa(&Message::from_digest(ex_message(r)), &sig, &pk)
            .map_err(|_| anyhow!("refused: not signed by the upgrade key"))?;
        let n = u(r, "nonce")?;
        if n <= self.ex.upgrade_nonce {
            bail!("refused: nonce already used (replay)");
        }
        self.ex.upgrade_nonce = n;
        Ok(())
    }
    /// Set once, by the operator at launch. Users see it in ex_status; only an upgrade can change it.
    fn ex_set_upgrade_key(&mut self, r: &Value) -> Result<Value> {
        if self.ex.upgrade_key.is_some() {
            bail!("refused: the upgrade key is already set");
        }
        let pk = PublicKey::from_str(&s(r, "pubkey")?)?;
        self.ex.upgrade_key = Some(pk);
        Ok(json!({"upgrade_key": pk.to_string()}))
    }

    /// Current chain height, after catching up with the host's node.
    fn tip_now(&self) -> u32 {
        let mut c = self.chain.lock().unwrap();
        let _ = c.sync();
        c.tip()
    }
    /// Oldest change that a rollback could still undo: one made after the last anchor spend that
    /// is in a block.
    fn exposure(&self) -> Option<u32> {
        self.ex.chain.iter().filter_map(|p| p.exposed).chain(self.ex.dirty_since).min()
    }
    /// Trading stops while a rollback could undo more than `heartbeat.1` blocks of changes, or
    /// (mainnet) the chain view is stale, or after a start from an old snapshot until a new anchor
    /// spend is in a block.
    fn heartbeat_ok(&mut self) -> Result<()> {
        self.refresh_confirmations();
        let tip = self.tip_now();
        let c = self.chain.lock().unwrap();
        let late = c.net().heartbeat.1;
        if let (Some(max), Some(age)) = (c.net().max_tip_age, c.tip_age()) {
            if age > max {
                let ago = if age < 120 { format!("{age} seconds") } else { format!("{} minutes", age / 60) };
                bail!("refused: the enclave has seen no new block for {ago}; trading resumes when it does");
            }
        }
        drop(c);
        if self.ex.restored.is_some() {
            // only our own, unique heartbeat proves this copy is the one on chain: a spend that is
            // the same tx another copy made (a replayed withdrawal, say) proves nothing
            if !self.ex.restored_beat.is_some_and(|t| self.mined(t)) {
                bail!("refused: started from a snapshot with an old anchor; trading resumes once a heartbeat is in a block");
            }
            self.ex.restored = None;
            self.ex.restored_beat = None;
        }
        if let Some(e) = self.exposure() {
            if tip >= e + late {
                bail!("refused: changes from {} blocks ago are not yet anchored (limit {late}); trading resumes once a heartbeat is in a block",
                      tip - e);
            }
        }
        Ok(())
    }
    /// Re-spend the anchor to the enclave itself, so every snapshot older than this one holds a
    /// spent anchor once this tx is in a block. It also pulls any waiting withdrawals along (it pays
    /// for the whole chain at `fee_rate`, like a bump). The fee comes from the platform's fee
    /// account first, then from the enclave's surplus, never from a user. Anyone may ask. It is due
    /// `heartbeat.0` blocks after the first change not yet anchored, at once after a start from an
    /// old snapshot, and every few blocks again while an earlier one waits for a block. With no
    /// changes there is nothing to roll back, and it costs nothing.
    fn heartbeat_due(&mut self) -> Result<()> {
        self.refresh_confirmations();
        let tip = self.tip_now();
        let every = self.chain.lock().unwrap().net().heartbeat.0;
        let rebump = tip >= self.ex.last_beat + every / 2;
        let due = match (self.ex.restored, self.exposure()) {
            (Some(_), _) => self.ex.restored_beat.is_none() || rebump,
            (None, Some(e)) => tip >= e + every && (self.ex.dirty_since.is_some() || rebump),
            (None, None) => false,
        };
        if !due {
            bail!("refused: not due: {}", match self.exposure() {
                Some(e) => format!("the oldest unanchored change is {} blocks old, the heartbeat runs at {every}", tip.saturating_sub(e)),
                None => "nothing changed since the anchor was last spent".into(),
            });
        }
        Ok(())
    }
    /// The heartbeat on a full chain whose last tx is a BTC batch: that batch is replaced by the
    /// same one at a fee that makes the whole chain reach `rate`, paid by the heartbeat fund, or by
    /// the platform account when the fund is short. Never by a user.
    fn heartbeat_bump(&mut self, rate: u64, sum_v: u64, sum_f: u64) -> Result<Value> {
        if sum_f >= rate * sum_v {
            bail!("refused: the waiting transactions already pay {:.1} sat/vB; they need a block, not a higher fee", sum_f as f64 / sum_v.max(1) as f64);
        }
        let platform = self.ex.upgrade_key.map(|k| k.to_string());
        let mut refusal = None;
        for (payer, name) in [(Some(FUND.to_string()), "fund"), (platform, "platform")] {
            let Some(payer) = payer else { continue };
            let have = self.ex.sats.get(&payer).copied().unwrap_or(0);
            match self.rebatch(&payer, have, None, rate) {
                Ok(mut out) => {
                    out["paid_by"] = name.into();
                    out["fund_left"] = self.ex.sats.get(FUND).copied().unwrap_or(0).into();
                    return Ok(out);
                }
                Err(e) => refusal = Some(e),
            }
        }
        Err(refusal.unwrap_or_else(|| anyhow!("refused: nobody can pay for the heartbeat")))
    }
    fn ex_heartbeat(&mut self, r: &Value) -> Result<Value> {
        let rate = fee_rate(r)?;
        self.heartbeat_due()?;
        self.ex.last_beat = self.tip_now();
        let (sum_v, sum_f) = self.ex.chain.iter().fold((0, 0), |(v, f), p| (v + p.vsize, f + p.fee));
        if self.ex.chain.len() >= MAX_CHAIN || self.tip_rebatched() {
            // A full chain must not stop the heartbeat: cheap withdrawals could then hold it back
            // until trading stops. What the waiting changes need is a block, so the heartbeat pays
            // for that. Where the last tx is a BTC batch it is replaced at a higher fee (BTC
            // withdrawals can still join it afterwards); otherwise the heartbeat takes the last place.
            // A copy started from an old snapshot needs a tx only it could have made, so it waits.
            let tip_is_batch = self.ex.chain.last().is_some_and(|p| p.batch.is_some());
            if self.ex.restored.is_some() || (!tip_is_batch && self.ex.chain.len() >= CHAIN_LIMIT) {
                bail!("refused: {} transactions are waiting for a block; bump them instead", self.ex.chain.len());
            }
            if tip_is_batch {
                return self.heartbeat_bump(rate, sum_v, sum_f);
            }
        }
        let main = self.key_of(&None)?;
        let outs = [TxOut { value: Amount::ZERO, script_pubkey: main.script() }];
        let fee_for = |n: usize| { let own = vsize_bound(1 + n, &outs); (rate * (sum_v + own)).saturating_sub(sum_f).max(rate * own) };
        let platform = self.ex.upgrade_key.map(|k| k.to_string());
        let plat_have = platform.as_ref().and_then(|p| self.ex.sats.get(p)).copied().unwrap_or(0);
        let fund_have = self.ex.sats.get(FUND).copied().unwrap_or(0);
        let surplus = self.ex_summary()?["surplus_sats"].as_u64().unwrap_or(0);
        let anchor = self.ex.anchor.take().context("refused: no anchor UTXO yet (ex_set_anchor)")?;
        let extra = match self.take_btc(anchor.value, |n| fee_for(n) + ANCHOR_MIN) {
            Ok(b) => b,
            Err(e) => {
                self.ex.anchor = Some(anchor);
                return Err(e);
            }
        };
        let fee = fee_for(extra.len());
        let from_fund = fee.min(fund_have);
        let from_plat = (fee - from_fund).min(plat_have);
        let from_surplus = fee - from_fund - from_plat;
        if from_surplus > surplus {
            self.ex.anchor = Some(anchor);
            self.ex.btc.extend(extra);
            bail!("refused: the heartbeat costs {fee} sats; the heartbeat fund holds {fund_have}, the platform account {plat_have}, the surplus {surplus}");
        }
        let ins: Vec<BtcUtxo> = std::iter::once(anchor).chain(extra).collect();
        let change = ins.iter().map(|b| b.value).sum::<u64>() - fee;
        // random bits in nSequence (relative locktime off: bit 31) make every heartbeat unique, so two
        // copies of one old snapshot never sign the same tx and cannot both reach the chain through it
        let nonce_seq = Sequence(0x8000_0000 | (u32::from_le_bytes(random_bytes::<4>()) & 0x3fff_ffff));
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ins.iter().map(|b| TxIn { previous_output: b.op, sequence: nonce_seq, ..Default::default() }).collect(),
            output: vec![TxOut { value: Amount::from_sat(change), script_pubkey: main.script() }],
        };
        self.sign_inputs(&mut tx, &ins.iter().map(|b| (b.owner.clone(), b.value)).collect::<Vec<_>>())?;
        let txid = tx.compute_txid();
        let vsize = tx.vsize() as u64;
        self.ex.anchor = Some(BtcUtxo { op: OutPoint::new(txid, 0), value: change, owner: None, confirmed: false });
        let exposed = self.ex.dirty_since.take();
        self.ex.chain.push(Pending { exposed, txid, vsize, fee, user: String::new(), tx: hex_encode(&serialize(&tx)), batch: None });
        if self.ex.restored.is_some() && self.ex.restored_beat.is_none() {
            self.ex.restored_beat = Some(txid);
        }
        if from_fund > 0 {
            *self.ex.sats.get_mut(FUND).unwrap() -= from_fund;
        }
        if let Some(p) = platform {
            if from_plat > 0 {
                *self.ex.sats.get_mut(&p).unwrap() -= from_plat;
            }
        }
        Ok(json!({"tx": hex_encode(&serialize(&tx)), "txid": txid.to_string(), "fee": fee, "fee_rate": rate,
                  "from_fund": from_fund, "from_platform": from_plat, "from_surplus": from_surplus,
                  "fund_left": self.ex.sats.get(FUND).copied().unwrap_or(0), "pending": self.ex.chain.len()}))
    }

    /// Put the new code's measurement on chain, in a tx that spends the anchor. The fee comes from
    /// the enclave's surplus (sats it holds but owes nobody), never from a user's balance.
    fn ex_upgrade_announce(&mut self, r: &Value) -> Result<Value> {
        self.authorize_dev(r)?;
        let m = s(r, "measurement")?;
        if m == self.platform.measurement() {
            bail!("refused: this enclave already runs that code");
        }
        let script = upgrade_script(&m)?;
        let rate = fee_rate(r)?;
        self.refresh_confirmations();
        self.chain_room()?;
        let surplus = self.ex_summary()?["surplus_sats"].as_u64().unwrap_or(0);
        let main = self.key_of(&None)?;
        let outs = [TxOut { value: Amount::ZERO, script_pubkey: main.script() }, TxOut { value: Amount::ZERO, script_pubkey: script.clone() }];
        let fee_for = |n: usize| rate * vsize_bound(1 + n, &outs);
        let anchor = self.ex.anchor.take().context("refused: no anchor UTXO yet (ex_set_anchor)")?;
        let extra = match self.take_btc(anchor.value, |n| fee_for(n) + ANCHOR_MIN) {
            Ok(b) => b,
            Err(e) => {
                self.ex.anchor = Some(anchor);
                return Err(e);
            }
        };
        // paid by the platform account (its own fees: the upgrade key's account), then by the
        // surplus. Never by anyone else's balance. The surplus alone can be near nothing, and an
        // upgrade that cannot be announced is a bug that cannot be fixed.
        let fee = fee_for(extra.len());
        let platform = self.ex.upgrade_key.map(|k| k.to_string());
        let plat_have = platform.as_ref().and_then(|p| self.ex.sats.get(p)).copied().unwrap_or(0);
        let from_plat = fee.min(plat_have);
        if fee - from_plat > surplus {
            self.ex.anchor = Some(anchor);
            self.ex.btc.extend(extra);
            bail!("refused: the announcement costs {fee} sats; the platform account holds {plat_have}, the surplus {surplus}. Deposit to the platform account and try again");
        }
        if let Some(p) = platform.filter(|_| from_plat > 0) {
            *self.ex.sats.get_mut(&p).unwrap() -= from_plat;
        }
        let ins: Vec<BtcUtxo> = std::iter::once(anchor).chain(extra).collect();
        let change = ins.iter().map(|b| b.value).sum::<u64>() - fee;
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ins.iter().map(|b| TxIn { previous_output: b.op, sequence: Sequence::MAX, ..Default::default() }).collect(),
            output: vec![TxOut { value: Amount::from_sat(change), script_pubkey: main.script() }, TxOut { value: Amount::ZERO, script_pubkey: script }],
        };
        self.sign_inputs(&mut tx, &ins.iter().map(|b| (b.owner.clone(), b.value)).collect::<Vec<_>>())?;
        let txid = tx.compute_txid();
        self.ex.anchor = Some(BtcUtxo { op: OutPoint::new(txid, 0), value: change, owner: None, confirmed: false });
        let exposed = self.ex.dirty_since.take();
        self.ex.chain.push(Pending { exposed, txid, vsize: tx.vsize() as u64, fee, user: String::new(), tx: hex_encode(&serialize(&tx)), batch: None });
        self.ex.upgrade = Some((m.clone(), txid));
        Ok(json!({"tx": hex_encode(&serialize(&tx)), "txid": txid.to_string(), "measurement": m, "fee": fee,
                  "handover_after_blocks": upgrade_delay()}))
    }

    /// Old leader: once the announcement is `upgrade_delay` blocks deep, send the key and the books,
    /// encrypted, to an enclave attested to run exactly the announced code, and retire. Retired,
    /// it can send them again (the new enclave may have died before taking over), never elsewhere.
    fn ex_upgrade_export(&mut self, r: &Value) -> Result<Value> {
        if self.ex.follower {
            bail!("refused: only the leader hands over");
        }
        if self.ex.held.is_some() {
            bail!("refused: a change is waiting for replicas; try again");
        }
        let (m, txid) = self.ex.upgrade.clone().context("refused: no upgrade announced")?;
        let d = self.depth(txid);
        let delay = upgrade_delay();
        if d < delay {
            bail!("refused: the announcement has {d} of {delay} confirmations, {} blocks to go", delay - d);
        }
        let challenge = self.challenge.take().context("refused: no open challenge (replica_challenge)")?;
        let v = crate::pool::attest::verify(&r["doc"], crate::pool::attest::now())?;
        if v.signed != self.platform.signed() {
            bail!("refused: attestation not signed the way ours is");
        }
        if v.measurement != m {
            bail!("refused: that enclave does not run the announced code");
        }
        if v.nonce != challenge.as_bytes() {
            bail!("refused: attestation is not fresh (nonce mismatch)");
        }
        let peer = PublicKey::from_slice(&v.public_key.context("no one-time key in attestation")?)?;
        let payload = json!({"state": self.ex_state()}).to_string();
        let eph = SecretKey::from_slice(&random_bytes::<32>())?;
        let iv = random_bytes::<12>();
        let ct = ChaCha20Poly1305::new(&super::aead_key(&SharedSecret::new(&peer, &eph)))
            .encrypt(Nonce::from_slice(&iv), payload.as_bytes())
            .map_err(|_| anyhow!("encrypt"))?;
        let handover = json!({"doc": self.attest(&peer.to_string(), Some(eph.public_key(&Secp256k1::new()).to_string()))?,
                              "ct": hex_encode(&ct), "iv": hex_encode(&iv)});
        if self.ex.retired {
            return Ok(json!({"handover": handover}));
        }
        self.ex.retired = true;
        self.ex_commit(json!({"handover": handover, "retired": true}))
    }

    /// New enclave (after replica_offer): take over from old code. The sender may run any code, so
    /// nothing it says is trusted until checked here: the books must name this enclave's own code
    /// as the announced upgrade, the announcement must be `upgrade_delay` blocks deep in our own
    /// verified chain, and it must be signed by the key we are handed (only the real enclave has it).
    fn ex_upgrade_import(&mut self, r: &Value) -> Result<Value> {
        if self.key.is_some() || self.ex.follower {
            bail!("refused: take over only into a fresh enclave");
        }
        let h = if r["handover"].is_object() { &r["handover"] } else { r };
        let eph = self.replica_eph.take().context("refused: no open offer (replica_offer)")?;
        let my_pub = eph.public_key(&Secp256k1::new()).to_string();
        let v = crate::pool::attest::verify(&h["doc"], crate::pool::attest::now())?;
        if v.signed != self.platform.signed() {
            bail!("refused: attestation not signed the way ours is");
        }
        if v.nonce != my_pub.as_bytes() {
            bail!("refused: handover was not made for this enclave");
        }
        let peer = PublicKey::from_slice(&v.public_key.context("no one-time key in attestation")?)?;
        let pt = ChaCha20Poly1305::new(&super::aead_key(&SharedSecret::new(&peer, &eph)))
            .decrypt(nonce12(&hex_decode(&s(h, "iv")?)?)?, hex_decode(&s(h, "ct")?)?.as_ref())
            .map_err(|_| anyhow!("refused: ciphertext does not decrypt"))?;
        let state = serde_json::from_slice::<Value>(&pt)?["state"].clone();
        let up = &state["upgrade"];
        let (m, txid) = (up[0].as_str().unwrap_or(""), Txid::from_str(up[1].as_str().context("refused: no upgrade in these books")?)?);
        if m != self.platform.measurement() {
            bail!("refused: these books announce other code, not this enclave's");
        }
        let d = self.depth(txid);
        let delay = upgrade_delay();
        if d < delay {
            bail!("refused: our own chain shows the announcement {d} of {delay} blocks deep");
        }
        let tx = self.proven(txid).context("refused: announcement not proven")?;
        let named = upgrade_script(m)?;
        if !tx.output.iter().any(|o| o.script_pubkey == named) {
            bail!("refused: the announcement tx does not name this code");
        }
        let key = Key::from_secret(SecretKey::from_slice(&hex_decode(&s(&state, "sk")?)?)?);
        let pk = key.pk.to_bytes();
        if !tx.input.iter().any(|i| i.witness.last() == Some(pk.as_slice())) {
            bail!("refused: the announcement was not signed by the key in these books");
        }
        self.ex_load(&state)?;
        self.ex.upgrade = None;
        self.ex.retired = false;
        self.ex.kms = None;
        self.ex.seal = None;
        self.ex.rewrap = true;
        let me = self.ex_me();
        self.ex.epoch += 1;
        self.ex.voted = self.ex.epoch;
        self.ex.group = vec![me];
        self.ex.pending_members.clear();
        self.ex.held = None;
        Ok(json!({"pool_pubkey": key.pk.to_string(), "seq": self.ex.seq, "epoch": self.ex.epoch, "confirmations": d,
                  "next": "ex_kms_init with a KMS key bound to this code"}))
    }

    // ---------- the books ----------

    fn ex_summary(&self) -> Result<Value> {
        let held_sats: u64 = self.ex.btc.iter().chain(self.ex.anchor.iter()).map(|b| b.value).sum::<u64>()
            + self.ex.tok.iter().map(|t| t.seal_sats).sum::<u64>();
        let owed_sats: u64 = self.ex.sats.values().sum::<u64>() + self.ex.markets.values().map(|m| m.real).sum::<u64>()
            + self.ex.orders.values().filter(|o| o.buy).map(|o| o.amount).sum::<u64>()
            + self.ex.launch_paid.values().sum::<u64>();
        if owed_sats > held_sats {
            bail!("INSOLVENT: owes {owed_sats} sats, holds {held_sats}");
        }
        let mut per = vec![];
        for (cid, m) in &self.ex.markets {
            let held: u64 = self.ex.tok.iter().filter(|t| t.cid == *cid).map(|t| t.amount).sum();
            let owed: u64 = m.tokens + self.ex.tokens.iter().filter(|((_, c), _)| c == cid).map(|(_, n)| *n).sum::<u64>()
                + self.ex.orders.values().filter(|o| !o.buy && o.cid == *cid).map(|o| o.amount).sum::<u64>();
            if held != owed {
                bail!("BOOKS BROKEN for {}: holds {held} tokens, owes {owed}", m.ticker);
            }
            per.push(json!({"ticker": m.ticker, "tokens_held": held, "tokens_owed": owed}));
        }
        let utxos: Vec<Value> = self.ex.btc.iter().chain(self.ex.anchor.iter()).map(|b| json!({"outpoint": b.op.to_string(), "sats": b.value}))
            .chain(self.ex.tok.iter().map(|t| json!({"outpoint": t.op.to_string(), "sats": t.seal_sats, "tokens": t.amount, "contract": t.cid.to_string()})))
            .collect();
        Ok(json!({"sats_held": held_sats, "sats_owed": owed_sats, "surplus_sats": held_sats - owed_sats, "tokens": per,
                  "users": self.ex.sats.len(), "utxos": utxos, "pending_withdrawals": self.ex.chain.iter().filter(|p| !self.mined(p.txid)).count()}))
    }
}

/// What a wind-down pays: the plain BTC held, less what is owed, the miner fee and the smallest
/// anchor, and never more than the inputs it spends can cover.
fn wind_down_pay(held: u64, kept: u64, total: u64, fee: u64) -> Result<u64> {
    let free = held.checked_sub(kept).and_then(|f| f.checked_sub(fee + ANCHOR_MIN))
        .with_context(|| format!("refused: nothing is free: {held} sats held, {kept} owed to accounts, {fee} miner fee"))?;
    Ok(free.min(total.saturating_sub(fee + ANCHOR_MIN)))
}

impl Ledger {
    /// For `ex_wind_down`: strikes from the books what no account can claim and returns the sats
    /// that are still owed. (On an error the caller's state goes back to what it was.)
    fn release_unowed(&mut self) -> Result<u64> {
        if !self.chain.is_empty() {
            bail!("refused: wait for {} pending transaction(s) to confirm first", self.chain.len());
        }
        if self.btc.iter().any(|b| !b.confirmed) {
            bail!("refused: wait for the enclave's BTC to confirm first");
        }
        self.sats.remove(BURN);
        if let Some(p) = self.upgrade_key.map(|k| k.to_string()) {
            self.sats.remove(&p);
        }
        let mut outside = 0;
        for (cid, m) in self.markets.iter_mut() {
            let burned = self.tokens.get(&(BURN.to_string(), *cid)).copied().unwrap_or(0);
            // every token not in the market and not burned: balances, orders, and outside wallets
            let out = LAUNCH_SUPPLY.checked_sub(m.tokens).and_then(|n| n.checked_sub(burned)).context("refused: token count is off")?;
            // Selling all of them, in any order, takes at most this. The rest becomes virtual, so
            // the price and what each holder gets for a sale stay exactly as they were.
            let owed = quote_sell(m, out).0.min(m.real);
            m.virt += m.real - owed;
            m.real = owed;
            outside += out;
        }
        // the heartbeat fund keeps trading alive for whoever still has something here
        if outside == 0 && self.orders.is_empty() && self.launch_paid.is_empty() && self.sats.iter().all(|(u, n)| u == FUND || *n == 0) {
            self.sats.remove(FUND);
        }
        Ok(self.sats.values().sum::<u64>() + self.markets.values().map(|m| m.real).sum::<u64>()
            + self.orders.values().filter(|o| o.buy).map(|o| o.amount).sum::<u64>() + self.launch_paid.values().sum::<u64>())
    }
}

#[cfg(test)]
mod wind_down_tests {
    use super::*;

    const USER: &str = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    fn cid() -> ContractId {
        ContractId::from_str("rgb:XMU1mGtw-qQlbehu-pYqb~G4-z6I1R~1-e9A0mrr-p7~xIa8").unwrap()
    }
    /// A market after buys of `buys` sats each: (ledger, tokens bought). Half of them get burned.
    fn traded(buys: &[u64], burn: bool) -> (Ledger, u64) {
        let mut m = Market { ticker: "T".into(), creator: USER.into(), virt: 4_250_000, real: 0, tokens: LAUNCH_SUPPLY, fees: 0 };
        let mut got = 0;
        for pay in buys {
            let (fee, dy, _) = quote_buy(&m, *pay);
            m.real += pay - fee;
            m.tokens -= dy;
            got += dy;
        }
        let mut l = Ledger::default();
        l.upgrade_key = Some(Key::fixed(7).pk.0);
        l.sats.insert(Key::fixed(7).pk.to_string(), 12_000);
        l.sats.insert(BURN.into(), 500);
        l.sats.insert(FUND.into(), 3_400);
        if burn {
            l.tokens.insert((BURN.into(), cid()), got / 2);
            got -= got / 2;
        }
        l.markets.insert(cid(), m);
        (l, got)
    }

    #[test]
    fn everything_is_free_when_nobody_is_owed() {
        let (mut l, _) = traded(&[], false);
        l.sats.insert(USER.into(), 0);
        assert_eq!(l.release_unowed().unwrap(), 0);
        assert!(l.sats.values().all(|n| *n == 0));
    }

    #[test]
    fn balances_orders_and_launch_fees_stay() {
        let (mut l, _) = traded(&[], false);
        l.sats.insert(USER.into(), 777);
        l.orders.insert(1, Order { user: USER.into(), cid: cid(), buy: true, amount: 1_000, cap: 5_000_000, got_sats: 0, got_tokens: 0 });
        l.launch_paid.insert(USER.into(), 10_000);
        assert_eq!(l.release_unowed().unwrap(), 777 + 1_000 + 10_000 + 3_400);
        assert_eq!(l.sats[USER], 777);
        assert_eq!(l.sats[FUND], 3_400);
    }

    /// The tokens are in no balance here: they were withdrawn to an outside wallet.
    #[test]
    fn tokens_in_outside_wallets_keep_their_price_and_reserve() {
        for burn in [false, true] {
            let (mut l, out) = traded(&[100_000, 333_333, 1_000_001, 7], burn);
            let real = l.markets[&cid()].real;
            let whole = quote_sell(&l.markets[&cid()], out).0;
            let part = quote_sell(&l.markets[&cid()], out / 3).0;
            l.release_unowed().unwrap();
            let m = l.markets.get_mut(&cid()).unwrap();
            assert_eq!(quote_sell(m, out).0, whole);
            assert_eq!(quote_sell(m, out / 3).0, part);
            // without burned tokens only the sats that rounding left over (under one per buy) are free
            let freed = real - m.real;
            assert!(if burn { freed > 100_000 } else { freed <= 4 }, "freed {freed}");
            // sold in uneven pieces, the reserve still covers every one of them
            let mut left = out;
            while left > 0 {
                let dy = (left / 3 + 1).min(left);
                let gross = quote_sell(m, dy).0;
                assert!(gross <= m.real, "reserve short: {gross} > {}", m.real);
                m.real -= gross;
                m.tokens += dy;
                left -= dy;
            }
        }
    }

    #[test]
    fn asked_twice_it_frees_nothing_more() {
        let (mut l, _) = traded(&[500_000], true);
        let first = l.release_unowed().unwrap();
        let real = l.markets[&cid()].real;
        assert_eq!(l.release_unowed().unwrap(), first);
        assert_eq!(l.markets[&cid()].real, real);
    }

    #[test]
    fn the_payout_never_touches_what_is_owed() {
        assert_eq!(wind_down_pay(100_000, 60_000, 100_000, 500).unwrap(), 100_000 - 60_000 - 500 - ANCHOR_MIN);
        // more UTXOs than one tx may spend: only what its inputs cover
        assert_eq!(wind_down_pay(100_000, 0, 20_000, 500).unwrap(), 20_000 - 500 - ANCHOR_MIN);
        assert!(wind_down_pay(60_500, 60_000, 60_500, 500).is_err());
        assert!(wind_down_pay(50_000, 60_000, 50_000, 500).is_err());
    }

    #[test]
    fn waits_for_confirmations() {
        let mut l = Ledger::default();
        l.btc.push(BtcUtxo { op: OutPoint::null(), value: 10_000, owner: None, confirmed: false });
        assert!(l.release_unowed().is_err());
    }
}
