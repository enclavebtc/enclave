use std::collections::HashMap;

use anyhow::Result;
use rgb_lib::bitcoin::{
    ecdsa,
    hashes::Hash,
    secp256k1::{Message, PublicKey, Secp256k1, SecretKey},
    sighash::{EcdsaSighashType, SighashCache},
    Address, Amount, CompressedPublicKey, Network, ScriptBuf, Transaction, Witness,
};
use rgb_lib::keys::{generate_keys, WitnessVersion};
use rgb_lib::wallet::rust_only::{AssetColoringInfo, ColoringInfo};
use rgb_lib::wallet::{DatabaseType, OnlineOptions, SinglesigKeys, Wallet, WalletData};
use rgb_lib::{AssetSchema, Assignment, BitcoinNetwork, ContractId};

pub const SEAL_SATS: u64 = 3_000; // sats on a trader's token UTXO
pub const FEE_BPS: u128 = 100; // 1% trading fee, stays in the pool
pub const TX_FEE: u64 = 2_000;
pub const DUST: u64 = 546;

pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        anyhow::bail!("bad hex: odd length or not ASCII");
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(Into::into)).collect()
}
/// Random bytes from the kernel's pool. Inside a Nitro enclave they are mixed (XOR) with bytes
/// from the hypervisor's security module, so neither source alone decides a key: an enclave has
/// just booted when it makes its key, and its kernel has had little to gather randomness from.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use std::io::Read;
    let mut b = [0u8; N];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    #[cfg(target_os = "linux")]
    nsm_mix(&mut b);
    b
}
/// 0: kernel only (no security module here), 1: mixed with the security module, 2: the module failed
static RANDOM_SOURCE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// Where random bytes come from, for `info`: checked before an enclave is given anything to hold.
pub fn random_source() -> &'static str {
    match RANDOM_SOURCE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => "kernel+nsm",
        2 => "kernel (nsm failed)",
        _ => "kernel",
    }
}
#[cfg(target_os = "linux")]
fn nsm_mix(b: &mut [u8]) {
    use aws_nitro_enclaves_nsm_api::{api::{Request, Response}, driver};
    use std::sync::atomic::Ordering;
    static FD: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    let fd = *FD.get_or_init(|| if std::path::Path::new("/dev/nsm").exists() { driver::nsm_init() } else { -1 });
    if fd < 0 {
        return;
    }
    let mut at = 0;
    while at < b.len() {
        match driver::nsm_process_request(fd, Request::GetRandom) {
            Response::GetRandom { random } if !random.is_empty() => {
                for x in random {
                    if at == b.len() {
                        break;
                    }
                    b[at] ^= x;
                    at += 1;
                }
            }
            // the kernel's bytes alone are still used; `info` shows that the module did not answer
            _ => {
                RANDOM_SOURCE.store(2, Ordering::Relaxed);
                return;
            }
        }
    }
    RANDOM_SOURCE.store(1, Ordering::Relaxed);
}
pub fn random_u64() -> u64 {
    u64::from_le_bytes(random_bytes::<8>())
}

/// The chain this build follows: env BITCOIN_NETWORK (fixed in the enclave image), default regtest.
pub fn network() -> Network {
    match std::env::var("BITCOIN_NETWORK").as_deref() {
        Ok("mainnet") => Network::Bitcoin,
        Ok("signet") => Network::Signet,
        Ok("regtest") | Err(_) => Network::Regtest,
        Ok(other) => panic!("BITCOIN_NETWORK must be mainnet, signet or regtest, not {other:?}"),
    }
}
/// A 12-byte AEAD nonce from bytes someone else sent: refuse any other length instead of panicking.
pub fn nonce12(b: &[u8]) -> Result<&chacha20poly1305::Nonce> {
    if b.len() != 12 {
        anyhow::bail!("refused: nonce must be 12 bytes");
    }
    Ok(chacha20poly1305::Nonce::from_slice(b))
}
/// Exactly 32 bytes, or an error (never a panic).
pub fn bytes32(b: &[u8]) -> Result<[u8; 32]> {
    b.try_into().map_err(|_| anyhow::anyhow!("refused: expected 32 bytes, got {}", b.len()))
}
pub fn bitcoin_network() -> BitcoinNetwork {
    match network() {
        Network::Bitcoin => BitcoinNetwork::Mainnet,
        Network::Signet => BitcoinNetwork::Signet,
        _ => BitcoinNetwork::Regtest,
    }
}

/// A single P2WPKH key.
pub struct Key {
    pub(crate) sk: SecretKey,
    pub pk: CompressedPublicKey,
}
impl Key {
    pub fn from_secret(sk: SecretKey) -> Self {
        let pk = CompressedPublicKey(sk.public_key(&Secp256k1::new()));
        Key { sk, pk }
    }
    pub fn fixed(byte: u8) -> Self {
        Self::from_secret(SecretKey::from_slice(&[byte; 32]).unwrap())
    }
    pub fn script(&self) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&self.pk.wpubkey_hash())
    }
    pub fn address(&self) -> Address {
        Address::p2wpkh(&self.pk, network())
    }
    pub fn sign(&self, tx: &Transaction, idx: usize, value: u64) -> Witness {
        let ty = EcdsaSighashType::All;
        let sighash = SighashCache::new(tx)
            .p2wpkh_signature_hash(idx, &self.script(), Amount::from_sat(value), ty)
            .unwrap();
        let sig = Secp256k1::new().sign_ecdsa(&Message::from_digest(sighash.to_byte_array()), &self.sk);
        Witness::p2wpkh(&ecdsa::Signature { signature: sig, sighash_type: ty }, &self.pk.0)
    }
}

/// Anyone can derive the pool's script from the public key in the attestation.
pub fn pool_script_from_pubkey(pubkey_hex: &str) -> Result<ScriptBuf> {
    let pk = CompressedPublicKey(PublicKey::from_slice(&hex_decode(pubkey_hex)?)?);
    Ok(ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()))
}

/// How a wallet reaches the chain: an Electrum (tcp://host:port) or Esplora (http://...) server.
pub fn online_opts_at(url: &str) -> OnlineOptions {
    OnlineOptions { indexer_url: url.into(), skip_consistency_check: true, vanilla_sync_lookback: 20 }
}
/// The indexer that wallets outside the enclave use (env INDEXER_URL; default: electrs on regtest).
pub fn host_indexer() -> String {
    std::env::var("INDEXER_URL").unwrap_or_else(|_| "tcp://127.0.0.1:50001".into())
}
pub fn new_wallet(dir: &str) -> Result<Wallet> {
    new_wallet_with(dir, vec![AssetSchema::Nia])
}
/// A wallet that also handles other token schemas (tests that try to launch them).
pub fn new_wallet_with(dir: &str, schemas: Vec<AssetSchema>) -> Result<Wallet> {
    new_wallet_keys(dir, schemas, WitnessVersion::SegWitV0)
}
/// A wallet with taproot keys, rgb-lib's default (what most RGB wallets use).
pub fn new_wallet_taproot(dir: &str) -> Result<Wallet> {
    new_wallet_keys(dir, vec![AssetSchema::Nia], WitnessVersion::Taproot)
}
fn new_wallet_keys(dir: &str, schemas: Vec<AssetSchema>, kind: WitnessVersion) -> Result<Wallet> {
    std::fs::create_dir_all(dir)?;
    let keys = generate_keys(bitcoin_network(), kind);
    let data = WalletData {
        data_dir: dir.into(),
        bitcoin_network: bitcoin_network(),
        database_type: DatabaseType::Sqlite,
        max_allocations_per_utxo: 1,
        supported_schemas: schemas,
    };
    Ok(Wallet::new(data, SinglesigKeys::from_keys(&keys, None))?)
}
pub fn coloring(contract_id: ContractId, map: HashMap<u32, u64>, blinding: u64) -> ColoringInfo {
    ColoringInfo {
        asset_info_map: HashMap::from([(
            contract_id,
            AssetColoringInfo { output_map: map, static_blinding: Some(blinding) },
        )]),
        static_blinding: Some(blinding),
        nonce: None,
    }
}
pub fn fungible(a: &[Assignment]) -> u64 {
    a.iter().map(|a| if let Assignment::Fungible(n) = a { *n } else { 0 }).sum()
}

/// What a user signs for an exchange command: every field except "sig", sorted by name, one
/// `name=json` line each, prefixed with a domain tag. Client and enclave use this same function.
pub fn ex_message(req: &serde_json::Value) -> [u8; 32] {
    let mut fields: Vec<(String, String)> =
        req.as_object().map(|o| o.iter().filter(|(k, _)| k.as_str() != "sig").map(|(k, v)| (k.clone(), v.to_string())).collect()).unwrap_or_default();
    fields.sort();
    let mut text = String::from("rgb-ex-v1\n");
    for (k, v) in fields {
        text.push_str(&format!("{k}={v}\n"));
    }
    rgb_lib::bitcoin::hashes::sha256::Hash::hash(text.as_bytes()).to_byte_array()
}
/// The enclave key signed commands are bound to (set once by a client that talks to one enclave).
pub static EX_POOL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// Sign an exchange command as `key` (adds "user", "pool" and "sig").
pub fn ex_sign(key: &Key, mut req: serde_json::Value) -> serde_json::Value {
    req["user"] = key.pk.to_string().into();
    if req["pool"].is_null() {
        if let Some(p) = EX_POOL.get() {
            req["pool"] = p.clone().into();
        }
    }
    let sig = Secp256k1::new().sign_ecdsa(&Message::from_digest(ex_message(&req)), &key.sk);
    req["sig"] = hex_encode(&sig.serialize_compact()).into();
    req
}

/// Deliver a token transfer to the receiver's RGB proxy (protocol 0.2), as wallets do:
/// `consignment.post` under the recipient id of their invoice. `endpoint` comes from the invoice
/// (rpc:// or rpcs://). Outside regtest, addresses on this machine or its private network are
/// The HTTP URL of an RGB proxy endpoint (rpc:// or rpcs://). Outside regtest, addresses on this
/// machine or its private network are refused: an invoice's URL is a user's, and the host must not
/// be made to call its own services.
fn proxy_http_url(endpoint: &str) -> anyhow::Result<String> {
    use anyhow::bail;
    let url = if let Some(r) = endpoint.strip_prefix("rpcs://") {
        format!("https://{r}")
    } else if let Some(r) = endpoint.strip_prefix("rpc://") {
        format!("http://{r}")
    } else {
        bail!("not an RGB proxy address: {endpoint}");
    };
    let host = url.split("://").nth(1).unwrap_or("").split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    let name = if host.starts_with('[') { host.split(']').next().unwrap_or("").trim_start_matches('[') } else { host.split(':').next().unwrap_or("") };
    let lower = name.to_ascii_lowercase();
    // a bare name with no dot is a neighbour on this machine's own network (the other containers
    // of the compose: enclave, chain), never a public proxy
    let private = lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".internal")
        || (!lower.contains('.') && name.parse::<std::net::IpAddr>().is_err())
        || match name.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(a)) => a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64,
            Ok(std::net::IpAddr::V6(a)) => a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80,
            Err(_) => false,
        };
    if private && bitcoin_network() != rgb_lib::BitcoinNetwork::Regtest {
        bail!("refused: the proxy {name} is a private address");
    }
    Ok(url)
}
fn curl_json(url: &str, extra: &[String]) -> anyhow::Result<serde_json::Value> {
    let out = std::process::Command::new("curl")
        .args(["-s", "-m", "30", "--proto", "=http,https", "--max-redirs", "0"])
        .args(extra).arg("--").arg(url).output()?;
    serde_json::from_slice(&out.stdout).map_err(|_| anyhow::anyhow!("the proxy did not answer (curl exit {:?})", out.status.code()))
}
/// A JSON-RPC call to an RGB proxy. Returns its result (Null when it has none).
pub fn proxy_call(endpoint: &str, method: &str, params: serde_json::Value) -> anyhow::Result<serde_json::Value> {
    let url = proxy_http_url(endpoint)?;
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let v = curl_json(&url, &["-H".into(), "Content-Type: application/json".into(), "--data-binary".into(), body])?;
    if !v["error"].is_null() {
        let msg: String = v["error"]["message"].as_str().unwrap_or("error").chars().take(200).collect();
        anyhow::bail!("the proxy said: {msg}");
    }
    Ok(v["result"].clone())
}
/// A transfer a sender left at the proxy for `recipient_id`: (consignment, txid, vout).
pub fn proxy_get_consignment(endpoint: &str, recipient_id: &str) -> anyhow::Result<Option<(Vec<u8>, String, Option<u32>)>> {
    use base64::Engine as _;
    let r = proxy_call(endpoint, "consignment.get", serde_json::json!({"recipient_id": recipient_id}))?;
    let Some(c) = r["consignment"].as_str() else { return Ok(None) };
    let bytes = base64::engine::general_purpose::STANDARD.decode(c)?;
    Ok(Some((bytes, r["txid"].as_str().unwrap_or("").to_string(), r["vout"].as_u64().map(|v| v as u32))))
}
/// Tell the sender's wallet whether the transfer is accepted (it broadcasts only after an ack).
pub fn proxy_post_ack(endpoint: &str, recipient_id: &str, ack: bool) -> anyhow::Result<()> {
    proxy_call(endpoint, "ack.post", serde_json::json!({"recipient_id": recipient_id, "ack": ack})).map(|_| ())
}

/// Deliver a token transfer to the receiver's RGB proxy (protocol 0.2), as wallets do:
/// `consignment.post` under the recipient id of their invoice.
pub fn post_consignment(endpoint: &str, recipient_id: &str, txid: &str, vout: Option<u32>, consignment: &[u8]) -> anyhow::Result<()> {
    use anyhow::{bail, Context};
    let url = proxy_http_url(endpoint)?;
    let params = match vout {
        Some(v) => serde_json::json!({"recipient_id": recipient_id, "txid": txid, "vout": v}),
        None => serde_json::json!({"recipient_id": recipient_id, "txid": txid}),
    };
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let path = std::env::temp_dir().join(format!("consignment-{}-{nanos}.rgb", std::process::id()));
    std::fs::write(&path, consignment)?;
    let v = curl_json(&url, &["--form-string".into(), "method=consignment.post".into(), "--form-string".into(), "jsonrpc=2.0".into(),
                              "--form-string".into(), "id=null".into(), "--form-string".into(), format!("params={params}"),
                              "-F".into(), format!("file=@{};type=application/octet-stream", path.display())]);
    let _ = std::fs::remove_file(&path);
    let v = v.context("posting the transfer")?;
    if v["result"] == serde_json::json!(true) {
        return Ok(());
    }
    let msg: String = v["error"]["message"].as_str().unwrap_or("no result").chars().take(200).collect();
    bail!("the proxy refused the transfer: {msg}")
}
