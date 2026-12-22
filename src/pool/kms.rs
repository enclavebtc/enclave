//! AWS KMS, called from inside the enclave.
//!
//! The host only relays bytes (vsock-proxy to kms.<region>.amazonaws.com:443). TLS ends here,
//! checked against the Amazon roots pinned in this binary, so the host cannot read or forge
//! what KMS says. Requests are signed here (SigV4) with credentials the host hands in; those
//! credentials alone are useless, because the key policy only releases key material to an
//! enclave running this exact image (kms:RecipientAttestation:PCR0), encrypted to a one-time
//! RSA key whose public half is inside the attestation document.
//!
//! Before using a key the enclave reads its policy back from KMS and refuses it unless nobody,
//! the account owner included, can change the policy, add grants, or get the key material out
//! another way.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::cipher::{DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey, AES_256};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, OaepPrivateDecryptingKey, PrivateDecryptingKey, OAEP_SHA256_MGF1SHA256};
use aws_lc_rs::{digest, hmac};
use serde_json::{json, Value};

use super::util::hex_encode;

const ROOTS: [&[u8]; 4] = [
    include_bytes!("aws_roots/AmazonRootCA1.cer"),
    include_bytes!("aws_roots/AmazonRootCA2.cer"),
    include_bytes!("aws_roots/AmazonRootCA3.cer"),
    include_bytes!("aws_roots/AmazonRootCA4.cer"),
];

pub struct Creds {
    pub akid: String,
    pub secret: String,
    pub token: Option<String>,
}
impl Creds {
    pub fn from_json(v: &Value) -> Result<Self> {
        Ok(Creds {
            akid: v["akid"].as_str().context("creds.akid")?.to_string(),
            secret: v["secret"].as_str().context("creds.secret")?.to_string(),
            token: v["token"].as_str().map(String::from),
        })
    }
}

pub struct Kms {
    pub region: String,
    /// where TLS bytes go: the in-enclave end of the vsock bridge, or the real endpoint off Nitro
    pub addr: String,
    pub creds: Creds,
}

// ---------- SigV4 ----------

fn sha256_hex(b: &[u8]) -> String {
    hex_encode(digest::digest(&digest::SHA256, b).as_ref())
}
fn hmac256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), msg).as_ref().to_vec()
}

/// The Authorization header for a request. `headers` are (lowercase name, value), and must
/// include host and x-amz-date.
pub fn sigv4(method: &str, path: &str, query: &str, headers: &[(&str, &str)], body: &[u8], amz_date: &str,
             region: &str, service: &str, akid: &str, secret: &str) -> String {
    let mut h: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.to_lowercase(), v.trim().to_string())).collect();
    h.sort();
    let canon_headers: String = h.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed: Vec<&str> = h.iter().map(|(k, _)| k.as_str()).collect();
    let signed = signed.join(";");
    let creq = format!("{method}\n{path}\n{query}\n{canon_headers}\n{signed}\n{}", sha256_hex(body));
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(creq.as_bytes()));
    let k = hmac256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac256(&k, region.as_bytes());
    let k = hmac256(&k, service.as_bytes());
    let k = hmac256(&k, b"aws4_request");
    let sig = hex_encode(&hmac256(&k, sts.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={signed}, Signature={sig}")
}

/// yyyymmddThhmmssZ, UTC
pub fn amz_date(unix: u64) -> String {
    let (days, rem) = (unix / 86400, unix % 86400);
    // civil-from-days (Howard Hinnant)
    let z = days as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

// ---------- base64 ----------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub fn b64(data: &[u8]) -> String {
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { B64[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    let mut out = vec![];
    let (mut acc, mut bits) = (0u32, 0);
    for ch in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        let v = B64.iter().position(|b| *b == ch).context("bad base64")? as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

// ---------- HTTPS ----------

fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for r in ROOTS {
        roots.add(rustls::pki_types::CertificateDer::from(r.to_vec()))?;
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// POST over TLS to `host` (checked against the pinned Amazon roots), via `addr`.
fn https_post(addr: &str, host: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<(u16, Vec<u8>)> {
    let tcp = TcpStream::connect(addr).with_context(|| format!("connect {addr}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string())?;
    let conn = rustls::ClientConnection::new(tls_config()?, name)?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let mut req = format!("POST / HTTP/1.1\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("content-length: {}\r\nconnection: close\r\n\r\n", body.len()));
    tls.write_all(req.as_bytes())?;
    tls.write_all(body)?;
    tls.flush()?;
    // read until the body is complete (do not rely on close_notify)
    let mut buf = vec![];
    let mut chunk = [0u8; 16384];
    loop {
        if let Some(done) = parse_http(&buf)? {
            return Ok(done);
        }
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
    }
    parse_http(&buf)?.context("connection closed before the whole response arrived")
}

/// Some((status, body)) once `buf` holds a whole response.
fn parse_http(buf: &[u8]) -> Result<Option<(u16, Vec<u8>)>> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { return Ok(None) };
    let head = std::str::from_utf8(&buf[..end])?;
    let status: u16 = head.split_whitespace().nth(1).context("status line")?.parse()?;
    let header = |name: &str| {
        head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    let rest = &buf[end + 4..];
    if let Some(len) = header("content-length") {
        let len: usize = len.parse()?;
        return Ok((rest.len() >= len).then(|| (status, rest[..len].to_vec())));
    }
    if header("transfer-encoding").is_some_and(|t| t.eq_ignore_ascii_case("chunked")) {
        let (mut out, mut i) = (vec![], 0);
        loop {
            let Some(nl) = rest[i..].windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
            let size = usize::from_str_radix(std::str::from_utf8(&rest[i..i + nl])?.split(';').next().unwrap().trim(), 16)?;
            i += nl + 2;
            if size == 0 {
                return Ok(Some((status, out)));
            }
            if rest.len() < i + size + 2 {
                return Ok(None);
            }
            out.extend_from_slice(&rest[i..i + size]);
            i += size + 2;
        }
    }
    bail!("response has neither content-length nor chunked body")
}

impl Kms {
    pub fn host(&self) -> String {
        format!("kms.{}.amazonaws.com", self.region)
    }
    /// One KMS JSON call, e.g. ("DescribeKey", {"KeyId": ..}).
    pub fn call(&self, op: &str, body: &Value) -> Result<Value> {
        let host = self.host();
        let body = body.to_string();
        let now = amz_date(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs());
        let target = format!("TrentService.{op}");
        let mut h: Vec<(&str, &str)> = vec![
            ("content-type", "application/x-amz-json-1.1"),
            ("host", &host),
            ("x-amz-date", &now),
            ("x-amz-target", &target),
        ];
        if let Some(t) = &self.creds.token {
            h.push(("x-amz-security-token", t));
        }
        let auth = sigv4("POST", "/", "", &h, body.as_bytes(), &now, &self.region, "kms", &self.creds.akid, &self.creds.secret);
        h.push(("authorization", &auth));
        let (status, resp) = https_post(&self.addr, &host, &h, body.as_bytes())?;
        let v: Value = serde_json::from_slice(&resp).unwrap_or(json!({"raw": String::from_utf8_lossy(&resp)}));
        if status != 200 {
            let kind = v["__type"].as_str().unwrap_or("?").rsplit('#').next().unwrap_or("?").to_string();
            let msg = v["message"].as_str().or(v["Message"].as_str()).unwrap_or("");
            bail!("KMS {op}: HTTP {status} {kind} {msg}");
        }
        Ok(v)
    }
}

// ---------- the key must be one nobody can take over ----------

const READ_ONLY: [&str; 3] = ["kms:describekey", "kms:getkeypolicy", "kms:listgrants"];
const RELEASE: [&str; 2] = ["kms:decrypt", "kms:generatedatakey"];

fn as_list(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => vec![],
    }
}

/// Refuse the policy unless every Allow is either read-only, or releases key material only to an
/// enclave whose PCR0 is `pcr0`. Nothing else may be allowed to anyone: no PutKeyPolicy,
/// CreateGrant, ScheduleKeyDeletion, Encrypt, ReEncrypt, kms:* ... Deny statements only take away.
pub fn check_policy(policy: &Value, pcr0: &str) -> Result<()> {
    let stmts = match &policy["Statement"] {
        Value::Array(a) => a.clone(),
        o @ Value::Object(_) => vec![o.clone()],
        _ => bail!("policy has no statements"),
    };
    for (i, st) in stmts.iter().enumerate() {
        let effect = st["Effect"].as_str().unwrap_or("");
        if effect == "Deny" {
            continue;
        }
        if effect != "Allow" {
            bail!("statement {i}: unknown effect {effect:?}");
        }
        for k in ["NotAction", "NotPrincipal", "NotResource"] {
            if !st[k].is_null() {
                bail!("statement {i}: {k} is not accepted (it allows everything not listed)");
            }
        }
        let actions: Vec<String> = as_list(&st["Action"]).iter().map(|a| a.to_lowercase()).collect();
        if actions.is_empty() {
            bail!("statement {i}: no actions");
        }
        for a in &actions {
            if !READ_ONLY.contains(&a.as_str()) && !RELEASE.contains(&a.as_str()) {
                bail!("statement {i}: allows {a}, which could let someone change, share or delete the key");
            }
        }
        if actions.iter().any(|a| RELEASE.contains(&a.as_str())) {
            let mut found = false;
            if let Some(conds) = st["Condition"].as_object() {
                for (op, kv) in conds {
                    let Some(kv) = kv.as_object() else { continue };
                    for (k, v) in kv {
                        if !k.eq_ignore_ascii_case("kms:RecipientAttestation:PCR0") {
                            continue;
                        }
                        if op != "StringEqualsIgnoreCase" && op != "StringEquals" {
                            bail!("statement {i}: PCR0 checked with {op}, only StringEquals(IgnoreCase) is safe");
                        }
                        let vals = as_list(v);
                        if vals.is_empty() || vals.iter().any(|x| !x.eq_ignore_ascii_case(pcr0)) {
                            bail!("statement {i}: releases the key to other code (PCR0 {vals:?})");
                        }
                        found = true;
                    }
                }
            }
            if !found {
                bail!("statement {i}: releases key material without requiring this enclave's PCR0");
            }
        }
    }
    Ok(())
}

/// The key itself: ours to inspect, generated inside KMS, not shared across regions or key stores.
pub fn check_metadata(m: &Value) -> Result<String> {
    let want = [("KeyState", "Enabled"), ("Origin", "AWS_KMS"), ("KeyManager", "CUSTOMER"),
                ("KeySpec", "SYMMETRIC_DEFAULT"), ("KeyUsage", "ENCRYPT_DECRYPT")];
    for (k, v) in want {
        if m[k].as_str() != Some(v) {
            bail!("key {k} is {}, need {v}", m[k]);
        }
    }
    if m["MultiRegion"].as_bool() == Some(true) {
        bail!("multi-Region key: its replicas have their own policies");
    }
    if !m["CustomKeyStoreId"].is_null() {
        bail!("key lives in a custom key store the owner controls");
    }
    Ok(m["Arn"].as_str().context("no Arn")?.to_string())
}

/// DescribeKey + GetKeyPolicy + ListGrants. Returns the key ARN if it is safe to trust.
pub fn open_key(kms: &Kms, key_id: &str, pcr0: &str) -> Result<String> {
    let arn = check_metadata(&kms.call("DescribeKey", &json!({"KeyId": key_id}))?["KeyMetadata"])?;
    let p = kms.call("GetKeyPolicy", &json!({"KeyId": arn, "PolicyName": "default"}))?;
    let policy: Value = serde_json::from_str(p["Policy"].as_str().context("no Policy")?)?;
    check_policy(&policy, pcr0)?;
    let g = kms.call("ListGrants", &json!({"KeyId": arn}))?;
    if g["Grants"].as_array().is_some_and(|a| !a.is_empty()) {
        bail!("key has grants, which bypass the policy");
    }
    Ok(arn)
}

// ---------- the recipient key and the CMS envelope KMS answers with ----------

pub struct Recipient {
    key: OaepPrivateDecryptingKey,
    pub spki: Vec<u8>,
}
impl Recipient {
    pub fn new() -> Result<Self> {
        let k = PrivateDecryptingKey::generate(KeySize::Rsa2048).map_err(|_| anyhow!("rsa keygen"))?;
        let spki = k.public_key().as_der().map_err(|_| anyhow!("spki"))?.as_ref().to_vec();
        Ok(Recipient { key: OaepPrivateDecryptingKey::new(k).map_err(|_| anyhow!("oaep"))?, spki })
    }
    /// From DER (PKCS#8), for tests against openssl.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let k = PrivateDecryptingKey::from_pkcs8(der).map_err(|_| anyhow!("pkcs8"))?;
        let spki = k.public_key().as_der().map_err(|_| anyhow!("spki"))?.as_ref().to_vec();
        Ok(Recipient { key: OaepPrivateDecryptingKey::new(k).map_err(|_| anyhow!("oaep"))?, spki })
    }
    /// Open KMS's CiphertextForRecipient: CMS EnvelopedData, RSAES-OAEP-SHA256 + AES-256-CBC.
    pub fn open(&self, cms: &[u8]) -> Result<Vec<u8>> {
        let (root, _) = ber(cms)?;
        let ci = root.kids()?;
        let env = ci.get(1).context("no content")?.kids()?.first().context("no EnvelopedData")?.kids()?;
        let rinfos = env.iter().find(|n| n.tag == 0x31).context("no recipientInfos")?;
        let ktri = rinfos.kids()?.first().context("no recipient")?.kids()?;
        let ek = ktri.iter().rev().find(|n| n.tag == 0x04).context("no encryptedKey")?.bytes();
        let eci = env.iter().skip_while(|n| n.tag != 0x31).nth(1).context("no encryptedContentInfo")?.kids()?;
        let alg = eci.get(1).context("no content algorithm")?.kids()?;
        const AES256_CBC: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
        if alg.first().map(|n| n.bytes()) != Some(AES256_CBC.to_vec()) {
            bail!("content not AES-256-CBC");
        }
        let iv: [u8; 16] = alg.get(1).context("no iv")?.bytes().try_into().map_err(|_| anyhow!("iv length"))?;
        let mut ct = eci.get(2).filter(|n| n.tag & 0x1f == 0 && n.tag & 0xc0 == 0x80).context("no encryptedContent")?.bytes();

        let mut cek = vec![0u8; self.key.min_output_size()];
        let cek = self.key.decrypt(&OAEP_SHA256_MGF1SHA256, &ek, &mut cek, None).map_err(|_| anyhow!("recipient key does not open it"))?.to_vec();
        let aes = PaddedBlockDecryptingKey::cbc_pkcs7(UnboundCipherKey::new(&AES_256, &cek).map_err(|_| anyhow!("cek"))?)
            .map_err(|_| anyhow!("aes"))?;
        let pt = aes.decrypt(&mut ct, DecryptionContext::Iv128(iv.into())).map_err(|_| anyhow!("content does not decrypt"))?;
        Ok(pt.to_vec())
    }
}

/// Minimal BER reader (definite and indefinite lengths, constructed strings): enough for CMS.
pub struct Node {
    pub tag: u8,
    prim: Option<Vec<u8>>,
    kids: Vec<Node>,
}
impl Node {
    fn kids(&self) -> Result<&Vec<Node>> {
        if self.prim.is_some() {
            bail!("expected a constructed BER value (tag {:#x})", self.tag);
        }
        Ok(&self.kids)
    }
    /// contents; a constructed string is the concatenation of its pieces
    fn bytes(&self) -> Vec<u8> {
        match &self.prim {
            Some(b) => b.clone(),
            None => self.kids.iter().flat_map(|k| k.bytes()).collect(),
        }
    }
}
pub fn ber(b: &[u8]) -> Result<(Node, usize)> {
    let tag = *b.first().context("BER: empty")?;
    if tag & 0x1f == 0x1f {
        bail!("BER: long tags not supported");
    }
    let l0 = *b.get(1).context("BER: no length")? as usize;
    let (len, mut i) = if l0 < 0x80 {
        (Some(l0), 2)
    } else if l0 == 0x80 {
        (None, 2)
    } else {
        let n = l0 & 0x7f;
        if n > 4 || b.len() < 2 + n {
            bail!("BER: bad length");
        }
        (Some(b[2..2 + n].iter().fold(0usize, |a, x| a << 8 | *x as usize)), 2 + n)
    };
    let constructed = tag & 0x20 != 0;
    match len {
        Some(len) => {
            let end = i.checked_add(len).filter(|e| *e <= b.len()).context("BER: truncated")?;
            if !constructed {
                return Ok((Node { tag, prim: Some(b[i..end].to_vec()), kids: vec![] }, end));
            }
            let mut kids = vec![];
            while i < end {
                let (k, used) = ber(&b[i..end])?;
                kids.push(k);
                i += used;
            }
            Ok((Node { tag, prim: None, kids }, end))
        }
        None => {
            if !constructed {
                bail!("BER: indefinite length on a primitive");
            }
            let mut kids = vec![];
            loop {
                if b.get(i..i + 2) == Some(&[0, 0]) {
                    return Ok((Node { tag, prim: None, kids }, i + 2));
                }
                let (k, used) = ber(b.get(i..).context("BER: truncated")?)?;
                kids.push(k);
                i += used;
            }
        }
    }
}

// ---------- the two operations ----------

/// New 256-bit data key: (plaintext, only ever inside this enclave; CiphertextBlob for the host to keep).
/// `attest(spki)` must return the raw attestation document binding `spki` as its public_key.
pub fn generate_data_key(kms: &Kms, arn: &str, attest: &dyn Fn(&[u8]) -> Result<Vec<u8>>) -> Result<(Vec<u8>, Vec<u8>)> {
    let r = Recipient::new()?;
    let v = kms.call("GenerateDataKey", &json!({"KeyId": arn, "KeySpec": "AES_256",
        "Recipient": {"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": b64(&attest(&r.spki)?)}}))?;
    if !v["Plaintext"].is_null() {
        bail!("KMS returned the plaintext key in the clear");
    }
    let dk = r.open(&unb64(v["CiphertextForRecipient"].as_str().context("no CiphertextForRecipient")?)?)?;
    if dk.len() != 32 {
        bail!("data key has {} bytes", dk.len());
    }
    Ok((dk, unb64(v["CiphertextBlob"].as_str().context("no CiphertextBlob")?)?))
}

pub fn decrypt(kms: &Kms, arn: &str, blob: &[u8], attest: &dyn Fn(&[u8]) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    let r = Recipient::new()?;
    let v = kms.call("Decrypt", &json!({"KeyId": arn, "CiphertextBlob": b64(blob),
        "Recipient": {"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": b64(&attest(&r.spki)?)}}))?;
    if !v["Plaintext"].is_null() {
        bail!("KMS returned the plaintext key in the clear");
    }
    r.open(&unb64(v["CiphertextForRecipient"].as_str().context("no CiphertextForRecipient")?)?)
}
