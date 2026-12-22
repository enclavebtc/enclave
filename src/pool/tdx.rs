//! Inside a dstack CVM (Phala Cloud, Intel TDX): talk to the guest agent, read TDX quotes.
//!
//! The guest agent answers HTTP on /var/run/dstack.sock (or, under the local simulator, on
//! DSTACK_SIMULATOR_ENDPOINT, e.g. http://127.0.0.1:8090). It gives:
//!   - a TDX quote whose report_data is ours (64 bytes), plus the event log of RTMR3
//!   - keys derived by the KMS from the app's root key (`GetKey`)
//!
//! What identifies the code: MRTD and RTMR0..2 (the dstack OS image: firmware, kernel, initrd)
//! and the compose hash (sha256 of app-compose.json, which pins our container images by digest).
//! The compose hash is not in the quote directly: it is an event in RTMR3's log, so the log is
//! replayed and must reproduce RTMR3 exactly before any of its events is believed.
use std::io::{Read, Write};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};

use super::util::{hex_decode, hex_encode};

const SOCKET: &str = "/var/run/dstack.sock";
/// TDX quote v4: a 48-byte header, then the 584-byte TD report body.
const HEADER: usize = 48;
const BODY: usize = 584;

/// The fields of a TD report we use.
#[derive(Debug, Clone)]
pub struct TdReport {
    pub td_attributes: [u8; 8],
    pub mr_td: [u8; 48],
    pub rtmr: [[u8; 48]; 4],
    pub report_data: [u8; 64],
}

impl TdReport {
    /// From the raw report body (584 bytes), as laid out in a v4 quote and in dcap-qvl's TDReport10.
    pub fn from_body(b: &[u8]) -> Result<Self> {
        if b.len() < BODY {
            bail!("TD report too short ({} bytes)", b.len());
        }
        let a48 = |o: usize| -> [u8; 48] { b[o..o + 48].try_into().unwrap() };
        Ok(TdReport {
            td_attributes: b[120..128].try_into().unwrap(),
            mr_td: a48(136),
            rtmr: [a48(328), a48(376), a48(424), a48(472)],
            report_data: b[520..584].try_into().unwrap(),
        })
    }
    pub fn from_quote(q: &[u8]) -> Result<Self> {
        if q.len() < HEADER + BODY {
            bail!("TDX quote too short ({} bytes)", q.len());
        }
        let version = u16::from_le_bytes([q[0], q[1]]);
        let tee = u32::from_le_bytes(q[4..8].try_into().unwrap());
        match (version, tee) {
            (4, 0x81) => Self::from_body(&q[HEADER..HEADER + BODY]),
            // A v5 quote names its body: type 2 is the same TD report, type 3 (TDX 1.5) the same
            // report with two more fields after it. A platform that moves to v5 must not keep
            // this enclave from starting.
            (5, 0x81) => {
                let ty = u16::from_le_bytes([q[HEADER], q[HEADER + 1]]);
                let len = u32::from_le_bytes(q[HEADER + 2..HEADER + 6].try_into().unwrap()) as usize;
                let body = q.get(HEADER + 6..HEADER + 6 + len).context("TDX v5 quote: body cut short")?;
                if ty != 2 && ty != 3 {
                    bail!("not a TD report in the v5 quote (body type {ty})");
                }
                Self::from_body(body)
            }
            _ => bail!("not a TDX v4 or v5 quote (version {version}, tee type {tee:#x})"),
        }
    }
    /// From dcap-qvl's verified report (TDX 1.0 or 1.5).
    pub fn from_verified(r: &dcap_qvl::quote::Report) -> Result<Self> {
        use dcap_qvl::quote::Report;
        let b = match r {
            Report::TD10(b) => b,
            Report::TD15(x) => &x.base,
            _ => bail!("refused: not a TDX report"),
        };
        Ok(TdReport { td_attributes: b.td_attributes, mr_td: b.mr_td, rtmr: [b.rt_mr0, b.rt_mr1, b.rt_mr2, b.rt_mr3], report_data: b.report_data })
    }
    /// TDATTRIBUTES bit 0 is DEBUG: a debuggable TD can be read by the host.
    pub fn debug(&self) -> bool {
        self.td_attributes[0] & 1 != 0
    }
}

/// What the RTMR3 log says, after it reproduced RTMR3.
#[derive(Debug, Clone, Default)]
pub struct Runtime {
    pub compose_hash: Vec<u8>,
    pub app_id: Vec<u8>,
    pub instance_id: Vec<u8>,
    /// JSON such as {"name":"kms","id":"<the KMS public key>"}
    pub key_provider: Vec<u8>,
}

impl Runtime {
    /// The key came from a KMS (not a key kept on one machine, not none).
    pub fn kms(&self) -> bool {
        serde_json::from_slice::<Value>(&self.key_provider).ok().is_some_and(|v| v["name"] == "kms")
    }
}

const RUNTIME_EVENT: u32 = 0x0800_0001;

/// dstack's runtime event digest (cc-eventlog runtime_events.rs):
///   V1: sha384(event_type LE || ":" || name || ":" || payload)
///   V2: sha384(JCS {"name":..,"payload":hex,"type":134217729})
fn event_digest(v2: bool, name: &str, payload: &[u8]) -> Result<[u8; 48]> {
    if !name.bytes().all(|c| c.is_ascii_graphic() && c != b'"' && c != b'\\' && c != b':') {
        bail!("refused: odd runtime event name {name:?}");
    }
    let pre = if v2 {
        format!(r#"{{"name":"{name}","payload":"{}","type":{RUNTIME_EVENT}}}"#, hex_encode(payload)).into_bytes()
    } else {
        [&RUNTIME_EVENT.to_le_bytes()[..], b":", name.as_bytes(), b":", payload].concat()
    };
    Ok(Sha384::digest(&pre).into())
}

/// Replay the events of RTMR3 and check that they give `rtmr3`. Digests of dstack runtime events
/// are computed here from name and payload, never taken from the log, so the compose hash, app id
/// and key provider read from them are exactly what the hardware measured.
pub fn replay_rtmr3(event_log: &Value, rtmr3: &[u8; 48]) -> Result<Runtime> {
    let events = match event_log {
        Value::String(s) => serde_json::from_str::<Value>(s).context("event log is not JSON")?,
        v => v.clone(),
    };
    let mut mr = [0u8; 48];
    let mut rt = Runtime::default();
    let mut seen: Vec<&str> = vec![];
    for e in events.as_array().context("event log is not a list")? {
        if e["imr"].as_u64() != Some(3) {
            continue;
        }
        let ty = e["event_type"].as_u64().context("event without a type")?;
        // dstack writes only runtime events to RTMR3. An event of another type would be folded in
        // by the digest the log states, unread: a genuine compose-hash could hide behind such a
        // label while a later one, added by the app itself, is the one that gets read.
        if ty != RUNTIME_EVENT as u64 {
            bail!("refused: an RTMR3 event of type {ty:#x} in the event log (only dstack runtime events belong there)");
        }
        let d: [u8; 48] = {
            let v2 = match &e["version"] {
                Value::Null => false,
                Value::Number(n) if n.as_u64() == Some(1) => false,
                Value::Number(n) if n.as_u64() == Some(2) => true,
                Value::String(v) if v.eq_ignore_ascii_case("v1") => false,
                Value::String(v) if v.eq_ignore_ascii_case("v2") => true,
                v => bail!("refused: unknown event log version {v}"),
            };
            let name = e["event"].as_str().context("event without a name")?;
            let payload = hex_decode(e["event_payload"].as_str().unwrap_or(""))?;
            let d = event_digest(v2, name, &payload)?;
            let field = match name {
                "compose-hash" => Some(("compose-hash", &mut rt.compose_hash)),
                "app-id" => Some(("app-id", &mut rt.app_id)),
                "instance-id" => Some(("instance-id", &mut rt.instance_id)),
                "key-provider" => Some(("key-provider", &mut rt.key_provider)),
                _ => None,
            };
            if let Some((key, f)) = field {
                // by name, not by content: an empty first one must not let a second one in
                if seen.contains(&key) {
                    bail!("refused: {name} appears twice in the event log");
                }
                seen.push(key);
                *f = payload;
            }
            d
        };
        mr = Sha384::new().chain_update(mr).chain_update(d).finalize().into();
    }
    if &mr != rtmr3 {
        bail!("refused: the RTMR3 event log does not reproduce RTMR3");
    }
    if rt.compose_hash.len() != 32 || rt.app_id.is_empty() {
        bail!("refused: no compose hash or app id in the RTMR3 event log");
    }
    Ok(rt)
}

/// The code's identity, hex of MRTD || RTMR0 || RTMR1 || RTMR2 (firmware, VM config, kernel,
/// initrd: the dstack OS image) || compose hash (our containers) || app id || sha256(key provider).
/// RTMR3 itself is not part of it: it also holds the instance id, different on every machine.
pub fn measurement(r: &TdReport, rt: &Runtime) -> String {
    let mut m = r.mr_td.to_vec();
    for i in 0..3 {
        m.extend_from_slice(&r.rtmr[i]);
    }
    m.extend_from_slice(&rt.compose_hash);
    m.extend_from_slice(&rt.app_id);
    m.extend_from_slice(&sha2::Sha256::digest(&rt.key_provider));
    hex_encode(&m)
}

/// The 64 bytes a quote carries: sha512 over what the document binds, each part length-prefixed.
pub fn report_data(nonce: &[u8], public_key: Option<&[u8]>, user_data: Option<&[u8]>) -> [u8; 64] {
    let mut h = sha2::Sha512::new();
    h.update(b"enclave-tdx-doc-v1");
    for part in [Some(nonce), public_key, user_data] {
        match part {
            Some(p) => {
                h.update([1]);
                h.update((p.len() as u64).to_be_bytes());
                h.update(p);
            }
            None => h.update([0]),
        }
    }
    h.finalize().into()
}

/// Intel's signed TCB data for this quote, from a PCCS. Its signatures are checked when the quote
/// is verified, so where it comes from does not matter.
pub fn collateral(quote: &[u8]) -> Result<Value> {
    let url = std::env::var("PCCS_URL").unwrap_or_else(|_| dcap_qvl::collateral::PHALA_PCCS_URL.to_string());
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let c = rt.block_on(async { dcap_qvl::collateral::CollateralClient::with_default_http(url)?.fetch(quote).await })?;
    Ok(serde_json::to_value(c)?)
}

/// TCB states accepted for a peer or for the verify page: patched, or patched with only a software
/// mitigation left to the guest. Anything else (out of date, revoked) is refused.
pub const TCB_OK: [&str; 2] = ["UpToDate", "SWHardeningNeeded"];

/// A quote checked through Intel's root with `collateral`, at unix time `now`.
pub fn verify_quote(quote: &[u8], collateral: &Value, now: u64) -> Result<(TdReport, String)> {
    let c: dcap_qvl::QuoteCollateralV3 = serde_json::from_value(collateral.clone()).context("bad collateral")?;
    let v = dcap_qvl::verify::verify(quote, &c, now).map_err(|e| anyhow::anyhow!("refused: TDX quote does not verify ({e})"))?;
    if !TCB_OK.contains(&v.status.as_str()) {
        bail!("refused: TDX platform status {}", v.status);
    }
    let r = TdReport::from_verified(&v.report)?;
    if r.debug() {
        bail!("refused: debug TD");
    }
    Ok((r, v.status))
}

// ---------- the guest agent ----------

pub fn available() -> bool {
    std::env::var("DSTACK_SIMULATOR_ENDPOINT").is_ok() || std::path::Path::new(SOCKET).exists()
}
/// True when the agent is the local simulator: its quotes are not signed by Intel hardware.
pub fn simulated() -> bool {
    std::env::var("DSTACK_SIMULATOR_ENDPOINT").is_ok()
}

fn post(path: &str, body: &Value) -> Result<Value> {
    let body = body.to_string();
    let (host, mut stream): (String, Box<dyn ReadWrite>) = match std::env::var("DSTACK_SIMULATOR_ENDPOINT") {
        Ok(url) => {
            let addr = url.trim_start_matches("http://").trim_end_matches('/').to_string();
            let s = std::net::TcpStream::connect(&addr).with_context(|| format!("dstack simulator at {addr}"))?;
            s.set_read_timeout(Some(Duration::from_secs(60)))?;
            (addr, Box::new(s))
        }
        Err(_) => {
            #[cfg(unix)]
            {
                let s = std::os::unix::net::UnixStream::connect(SOCKET).context("dstack guest agent socket")?;
                s.set_read_timeout(Some(Duration::from_secs(60)))?;
                ("dstack".to_string(), Box::new(s))
            }
            #[cfg(not(unix))]
            bail!("no dstack agent here")
        }
    };
    let req = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream.write_all(req.as_bytes())?;
    let mut buf = vec![];
    stream.read_to_end(&mut buf)?;
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").context("dstack agent: no HTTP header")?;
    let head = String::from_utf8_lossy(&buf[..split]).to_string();
    let mut payload = buf[split + 4..].to_vec();
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        payload = dechunk(&payload)?;
    }
    if status != 200 {
        bail!("dstack agent {path}: HTTP {status}: {}", String::from_utf8_lossy(&payload));
    }
    serde_json::from_slice(&payload).with_context(|| format!("dstack agent {path}: answer is not JSON"))
}
trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![];
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").context("bad chunk")?;
        let n = usize::from_str_radix(String::from_utf8_lossy(&b[..eol]).split(';').next().unwrap_or("").trim(), 16)?;
        b = &b[eol + 2..];
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(b.get(..n).context("short chunk")?);
        b = b.get(n + 2..).context("short chunk")?;
    }
}

/// A quote over our 64 bytes, and the event log that explains RTMR3.
pub fn quote(report_data: &[u8; 64]) -> Result<(Vec<u8>, Value)> {
    let v = post("/GetQuote", &json!({"report_data": hex_encode(report_data)}))?;
    let q = hex_decode(v["quote"].as_str().context("dstack agent: no quote")?)?;
    Ok((q, v["event_log"].clone()))
}

/// A secret the KMS derives for this app at `path`. The same app gets the same key again after a
/// restart or on another machine; nothing outside the CVM sees it.
///
/// The key also depends on two counters of the KMS, the root epoch and the app epoch (dstack 0.6.4
/// and later): after a key rotation there, a plain call gives another key. So the epochs the key
/// came from are returned (0, 0 from an agent that does not know them: the original keys), and
/// `epochs` asks for the key of those epochs again.
pub fn get_key(path: &str, epochs: Option<(u64, u64)>) -> Result<([u8; 32], (u64, u64))> {
    let mut req = json!({"path": path, "purpose": "seal"});
    if let Some((root, app)) = epochs {
        req["root_epoch"] = root.into();
        req["app_epoch"] = app.into();
    }
    let v = post("/GetKey", &req)?;
    let k = hex_decode(v["key"].as_str().context("dstack agent: no key")?.trim_start_matches("0x"))?;
    let k = k.get(..32).context("dstack agent: short key")?.try_into().map_err(|_| anyhow::anyhow!("short key"))?;
    Ok((k, (v["root_epoch"].as_u64().unwrap_or(0), v["app_epoch"].as_u64().unwrap_or(0))))
}

pub fn info() -> Result<Value> {
    post("/Info", &json!({}))
}
