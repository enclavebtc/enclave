//! Attestation: a statement "this key lives in an enclave running exactly this code".
//!
//! On AWS Nitro the statement is the NSM attestation document: a COSE_Sign1 (ES384) made by
//! the Nitro hypervisor, with a certificate chain that must end at the AWS Nitro Enclaves root
//! (G1, pinned below). It carries PCR0..2, the hash of the enclave image; a debug-mode enclave
//! gets all-zero PCRs, which we refuse. Off Nitro (local tests) the same fields are produced
//! unsigned, and an enclave running on Nitro refuses such documents.
use anyhow::{bail, Context, Result};
use ciborium::Value as Cbor;
use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde_json::{json, Value};
use x509_cert::der::{asn1::ObjectIdentifier, Decode, Encode};
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::Certificate;

use super::util::{hex_decode, hex_encode};

/// AWS_NitroEnclaves_Root-G1, from https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip
/// (zip sha256 8cf60e2b2efca96c6a9e71e851d00c1b6991cc09eadbe64a6a1d1b1eb9faff7c, as published by AWS).
/// DER sha256 641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b.
pub const AWS_NITRO_ROOT_G1: &[u8] = include_bytes!("aws_nitro_root_g1.der");

const ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

/// What a valid document says.
#[derive(Debug, Clone)]
pub struct Verified {
    /// true only for a document signed through the AWS Nitro root
    pub signed: bool,
    /// hex of PCR0||PCR1||PCR2 on Nitro; sha256 of the program off Nitro
    pub measurement: String,
    pub pcrs: Vec<String>,
    pub timestamp_ms: u64,
    pub nonce: Vec<u8>,
    pub public_key: Option<Vec<u8>>,
    pub user_data: Option<Vec<u8>>,
}

/// Where this enclave runs.
pub enum Platform {
    Dev { measurement: String },
    /// Intel TDX under dstack (Phala Cloud). `simulated`: the local dstack simulator, whose quotes
    /// carry no valid Intel signature; it is treated like Dev (unsigned) everywhere.
    Tdx { measurement: String, simulated: bool, runtime: super::tdx::Runtime },
    #[cfg(target_os = "linux")]
    Nitro { fd: i32, measurement: String },
}

impl Platform {
    /// Nitro if /dev/nsm exists, TDX if a dstack guest agent answers, else a local test run
    /// measured by hashing our own program.
    pub fn detect() -> Result<Self> {
        if super::tdx::available() {
            use super::tdx;
            let (quote, log) = tdx::quote(&[0u8; 64])?;
            let r = tdx::TdReport::from_quote(&quote)?;
            let runtime = tdx::replay_rtmr3(&log, &r.rtmr[3])?;
            if r.debug() && !tdx::simulated() {
                bail!("refused: this TD is debuggable");
            }
            return Ok(Platform::Tdx { measurement: tdx::measurement(&r, &runtime), simulated: tdx::simulated(), runtime });
        }
        #[cfg(target_os = "linux")]
        if std::path::Path::new("/dev/nsm").exists() {
            use aws_nitro_enclaves_nsm_api::{api::{Request, Response}, driver};
            let fd = driver::nsm_init();
            if fd < 0 {
                bail!("cannot open /dev/nsm");
            }
            let mut m = vec![];
            for index in 0..3u16 {
                match driver::nsm_process_request(fd, Request::DescribePCR { index }) {
                    Response::DescribePCR { data, .. } => m.extend(data),
                    other => bail!("DescribePCR {index}: {other:?}"),
                }
            }
            return Ok(Platform::Nitro { fd, measurement: hex_encode(&m) });
        }
        use rgb_lib::bitcoin::hashes::{sha256, Hash};
        let mut exe = std::fs::read(std::env::current_exe()?)?;
        if std::env::var("SIMULATE_OTHER_CODE").is_ok() {
            exe.extend_from_slice(b"a modified build");
        }
        Ok(Platform::Dev { measurement: hex_encode(&sha256::Hash::hash(&exe).to_byte_array()) })
    }

    pub fn signed(&self) -> bool {
        match self {
            Platform::Dev { .. } => false,
            Platform::Tdx { simulated, .. } => !simulated,
            #[cfg(target_os = "linux")]
            Platform::Nitro { .. } => true,
        }
    }
    /// The TDX runtime (compose hash, app id, key provider), when on TDX.
    pub fn tdx(&self) -> Option<&super::tdx::Runtime> {
        match self {
            Platform::Tdx { runtime, .. } => Some(runtime),
            _ => None,
        }
    }

    pub fn measurement(&self) -> &str {
        match self {
            Platform::Dev { measurement } => measurement,
            Platform::Tdx { measurement, .. } => measurement,
            #[cfg(target_os = "linux")]
            Platform::Nitro { measurement, .. } => measurement,
        }
    }

    /// A fresh document binding `nonce`, a one-time `public_key` and `user_data` (the pool key).
    pub fn document(&self, nonce: &[u8], public_key: Option<Vec<u8>>, user_data: Option<Vec<u8>>) -> Result<Value> {
        self.document_with(nonce, public_key, user_data, true)
    }
    /// With `collateral` false a TDX document leaves Intel's TCB data out (null): fetching it is a
    /// call to the internet, and whoever relays the document can attach it, since it is signed.
    pub fn document_with(&self, nonce: &[u8], public_key: Option<Vec<u8>>, user_data: Option<Vec<u8>>, collateral: bool) -> Result<Value> {
        match self {
            Platform::Dev { measurement } => Ok(json!({
                "mode": "dev-unsigned", "measurement": measurement, "debug": false,
                "nonce": hex_encode(nonce),
                "public_key": public_key.map(|b| hex_encode(&b)),
                "user_data": user_data.map(|b| hex_encode(&b)),
            })),
            Platform::Tdx { simulated, .. } => {
                use super::tdx;
                let rd = tdx::report_data(nonce, public_key.as_deref(), user_data.as_deref());
                let (quote, log) = tdx::quote(&rd)?;
                // Intel's TCB data travels with the quote, so a verifier needs no network
                let collateral = if *simulated || !collateral { Value::Null } else { tdx::collateral(&quote)? };
                Ok(json!({
                    "mode": if *simulated { "tdx-simulated" } else { "tdx" },
                    "quote": hex_encode(&quote), "event_log": log, "collateral": collateral,
                    "nonce": hex_encode(nonce),
                    "public_key": public_key.map(|b| hex_encode(&b)),
                    "user_data": user_data.map(|b| hex_encode(&b)),
                }))
            }
            #[cfg(target_os = "linux")]
            Platform::Nitro { fd, .. } => {
                use aws_nitro_enclaves_nsm_api::{api::{Request, Response}, driver};
                use serde_bytes::ByteBuf;
                let req = Request::Attestation {
                    nonce: Some(ByteBuf::from(nonce.to_vec())),
                    public_key: public_key.map(ByteBuf::from),
                    user_data: user_data.map(ByteBuf::from),
                };
                match driver::nsm_process_request(*fd, req) {
                    Response::Attestation { document } => Ok(json!({"mode": "nitro", "doc": hex_encode(&document)})),
                    other => bail!("NSM attestation failed: {other:?}"),
                }
            }
        }
    }
}

/// Check a document. `now` is unix seconds, used for certificate validity.
pub fn verify(doc: &Value, now: u64) -> Result<Verified> {
    match doc["mode"].as_str() {
        Some("nitro") => verify_nitro(&hex_decode(doc["doc"].as_str().context("doc")?)?, now),
        Some(mode @ ("tdx" | "tdx-simulated")) => verify_tdx(doc, mode == "tdx", now),
        Some("dev-unsigned") => {
            if doc["debug"] != false {
                bail!("refused: debug enclave");
            }
            let opt = |k: &str| -> Result<Option<Vec<u8>>> {
                doc[k].as_str().map(hex_decode).transpose()
            };
            Ok(Verified {
                signed: false,
                measurement: doc["measurement"].as_str().context("measurement")?.to_string(),
                pcrs: vec![],
                timestamp_ms: 0,
                nonce: opt("nonce")?.unwrap_or_default(),
                public_key: opt("public_key")?,
                user_data: opt("user_data")?,
            })
        }
        _ => bail!("refused: unknown attestation format"),
    }
}

/// A TDX document: the quote through Intel's root (unless simulated), RTMR3 replayed from its
/// event log, and report_data equal to the hash of the nonce, one-time key and pool key it carries.
fn verify_tdx(doc: &Value, signed: bool, now: u64) -> Result<Verified> {
    use super::tdx;
    let quote = hex_decode(doc["quote"].as_str().context("quote")?)?;
    let r = if signed {
        tdx::verify_quote(&quote, &doc["collateral"], now)?.0
    } else {
        tdx::TdReport::from_quote(&quote)?
    };
    let rt = tdx::replay_rtmr3(&doc["event_log"], &r.rtmr[3])?;
    let opt = |k: &str| -> Result<Option<Vec<u8>>> { doc[k].as_str().map(hex_decode).transpose() };
    let (nonce, public_key, user_data) = (opt("nonce")?.unwrap_or_default(), opt("public_key")?, opt("user_data")?);
    if tdx::report_data(&nonce, public_key.as_deref(), user_data.as_deref()) != r.report_data {
        bail!("refused: the quote does not bind this nonce and these keys");
    }
    if signed && !rt.kms() {
        bail!("refused: the TD's keys do not come from a KMS");
    }
    Ok(Verified {
        signed,
        measurement: tdx::measurement(&r, &rt),
        pcrs: r.rtmr.iter().map(|m| hex_encode(m)).collect(),
        // a TDX quote has no clock; freshness is the nonce
        timestamp_ms: 0,
        nonce,
        public_key,
        user_data,
    })
}

fn verify_nitro(bytes: &[u8], now: u64) -> Result<Verified> {
    // COSE_Sign1 = [protected, unprotected, payload, signature], maybe tagged 18
    let mut top: Cbor = ciborium::from_reader(bytes).context("attestation is not CBOR")?;
    if let Cbor::Tag(18, inner) = top {
        top = *inner;
    }
    let parts = top.into_array().map_err(|_| anyhow::anyhow!("not a COSE_Sign1"))?;
    let [protected, _unprotected, payload, signature]: [Cbor; 4] =
        parts.try_into().map_err(|_| anyhow::anyhow!("not a COSE_Sign1"))?;
    let (protected, payload, signature) = (bytes_of(protected)?, bytes_of(payload)?, bytes_of(signature)?);

    let hdr: Cbor = ciborium::from_reader(protected.as_slice())?;
    let alg = map_get(&hdr, &Cbor::Integer(1.into())).context("no alg")?;
    if *alg != Cbor::Integer((-35).into()) {
        bail!("refused: attestation is not ES384");
    }

    let p: Cbor = ciborium::from_reader(payload.as_slice())?;
    let field = |k: &str| map_get(&p, &Cbor::Text(k.into()));
    if field("digest") != Some(&Cbor::Text("SHA384".into())) {
        bail!("refused: unexpected PCR digest");
    }

    // certificate chain: cabundle[0] must be the pinned AWS root, each next cert signed by the one before
    let bundle = field("cabundle").and_then(|v| v.as_array()).context("no cabundle")?;
    let mut ders: Vec<Vec<u8>> = bundle.iter().map(|c| bytes_of(c.clone())).collect::<Result<_>>()?;
    if ders.first().map(Vec::as_slice) != Some(AWS_NITRO_ROOT_G1) {
        bail!("refused: chain does not start at the AWS Nitro root");
    }
    ders.push(bytes_of(field("certificate").context("no certificate")?.clone())?);
    let certs: Vec<Certificate> = ders.iter().map(|d| Certificate::from_der(d)).collect::<Result<_, _>>()?;
    for (i, c) in certs.iter().enumerate() {
        let v = &c.tbs_certificate.validity;
        if now < v.not_before.to_unix_duration().as_secs() || now > v.not_after.to_unix_duration().as_secs() {
            bail!("refused: certificate {i} outside its validity period");
        }
        if i == 0 {
            continue;
        }
        let parent = &certs[i - 1];
        if !is_ca(parent)? {
            bail!("refused: certificate {} is not a CA", i - 1);
        }
        if c.tbs_certificate.issuer != parent.tbs_certificate.subject || c.signature_algorithm.oid != ECDSA_WITH_SHA384 {
            bail!("refused: broken certificate chain at {i}");
        }
        let sig = Signature::from_der(c.signature.raw_bytes()).context("certificate signature")?;
        key_of(parent)?
            .verify(&c.tbs_certificate.to_der()?, &sig)
            .map_err(|_| anyhow::anyhow!("refused: bad certificate signature at {i}"))?;
    }

    // the document itself, signed by the leaf certificate
    let mut to_sign = vec![];
    ciborium::into_writer(
        &Cbor::Array(vec![
            Cbor::Text("Signature1".into()),
            Cbor::Bytes(protected),
            Cbor::Bytes(vec![]),
            Cbor::Bytes(payload.clone()),
        ]),
        &mut to_sign,
    )?;
    let sig = Signature::from_slice(&signature).context("document signature")?;
    key_of(certs.last().unwrap())?
        .verify(&to_sign, &sig)
        .map_err(|_| anyhow::anyhow!("refused: bad attestation signature"))?;

    // PCR0..2 = the enclave image; all zero means debug mode
    let pcr_map = field("pcrs").context("no pcrs")?;
    let mut pcrs = vec![];
    for i in 0..3 {
        let v = bytes_of(map_get(pcr_map, &Cbor::Integer(i.into())).context("missing PCR")?.clone())?;
        if v.iter().all(|b| *b == 0) {
            bail!("refused: debug-mode enclave (PCR{i} is zero)");
        }
        pcrs.push(hex_encode(&v));
    }
    let opt = |k: &str| -> Result<Option<Vec<u8>>> {
        match field(k) {
            None | Some(Cbor::Null) => Ok(None),
            Some(v) => Ok(Some(bytes_of(v.clone())?)),
        }
    };
    let timestamp_ms = match field("timestamp") {
        Some(Cbor::Integer(t)) => u64::try_from(*t).context("timestamp")?,
        _ => bail!("no timestamp"),
    };
    Ok(Verified {
        signed: true,
        measurement: pcrs.concat(),
        pcrs,
        timestamp_ms,
        nonce: opt("nonce")?.unwrap_or_default(),
        public_key: opt("public_key")?,
        user_data: opt("user_data")?,
    })
}

fn bytes_of(v: Cbor) -> Result<Vec<u8>> {
    v.into_bytes().map_err(|_| anyhow::anyhow!("expected a byte string"))
}

fn map_get<'a>(m: &'a Cbor, k: &Cbor) -> Option<&'a Cbor> {
    m.as_map()?.iter().find(|(key, _)| key == k).map(|(_, v)| v)
}

fn key_of(c: &Certificate) -> Result<VerifyingKey> {
    VerifyingKey::from_sec1_bytes(c.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes())
        .context("certificate key is not P-384")
}

fn is_ca(c: &Certificate) -> Result<bool> {
    for e in c.tbs_certificate.extensions.iter().flatten() {
        if e.extn_id == BASIC_CONSTRAINTS {
            return Ok(BasicConstraints::from_der(e.extn_value.as_bytes())?.ca);
        }
    }
    Ok(false)
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
