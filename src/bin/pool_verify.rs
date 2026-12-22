//! Anyone can run this: check a pool's attestation before trading with it.
//! Usage: pool_verify <attestation.json> <expected PCR0> <expected PCR1> <expected PCR2> [nonce]   (AWS Nitro)
//!        pool_verify <attestation.json> <expected measurement> [nonce]                            (Intel TDX)
//! The TDX measurement is hex of MRTD, RTMR0..2, compose hash, app id and sha256 of the key provider.
//! Prints the pool key and the pool address that the attested enclave controls.
use anyhow::{bail, Context, Result};
use enclave_core::pool::{attest, util::*};

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 {
        bail!("usage: pool_verify <attestation.json> <PCR0> <PCR1> <PCR2> [nonce]\n       pool_verify <attestation.json> <TDX measurement> [nonce]");
    }
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&a[1])?)?;
    let v = attest::verify(&doc, attest::now())?;
    if !v.signed {
        bail!("refused: not signed by enclave hardware (an unsigned or simulated document)");
    }
    let tdx = doc["mode"] == "tdx";
    let nonce = if tdx {
        // RTMR0..2 alone are the operating system image, the same for every app on it: the whole
        // measurement is compared, which also holds the compose hash, the app id and the key provider
        if v.measurement != a[2].to_lowercase() {
            bail!("refused: the measurement differs, the enclave runs other code or belongs to another app\n  got      {}\n  expected {}", v.measurement, a[2]);
        }
        a.get(3)
    } else {
        if a.len() < 5 {
            bail!("usage: pool_verify <attestation.json> <PCR0> <PCR1> <PCR2> [nonce]");
        }
        for i in 0..3 {
            if v.pcrs[i] != a[2 + i].to_lowercase() {
                bail!("refused: PCR{i} differs, the enclave runs other code\n  got      {}\n  expected {}", v.pcrs[i], a[2 + i]);
            }
        }
        a.get(5)
    };
    if let Some(n) = nonce {
        if v.nonce != n.as_bytes() {
            bail!("refused: nonce differs, this document is not fresh");
        }
    }
    if tdx {
        println!("OK: signed through Intel's root, debug off, the whole measurement matches");
        println!("   a TDX quote carries no time: only the nonce says it is fresh{}", if nonce.is_none() { " (none given)" } else { "" });
    } else {
        let age = attest::now().saturating_sub(v.timestamp_ms / 1000);
        println!("OK: signed by the AWS Nitro root, debug off, PCR0..2 match");
        println!("   made {age} s ago");
    }
    match v.user_data {
        Some(pk) => {
            let pk = hex_encode(&pk);
            println!("   pool key   {pk}");
            println!("   pool script {}", hex_encode(pool_script_from_pubkey(&pk).context("pool key")?.as_bytes()));
            let script = pool_script_from_pubkey(&pk)?;
            let net = enclave_core::pool::util::network();
            println!("   pool address {} ({net:?}; BITCOIN_NETWORK=mainnet for mainnet)", rgb_lib::bitcoin::Address::from_script(&script, net)?);
        }
        None => println!("   no pool key yet"),
    }
    Ok(())
}
