//! Check the TDX code against a real dstack quote: `tdx_check fixture.json`
//! (fixture: {"quote": hex, "event_log": [...]}). Replays RTMR3, prints the measurement, then
//! fetches Intel's TCB data and verifies the quote through Intel's root.
use anyhow::{Context, Result};
use enclave_core::pool::{tdx, util::{hex_decode, hex_encode}};

fn main() -> Result<()> {
    let f: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(std::env::args().nth(1).context("fixture path")?)?)?;
    let quote = hex_decode(f["quote"].as_str().context("quote")?)?;
    let r = tdx::TdReport::from_quote(&quote)?;
    let rt = tdx::replay_rtmr3(&f["event_log"], &r.rtmr[3])?;
    println!("RTMR3 replayed; compose hash {}, app id {}, key provider kms: {}", hex_encode(&rt.compose_hash), hex_encode(&rt.app_id), rt.kms());
    println!("measurement {}.. ({} bytes)", &tdx::measurement(&r, &rt)[..32], tdx::measurement(&r, &rt).len() / 2);
    // a changed event must not replay (the log comes as a list or as its JSON text)
    let log: serde_json::Value = match &f["event_log"] {
        serde_json::Value::String(t) => serde_json::from_str(t)?,
        v => v.clone(),
    };
    let mut bad = log.clone();
    for e in bad.as_array_mut().unwrap() {
        if e["event"] == "compose-hash" {
            e["event_payload"] = hex_encode(&[7u8; 32]).into();
        }
    }
    println!("changed compose hash: {}", tdx::replay_rtmr3(&bad, &r.rtmr[3]).err().map(|e| e.to_string()).unwrap_or("ACCEPTED".into()));
    // a genuine event hidden behind another type, with its true digest: must not replay either
    let mut hidden = log.clone();
    for e in hidden.as_array_mut().unwrap() {
        if e["event"] == "compose-hash" {
            e["event_type"] = 0x0800_0002u32.into();
        }
    }
    println!("compose hash relabelled as another event type: {}", tdx::replay_rtmr3(&hidden, &r.rtmr[3]).err().map(|e| e.to_string()).unwrap_or("ACCEPTED".into()));
    let c = tdx::collateral(&quote)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    match tdx::verify_quote(&quote, &c, now) {
        Ok((_, status)) => println!("Intel signature chain: valid, platform status {status}"),
        Err(e) => println!("verify: {e}"),
    }
    let mut q2 = quote.clone();
    q2[48 + 520] ^= 1;
    println!("one bit of report_data flipped: {}", tdx::verify_quote(&q2, &c, now).err().map(|e| e.to_string()).unwrap_or("ACCEPTED".into()));
    Ok(())
}
