//! Checks of the enclave's KMS client that need no AWS account:
//!   1. SigV4 against AWS's published test vectors
//!   2. opening a CMS envelope made by openssl (RSAES-OAEP-SHA256 + AES-256-CBC, BER streamed)
//!   3. the key-policy rules: the safe policy passes, every way of keeping a back door is refused
//!   4. TLS to the real KMS endpoint, pinned to the Amazon roots (bad credentials: expect AWS to refuse them)
use std::process::Command;

use anyhow::{bail, Result};
use enclave_core::pool::kms::*;
use serde_json::{json, Value};

const OPENSSL: &str = "/opt/homebrew/opt/openssl@3/bin/openssl";
const PCR0: &str = "311fbe5ed5c18b63aaaa0000000000000000000000000000000000000000000000000000000000000000002396ad272aaaa";

fn ok(what: &str, cond: bool) -> Result<()> {
    println!("   {what:<64} {}", if cond { "ok" } else { "FAILED" });
    if !cond {
        bail!("{what}");
    }
    Ok(())
}

fn main() -> Result<()> {
    println!("== 1. SigV4 test vectors (aws-sig-v4-test-suite)");
    let (akid, secret) = ("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
    let h = [("host", "example.amazonaws.com"), ("x-amz-date", "20150830T123600Z")];
    let a = sigv4("GET", "/", "", &h, b"", "20150830T123600Z", "us-east-1", "service", akid, secret);
    ok("get-vanilla", a.ends_with("Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"))?;
    let a = sigv4("POST", "/", "", &h, b"", "20150830T123600Z", "us-east-1", "service", akid, secret);
    ok("post-vanilla", a.ends_with("Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"))?;
    ok("amz date 2015-08-30 12:36:00", amz_date(1440938160) == "20150830T123600Z")?;
    ok("amz date 2024-02-29 23:59:59", amz_date(1709251199) == "20240229T235959Z")?;
    ok("base64 round trip", unb64(&b64(b"any carnal pleas")).ok().as_deref() == Some(b"any carnal pleas".as_slice()) && b64(b"ab") == "YWI=")?;

    println!("== 2. CMS envelope made by openssl");
    let d = std::env::temp_dir().join(format!("kms_check_{}", std::process::id()));
    std::fs::create_dir_all(&d)?;
    let p = |n: &str| d.join(n).to_string_lossy().to_string();
    let run = |args: &[&str]| -> Result<()> {
        let o = Command::new(OPENSSL).args(args).output()?;
        if !o.status.success() {
            bail!("openssl {:?}: {}", args, String::from_utf8_lossy(&o.stderr));
        }
        Ok(())
    };
    run(&["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", &p("k.pem")])?;
    run(&["pkcs8", "-topk8", "-nocrypt", "-in", &p("k.pem"), "-outform", "DER", "-out", &p("k.der")])?;
    run(&["req", "-new", "-x509", "-key", &p("k.pem"), "-subj", "/CN=enclave", "-days", "1", "-out", &p("c.pem")])?;
    let data_key: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(5)).collect();
    std::fs::write(p("dk.bin"), &data_key)?;
    let r = Recipient::from_pkcs8(&std::fs::read(p("k.der"))?)?;
    for (name, extra) in [("definite lengths (DER)", vec![]), ("indefinite lengths (BER, -stream)", vec!["-stream"])] {
        let mut args = vec!["cms", "-encrypt", "-binary", "-aes-256-cbc", "-in", &*p("dk.bin"), "-outform", "DER", "-out", &*p("env.der"),
            "-recip", &*p("c.pem"), "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256"]
            .into_iter().map(String::from).collect::<Vec<_>>();
        args.extend(extra.into_iter().map(String::from));
        run(&args.iter().map(|s| s.as_str()).collect::<Vec<_>>())?;
        let env = std::fs::read(p("env.der"))?;
        ok(&format!("open, {name}"), r.open(&env)? == data_key)?;
    }
    let mut env = std::fs::read(p("env.der"))?;
    let n = env.len();
    env[n - 20] ^= 1;
    ok("a changed envelope does not give the key", r.open(&env).map(|k| k != data_key).unwrap_or(true))?;
    let other = Recipient::new()?;
    ok("another enclave's recipient key cannot open it", other.open(&std::fs::read(p("env.der"))?).is_err())?;
    let _ = std::fs::remove_dir_all(&d);

    println!("== 3. key policy rules");
    let release = |cond: Value| json!({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*", "Condition": cond});
    let read = json!({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/pool-host"}, "Action": ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:ListGrants"], "Resource": "*"});
    let good_cond = json!({"StringEqualsIgnoreCase": {"kms:RecipientAttestation:PCR0": PCR0}});
    let pol = |stmts: Vec<Value>| json!({"Version": "2012-10-17", "Statement": stmts});
    let good = pol(vec![release(good_cond.clone()), read.clone()]);
    ok("safe policy accepted", check_policy(&good, PCR0).is_ok())?;
    let deny_extra = pol(vec![release(good_cond.clone()), read.clone(), json!({"Effect": "Deny", "Principal": "*", "Action": "kms:*", "Resource": "*",
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}})]);
    ok("extra Deny statements accepted", check_policy(&deny_extra, PCR0).is_ok())?;
    let bad: Vec<(&str, Value)> = vec![
        ("default policy: account root gets kms:*", pol(vec![json!({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "kms:*", "Resource": "*"}), release(good_cond.clone())])),
        ("owner keeps PutKeyPolicy", pol(vec![release(good_cond.clone()), json!({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "kms:PutKeyPolicy", "Resource": "*"})])),
        ("owner keeps CreateGrant", pol(vec![release(good_cond.clone()), json!({"Effect": "Allow", "Principal": "*", "Action": ["kms:CreateGrant"], "Resource": "*"})])),
        ("owner can schedule deletion", pol(vec![release(good_cond.clone()), json!({"Effect": "Allow", "Principal": "*", "Action": "kms:ScheduleKeyDeletion", "Resource": "*"})])),
        ("wildcard kms:Decrypt*", pol(vec![json!({"Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt*", "Resource": "*", "Condition": good_cond})])),
        ("Decrypt with no PCR0 condition", pol(vec![release(json!({}))])),
        ("PCR0 condition with IfExists (absent = allowed)", pol(vec![release(json!({"StringEqualsIgnoreCaseIfExists": {"kms:RecipientAttestation:PCR0": PCR0}}))])),
        ("PCR0 condition with ForAnyValue/StringLike", pol(vec![release(json!({"StringLike": {"kms:RecipientAttestation:PCR0": "*"}}))])),
        ("a second, different image may also decrypt", pol(vec![release(json!({"StringEqualsIgnoreCase": {"kms:RecipientAttestation:PCR0": [PCR0, "00".repeat(48)]}}))])),
        ("NotAction (allows everything else)", pol(vec![release(good_cond.clone()), json!({"Effect": "Allow", "Principal": "*", "NotAction": "kms:Decrypt", "Resource": "*"})])),
        ("Encrypt allowed (anyone could wrap a key of their own)", pol(vec![release(good_cond.clone()), json!({"Effect": "Allow", "Principal": "*", "Action": "kms:Encrypt", "Resource": "*"})])),
    ];
    for (name, p) in bad {
        match check_policy(&p, PCR0) {
            Ok(()) => bail!("{name}: ACCEPTED"),
            Err(e) => println!("   refused: {name:<52} -> {e}"),
        }
    }
    let meta = json!({"Arn": "arn:aws:kms:us-east-2:111122223333:key/abc", "KeyState": "Enabled", "Origin": "AWS_KMS", "KeyManager": "CUSTOMER",
        "KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "ENCRYPT_DECRYPT", "MultiRegion": false});
    ok("normal key metadata accepted", check_metadata(&meta).is_ok())?;
    for (k, v, why) in [("Origin", json!("EXTERNAL"), "imported key material (owner has a copy)"), ("CustomKeyStoreId", json!("cks-1"), "custom key store"),
                        ("MultiRegion", json!(true), "multi-Region key"), ("KeyState", json!("PendingDeletion"), "key pending deletion")] {
        let mut m = meta.clone();
        m[k] = v;
        match check_metadata(&m) {
            Ok(_) => bail!("{why}: ACCEPTED"),
            Err(e) => println!("   refused: {why:<52} -> {e}"),
        }
    }

    println!("== 4. TLS to the real KMS endpoint");
    let kms = Kms { region: "us-east-2".into(), addr: "kms.us-east-2.amazonaws.com:443".into(),
                    creds: Creds { akid: "AKIAIOSFODNN7EXAMPLE".into(), secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(), token: None } };
    match kms.call("DescribeKey", &json!({"KeyId": "alias/none"})) {
        Ok(v) => bail!("fake credentials accepted?! {v}"),
        Err(e) => {
            let e = e.to_string();
            println!("   {e}");
            ok("TLS handshake with pinned Amazon roots, signed request reached KMS", e.contains("HTTP 400") && e.contains("UnrecognizedClient"))?;
        }
    }
    println!("all KMS client checks passed");
    Ok(())
}
