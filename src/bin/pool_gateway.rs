//! Public, read-only HTTP gateway on the EC2 parent, for the verification page.
//!   GET /                   the verification page (web/verify.html, also in the public repo)
//!   GET /attest?nonce=HEX   fresh attestation for the caller's nonce (8..64 hex chars)
//!   GET /info               measurement, signed, chain tip, pool key
//! Nothing else reaches the enclave from here. Untrusted like the rest of the host: the page
//! checks the AWS signature itself, so a lying gateway is caught, not believed.
//! Env: GATEWAY_ADDR (default 0.0.0.0:8080), ENCLAVE_ADDR (default 127.0.0.1:7100).
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

use enclave_core::pool::wire;
use serde_json::{json, Value};

const PAGE: &str = include_str!("../../web/verify.html");

fn answer(path: &str, enclave: &str) -> (u16, &'static str, String) {
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let ask = |req: Value| match wire::call(enclave, &req) {
        Ok(v) => (200, "application/json", v.to_string()),
        Err(e) => (502, "application/json", json!({"error": format!("enclave unreachable: {e}")}).to_string()),
    };
    match route {
        "/" | "/verify.html" => (200, "text/html; charset=utf-8", PAGE.to_string()),
        "/info" => ask(json!({"cmd": "info"})),
        "/attest" => {
            let nonce = query.split('&').find_map(|kv| kv.strip_prefix("nonce=")).unwrap_or("");
            if !(8..=64).contains(&nonce.len()) || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
                return (400, "application/json", json!({"error": "nonce must be 8..64 hex chars"}).to_string());
            }
            ask(json!({"cmd": "attest", "nonce": nonce.to_ascii_lowercase()}))
        }
        _ => (404, "application/json", json!({"error": "not found"}).to_string()),
    }
}

fn main() -> anyhow::Result<()> {
    let addr = std::env::var("GATEWAY_ADDR").unwrap_or("0.0.0.0:8080".into());
    let enclave = std::env::var("ENCLAVE_ADDR").unwrap_or("127.0.0.1:7100".into());
    let l = TcpListener::bind(&addr)?;
    println!("gateway on http://{}, enclave at {enclave}", l.local_addr()?);
    for s in l.incoming().flatten() {
        let enclave = enclave.clone();
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(10)));
            let mut r = BufReader::new(match s.try_clone() {
                Ok(c) => c,
                Err(_) => return,
            });
            let mut first = String::new();
            if r.read_line(&mut first).unwrap_or(0) == 0 {
                return;
            }
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                    break;
                }
            }
            let mut parts = first.split_whitespace();
            let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
            let (code, ty, body) = if method == "GET" { answer(path, &enclave) } else { (405, "text/plain", "GET only".into()) };
            let mut w = s;
            let _ = write!(
                w,
                "HTTP/1.1 {code} OK\r\nContent-Type: {ty}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        });
    }
    Ok(())
}
