//! One JSON line in, one JSON line out. TCP here; vsock inside a Nitro Enclave.
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use serde_json::Value;

pub type Handler = Arc<dyn Fn(Value) -> Value + Send + Sync>;

thread_local! {
    /// open connections of this thread, by address: one TCP connection per peer, not per call
    static OPEN: std::cell::RefCell<std::collections::HashMap<String, BufReader<TcpStream>>> = Default::default();
}

/// Like `call`, over a connection kept open for the next call to the same address.
pub fn call_keep(addr: &str, req: &Value) -> Result<Value> {
    for fresh in [false, true] {
        let r = OPEN.with(|o| -> Result<Value> {
            let mut o = o.borrow_mut();
            if fresh || !o.contains_key(addr) {
                let s = TcpStream::connect(addr)?;
                s.set_nodelay(true)?;
                o.insert(addr.to_string(), BufReader::new(s));
            }
            let c = o.get_mut(addr).unwrap();
            let r = (|| -> Result<Value> {
                c.get_mut().write_all(format!("{req}\n").as_bytes())?;
                let mut line = String::new();
                c.read_line(&mut line)?;
                if line.is_empty() {
                    return Err(anyhow!("connection closed by {addr}"));
                }
                Ok(serde_json::from_str(&line)?)
            })();
            if r.is_err() {
                o.remove(addr);
            }
            r
        });
        if r.is_ok() || fresh {
            return r;
        }
    }
    unreachable!()
}

pub fn call(addr: &str, req: &Value) -> Result<Value> {
    let mut s = TcpStream::connect(addr)?;
    // one small line each way: without this, Nagle + delayed ACK add ~40 ms to every call
    s.set_nodelay(true)?;
    s.write_all(format!("{req}\n").as_bytes())?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line)?;
    if line.is_empty() {
        return Err(anyhow!("connection closed by {addr}"));
    }
    Ok(serde_json::from_str(&line)?)
}

/// Serve on `addr` in a background thread; returns the bound address.
/// Largest request line the command server reads (RGB histories travel inside requests).
pub const MAX_LINE: u64 = 32 << 20;

pub fn serve(addr: &str, handler: Handler) -> Result<String> {
    let l = TcpListener::bind(addr)?;
    let bound = l.local_addr()?.to_string();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let h = handler.clone();
            let _ = s.set_nodelay(true);
            std::thread::spawn(move || {
                let mut r = BufReader::new(match s.try_clone() {
                    Ok(c) => c,
                    Err(_) => return,
                });
                let mut w = s;
                // one request per line, as many as the client sends on this connection
                let mut line = String::new();
                loop {
                    line.clear();
                    // a request is one line of at most MAX_LINE bytes; a longer one ends the connection
                    let n = std::io::Read::take(&mut r, MAX_LINE).read_line(&mut line).unwrap_or(0);
                    if n == 0 || (n as u64 >= MAX_LINE && !line.ends_with('\n')) {
                        return;
                    }
                    let resp = match serde_json::from_str::<Value>(&line) {
                        Ok(req) => h(req),
                        Err(e) => serde_json::json!({"error": e.to_string()}),
                    };
                    if w.write_all(format!("{resp}\n").as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    Ok(bound)
}
