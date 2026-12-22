//! Host side on the EC2 parent: answers the enclave's chain questions. Untrusted: the enclave
//! verifies everything itself.
//! Env: HOST_CHAIN_ADDR (default 127.0.0.1:7000), and either
//!   HOST_ESPLORA=public | url,url,...        (no full node: public chain APIs, asked in turn), or
//!   BITCOIND_RPC=host:port BITCOIND_USERPASS=user:pass  (default: the regtest node)
use std::sync::Arc;

use enclave_core::pool::chain::{serve_host_chain, Bitcoind, Esplora, Source};

fn main() -> anyhow::Result<()> {
    let addr = std::env::var("HOST_CHAIN_ADDR").unwrap_or("127.0.0.1:7000".into());
    let (src, from): (Arc<dyn Source>, String) = match std::env::var("HOST_ESPLORA") {
        Ok(list) if !list.is_empty() => {
            let e = Esplora::new(&list);
            let names = e.names();
            (Arc::new(e), names)
        }
        Ok(_) => (Arc::new(Bitcoind), std::env::var("BITCOIND_RPC").unwrap_or("127.0.0.1:18443".into())),
        Err(_) => (Arc::new(Bitcoind), std::env::var("BITCOIND_RPC").unwrap_or("127.0.0.1:18443".into())),
    };
    let bound = serve_host_chain(&addr, src)?;
    println!("host chain service on {bound}, data from {from}");
    loop {
        std::thread::park();
    }
}
