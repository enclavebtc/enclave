//! The enclave app. Inside a Nitro Enclave it talks over vsock; here over local TCP.
//! Env: CMD_ADDR (where the host sends commands), CHAIN_ADDR (where the host answers chain
//! questions), DATA_DIR (in-memory filesystem inside a real enclave).
fn main() -> anyhow::Result<()> {
    let cmd = std::env::var("CMD_ADDR").unwrap_or("127.0.0.1:7100".into());
    let chain = std::env::var("CHAIN_ADDR").unwrap_or("127.0.0.1:7000".into());
    let dir = std::env::var("DATA_DIR").unwrap_or("data/enclave".into());
    // ENCLAVE_VSOCK=1 inside a Nitro Enclave: loopback up + vsock bridges, no socat
    #[cfg(target_os = "linux")]
    if std::env::var("ENCLAVE_VSOCK").is_ok() {
        std::fs::create_dir_all(&dir)?;
        enclave_core::pool::nitro::bootstrap(&cmd, &chain)?;
    }
    enclave_core::pool::enclave::run(&cmd, &chain, &dir)
}
