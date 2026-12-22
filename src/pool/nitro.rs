//! Inside a Nitro Enclave: bring up loopback and bridge vsock to local TCP.
//! This replaces socat and iproute2, so the enclave image is our binary on a pinned base image,
//! with nothing installed at build time that could change from one build to the next.
//!   host -> vsock port 5000 -> 127.0.0.1:7100 (commands)
//!   127.0.0.1:7000 -> vsock CID 3 (the parent) port 5001 (chain questions)
//!   127.0.0.1:8443 -> vsock CID 3 port 8000 -> host vsock-proxy -> kms.<region>.amazonaws.com:443
//!                     (TLS ends inside the enclave; the host only relays bytes)
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};

use anyhow::{bail, Result};
use vsock::{VsockListener, VsockStream, VMADDR_CID_ANY};

pub const CMD_VSOCK_PORT: u32 = 5000;
pub const CHAIN_VSOCK_PORT: u32 = 5001;
pub const KMS_VSOCK_PORT: u32 = 8000;
pub const KMS_TCP: &str = "127.0.0.1:8443";
const PARENT_CID: u32 = 3;

trait Half: Read + Write + Send + Sized + 'static {
    fn dup(&self) -> std::io::Result<Self>;
    fn close_write(&self);
}
impl Half for TcpStream {
    fn dup(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn close_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}
impl Half for VsockStream {
    fn dup(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn close_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

/// Copy bytes both ways until each side is done.
fn splice<A: Half, B: Half>(a: A, b: B) {
    let (Ok(mut a2), Ok(mut b2)) = (a.dup(), b.dup()) else { return };
    let (mut a, mut b) = (a, b);
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a2, &mut b2);
        b2.close_write();
    });
    let _ = std::io::copy(&mut b, &mut a);
    a.close_write();
    let _ = t.join();
}

fn loopback_up() -> Result<()> {
    // SAFETY: plain ioctls on a fresh datagram socket with a zeroed, NUL-terminated ifreq
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            bail!("socket for loopback");
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        for (i, c) in b"lo".iter().enumerate() {
            ifr.ifr_name[i] = *c as libc::c_char;
        }
        let ok = libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr) >= 0 && {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr) >= 0
        };
        libc::close(fd);
        if !ok {
            bail!("cannot bring up loopback");
        }
    }
    Ok(())
}

/// Start the bridges; `cmd_tcp` and `chain_tcp` are the in-enclave TCP addresses.
pub fn bootstrap(cmd_tcp: &str, chain_tcp: &str) -> Result<()> {
    loopback_up()?;
    let cmd_tcp = cmd_tcp.to_string();
    let cmd_in = VsockListener::bind_with_cid_port(VMADDR_CID_ANY, CMD_VSOCK_PORT)?;
    std::thread::spawn(move || {
        for s in cmd_in.incoming().flatten() {
            let to = cmd_tcp.clone();
            std::thread::spawn(move || {
                // the command server may still be starting: retry briefly
                for _ in 0..50 {
                    if let Ok(t) = TcpStream::connect(&to) {
                        return splice(s, t);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            });
        }
    });
    let kms_in = TcpListener::bind(KMS_TCP)?;
    std::thread::spawn(move || {
        for s in kms_in.incoming().flatten() {
            std::thread::spawn(move || {
                if let Ok(v) = VsockStream::connect_with_cid_port(PARENT_CID, KMS_VSOCK_PORT) {
                    splice(s, v);
                }
            });
        }
    });
    let chain_in = TcpListener::bind(chain_tcp)?;
    std::thread::spawn(move || {
        for s in chain_in.incoming().flatten() {
            std::thread::spawn(move || {
                if let Ok(v) = VsockStream::connect_with_cid_port(PARENT_CID, CHAIN_VSOCK_PORT) {
                    splice(s, v);
                }
            });
        }
    });
    Ok(())
}
