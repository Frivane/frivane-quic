//! Usage: cargo run --example connect -- SERVER_NAME SERVER_ADDRESS
//! Performs a verified QUIC handshake; does not implement HTTP/3 requests.
use frivane_quic::{ClientConfig, Profile, Trust};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let name = args
        .next()
        .ok_or("expected SERVER_NAME and SERVER_ADDRESS")?;
    let remote: SocketAddr = args
        .next()
        .ok_or("expected SERVER_ADDRESS including port")?
        .parse()?;
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let bind = if remote.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let config = ClientConfig::new(Profile::chrome(), Trust::System)?;
    let endpoint = config.endpoint(bind)?;
    let connection =
        tokio::time::timeout(Duration::from_secs(10), endpoint.connect(remote, &name)?).await??;
    println!(
        "QUIC handshake completed; stable connection id {}",
        connection.stable_id()
    );
    connection.close(0u32.into(), b"");
    endpoint.wait_idle().await;
    Ok(())
}
