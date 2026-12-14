//! Ephemeral loopback-only UDP TURN server for check/desktop.test.mjs.
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::net::UdpSocket;
use webrtc::{
    turn::{
        Error,
        auth::{AuthHandler, generate_auth_key},
        relay::relay_static::RelayAddressGeneratorStatic,
        server::{
            Server,
            config::{ConnConfig, ServerConfig},
        },
    },
    util::vnet::net::Net,
};

struct Fixture(Vec<u8>);
impl AuthHandler for Fixture {
    fn auth_handle(&self, username: &str, realm: &str, src: SocketAddr) -> Result<Vec<u8>, Error> {
        if username == "local" && realm == "fixture" && src.ip().is_loopback() {
            Ok(self.0.clone())
        } else {
            Err(Error::ErrFakeErr)
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let conn = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
    let addr = conn.local_addr()?;
    let mut secret = [0u8; 16];
    getrandom::fill(&mut secret).map_err(|_| anyhow::anyhow!("rng"))?;
    let password = format!("{:032x}", u128::from_le_bytes(secret));
    let _server = Server::new(ServerConfig {
        conn_configs: vec![ConnConfig {
            conn,
            relay_addr_generator: Box::new(RelayAddressGeneratorStatic {
                relay_address: addr.ip(),
                address: addr.ip().to_string(),
                net: Arc::new(Net::new(None)),
            }),
        }],
        realm: "fixture".into(),
        auth_handler: Arc::new(Fixture(generate_auth_key("local", "fixture", &password))),
        channel_bind_timeout: Default::default(),
        alloc_close_notify: None,
    })
    .await?;
    println!(
        "{}",
        serde_json::json!({"iceTransportPolicy":"relay","iceServers":[{
            "urls":[format!("turn:{addr}?transport=udp")],"username":"local","credential":password
        }]})
    );
    std::future::pending().await
}
