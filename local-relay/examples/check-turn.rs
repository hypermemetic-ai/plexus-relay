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

struct Fixture(String);
impl AuthHandler for Fixture {
    fn auth_handle(&self, username: &str, realm: &str, src: SocketAddr) -> Result<Vec<u8>, Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expiry = username
            .split_once(':')
            .and_then(|(s, _)| s.parse::<u64>().ok());
        if expiry.is_some_and(|x| x > now && x <= now + 300)
            && realm == "fixture"
            && src.ip().is_loopback()
        {
            use base64::{Engine, engine::general_purpose::STANDARD};
            use hmac::{Hmac, Mac};
            let mut mac = Hmac::<sha1::Sha1>::new_from_slice(self.0.as_bytes()).unwrap();
            mac.update(username.as_bytes());
            let pass = STANDARD.encode(mac.finalize().into_bytes());
            Ok(generate_auth_key(username, realm, &pass))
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
        auth_handler: Arc::new(Fixture(password.clone())),
        channel_bind_timeout: Default::default(),
        alloc_close_notify: None,
    })
    .await?;
    println!(
        "{}",
        serde_json::json!({"secret":password,"turnRest":true,"iceTransportPolicy":"relay","iceServers":[{
            "urls":[format!("turn:{addr}?transport=udp")],"username":"","credential":""
        }]})
    );
    std::future::pending().await
}

#[test]
fn expired_username_cannot_allocate() {
    let fixture = Fixture("temporary".into());
    let src = "127.0.0.1:4567".parse().unwrap();
    assert!(fixture.auth_handle("1:old", "fixture", src).is_err());
    assert!(fixture.auth_handle("local", "fixture", src).is_err());
}
