use plexus::tls::Identity;
use simple_relay::{door::Door, simple_relay::SimpleRelay, store::RelayStore};
use std::time::Duration;

fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let option = |flag: &str| {
        args.chunks_exact(2)
            .rev()
            .find(|pair| pair[0] == flag)
            .map(|pair| pair[1].clone())
    };
    let directory = option("--data").or_else(|| std::env::var_os("PLEXUS_DATA"));
    if directory.is_none_or(|dir| dir.is_empty()) {
        return Err(std::io::Error::other(
            "set PLEXUS_DATA or pass --data DIR to keep relay.db",
        ));
    }
    let store = RelayStore::open();
    let relay = SimpleRelay::new(store.clone());
    let peers = store.clone();
    let app = plexus::main([plexus::namespace("simple_relay", relay)]).configure(move |server| {
        // The listener authenticates its allow-listed people by key.
        server.authorize_grants(|_, _, roles| roles.contains(&"person"));
        tokio::spawn(async move {
            let mut sweep = tokio::time::interval(Duration::from_secs(60));
            loop {
                sweep.tick().await;
                if let Err(error) = store.prune() {
                    eprintln!("relay retention sweep failed: {error:?}");
                }
            }
        });
    });
    let app = if let Some(addr) = std::env::var_os("SIMPLE_RELAY_DOOR") {
        let addr = addr
            .to_str()
            .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
            .ok_or_else(|| std::io::Error::other("SIMPLE_RELAY_DOOR must be an IP:port"))?;
        let key = option("--key-file")
            .ok_or_else(|| std::io::Error::other("SIMPLE_RELAY_DOOR requires --key-file"))?;
        let door = Door::new(peers, Identity::from_key_file(key)?);
        app.with_listener(move |_| async move {
            let tcp = tokio::net::TcpListener::bind(addr).await?;
            eprintln!("local relay door wss://{}/", tcp.local_addr()?);
            door.serve(tcp).await
        })
    } else {
        app
    };
    app.run()
}
