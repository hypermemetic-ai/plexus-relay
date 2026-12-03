use simple_relay::{simple_relay::SimpleRelay, store::RelayStore};
use std::time::Duration;

fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let directory = args
        .chunks_exact(2)
        .rev()
        .find(|pair| pair[0] == "--data")
        .map(|pair| pair[1].clone())
        .or_else(|| std::env::var_os("PLEXUS_DATA"));
    if directory.is_none_or(|dir| dir.is_empty()) {
        return Err(std::io::Error::other(
            "set PLEXUS_DATA or pass --data DIR to keep relay.db",
        ));
    }
    let store = RelayStore::open();
    let relay = SimpleRelay::new(store.clone());
    plexus::main([plexus::namespace("simple_relay", relay)])
        .configure(move |server| {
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
        })
        .run()
}
