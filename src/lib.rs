pub mod door;
pub mod simple_inbox;
pub mod store;

mod outbox_activation;
mod relay_activation;

pub use outbox_activation::outbox;
pub use relay_activation::simple_relay;

#[cfg(test)]
mod contract_tests;

/// The same mounted application serves authenticated callers and the loopback check.
pub fn application(store: store::RelayStore) -> plexus::Application {
    use self::simple_relay::SimpleRelay;
    use std::time::Duration;
    let relay = SimpleRelay::new(store.clone());
    plexus::main([plexus::namespace("simple_relay", relay)]).configure(move |server| {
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
}
