//! The relay's interfaces, their typed clients and wire types, and (feature
//! `server`, on by default) the service that serves them: its store, the
//! door's listener and `application()`.
//!
//! With `default-features = false` a caller has `simple_relay` and `outbox`
//! (each `<T as plexus::PeerInterface>::Client` and its data types, and
//! `clients`, which points those clients at the places the relay serves),
//! `simple_inbox`, `door::door_interface` and `door::relay_door`, and no
//! SQLite. The activations are declared once, in the modules below; built
//! without the server their methods' bodies are not compiled (`served!`) and
//! they cannot be made, so they exist only to give their interfaces.

/// A served method's body. Without the server the activation holds
/// [`Backing`], which has no values, so a body is never reached and is not
/// compiled: only the signature, from which the macro writes the client. A
/// method that answers `impl Trait` names a stand-in of that trait, which
/// gives the type a body would have.
#[cfg(feature = "server")]
macro_rules! served {
    ($backing:expr, $body:block $(, $stand_in:expr)?) => {
        $body
    };
}
#[cfg(not(feature = "server"))]
macro_rules! served {
    ($backing:expr, $body:block) => {
        match $backing {}
    };
    ($backing:expr, $body:block, $stand_in:expr) => {
        match $backing {
            _ => Ok($stand_in),
        }
    };
}

pub mod clients;
pub mod door;
pub mod simple_inbox;
#[cfg(feature = "server")]
pub mod store;

mod outbox_activation;
mod relay_activation;

pub use outbox_activation::outbox;
pub use relay_activation::simple_relay;

/// What an activation keeps its messages in: the store, with the server.
#[cfg(feature = "server")]
pub(crate) type Backing = store::RelayStore;
/// Without the server: nothing, so no activation can be made.
#[cfg(not(feature = "server"))]
#[derive(Clone)]
pub(crate) enum Backing {}

/// Where an outbox is served under `simple_relay`, as a caller addresses it:
/// `simple_relay.outbox[user=USER,destination=DESTINATION]`, each key
/// written as the server reads it. Its methods are called at `<place>.read`
/// and `<place>.watch` and answer `outbox`'s wire types: the generated
/// `outbox` client addresses `outbox.<method>`, an outbox served at its own
/// name, and has no way to reach one held as a child.
pub fn outbox_place(user: &str, destination: &str) -> Result<String, plexus::Failure> {
    let user = plexus::ContextKeys::encode_value(user)?;
    let destination = plexus::ContextKeys::encode_value(destination)?;
    Ok(format!(
        "simple_relay.outbox[user={user},destination={destination}]"
    ))
}

#[cfg(all(test, feature = "server"))]
mod contract_tests;

/// The same mounted application serves authenticated callers and the loopback check.
#[cfg(feature = "server")]
pub fn application(store: store::RelayStore) -> plexus::Application {
    use self::simple_relay::SimpleRelay;
    use std::time::Duration;
    let relay = SimpleRelay::new(store.clone());
    plexus::main([plexus::namespace(clients::RELAY_PLACE, relay)]).configure(move |server| {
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
