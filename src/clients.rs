//! The generated typed clients, reaching the places the relay serves.
//!
//! A client `#[plexus::activation]` writes calls `<its name>.<method>`:
//! `simple-relay.find`, `outbox.read`. The relay serves `simple_relay` (the
//! name its browser and Axon call) and holds each outbox as a child under it,
//! `simple_relay.outbox[user=…,destination=…]`. So each client here is the
//! generated one on a connection of its own to an in-process server that
//! holds the relay's place at the client's name (`plexus::Remote`) and passes
//! every call on, its credit and its cancel too, over `conn`. The relay sees
//! `conn`'s caller. Needs a tokio runtime: the hop's two tasks are spawned,
//! and end when the client is dropped.
use crate::outbox::Outbox;
use crate::simple_relay::SimpleRelay;
use plexus::{Connection, Failure, PeerInterface, Remote, Server};
use std::sync::Arc;

/// Where the relay serves `simple_relay`.
pub const RELAY_PLACE: &str = "simple_relay";

/// `simple_relay`'s typed client on a connection to the relay.
pub fn relay(conn: &Connection) -> <SimpleRelay as PeerInterface>::Client {
    at::<SimpleRelay>(conn, RELAY_PLACE)
}

/// The typed client of the outbox `user` holds for `destination`.
pub fn outbox(
    conn: &Connection,
    user: &str,
    destination: &str,
) -> Result<<Outbox as PeerInterface>::Client, Failure> {
    Ok(at::<Outbox>(conn, &crate::outbox_place(user, destination)?))
}

/// `T`'s client, its calls passed on to `place` over `conn`.
fn at<T: PeerInterface>(conn: &Connection, place: &str) -> T::Client {
    let mut hop = Server::new();
    hop.mount(T::NAMESPACE, Box::new(Remote::new(conn.clone(), place)));
    let (near, far) = plexus::pair();
    tokio::spawn(Arc::new(hop).serve(far));
    let (local, driver) = Connection::new(near, None);
    tokio::spawn(driver);
    T::client(local)
}
