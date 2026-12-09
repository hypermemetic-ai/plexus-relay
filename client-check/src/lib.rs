//! Nothing but a dependent of `plexus-relay` with `default-features = false`:
//! `tests/client.rs` calls a running relay with its typed clients, and checks
//! that this crate's tree holds no `rusqlite`. It names every item a
//! client-only caller imports, so a build of it is the boundary's check.

pub use simple_relay::clients::{self, RELAY_PLACE};
pub use simple_relay::door::{IDLE_PROBE, RPC_TIMEOUT, door_interface, relay_door};
pub use simple_relay::outbox::{self, Entry, EntryPage, Outbox, ReadError};
pub use simple_relay::outbox_place;
pub use simple_relay::simple_inbox::{self, InboxError, LocalInbox, SimpleInbox};
pub use simple_relay::simple_relay::{
    self as relay, Destination, DestinationPage, InboxGap, RelayError, SimpleRelay, UserId,
};

/// Each interface's typed client, as a caller names it.
pub type RelayClient = <SimpleRelay as plexus::PeerInterface>::Client;
pub type OutboxClient = <Outbox as plexus::PeerInterface>::Client;
pub type InboxClient = <SimpleInbox as plexus::PeerInterface>::Client;
pub type DoorClient = <relay_door::RelayDoor as plexus::PeerInterface>::Client;
