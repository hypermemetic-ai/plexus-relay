//! The listener for destinations. Its authenticated session serves only the callback.
//! Without the server: `door_interface`, the timeouts, and `relay_door`'s
//! interface and client, which a destination calls.
use sha2::{Digest, Sha256};
use std::time::Duration;

#[cfg(feature = "server")]
pub use self::listener::Door;

/// Version 2 requires two-party MLS and admission-scoped live permissions.
/// This number is also covered by the group host's signed challenge.
pub const COMPUTER_VERSION: u8 = 2;

pub const IDLE_PROBE: Duration = Duration::from_secs(1);
pub const RPC_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(feature = "server")]
const HANDSHAKE: Duration = Duration::from_secs(10);

/// Both peers compute this from their own configuration. The length prefix
/// separates the two fields; the offer carries only the resulting digest.
pub fn door_interface(user: &str, destination: &str) -> String {
    let mut binding = Sha256::new();
    binding.update((user.len() as u64).to_be_bytes());
    binding.update(user.as_bytes());
    binding.update(destination.as_bytes());
    format!("simple-relay/1/{:x}", binding.finalize())
}

#[plexus::activation]
pub mod relay_door {
    use crate::Backing;
    #[cfg(feature = "server")]
    use crate::store::StoreError;
    use plexus::{Bytes, Caller};
    use std::sync::Arc;

    pub enum PostError {
        NoSuchDestination,
        TooLarge,
        Storage,
    }

    // Without the server a door cannot be made, so its fields go unread.
    #[cfg_attr(not(feature = "server"), allow(dead_code))]
    pub struct RelayDoor {
        pub(super) store: Backing,
        pub(super) key: String,
        pub(super) id: i64,
        pub(super) token: Arc<()>,
    }

    // Without the server a body is not compiled, so its arguments go unread.
    #[cfg_attr(not(feature = "server"), allow(unused_variables))]
    impl RelayDoor {
        /// Append to the admission this connection proved its key for.
        pub fn post(&self, caller: &Caller, sealed: Bytes) -> Result<u64, PostError> {
            served!(self.store, {
                if caller.peer() != self.key || caller.principal() != self.key {
                    return Err(PostError::NoSuchDestination);
                }
                self.store
                    .post(&self.key, self.id, &self.token, &sealed)
                    .map_err(|error| match error {
                        StoreError::NoSuchDestination => PostError::NoSuchDestination,
                        StoreError::TooLarge => PostError::TooLarge,
                        _ => PostError::Storage,
                    })
            })
        }
    }
}

/// The listener destinations dial, and the delivery to each one's inbox.
#[cfg(feature = "server")]
mod listener {
    use super::{HANDSHAKE, IDLE_PROBE, RPC_TIMEOUT, door_interface, relay_door};
    use crate::{
        simple_inbox::SimpleInbox,
        store::{Direction, RelayStore, StoreError},
    };
    use plexus::{
        Caller, Channel, PeerInterface, Server, peer,
        tls::{Identity, Listen},
    };
    use std::{future::Future, io, sync::Arc, time::Duration};
    use tokio::{
        net::{TcpListener, TcpStream},
        sync::{Semaphore, watch},
        task::JoinSet,
        time::{Instant, sleep, sleep_until, timeout},
    };

    type InboxClient = <SimpleInbox as PeerInterface>::Client;

    type Gate = dyn Fn(&str, i64, &str, &str, &plexus::Raw) -> Result<plexus::Raw, plexus::Failure>
        + Send
        + Sync;
    #[derive(Clone)]
    pub struct Door {
        store: RelayStore,
        me: Arc<Identity>,
        gate: Option<Arc<Gate>>,
        audit: Option<Arc<Gate>>,
    }

    impl Door {
        pub fn new(store: RelayStore, me: Identity) -> Self {
            Self {
                store,
                me: Arc::new(me),
                gate: None,
                audit: None,
            }
        }

        /// Called only on the mutually pinned host connection. The host,
        /// admission and owner are resolved here, never taken from JSON.
        pub fn with_computers(
            mut self,
            gate: impl Fn(&str, i64, &str, &str, &plexus::Raw) -> Result<plexus::Raw, plexus::Failure>
            + Send
            + Sync
            + 'static,
        ) -> Self {
            self.gate = Some(Arc::new(gate));
            self
        }

        /// Receive metadata through the same pinned connection as the permit.
        /// This method is never on the public application socket.
        pub fn with_audit(
            mut self,
            sink: impl Fn(&str, i64, &str, &str, &plexus::Raw) -> Result<plexus::Raw, plexus::Failure>
            + Send
            + Sync
            + 'static,
        ) -> Self {
            self.audit = Some(Arc::new(sink));
            self
        }

        pub async fn serve(&self, tcp: TcpListener) -> io::Result<()> {
            self.serve_with(tcp, |channel| channel).await
        }

        /// Decorate each authenticated channel before exchanging the Plexus peer offers.
        pub async fn serve_with<F>(&self, tcp: TcpListener, wrap: F) -> io::Result<()>
        where
            F: Fn(Channel) -> Channel + Send + Sync + Clone + 'static,
        {
            let pending = Arc::new(Semaphore::new(64));
            let mut sessions = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = tcp.accept() => {
                        // A failed accept (no descriptors left, say) passes; the door stays open.
                        let Ok((stream, _)) = accepted else {
                            sleep(Duration::from_millis(200)).await;
                            continue;
                        };
                        let Ok(permit) = pending.clone().try_acquire_owned() else { continue };
                        let door = self.clone();
                        let wrap = wrap.clone();
                        sessions.spawn(async move {
                            let bound = timeout(HANDSHAKE, door.bind(stream, wrap)).await;
                            drop(permit);
                            match bound {
                                Ok(Ok(run)) => run.await,
                                Ok(Err(error)) => Err(error),
                                Err(error) => Err(error.into()),
                            }
                        });
                    }
                    Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                        match result {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => eprintln!("local relay session ended: {error}"),
                            Err(error) => eprintln!("local relay task ended: {error}"),
                        }
                    }
                }
            }
        }

        async fn bind<F>(
            &self,
            stream: TcpStream,
            wrap: F,
        ) -> io::Result<impl Future<Output = io::Result<()>> + use<F>>
        where
            F: FnOnce(Channel) -> Channel,
        {
            let keys = self.store.accepted_keys().map_err(storage)?;
            let listen = Listen::new(&self.me, keys.iter().map(String::as_str))?;
            let (channel, key) = listen.accept(stream).await?;
            let admission = self.store.admission(&key).map_err(storage)?;
            let id = admission.id;
            let token = Arc::new(());
            let mut server = Server::new();
            relay_door::serve(
                relay_door::RelayDoor {
                    store: self.store.clone(),
                    key: key.clone(),
                    id,
                    token: token.clone(),
                },
                &mut server,
                relay_door::RelayDoor::NAMESPACE,
            );
            if let Some(gate) = self.gate.clone() {
                let pin = key.clone();
                let user = admission.user.clone();
                let name = admission.destination.clone();
                server.method("computer.permit", move |params| {
                    let r = gate(&pin, id, &user, &name, &params);
                    async move { r }
                });
            }
            if let Some(sink) = self.audit.clone() {
                let pin = key.clone();
                let user = admission.user.clone();
                let name = admission.destination.clone();
                server.method("computer.audit", move |params| {
                    let r = sink(&pin, id, &user, &name, &params);
                    async move { r }
                });
            }
            server.hello(&door_interface(&admission.user, &admission.destination));
            let (conn, offered, driver) =
                peer::accept(wrap(channel), Caller::new(key.clone()), Arc::new(server)).await?;
            if offered != SimpleInbox::HASH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected SimpleInbox",
                ));
            }
            // Do not route application traffic to pre-policy daemons.
            let mut driver = Box::pin(driver);
            if self.gate.is_some() {
                let version = tokio::select! {
                    result=conn.call("computer.version",())=>result.map_err(io::Error::other)?,
                    _=&mut driver=>return Err(io::Error::other("host disconnected before version")),
                };
                if version.get() != super::COMPUTER_VERSION.to_string() {
                    return Err(io::Error::other("update Locus to use computer permissions"));
                }
            }
            let client = SimpleInbox::client(conn);
            let session = self
                .store
                .install(&key, id, client, &token)
                .map_err(storage)?;
            let changes = session.subscribe();
            let store = self.store.clone();
            Ok(async move {
                tokio::select! {
                    biased;
                    _ = session.cancelled() => Ok(()),
                    result = driver => result,
                    result = deliver(&store, id, session.client(), changes) => result,
                }
            })
        }
    }

    fn storage(error: StoreError) -> io::Error {
        io::Error::other(format!("{error:?}"))
    }

    async fn rpc<T>(call: impl Future<Output = Result<T, plexus::Error>>) -> io::Result<T> {
        timeout(RPC_TIMEOUT, call).await?.map_err(io::Error::other)
    }

    async fn deliver(
        store: &RelayStore,
        id: i64,
        inbox: &InboxClient,
        mut changes: watch::Receiver<()>,
    ) -> io::Result<()> {
        let mut after = rpc(inbox.position(id as u64)).await?;
        let mut probe = Instant::now() + IDLE_PROBE;
        loop {
            match store.read(id, Direction::Inbox, after, 1) {
                Ok((entries, _)) => {
                    if let Some(entry) = entries.into_iter().next() {
                        let kept = rpc(inbox.deliver(entry.offset, entry.sealed)).await?;
                        if kept != entry.offset {
                            return Err(io::Error::other("unexpected delivery acknowledgement"));
                        }
                        after = kept;
                    } else {
                        // A resend also wakes the inbox. Keep a fixed probe deadline
                        // so a stream of duplicate appends cannot hide a silent peer.
                        tokio::select! {
                            biased;
                            _ = sleep_until(probe) => after = rpc(inbox.position(id as u64)).await?,
                            changed = changes.changed() => {
                                if changed.is_err() { return Ok(()); }
                                continue;
                            }
                        }
                    }
                }
                Err(StoreError::Gap { first }) => {
                    store.record_gap(id, after, first).map_err(storage)?;
                    let kept = rpc(inbox.gap(first)).await?;
                    if kept != first - 1 {
                        return Err(io::Error::other("unexpected gap acknowledgement"));
                    }
                    after = kept;
                }
                Err(error) => return Err(storage(error)),
            }
            probe = Instant::now() + IDLE_PROBE;
        }
    }
}
