//! A machine serves SimpleInbox to the relay and local activations to its paired device.
mod device_access;
pub use device_access::devices;
#[cfg(test)]
extern crate self as local_relay;
pub mod pairing;
mod store;
#[cfg(test)]
#[path = "../tests/support/paired.rs"]
mod test_group;

use std::{io, path::Path, sync::Arc, time::Duration};

use futures::future::LocalBoxFuture;
use plexus::peer::{self, Side};
use plexus::tls::{Dial, Identity};
use plexus::{Bytes, Caller, PeerInterface, Server};
use simple_relay::door::{RPC_TIMEOUT, door_interface, relay_door::RelayDoor};
use simple_relay::simple_inbox::{self, InboxError, LocalInbox, SimpleInbox};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep, timeout};

use store::Store;

const HANDSHAKE: Duration = Duration::from_secs(10);

pub struct LocalRelay {
    dial: Dial,
    store: Arc<Store>,
    home: String,
    expects: String,
    locus: locus::locus::Locus,
}

impl LocalRelay {
    pub fn open(
        dir: &Path,
        me: &Identity,
        relay_key: &str,
        user: &str,
        destination: &str,
    ) -> io::Result<Self> {
        let dial = Dial::new(me, relay_key)?;
        if user.is_empty() || !plexus::ContextKeys::valid_value(destination) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a person and an addressable destination name",
            ));
        }
        Ok(Self {
            dial,
            store: Arc::new(Store::open(
                dir,
                relay_key,
                me.principal(),
                user,
                destination,
            )?),
            home: relay_key.into(),
            expects: door_interface(user, destination),
            locus: locus::locus::Locus::new(
                Box::new(locus::terminal::pty::Pty),
                locus::Programs::load(&dir.join("locus.json"))?,
            ),
        })
    }

    /// The machine-key listener and sealed sessions share the same PTYs.
    pub fn owner_server(&self) -> Arc<Server> {
        let mut server = Server::new();
        devices::serve(
            devices::Devices::new(self.store.clone()),
            &mut server,
            "devices",
        );
        locus::locus::serve(
            self.locus.clone(),
            &mut server,
            locus::locus::Locus::NAMESPACE,
        );
        server.hello(locus::locus::Locus::HASH);
        Arc::new(server)
    }

    /// Serve the door session and carry local calls while it stays connected.
    pub async fn session(&self, url: &str) -> io::Result<()> {
        let mut removed = self.store.removed.subscribe();
        let (active, changes) = watch::channel(None);
        let (delivered, packets) = mpsc::unbounded_channel();
        let shake = async {
            let (channel, key) = self.dial.connect(url).await?;
            let mut inbox = Server::new();
            simple_inbox::serve(
                SimpleInbox::new(
                    self.home.clone(),
                    Receiver {
                        store: self.store.clone(),
                        active,
                        delivered,
                    },
                ),
                &mut inbox,
                SimpleInbox::NAMESPACE,
            );
            peer::connect(
                channel,
                Side::Dial,
                Caller::new(key),
                Arc::new(inbox),
                &self.expects,
            )
            .await
        };
        let (conn, peer) = timeout(HANDSHAKE, shake).await??;
        tokio::select! {
            // A committed removal ends every call, including an idle watcher.
            // Reconnect to deliver the durable membership commit.
            biased;
            _ = removed.changed() => Ok(()),
            result = peer => result,
            result = self.post_pending(changes, RelayDoor::client(conn.clone())) => result,
            result = channel::serve(&self.store, &self.locus, packets, RelayDoor::client(conn)) => result,
        }
    }

    async fn post_pending(
        &self,
        mut changes: watch::Receiver<Option<u64>>,
        door: <RelayDoor as PeerInterface>::Client,
    ) -> io::Result<()> {
        loop {
            let posting = self.store.posting.read().await;
            let admission = *changes.borrow_and_update();
            if let Some(admission) = admission
                && let Some((offset, sealed)) =
                    self.store.pending(admission).map_err(io::Error::other)?
            {
                timeout(RPC_TIMEOUT, door.post(sealed))
                    .await?
                    .map_err(io::Error::other)?;
                self.store
                    .echoed(admission, offset)
                    .map_err(io::Error::other)?;
                continue;
            }
            drop(posting);
            changes.changed().await.map_err(io::Error::other)?;
        }
    }

    /// Dial again after loss or refusal. A stable connection resets the backoff.
    pub async fn run(&self, url: &str) {
        let initial = Duration::from_millis(150);
        let mut backoff = initial;
        loop {
            let began = Instant::now();
            if let Err(e) = self.session(url).await {
                eprintln!("local-relay: {e}");
            }
            if began.elapsed() > HANDSHAKE {
                backoff = initial;
            }
            sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    }
}

/// This instance belongs to one connection. Its first position call selects
/// the admission's log; a forgotten admission can never feed a new one's Echo.
struct Receiver {
    store: Arc<Store>,
    active: watch::Sender<Option<u64>>,
    delivered: mpsc::UnboundedSender<channel::Delivery>,
}

impl Receiver {
    fn admission(&self) -> Result<u64, InboxError> {
        self.active.borrow().ok_or(InboxError::Forbidden)
    }
}

fn storage_error(error: rusqlite::Error) -> InboxError {
    eprintln!("local-relay: local.db: {error}");
    InboxError::CouldNotKeep
}

impl LocalInbox for Receiver {
    fn position(&self, admission: u64) -> Result<u64, InboxError> {
        if self.active.borrow().is_some_and(|id| admission != id) {
            return Err(InboxError::Forbidden);
        }
        let offset = self.store.position(admission).map_err(storage_error)?;
        if self.active.borrow().is_none() {
            self.delivered
                .send(channel::Delivery::Reset(admission))
                .map_err(|_| InboxError::CouldNotKeep)?;
            self.active.send_replace(Some(admission));
        }
        Ok(offset)
    }

    fn keep(&self, offset: u64, sealed: Bytes) -> LocalBoxFuture<'_, Result<u64, InboxError>> {
        Box::pin(async move {
            let admission = self.admission()?;
            let packet = self
                .store
                .receive(admission, offset, &sealed)
                .map_err(storage_error)?
                .ok_or(InboxError::UnexpectedOffset)?;
            self.active.send_replace(Some(admission));
            if let Some(packet) = packet {
                self.delivered
                    .send(channel::Delivery::Kept(offset, packet))
                    .map_err(|_| InboxError::CouldNotKeep)?;
            }
            Ok(offset)
        })
    }

    fn gap(&self, first: u64) -> Result<u64, InboxError> {
        let admission = self.admission()?;
        let offset = self
            .store
            .gap(admission, first)
            .map_err(storage_error)?
            .ok_or(InboxError::UnexpectedOffset)?;
        self.delivered
            .send(channel::Delivery::Reset(admission))
            .map_err(|_| InboxError::CouldNotKeep)?;
        Ok(offset)
    }
}

mod echo_activation;
pub use echo_activation::{echo, echo_server, paired_server};
mod channel;

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use plexus::tls::Listen;
    use simple_relay::store::{Direction, RelayStore};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn a_lost_post_answer_is_retried_after_reopening_without_a_second_outbox_entry() {
        // RelayStore resolves PLEXUS_DATA process-wide. Isolate the fixture
        // even when the test runner has a real data directory configured.
        if std::env::var_os("PLEXUS_DATA").is_some() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::a_lost_post_answer_is_retried_after_reopening_without_a_second_outbox_entry"])
                .env_remove("PLEXUS_DATA").status().unwrap();
            assert!(status.success());
            return;
        }
        timeout(Duration::from_secs(15), async {
            let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
            let home = Identity::generate().unwrap();
            let machine = Identity::generate().unwrap();
            let person = Identity::generate().unwrap();
            let user = person.principal();
            let relay = RelayStore::open();
            relay.accept(user, "laptop", machine.principal()).unwrap();
            let id = relay.resolve(user, "laptop").unwrap();
            let listen = Listen::new(&home, [machine.principal()]).unwrap();
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("wss://{}/", tcp.local_addr().unwrap());

            let mut group = crate::test_group::Paired::new(
                dir.path(),
                "laptop",
                machine.principal(),
                id as u64,
            );
            let message = group.seal(&[0xff, 0]);
            let mut first_post = None;
            for lose_answer in [true, false] {
                let (posted, mut received) = tokio::sync::mpsc::channel(1);
                let store = relay.clone();
                let mut door = Server::new();
                door.hello(&door_interface(user, "laptop"));
                // Hold the reply at the exact point where the append has committed.
                door.method(&format!("{}.post", RelayDoor::NAMESPACE), move |args| {
                    let store = store.clone();
                    let posted = posted.clone();
                    async move {
                        let params: serde_json::Value = serde_json::from_str(args.get()).unwrap();
                        let sealed = STANDARD.decode(params["sealed"].as_str().unwrap()).unwrap();
                        let offset = store.append(id, Direction::Outbox, &sealed).unwrap();
                        posted.send((offset, sealed)).await.unwrap();
                        if lose_answer {
                            futures::future::pending::<()>().await;
                        }
                        plexus::raw(&offset)
                    }
                });

                let local =
                    LocalRelay::open(dir.path(), &machine, home.principal(), user, "laptop")
                        .unwrap();
                let local_store = local.store.clone();
                let url = url.clone();
                let running = tokio::spawn(async move { local.session(&url).await });
                let (wire, peer) = listen.accept(tcp.accept().await.unwrap().0).await.unwrap();
                let (conn, offered, drive) = peer::accept(wire, Caller::new(peer), Arc::new(door))
                    .await
                    .unwrap();
                assert_eq!(offered, SimpleInbox::HASH);
                let driver = tokio::spawn(drive);
                let inbox = SimpleInbox::client(conn);
                let position = inbox.position(id as u64).await.unwrap();
                if lose_answer {
                    assert_eq!(position, 0);
                    assert_eq!(inbox.deliver(1, message.clone()).await.unwrap(), 1);
                } else {
                    assert_eq!(position, 1);
                }
                let (out_offset, posted) = received.recv().await.unwrap();
                assert_eq!(out_offset, 1);
                if let Some(first) = &first_post {
                    assert_eq!(&posted, first);
                } else {
                    first_post = Some(posted.clone());
                }
                assert_eq!(
                    group.read(false, vec![(1, posted.clone())]),
                    [(1, vec![0xff, 0])]
                );
                if lose_answer {
                    assert_eq!(local_store.pending(id as u64).unwrap(), Some((1, posted)));
                } else {
                    while local_store.pending(id as u64).unwrap().is_some() {
                        tokio::task::yield_now().await;
                    }
                }
                driver.abort();
                let _ = driver.await;
                let _ = running.await.unwrap();
            }
            let (echoes, _) = relay.read(id, Direction::Outbox, 0, 2).unwrap();
            assert_eq!(echoes.len(), 1);
            assert_eq!(echoes[0].offset, 1);
            assert_eq!(Some(&echoes[0].sealed), first_post.as_ref());
            relay.forget(user, "laptop").unwrap();
        })
        .await
        .expect("Echo reopens pending writes after the first reply is lost");
    }
}
