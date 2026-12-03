//! A machine's local relay. Its peer serves SimpleInbox; Echo is mounted privately.
mod store;

use std::{io, path::Path, sync::Arc, time::Duration};

use futures::future::LocalBoxFuture;
use plexus::peer::{self, Side};
use plexus::tls::{Dial, Identity};
use plexus::{Bytes, Caller, Connection, PeerInterface, Server};
use simple_relay::door::{RPC_TIMEOUT, door_interface, relay_door::RelayDoor};
use simple_relay::simple_inbox::{self, InboxError, LocalInbox, SimpleInbox};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

use store::Store;

const HANDSHAKE: Duration = Duration::from_secs(10);

pub struct LocalRelay {
    dial: Dial,
    store: Arc<Store>,
    home: String,
    expects: String,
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
        })
    }

    /// Serve one mutually authenticated peer session, and drain its durable Echo queue.
    pub async fn session(&self, url: &str) -> io::Result<()> {
        let (active, changes) = watch::channel(None);
        let shake = async {
            let (channel, key) = self.dial.connect(url).await?;
            let mut inbox = Server::new();
            simple_inbox::serve(
                SimpleInbox::new(
                    self.home.clone(),
                    Receiver {
                        store: self.store.clone(),
                        active,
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
        // Only the local dispatcher gets this channel to Echo. The TLS service
        // offers exactly SimpleInbox, and the public relay has no route to Echo.
        let mut mounted = Server::new();
        echo::serve(
            echo::Echo::new(RelayDoor::client(conn)),
            &mut mounted,
            echo::Echo::NAMESPACE,
        );
        let (near, far) = plexus::pair();
        let (conn, calls) = Connection::new(near, Some(echo::Echo::HASH));
        let echo = echo::Echo::client(conn);
        tokio::select! {
            result = peer => result,
            result = Arc::new(mounted).serve(far) => result,
            result = calls => result,
            result = self.post_pending(changes, echo) => result,
        }
    }

    async fn post_pending(
        &self,
        mut changes: watch::Receiver<Option<u64>>,
        echo: <echo::Echo as PeerInterface>::Client,
    ) -> io::Result<()> {
        loop {
            let admission = *changes.borrow_and_update();
            if let Some(admission) = admission
                && let Some((offset, sealed)) =
                    self.store.pending(admission).map_err(io::Error::other)?
            {
                timeout(RPC_TIMEOUT, echo.receive(sealed))
                    .await?
                    .map_err(io::Error::other)?;
                self.store
                    .echoed(admission, offset)
                    .map_err(io::Error::other)?;
                continue;
            }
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
            self.active.send_replace(Some(admission));
        }
        Ok(offset)
    }

    fn keep(&self, offset: u64, sealed: Bytes) -> LocalBoxFuture<'_, Result<u64, InboxError>> {
        Box::pin(async move {
            let admission = self.admission()?;
            let kept = self
                .store
                .keep(admission, offset, &sealed)
                .map_err(storage_error)?
                .ok_or(InboxError::UnexpectedOffset)?;
            self.active.send_replace(Some(admission));
            Ok(kept)
        })
    }

    fn gap(&self, first: u64) -> Result<u64, InboxError> {
        self.store
            .gap(self.admission()?, first)
            .map_err(storage_error)?
            .ok_or(InboxError::UnexpectedOffset)
    }
}

#[plexus::activation]
mod echo {
    use super::RelayDoor;
    use plexus::{Bytes, PeerInterface};

    pub struct Echo {
        door: <RelayDoor as PeerInterface>::Client,
    }

    pub enum EchoError {
        PostFailed,
    }

    impl Echo {
        pub fn new(door: <RelayDoor as PeerInterface>::Client) -> Self {
            Self { door }
        }

        pub async fn receive(&self, sealed: Bytes) -> Result<u64, EchoError> {
            self.door
                .post(sealed)
                .await
                .map_err(|_| EchoError::PostFailed)
        }
    }
}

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
                    assert_eq!(inbox.deliver(1, vec![0xff, 0]).await.unwrap(), 1);
                } else {
                    assert_eq!(position, 1);
                }
                assert_eq!(received.recv().await.unwrap(), (1, vec![0xff, 0]));
                if lose_answer {
                    assert_eq!(
                        local_store.pending(id as u64).unwrap(),
                        Some((1, vec![0xff, 0]))
                    );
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
            assert_eq!(echoes[0].sealed, [0xff, 0]);
            relay.forget(user, "laptop").unwrap();
        })
        .await
        .expect("Echo reopens pending writes after the first reply is lost");
    }
}
