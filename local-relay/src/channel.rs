//! Adapt Plexus whole-frame channels to two durable MLS logs.

use crate::store::Store;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::{SinkExt, StreamExt};
use plexus::{Caller, Channel, PeerInterface, bytes::Bytes};
use simple_relay::door::{RPC_TIMEOUT, relay_door::RelayDoor};
use std::io;
use std::sync::Arc;
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};

pub(crate) const PREFIX: &[u8] = &[0xff, b'P', b'X', 1];
type Id = [u8; 16];
const CHUNK: usize = 900 * 1024;
const MAX_FRAME: usize = 32 * 1024 * 1024;

pub(crate) enum Packet {
    Open {
        nonce: Id,
        key: [u8; 32],
        identity: Vec<u8>,
    },
    Data {
        id: Id,
        last: bool,
        data: Vec<u8>,
    },
    Close(Id),
    Ack(Id, u64),
}

pub(crate) fn decode(bytes: &[u8]) -> Option<Packet> {
    let (&op, rest) = bytes.split_first()?;
    let (id, body) = rest.split_at_checked(16)?;
    let id = id.try_into().ok()?;
    match op {
        1 => {
            let (key, identity) = body.split_at_checked(32)?;
            (1..=255).contains(&identity.len()).then(|| Packet::Open {
                nonce: id,
                key: key.try_into().expect("32-byte key"),
                identity: identity.to_vec(),
            })
        }
        3 => {
            let (&last, data) = body.split_first()?;
            (last <= 1 && !data.is_empty() && data.len() <= CHUNK).then(|| Packet::Data {
                id,
                last: last == 1,
                data: data.to_vec(),
            })
        }
        5 if body.is_empty() => Some(Packet::Close(id)),
        6 => Some(Packet::Ack(id, u64::from_be_bytes(body.try_into().ok()?))),
        _ => None,
    }
}

fn envelope(op: u8, id: &Id, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREFIX.len() + 1 + id.len() + body.len());
    out.extend_from_slice(PREFIX);
    out.push(op);
    out.extend_from_slice(id);
    out.extend_from_slice(body);
    out
}

pub(crate) fn ended(id: &Id) -> Vec<u8> {
    envelope(4, id, &[])
}

type Door = <RelayDoor as PeerInterface>::Client;
pub(crate) enum Delivery {
    Reset(u64),
    Kept(u64, Packet),
}

struct Session {
    id: Id,
    wire: Channel,
    driver: JoinHandle<io::Result<()>>,
    partial: Vec<u8>,
    remaining: Bytes,
    waiting: Option<u64>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl Session {
    fn new(id: Id, identity: &[u8], server: &Arc<plexus::Server>) -> Self {
        let (wire, far) = plexus::pair();
        let caller = Caller::new(format!("mls:{}", URL_SAFE_NO_PAD.encode(identity)));
        let driver = tokio::spawn(server.serve_as(far, caller));
        Self {
            id,
            wire,
            driver,
            partial: Vec::new(),
            remaining: Bytes::new(),
            waiting: None,
        }
    }

    async fn input(&mut self, last: bool, data: Vec<u8>) -> io::Result<()> {
        if self.partial.len() + data.len() > MAX_FRAME {
            return Err(io::Error::other("Plexus frame exceeds 32 MiB"));
        }
        let frame = if last && self.partial.is_empty() {
            data
        } else {
            self.partial.extend_from_slice(&data);
            if !last {
                return Ok(());
            }
            std::mem::take(&mut self.partial)
        };
        self.wire.send.send(frame.into()).await
    }

    fn acknowledge(&mut self, offset: u64) {
        if self.waiting == Some(offset) {
            self.waiting = None;
        }
    }

    async fn next_chunk(&mut self) -> io::Result<Vec<u8>> {
        if self.waiting.is_some() {
            return futures::future::pending().await;
        }
        if self.remaining.is_empty() {
            let frame = self
                .wire
                .receive
                .next()
                .await
                .ok_or_else(|| io::Error::other("Plexus channel ended"))??;
            if frame.is_empty() || frame.len() > MAX_FRAME {
                return Err(io::Error::other("Plexus frame outside channel bounds"));
            }
            self.remaining = frame;
        }
        let len = CHUNK.min(self.remaining.len());
        let mut packet = envelope(3, &self.id, &[u8::from(len == self.remaining.len())]);
        packet.extend_from_slice(&self.remaining.split_to(len));
        Ok(packet)
    }
}

async fn post(door: &Door, sealed: Vec<u8>) -> io::Result<u64> {
    timeout(RPC_TIMEOUT, door.post(sealed))
        .await?
        .map_err(io::Error::other)
}

async fn retire(store: &Store, door: &Door, admission: u64) -> io::Result<()> {
    if let Some(ended) = store.channel_end(admission).map_err(io::Error::other)? {
        post(door, ended).await?;
        store.channel_ended(admission).map_err(io::Error::other)?;
    }
    Ok(())
}

async fn send(store: &Store, door: &Door, admission: u64, packet: &[u8]) -> io::Result<u64> {
    post(
        door,
        store.seal(admission, packet).map_err(io::Error::other)?,
    )
    .await
}

pub(crate) async fn serve(
    store: &Arc<Store>,
    locus: &locus::locus::Locus,
    mut incoming: mpsc::UnboundedReceiver<Delivery>,
    door: Door,
) -> io::Result<()> {
    let mut admission = None;
    let mut session: Option<Session> = None;
    loop {
        tokio::select! {
            delivery = incoming.recv() => match delivery {
                None => return Ok(()),
                Some(Delivery::Reset(id)) => {
                    session = None;
                    admission = Some(id);
                    let _posting = store.posting.read().await;
                    retire(store, &door, id).await?;
                }
                Some(Delivery::Kept(offset, packet)) => {
                    let admission = admission.ok_or_else(|| io::Error::other("channel has no admission"))?;
                    let _posting = store.posting.read().await;
                    match packet {
                        Packet::Open { nonce, identity, .. } => {
                            if store.device_writable(admission, &identity).map_err(io::Error::other)?.is_none() {
                                continue;
                            }
                            drop(session.take());
                            retire(store, &door, admission).await?;
                            let mut id = [0; 16];
                            getrandom::fill(&mut id).map_err(io::Error::other)?;
                            store.begin_channel(admission, &id).map_err(io::Error::other)?;
                            send(store, &door, admission, &envelope(2, &nonce, &id)).await?;
                            let db = store.clone();
                            let device = identity.clone();
                            let server = crate::paired_server(locus.with_write_access(move || {
                                matches!(db.device_writable(admission, &device), Ok(Some(true)))
                            }));
                            session = Some(Session::new(id, &identity, &server));
                        }
                        Packet::Data { id, last, data } => {
                            if let Some(live) = session.as_mut().filter(|s| s.id == id) {
                                live.input(last, data).await?;
                                send(store, &door, admission, &envelope(6, &id, &offset.to_be_bytes())).await?;
                            }
                        }
                        Packet::Close(id) => {
                            if session.as_ref().is_some_and(|s| s.id == id) {
                                session = None;
                                retire(store, &door, admission).await?;
                            }
                        }
                        Packet::Ack(id, offset) => {
                            if let Some(live) = session.as_mut().filter(|s| s.id == id) {
                                live.acknowledge(offset);
                            }
                        }
                    }
                }
            },
            chunk = async {
                match &mut session {
                    Some(live) => live.next_chunk().await,
                    None => futures::future::pending().await,
                }
            } => {
                let _posting = store.posting.read().await;
                let offset = send(store, &door, admission.expect("live session"), &chunk?).await?;
                session.as_mut().expect("live session").waiting = Some(offset);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_group::Paired;

    #[test]
    fn existing_group_authenticates_its_leaf_and_replays_never_dispatch() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let store = Store::open(dir.path(), "service", "machine", "person", "work").unwrap();
        let mut group = Paired::new(dir.path(), "work", "machine", 1);
        let key = group.device.signature_key();
        let open = |key: &[u8], identity: &[u8]| envelope(1, &[17; 16], &[key, identity].concat());

        // This fixture has a RELAY-5 snapshot and no separate device_pin.
        // Naming a different key or identity from within the group must fail.
        let wrong_key = group.seal(&open(&[0; 32], b"test device"));
        let wrong_identity = group.seal(&open(&key, b"relay"));
        assert!(matches!(
            store.receive(1, 1, &wrong_key).unwrap(),
            Some(None)
        ));
        assert!(matches!(
            store.receive(1, 2, &wrong_identity).unwrap(),
            Some(None)
        ));
        let matching = open(&key, b"test device");
        let genuine = group.seal(&matching);
        assert!(matches!(
            store.receive(1, 3, &genuine).unwrap(),
            Some(Some(Packet::Open { .. }))
        ));
        assert!(matches!(store.receive(1, 3, &genuine).unwrap(), Some(None)));
        assert!(matches!(store.receive(1, 4, &genuine).unwrap(), Some(None)));

        // A machine-authored MLS message reflected into the inbox cannot open
        // a channel as the pinned device, even with matching envelope fields.
        let reflected = store.seal(1, &matching).unwrap();
        assert!(matches!(
            store.receive(1, 5, &reflected).unwrap(),
            Some(None)
        ));
        let still_live = group.seal(&matching);
        assert!(matches!(
            store.receive(1, 6, &still_live).unwrap(),
            Some(Some(Packet::Open { .. }))
        ));
        assert!(store.pending(1).unwrap().is_none());
    }

    #[test]
    fn interrupted_channel_reset_retries_its_original_mls_bytes() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let open = || Store::open(dir.path(), "service", "machine", "person", "work").unwrap();
        let db = open();
        let mut group = Paired::new(dir.path(), "work", "machine", 1);
        let id = [75; 16];
        db.begin_channel(1, &id).unwrap();
        drop(db);
        let db = open();
        let reset = db.channel_end(1).unwrap().unwrap();
        assert_eq!(group.device.open(&reset).unwrap(), ended(&id));
        drop(db);
        let db = open();
        assert_eq!(db.channel_end(1).unwrap().as_ref(), Some(&reset));
        db.channel_ended(1).unwrap();
        assert!(open().channel_end(1).unwrap().is_none());
    }
}
