//! Adapt Plexus whole-frame channels to two durable MLS logs.

use crate::store::Store;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::{FutureExt, SinkExt, StreamExt};
use plexus::{
    Caller, Channel, PeerInterface,
    bytes::{Buf, Bytes},
};
use simple_relay::door::{RPC_TIMEOUT, relay_door::RelayDoor};
use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};

pub(crate) const PREFIX: &[u8] = &[0xff, b'P', b'X', 1];
type Id = [u8; 16];
const CHUNK: usize = 900 * 1024;
const MAX_FRAME: usize = 32 * 1024 * 1024;

const HEADER: usize = PREFIX.len() + 1 + 16;
const WINDOW_BYTES: usize = 4 * 1024 * 1024;
const WINDOW_ENTRIES: usize = 16;

pub(crate) enum Frames {
    Fragment { last: bool, data: Bytes },
    Batch(Vec<Bytes>),
}

pub(crate) enum Packet {
    Open {
        nonce: Id,
        key: [u8; 32],
        identity: Vec<u8>,
    },
    Data(Id, Frames),
    Close(Id),
    Ack(Id, u64),
    Window(Id),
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
            (last <= 1 && !data.is_empty() && data.len() <= CHUNK).then(|| {
                Packet::Data(
                    id,
                    Frames::Fragment {
                        last: last == 1,
                        data: Bytes::copy_from_slice(data),
                    },
                )
            })
        }
        5 if body.is_empty() => Some(Packet::Close(id)),
        6 => Some(Packet::Ack(id, u64::from_be_bytes(body.try_into().ok()?))),
        7 if body.len() <= CHUNK => {
            // Validate every boundary before handing any frame to the server.
            let mut body = Bytes::copy_from_slice(body);
            let mut frames = Vec::new();
            while !body.is_empty() {
                let len = body.try_get_u32().ok()? as usize;
                if len == 0 || len > body.len() {
                    return None;
                }
                frames.push(body.split_to(len));
            }
            (frames.len() >= 2).then_some(Packet::Data(id, Frames::Batch(frames)))
        }
        8 if body.is_empty() => Some(Packet::Window(id)),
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
    // A whole frame that did not fit the previous batch, or the unsent
    // suffix of a fragmented frame. A suffix must use op 3 through its end.
    remaining: Bytes,
    continued: bool,
    window: bool,
    waiting: VecDeque<(u64, usize)>,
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
        Self::with_wire(id, wire, tokio::spawn(server.serve_as(far, caller)))
    }

    fn with_wire(id: Id, wire: Channel, driver: JoinHandle<io::Result<()>>) -> Self {
        Self {
            id,
            wire,
            driver,
            partial: Vec::new(),
            remaining: Bytes::new(),
            continued: false,
            window: false,
            waiting: VecDeque::new(),
        }
    }

    async fn input(&mut self, frames: Frames) -> io::Result<()> {
        let (last, data) = match frames {
            Frames::Fragment { last, data } => (last, data),
            Frames::Batch(frames) => {
                if !self.window {
                    return Err(io::Error::other("unnegotiated channel batch"));
                }
                if !self.partial.is_empty() {
                    return Err(io::Error::other(
                        "batch interrupts a fragmented Plexus frame",
                    ));
                }
                for frame in frames {
                    self.wire.send.feed(frame).await?;
                }
                return self.wire.send.flush().await;
            }
        };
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
            std::mem::take(&mut self.partial).into()
        };
        self.wire.send.send(frame).await
    }

    fn acknowledge(&mut self, offset: u64) {
        if self
            .waiting
            .front()
            .is_some_and(|&(head, _)| head == offset)
        {
            self.waiting.pop_front();
        }
    }

    async fn next_chunk(&mut self) -> io::Result<Vec<u8>> {
        let used: usize = self.waiting.iter().map(|&(_, bytes)| bytes).sum();
        let room = WINDOW_BYTES - used;
        let entries = if self.window { WINDOW_ENTRIES } else { 1 };
        if self.waiting.len() >= entries || room <= HEADER + 1 {
            return futures::future::pending().await;
        }
        if self.remaining.is_empty() {
            let frame = self
                .wire
                .receive
                .next()
                .await
                .ok_or_else(|| io::Error::other("Plexus channel ended"))??;
            self.remaining = check_frame(frame)?;
        }
        let len = self.remaining.len().min(CHUNK).min(room - HEADER - 1);
        let first = self.remaining.split_to(len);
        let last = self.remaining.is_empty();
        let was_continued = self.continued;
        self.continued = !last;
        if self.window && last && !was_continued {
            // Only take frames that are already waiting. In particular the
            // first frame of an idle channel goes out on this poll.
            let cap = CHUNK.min(room - HEADER);
            let mut batch = Vec::new();
            let mut size = 4 + first.len();
            while size + 5 <= cap {
                let Some(Some(frame)) = self.wire.receive.next().now_or_never() else {
                    break;
                };
                let next = check_frame(frame?)?;
                size += 4 + next.len();
                if size > cap {
                    self.remaining = next;
                    break;
                }
                if batch.is_empty() {
                    batch = envelope(7, &self.id, &[]);
                    push_frame(&mut batch, &first);
                }
                push_frame(&mut batch, &next);
            }
            if !batch.is_empty() {
                return Ok(batch);
            }
        }
        let mut packet = envelope(3, &self.id, &[u8::from(last)]);
        packet.extend_from_slice(&first);
        Ok(packet)
    }
}

fn check_frame(frame: Bytes) -> io::Result<Bytes> {
    if frame.is_empty() || frame.len() > MAX_FRAME {
        Err(io::Error::other("Plexus frame outside channel bounds"))
    } else {
        Ok(frame)
    }
}

fn push_frame(batch: &mut Vec<u8>, frame: &Bytes) {
    batch.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    batch.extend_from_slice(frame);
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
                        Packet::Data(id, frames) => {
                            if let Some(live) = session.as_mut().filter(|s| s.id == id) {
                                live.input(frames).await?;
                                send(store, &door, admission, &envelope(6, &id, &offset.to_be_bytes())).await?;
                            }
                        }
                        Packet::Close(id) => {
                            if session.as_ref().is_some_and(|s| s.id == id) {
                                session = None;
                                retire(store, &door, admission).await?;
                            }
                        }
                        Packet::Window(id) => {
                            if let Some(live) = session.as_mut().filter(|s| s.id == id && !s.window) {
                                send(store, &door, admission, &envelope(8, &id, &[])).await?;
                                live.window = true;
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
                let chunk = chunk?;
                let offset = send(store, &door, admission.expect("live session"), &chunk).await?;
                session.as_mut().expect("live session").waiting.push_back((offset, chunk.len()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_group::Paired;

    fn test_session() -> (Session, Channel) {
        let (wire, far) = plexus::pair();
        (
            Session::with_wire([23; 16], wire, tokio::spawn(futures::future::pending())),
            far,
        )
    }

    #[tokio::test]
    async fn a_legacy_page_gets_one_fragment_per_receipt_until_the_session_negotiates_a_window() {
        let (mut s, mut peer) = test_session();
        for byte in b"abcd" {
            peer.send
                .send(Bytes::copy_from_slice(&[*byte]))
                .await
                .unwrap();
        }
        let first = s.next_chunk().await.unwrap();
        assert_eq!(first, envelope(3, &s.id, &[1, b'a']));
        s.waiting.push_back((1, first.len()));
        assert!(s.next_chunk().now_or_never().is_none());
        s.acknowledge(1);
        let second = s.next_chunk().await.unwrap();
        assert_eq!(second, envelope(3, &s.id, &[1, b'b']));
        s.waiting.push_back((2, second.len()));
        let offer = envelope(8, &s.id, &[]);
        assert!(matches!(decode(&offer[PREFIX.len()..]), Some(Packet::Window(id)) if id == s.id));
        s.window = true;
        let batch = s.next_chunk().await.unwrap();
        assert_eq!(
            batch,
            envelope(7, &s.id, &[0, 0, 0, 1, b'c', 0, 0, 0, 1, b'd'])
        );
    }

    #[tokio::test]
    async fn lone_frames_leave_immediately_and_waiting_frames_share_a_bounded_entry() {
        let (mut s, mut peer) = test_session();
        s.window = true;
        let a = Bytes::from_static(b"a");
        peer.send.send(a.clone()).await.unwrap();
        let lone = s
            .next_chunk()
            .now_or_never()
            .expect("lone frame waited")
            .unwrap();
        assert_eq!(lone, envelope(3, &s.id, &[1, b'a']));

        let b = Bytes::from(vec![42; CHUNK - 9]);
        let large = Bytes::from(vec![51; CHUNK + 2]);
        for frame in [&a, &b, &large, &a] {
            peer.send.feed(frame.clone()).await.unwrap();
        }
        peer.send.flush().await.unwrap();
        let batch = s.next_chunk().await.unwrap();
        assert_eq!(batch[4], 7);
        assert_eq!(batch.len(), HEADER + CHUNK);
        // The multiple entries must reconstruct precisely these whole frames,
        // including a split frame between two runs of small frames.
        let first = s.next_chunk().await.unwrap();
        let last = s.next_chunk().await.unwrap();
        let tail = s.next_chunk().await.unwrap();
        assert_eq!((first[21], last[21]), (0, 1));
        assert_eq!(tail, lone);
        for chunk in [&batch, &first, &last, &tail] {
            let Some(Packet::Data(id, frames)) = decode(&chunk[PREFIX.len()..]) else {
                panic!("invalid emitted entry")
            };
            assert_eq!(id, s.id);
            s.input(frames).await.unwrap();
        }
        for frame in [a.clone(), b, large, a] {
            assert_eq!(peer.receive.next().await.unwrap().unwrap(), frame);
        }
    }

    #[tokio::test]
    async fn stalled_reader_cannot_exceed_either_native_window_limit() {
        // Supply fresh frames while withholding every receipt, as a live
        // terminal producer would do when its page stops opening its outbox.
        for size in [1, CHUNK] {
            let (mut s, mut peer) = test_session();
            s.window = true;
            let frame = Bytes::from(vec![42; size]);
            let mut bytes = 0;
            let mut count = 0;
            loop {
                peer.send.send(frame.clone()).await.unwrap();
                let Some(entry) = s.next_chunk().now_or_never() else {
                    break;
                };
                let entry = entry.unwrap();
                bytes += entry.len();
                count += 1;
                assert!(bytes <= WINDOW_BYTES && count <= WINDOW_ENTRIES);
                s.waiting.push_back((count as u64, entry.len()));
            }
            assert!(count > 1);
            if size == 1 {
                assert_eq!(count, WINDOW_ENTRIES);
            } else {
                assert_eq!(bytes, WINDOW_BYTES);
            }
            s.acknowledge(count as u64);
            assert!(
                s.next_chunk().now_or_never().is_none(),
                "a later receipt freed an earlier entry"
            );
            s.acknowledge(1);
            assert!(s.next_chunk().now_or_never().unwrap().is_ok());
        }
    }

    #[tokio::test]
    async fn malformed_batches_cannot_deliver_a_prefix_or_interrupt_a_frame() {
        let (mut s, mut peer) = test_session();
        s.window = true;
        for body in [
            &[][..],
            &[0, 0, 0, 1, 42],
            &[0, 0, 0, 1, 42, 0, 0, 0, 0],
            &[0, 0, 0, 1, 42, 0, 0, 0, 2, 99],
        ] {
            let packet = envelope(7, &s.id, body);
            assert!(decode(&packet[PREFIX.len()..]).is_none());
        }
        s.input(Frames::Fragment {
            last: false,
            data: Bytes::from_static(b"x"),
        })
        .await
        .unwrap();
        let packet = envelope(7, &s.id, &[0, 0, 0, 1, 42, 0, 0, 0, 1, 99]);
        let Some(Packet::Data(_, frames)) = decode(&packet[PREFIX.len()..]) else {
            panic!("invalid fixture")
        };
        assert!(s.input(frames).await.is_err());
        assert!(peer.receive.next().now_or_never().is_none());
    }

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
