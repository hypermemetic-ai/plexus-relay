//! Admissions and the two durable, independent logs of each destination.
use crate::simple_inbox::SimpleInbox;
use plexus::{PeerInterface, Store, store as sql};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

pub const MESSAGE_BYTES: usize = 1024 * 1024;
pub const RETENTION_BYTES: i64 = 16 * 1024 * 1024;
pub const RETENTION_SECONDS: i64 = 7 * 24 * 60 * 60;
pub const PAGE_LIMIT: u32 = 100;
/// Leaves room for base64 and the JSON envelope in a Plexus frame.
pub const PAGE_BYTES: usize = 8 * 1024 * 1024;

const SCHEMA: &str = "
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
CREATE TABLE IF NOT EXISTS admissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user TEXT NOT NULL,
    destination TEXT NOT NULL,
    public_key TEXT NOT NULL UNIQUE,
    UNIQUE (user, destination)
);
CREATE TABLE IF NOT EXISTS inbox_gaps (
    admission INTEGER PRIMARY KEY REFERENCES admissions(id) ON DELETE CASCADE,
    after_offset INTEGER NOT NULL,
    first_retained INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
    admission INTEGER NOT NULL REFERENCES admissions(id) ON DELETE CASCADE,
    direction INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    digest BLOB NOT NULL,
    PRIMARY KEY (admission, direction, offset),
    UNIQUE (admission, direction, digest)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS entries (
    admission INTEGER NOT NULL REFERENCES admissions(id) ON DELETE CASCADE,
    direction INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    at INTEGER NOT NULL,
    byte_start INTEGER NOT NULL,
    sealed BLOB NOT NULL,
    PRIMARY KEY (admission, direction, offset)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS entries_by_time ON entries(at);
CREATE INDEX IF NOT EXISTS entries_by_byte ON entries(admission, direction, byte_start);
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbox = 0,
    Outbox = 1,
}

#[derive(Debug, PartialEq)]
pub enum StoreError {
    NoSuchDestination,
    NameTaken,
    TooLarge,
    Gap { first: u64 },
    Storage(sql::Error),
}

impl From<sql::Error> for StoreError {
    fn from(e: sql::Error) -> Self {
        Self::Storage(e)
    }
}

#[derive(Debug, PartialEq)]
pub struct StoredEntry {
    pub offset: u64,
    pub at: u64,
    pub sealed: Vec<u8>,
}

#[derive(Debug)]
pub struct Admission {
    pub id: i64,
    pub user: String,
    pub destination: String,
}

type InboxClient = <SimpleInbox as PeerInterface>::Client;

struct Peer {
    admission: i64,
    token: Arc<()>,
    client: InboxClient,
}

struct Held {
    peer: Arc<Peer>,
    changes: watch::Sender<()>,
}

type Sessions = Arc<Mutex<HashMap<String, Held>>>;

/// Removing or replacing the map entry closes the old session's wakeup channel.
pub struct Session {
    sessions: Sessions,
    key: String,
    peer: Arc<Peer>,
    inbox: watch::Receiver<()>,
}

impl Session {
    pub fn client(&self) -> &InboxClient {
        &self.peer.client
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.inbox.clone()
    }

    pub async fn cancelled(&self) {
        let mut inbox = self.subscribe();
        while inbox.changed().await.is_ok() {}
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions
            .get(&self.key)
            .is_some_and(|s| Arc::ptr_eq(&s.peer, &self.peer))
        {
            sessions.remove(&self.key);
        }
    }
}

#[derive(Clone)]
pub struct RelayStore {
    db: Arc<Mutex<Store>>,
    sessions: Sessions,
    changed: watch::Sender<()>,
}

type Result<T> = std::result::Result<T, StoreError>;

fn sql_offset(offset: u64) -> Result<sql::Value> {
    Ok(i64::try_from(offset)
        .map_err(|e| sql::Error(e.to_string()))?
        .into())
}

fn now() -> Result<i64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| sql::Error(e.to_string()))?;
    i64::try_from(elapsed.as_secs()).map_err(|e| sql::Error(e.to_string()).into())
}

fn expire(db: &Store, at: i64) -> sql::Result<()> {
    db.execute(
        "DELETE FROM entries WHERE at < ?",
        &[(at - RETENTION_SECONDS).into()],
    )?;
    Ok(())
}

fn admitted(db: &Store, id: i64) -> sql::Result<bool> {
    Ok(db
        .query_one(
            "SELECT 1 FROM admissions WHERE id = ?",
            &[id.into()],
            |_| Ok(()),
        )?
        .is_some())
}

impl RelayStore {
    pub fn open() -> Self {
        Self {
            db: Arc::new(Mutex::new(Store::open("relay", SCHEMA))),
            changed: watch::channel(()).0,
            sessions: Sessions::default(),
        }
    }

    fn db(&self) -> Result<MutexGuard<'_, Store>> {
        self.db
            .lock()
            .map_err(|_| sql::Error("relay store lock poisoned".into()).into())
    }

    fn transaction<T>(&self, run: impl FnOnce(&Store) -> sql::Result<T>) -> Result<T> {
        let db = self.db()?;
        let result = db.transaction(run);
        if result.is_err() {
            // A refused COMMIT can leave SQLite in the transaction. Hold the lock
            // through cleanup so the next caller can start a fresh transaction.
            let _ = db.execute("ROLLBACK", &[]);
        }
        Ok(result?)
    }

    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// Sweep idle logs as well as the log of an active reader or writer.
    pub fn prune(&self) -> Result<()> {
        expire(&*self.db()?, now()?)?;
        Ok(())
    }

    pub fn accept(&self, owner: &str, name: &str, key: &str) -> Result<()> {
        let count = self.db()?.execute(
            "INSERT INTO admissions(user, destination, public_key) VALUES (?, ?, ?)
             ON CONFLICT DO NOTHING",
            &[owner.into(), name.into(), key.into()],
        )?;
        if count == 0 {
            return Err(StoreError::NameTaken);
        }
        Ok(())
    }

    /// Only the named owner's current admission may request an invitation.
    /// Never return a token if the peer was replaced while it was issuing one.
    pub async fn first_device(&self, owner: &str, name: &str, pin: &str) -> Option<String> {
        let id = self.resolve(owner, name).ok()?;
        let peer = self.sessions.lock().ok()?.get(pin)?.peer.clone();
        if peer.admission != id {
            return None;
        }
        let invitation = tokio::time::timeout(crate::door::RPC_TIMEOUT, peer.client.invitation())
            .await
            .ok()?
            .ok()?;
        let sessions = self.sessions.lock().ok()?;
        Arc::ptr_eq(&sessions.get(pin)?.peer, &peer).then_some(invitation)
    }

    pub fn computers(&self, owner: &str) -> Result<Vec<(String, String, i64, bool)>> {
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| StoreError::NoSuchDestination)?;
        Ok(self.db()?.query(
            "SELECT public_key,destination,id FROM admissions WHERE user=? ORDER BY destination",
            &[owner.into()],
            |r| {
                let pin: String = r.get(0)?;
                let id = r.get(2)?;
                let online = sessions.get(&pin).is_some_and(|p| p.peer.admission == id);
                Ok((pin, r.get(1)?, id, online))
            },
        )?)
    }

    /// Pins for the listener's next TLS handshake.
    pub fn accepted_keys(&self) -> Result<Vec<String>> {
        Ok(self
            .db()?
            .query("SELECT public_key FROM admissions", &[], |row| row.get(0))?)
    }

    pub fn admission(&self, key: &str) -> Result<Admission> {
        self.db()?
            .query_one(
                "SELECT id, user, destination FROM admissions WHERE public_key = ?",
                &[key.into()],
                |row| {
                    Ok(Admission {
                        id: row.get(0)?,
                        user: row.get(1)?,
                        destination: row.get(2)?,
                    })
                },
            )?
            .ok_or(StoreError::NoSuchDestination)
    }

    /// The handshake and offer may have crossed a forget or a new accept.
    pub fn install(
        &self,
        key: &str,
        id: i64,
        client: InboxClient,
        token: &Arc<()>,
    ) -> Result<Session> {
        let mut sessions = self.sessions.lock().unwrap();
        if self.admission(key)?.id != id {
            return Err(StoreError::NoSuchDestination);
        }
        let (changes, inbox) = watch::channel(());
        let peer = Arc::new(Peer {
            admission: id,
            token: token.clone(),
            client,
        });
        sessions.insert(
            key.into(),
            Held {
                peer: peer.clone(),
                changes,
            },
        );
        Ok(Session {
            sessions: self.sessions.clone(),
            key: key.into(),
            peer,
            inbox,
        })
    }

    /// Append only while this authenticated session still owns the admission.
    pub fn post(&self, key: &str, id: i64, token: &Arc<()>, sealed: &[u8]) -> Result<u64> {
        // Hold the session lock through commit, so a retired session cannot write after replacement.
        let sessions = self.sessions.lock().unwrap();
        if !sessions
            .get(key)
            .is_some_and(|s| s.peer.admission == id && Arc::ptr_eq(&s.peer.token, token))
        {
            return Err(StoreError::NoSuchDestination);
        }
        self.append(id, Direction::Outbox, sealed)
    }

    pub fn forget(&self, owner: &str, name: &str) -> Result<()> {
        let mut sessions = self.sessions.lock().unwrap();
        let key: String = self
            .db()?
            .query_one(
                "DELETE FROM admissions WHERE user = ? AND destination = ? RETURNING public_key",
                &[owner.into(), name.into()],
                |row| row.get(0),
            )?
            .ok_or(StoreError::NoSuchDestination)?;
        sessions.remove(&key);
        self.changed.send_replace(());
        Ok(())
    }

    /// Publish retention loss before the remote gap acknowledgement can be lost to a drop.
    pub fn record_gap(&self, id: i64, after: u64, first: u64) -> Result<()> {
        let count = self.db()?.execute(
            "INSERT INTO inbox_gaps(admission, after_offset, first_retained)
             SELECT id, ?, ? FROM admissions WHERE id = ?
             ON CONFLICT(admission) DO UPDATE SET after_offset = excluded.after_offset,
                                                  first_retained = excluded.first_retained",
            &[sql_offset(after)?, sql_offset(first)?, id.into()],
        )?;
        if count == 0 {
            return Err(StoreError::NoSuchDestination);
        }
        Ok(())
    }

    /// The admission's id binds a reader to this lifetime of the destination.
    pub fn resolve(&self, owner: &str, name: &str) -> Result<i64> {
        self.db()?
            .query_one(
                "SELECT id FROM admissions WHERE user = ? AND destination = ?",
                &[owner.into(), name.into()],
                |row| row.get(0),
            )?
            .ok_or(StoreError::NoSuchDestination)
    }

    pub fn list(
        &self,
        owner: &str,
        user: Option<&str>,
        destination: Option<&str>,
        after: Option<&str>,
        limit: u32,
    ) -> Result<(Vec<String>, Option<String>)> {
        let (rows, next) = self.destinations(owner, user, destination, after, limit)?;
        Ok((rows.into_iter().map(|row| row.destination).collect(), next))
    }

    pub(crate) fn destinations(
        &self,
        owner: &str,
        user: Option<&str>,
        destination: Option<&str>,
        after: Option<&str>,
        limit: u32,
    ) -> Result<(Vec<crate::simple_relay::Destination>, Option<String>)> {
        use crate::simple_relay::{Destination, InboxGap};
        let limit = limit.clamp(1, PAGE_LIMIT);
        let sessions = self.sessions.lock().unwrap();
        let mut rows = self.db()?.query(
            "SELECT id, destination, public_key, after_offset, first_retained FROM admissions
             LEFT JOIN inbox_gaps ON admission = id
             WHERE user = ?1 AND (?2 IS NULL OR user = ?2)
               AND (?3 IS NULL OR destination = ?3) AND (?4 IS NULL OR destination > ?4)
             ORDER BY destination LIMIT ?5",
            &[
                owner.into(),
                user.into(),
                destination.into(),
                after.into(),
                (limit + 1).into(),
            ],
            |row| {
                let id: i64 = row.get(0)?;
                let key = row.get::<String>(2)?;
                let last_gap = match row.get::<Option<i64>>(3)? {
                    Some(after) => Some(InboxGap {
                        after: after as u64,
                        first: row.get::<i64>(4)? as u64,
                    }),
                    None => None,
                };
                Ok(Destination {
                    user: owner.into(),
                    destination: row.get(1)?,
                    connected: sessions.get(&key).is_some_and(|s| s.peer.admission == id),
                    last_gap,
                })
            },
        )?;
        let next = if rows.len() > limit as usize {
            rows.pop();
            rows.last().map(|row| row.destination.clone())
        } else {
            None
        };
        Ok((rows, next))
    }

    pub fn append(&self, id: i64, direction: Direction, sealed: &[u8]) -> Result<u64> {
        self.append_at(id, direction, sealed, now()?)
    }

    fn append_at(&self, id: i64, direction: Direction, sealed: &[u8], at: i64) -> Result<u64> {
        if sealed.len() > MESSAGE_BYTES {
            return Err(StoreError::TooLarge);
        }
        let digest = sql::Value::Blob(Sha256::digest(sealed).to_vec());
        let log = [id.into(), (direction as i64).into()];
        let offset = self
            .transaction(|db| {
                expire(db, at)?;
                if !admitted(db, id)? {
                    return Ok(None);
                }
                let existing: Option<i64> = db.query_one(
                    "SELECT offset FROM receipts
                     WHERE admission = ? AND direction = ? AND digest = ?",
                    &[id.into(), (direction as i64).into(), digest.clone()],
                    |row| row.get(0),
                )?;
                if let Some(offset) = existing {
                    return Ok(Some(offset));
                }
                let previous: Option<(i64, i64)> = db.query_one(
                    "SELECT byte_start + length(sealed), at FROM entries
                     WHERE admission = ? AND direction = ? ORDER BY offset DESC LIMIT 1",
                    &log,
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                let (start, previous_at) = previous.unwrap_or((0, at));
                let offset: i64 = db
                    .query_one(
                        "INSERT INTO receipts(admission, direction, offset, digest)
                         SELECT ?1, ?2, COALESCE(MAX(offset), 0) + 1, ?3 FROM receipts
                         WHERE admission = ?1 AND direction = ?2 RETURNING offset",
                        &[id.into(), (direction as i64).into(), digest],
                        |row| row.get(0),
                    )?
                    .ok_or_else(|| sql::Error("missing inserted offset".into()))?;
                db.execute(
                    "INSERT INTO entries(admission, direction, offset, at, byte_start, sealed)
                     VALUES (?, ?, ?, ?, ?, ?)",
                    &[
                        id.into(),
                        (direction as i64).into(),
                        offset.into(),
                        at.max(previous_at).into(),
                        start.into(),
                        sealed.to_vec().into(),
                    ],
                )?;
                // A row starting before the byte budget is exhausted cannot be kept whole.
                let cutoff = start + sealed.len() as i64 - RETENTION_BYTES;
                db.execute(
                    "DELETE FROM entries WHERE admission = ? AND direction = ? AND byte_start < ?",
                    &[id.into(), (direction as i64).into(), cutoff.into()],
                )?;
                Ok(Some(offset))
            })?
            .ok_or(StoreError::NoSuchDestination)?;
        match direction {
            Direction::Outbox => {
                self.changed.send_replace(());
            }
            Direction::Inbox => {
                let sessions = self.sessions.lock().unwrap();
                if let Some(session) = sessions.values().find(|s| s.peer.admission == id) {
                    session.changes.send_replace(());
                }
            }
        }
        Ok(offset as u64)
    }

    /// Latest committed outbox offset, including messages since pruned.
    pub fn outbox_tail(&self, id: i64) -> Result<u64> {
        let offset: Option<i64> = self.db()?.query_one(
            "SELECT COALESCE((SELECT MAX(offset) FROM receipts WHERE admission=?1 AND direction=?2),0)
             FROM admissions WHERE id=?1",
            &[id.into(), (Direction::Outbox as i64).into()],
            |row| row.get(0),
        )?;
        Ok(offset.ok_or(StoreError::NoSuchDestination)? as u64)
    }

    pub fn read(
        &self,
        id: i64,
        direction: Direction,
        after: u64,
        limit: u32,
    ) -> Result<(Vec<StoredEntry>, Option<u64>)> {
        self.read_at(id, direction, after, limit, now()?)
    }

    fn read_at(
        &self,
        id: i64,
        direction: Direction,
        after: u64,
        limit: u32,
        at: i64,
    ) -> Result<(Vec<StoredEntry>, Option<u64>)> {
        let log = [id.into(), (direction as i64).into()];
        let limit = limit.clamp(1, PAGE_LIMIT);
        self.transaction(|db| {
            expire(db, at)?;
            if !admitted(db, id)? {
                return Ok(Err(StoreError::NoSuchDestination));
            }
            let first: i64 = db.query_one(
                "SELECT COALESCE(
                    (SELECT MIN(offset) FROM entries WHERE admission = ?1 AND direction = ?2),
                    (SELECT MAX(offset) + 1 FROM receipts WHERE admission = ?1 AND direction = ?2), 1)",
                &log, |row| row.get(0),
            )?.ok_or_else(|| sql::Error("missing beginning of log".into()))?;
            if after.saturating_add(1) < first as u64 {
                return Ok(Err(StoreError::Gap { first: first as u64 }));
            }
            let mut items = Vec::new();
            let mut remaining = PAGE_BYTES;
            let mut more = false;
            db.query(
                "SELECT offset, at, length(sealed), sealed FROM entries WHERE admission = ?
                 AND direction = ? AND offset > ? ORDER BY offset LIMIT ?",
                &[id.into(), (direction as i64).into(), i64::try_from(after).unwrap_or(i64::MAX).into(),
                  (limit + 1).into()],
                |row| {
                    let len = row.get::<u32>(2)? as usize;
                    if more || len > remaining || items.len() == limit as usize {
                        more = true;
                    } else {
                        items.push(StoredEntry {
                            offset: row.get::<i64>(0)? as u64,
                            at: row.get::<i64>(1)? as u64,
                            sealed: row.get(3)?,
                        });
                        remaining -= len;
                    }
                    Ok(())
                },
            )?;
            let next = items.last().filter(|_| more).map(|entry| entry.offset);
            Ok(Ok((items, next)))
        })?
    }
}

#[cfg(test)]
pub(crate) fn test_store() -> (Option<tempfile::TempDir>, RelayStore) {
    let store = RelayStore::open();
    let dir = std::env::var_os("PLEXUS_DATA")
        .filter(|p| !p.is_empty())
        .map(|root| {
            std::fs::create_dir_all(&root).unwrap();
            let dir = tempfile::tempdir_in(root).unwrap();
            store
                .db()
                .unwrap()
                .claim(dir.path().file_name().unwrap().to_str().unwrap());
            dir
        });
    (dir, store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbox_tail_skips_history_and_survives_retention() {
        let (_dir, store) = test_store();
        store.accept("mira", "work", "key-a").unwrap();
        let id = store.resolve("mira", "work").unwrap();
        assert_eq!(store.outbox_tail(id).unwrap(), 0);
        for i in 0..3111u64 {
            let mut bytes = [0; 4900];
            bytes[..8].copy_from_slice(&i.to_be_bytes());
            store.append_at(id, Direction::Outbox, &bytes, 1).unwrap();
        }
        store.append(id, Direction::Inbox, b"ask").unwrap();
        assert_eq!(store.outbox_tail(id).unwrap(), 3111);
        store.forget("mira", "work").unwrap();
        assert!(matches!(
            store.outbox_tail(id),
            Err(StoreError::NoSuchDestination)
        ));
    }

    #[test]
    fn retry_after_age_expiry_returns_the_first_offset() {
        let (_dir, store) = test_store();
        store.accept("mira", "work", "key-a").unwrap();
        let id = store.resolve("mira", "work").unwrap();
        let day = 100 * RETENTION_SECONDS;
        assert_eq!(
            store
                .append_at(id, Direction::Outbox, b"first", day)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .append_at(id, Direction::Outbox, b"second", day + 1)
                .unwrap(),
            2
        );
        let late = day + RETENTION_SECONDS + 1;
        assert_eq!(
            store.read_at(id, Direction::Outbox, 0, 9, late),
            Err(StoreError::Gap { first: 2 })
        );
        let (entries, _) = store.read_at(id, Direction::Outbox, 1, 9, late).unwrap();
        assert_eq!(
            entries,
            [StoredEntry {
                at: (day + 1) as u64,
                offset: 2,
                sealed: b"second".to_vec()
            }]
        );
        assert_eq!(
            store
                .append_at(id, Direction::Outbox, b"first", late)
                .unwrap(),
            1
        );
        assert_eq!(
            store.read_at(id, Direction::Outbox, 0, 9, late + 1),
            Err(StoreError::Gap { first: 3 })
        );
        assert_eq!(
            store
                .read_at(id, Direction::Outbox, 2, 9, late + 1)
                .unwrap(),
            (vec![], None)
        );
        assert_eq!(
            store
                .append_at(id, Direction::Outbox, b"third", late + 1)
                .unwrap(),
            3
        );
    }

    #[test]
    fn size_retention_reports_the_first_whole_entry_in_each_log() {
        let (_dir, store) = test_store();
        store.accept("alice", "laptop", "key-b").unwrap();
        let id = store.resolve("alice", "laptop").unwrap();
        let first = vec![255; MESSAGE_BYTES];
        assert_eq!(store.append(id, Direction::Inbox, &first).unwrap(), 1);
        assert_eq!(store.append(id, Direction::Outbox, &first).unwrap(), 1);
        for i in 1..(RETENTION_BYTES as usize / MESSAGE_BYTES) {
            assert_eq!(
                store
                    .append(id, Direction::Outbox, &vec![i as u8; MESSAGE_BYTES])
                    .unwrap(),
                i as u64 + 1
            );
        }
        let (page, next) = store.read(id, Direction::Outbox, 0, PAGE_LIMIT).unwrap();
        assert_eq!(
            page.iter().map(|e| e.sealed.len()).sum::<usize>(),
            PAGE_BYTES
        );
        assert_eq!(next, Some(page.last().unwrap().offset));
        let (rest, end) = store
            .read(id, Direction::Outbox, next.unwrap(), PAGE_LIMIT)
            .unwrap();
        assert_eq!(rest[0].offset, next.unwrap() + 1);
        assert_eq!(end, None);
        // A single extra byte forces the oldest message out, in its entirety.
        store.append(id, Direction::Outbox, &[0]).unwrap();
        assert_eq!(
            store.read(id, Direction::Outbox, 0, 1),
            Err(StoreError::Gap { first: 2 })
        );
        let (page, next) = store.read(id, Direction::Outbox, 1, 1).unwrap();
        assert_eq!((page[0].offset, next), (2, Some(2)));
        assert_eq!(page[0].sealed, vec![1; MESSAGE_BYTES]);
        assert_eq!(store.append(id, Direction::Outbox, &first).unwrap(), 1);
        assert_eq!(
            store.read(id, Direction::Inbox, 0, 1).unwrap().0[0].sealed,
            first
        );
        assert_eq!(
            store.append(id, Direction::Inbox, &vec![0; MESSAGE_BYTES + 1]),
            Err(StoreError::TooLarge)
        );
        assert_eq!(store.append(id, Direction::Inbox, &[]).unwrap(), 2);
    }

    #[test]
    fn forget_removes_both_logs_receipts_and_the_key_and_invalidates_readers() {
        let (_dir, store) = test_store();
        store.accept("jo", "desk", "key-c").unwrap();
        let id = store.resolve("jo", "desk").unwrap();
        store.append(id, Direction::Outbox, b"out").unwrap();
        store.append(id, Direction::Inbox, b"in").unwrap();
        assert_eq!(
            store.accept("jo", "desk", "key-d"),
            Err(StoreError::NameTaken)
        );
        assert_eq!(
            store.accept("alex", "desk", "key-c"),
            Err(StoreError::NameTaken)
        );
        store.forget("jo", "desk").unwrap();
        for table in ["entries", "receipts"] {
            let count: i64 = store
                .db()
                .unwrap()
                .query_one(
                    &format!("SELECT count(*) FROM {table} WHERE admission = ?"),
                    &[id.into()],
                    |r| r.get(0),
                )
                .unwrap()
                .unwrap();
            assert_eq!(count, 0);
        }
        store.accept("jo", "desk", "key-c").unwrap();
        let new = store.resolve("jo", "desk").unwrap();
        assert_ne!(new, id);
        assert_eq!(
            store.read(id, Direction::Outbox, 0, 1),
            Err(StoreError::NoSuchDestination)
        );
        assert_eq!(
            store.append(id, Direction::Inbox, b"stale"),
            Err(StoreError::NoSuchDestination)
        );
        assert_eq!(store.append(new, Direction::Inbox, b"new").unwrap(), 1);
        assert_eq!(store.read(new, Direction::Outbox, 0, 1).unwrap().0, []);
    }

    #[tokio::test]
    async fn retired_session_and_stale_handshake_cannot_write_a_new_outbox() {
        let (_dir, store) = test_store();
        let key = "key-c";
        let client = || SimpleInbox::client(plexus::Connection::new(plexus::pair().0, None).0);
        let install = |id, token: &Arc<()>| store.install(key, id, client(), token);
        store.accept("jo", "desk", key).unwrap();
        let id = store.admission(key).unwrap().id;
        let old_token = Arc::new(());
        let old = install(id, &old_token).unwrap();
        let replacement_token = Arc::new(());
        let replacement = install(id, &replacement_token).unwrap();
        assert!(old.subscribe().has_changed().is_err());
        drop(old);
        assert_eq!(
            store.post(key, id, &old_token, b"stale"),
            Err(StoreError::NoSuchDestination)
        );
        assert_eq!(
            store.post(key, id, &replacement_token, b"current").unwrap(),
            1
        );

        store.record_gap(id, 1, 5).unwrap();
        store.forget("jo", "desk").unwrap();
        assert!(replacement.subscribe().has_changed().is_err());
        store.accept("alex", "desk", key).unwrap();
        let new_id = store.admission(key).unwrap().id;
        let new_token = Arc::new(());
        let _current = install(new_id, &new_token).unwrap();
        assert!(matches!(
            install(id, &Arc::new(())),
            Err(StoreError::NoSuchDestination)
        ));
        drop(replacement);
        for target in [id, new_id] {
            assert_eq!(
                store.post(key, target, &replacement_token, b"stale"),
                Err(StoreError::NoSuchDestination)
            );
        }
        let (rows, _) = store.destinations("alex", None, None, None, 1).unwrap();
        assert!(rows[0].connected);
        assert!(rows[0].last_gap.is_none());
        assert_eq!(store.post(key, new_id, &new_token, b"new").unwrap(), 1);
        let entries = store.read(new_id, Direction::Outbox, 0, 10).unwrap().0;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].sealed, b"new");
    }

    #[test]
    fn failed_append_rolls_back_the_receipt_before_a_retry() {
        let (_dir, store) = test_store();
        store.accept("noa", "work", "key-f").unwrap();
        let id = store.resolve("noa", "work").unwrap();
        store
            .db()
            .unwrap()
            .execute(
                "CREATE TEMP TRIGGER refuse_entry BEFORE INSERT ON entries
             BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END",
                &[],
            )
            .unwrap();
        assert!(matches!(
            store.append(id, Direction::Inbox, b"retry"),
            Err(StoreError::Storage(_))
        ));
        store
            .db()
            .unwrap()
            .execute("DROP TRIGGER refuse_entry", &[])
            .unwrap();
        assert_eq!(store.append(id, Direction::Inbox, b"retry").unwrap(), 1);
        let entries = store.read(id, Direction::Inbox, 0, 10).unwrap().0;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].sealed, b"retry");
    }

    #[test]
    fn failed_commit_releases_the_transaction_before_a_retry() {
        let (_dir, store) = test_store();
        store.accept("lee", "work", "key-g").unwrap();
        let id = store.resolve("lee", "work").unwrap();
        let changed = store.subscribe();
        {
            let db = store.db().unwrap();
            db.execute(
                "CREATE TEMP TRIGGER invalidate_commit AFTER INSERT ON entries
                 BEGIN INSERT INTO receipts(admission, direction, offset, digest)
                       VALUES (-1, 0, 1, x'00'); END",
                &[],
            )
            .unwrap();
            // DDL in autocommit mode resets defer_foreign_keys.
            db.execute("PRAGMA defer_foreign_keys = ON", &[]).unwrap();
        }
        let error = store.append(id, Direction::Outbox, b"retry").unwrap_err();
        assert!(
            matches!(error, StoreError::Storage(sql::Error(message)) if message.contains("FOREIGN KEY"))
        );
        assert!(!changed.has_changed().unwrap());
        store
            .db()
            .unwrap()
            .execute("DROP TRIGGER invalidate_commit", &[])
            .unwrap();
        assert_eq!(store.append(id, Direction::Outbox, b"retry").unwrap(), 1);
        assert!(changed.has_changed().unwrap());
        assert_eq!(
            store.read(id, Direction::Outbox, 0, 1).unwrap().0[0].sealed,
            b"retry"
        );
    }

    #[test]
    fn concurrent_retries_commit_one_dense_offset() {
        let (_dir, store) = test_store();
        store.accept("ada", "work", "key-e").unwrap();
        let id = store.resolve("ada", "work").unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    assert_eq!(
                        store.append(id, Direction::Inbox, &[85, 0, 212]).unwrap(),
                        1
                    );
                });
            }
        });
        assert_eq!(store.append(id, Direction::Inbox, b"next").unwrap(), 2);
        let entries = store.read(id, Direction::Inbox, 0, 10).unwrap().0;
        assert_eq!(entries.iter().map(|e| e.offset).collect::<Vec<_>>(), [1, 2]);
    }
}
