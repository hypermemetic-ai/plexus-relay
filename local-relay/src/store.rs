//! The receive cursor and Echo's pending writes survive either process restarting.
use rusqlite::{Connection, OptionalExtension, Result, TransactionBehavior, params};
use std::fs::{DirBuilder, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

pub(crate) fn open_db(dir: &Path) -> std::io::Result<Connection> {
    let mut dirs = DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    dirs.mode(0o700);
    dirs.create(dir)?;
    let file = dir.join("local.db");
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let db_file = options.open(&file)?;
    // RELAY-3 files may have been created with a permissive umask.
    #[cfg(unix)]
    db_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    drop(db_file);
    let db = Connection::open(file).map_err(std::io::Error::other)?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;")
        .map_err(std::io::Error::other)?;
    db.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS identity (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            relay TEXT NOT NULL, key TEXT NOT NULL, user TEXT NOT NULL, destination TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cursors (admission INTEGER PRIMARY KEY, offset INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS entries (
            admission INTEGER NOT NULL, offset INTEGER NOT NULL, sealed BLOB NOT NULL,
            PRIMARY KEY(admission, offset)
        );
        CREATE TABLE IF NOT EXISTS gaps (
            admission INTEGER NOT NULL, missing_from INTEGER NOT NULL, first INTEGER NOT NULL,
            PRIMARY KEY(admission, missing_from)
        );",
    )
    .map_err(std::io::Error::other)?;
    crate::pairing::schema(&db).map_err(std::io::Error::other)?;
    Ok(db)
}

pub(crate) struct Store {
    conn: Mutex<Connection>,
    // Finish any post made in the old epoch before confirming removal.
    pub(crate) posting: tokio::sync::RwLock<()>,
    pub(crate) removed: tokio::sync::watch::Sender<()>,
}

impl Store {
    pub fn open(
        dir: &Path,
        relay: &str,
        key: &str,
        user: &str,
        destination: &str,
    ) -> std::io::Result<Self> {
        let mut db = open_db(dir)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(std::io::Error::other)?;
        tx.execute(
            "INSERT INTO identity VALUES(1, ?1, ?2, ?3, ?4) ON CONFLICT(singleton) DO NOTHING",
            params![relay, key, user, destination],
        )
        .map_err(std::io::Error::other)?;
        let matches = tx
            .query_row(
                "SELECT relay=?1 AND key=?2 AND user=?3 AND destination=?4
             AND NOT EXISTS(SELECT 1 FROM pairing WHERE key!=?2 OR name!=?4)
             FROM identity WHERE singleton=1",
                params![relay, key, user, destination],
                |r| r.get::<_, bool>(0),
            )
            .map_err(std::io::Error::other)?;
        if !matches {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "local.db belongs to another relay, key, person or destination",
            ));
        }
        tx.commit().map_err(std::io::Error::other)?;
        Ok(Self {
            conn: Mutex::new(db),
            posting: Default::default(),
            removed: tokio::sync::watch::channel(()).0,
        })
    }

    pub(crate) fn db(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().expect("local store lock poisoned")
    }

    pub fn begin_channel(&self, admission: u64, session: &[u8; 16]) -> Result<()> {
        self.db().execute(
            "INSERT INTO live_channel(admission,session) VALUES(?1,?2)",
            params![admission, session],
        )?;
        Ok(())
    }

    pub fn seal(&self, admission: u64, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut db = self.db();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sealed = crate::pairing::seal(&tx, admission, bytes)?;
        tx.commit()?;
        Ok(sealed)
    }

    /// A reset survives losing its post response, including a second crash
    /// during recovery. Retrying it consumes no new MLS generation or offset.
    pub fn channel_end(&self, admission: u64) -> Result<Option<Vec<u8>>> {
        let mut db = self.db();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                "SELECT session,ended FROM live_channel WHERE admission=?1",
                [admission],
                |r| Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)),
            )
            .optional()?;
        let Some((id, pending)) = row else {
            return Ok(None);
        };
        if pending.is_some() {
            return Ok(pending);
        }
        let sealed = crate::pairing::seal(&tx, admission, &crate::channel::ended(&id))?;
        tx.execute(
            "UPDATE live_channel SET ended=?1 WHERE admission=?2",
            params![sealed, admission],
        )?;
        tx.commit()?;
        Ok(Some(sealed))
    }

    pub fn channel_ended(&self, admission: u64) -> Result<()> {
        self.db().execute(
            "DELETE FROM live_channel WHERE admission=?1 AND ended IS NOT NULL",
            [admission],
        )?;
        Ok(())
    }

    pub fn position(&self, admission: u64) -> Result<u64> {
        cursor(&self.db(), admission)
    }

    #[cfg(test)]
    pub fn keep(&self, admission: u64, offset: u64, sealed: &[u8]) -> Result<Option<u64>> {
        self.receive(admission, offset, sealed)
            .map(|kept| kept.map(|_| offset))
    }

    /// The outer option distinguishes an unexpected offset. The inner packet
    /// is delivered only once, after the MLS state and cursor both commit.
    pub fn receive(
        &self,
        admission: u64,
        offset: u64,
        sealed: &[u8],
    ) -> Result<Option<Option<crate::channel::Packet>>> {
        let mut db = self.db();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let position = cursor(&tx, admission)?;
        if offset <= position {
            let same = tx
                .query_row(
                    "SELECT sealed=?3 FROM entries WHERE admission=?1 AND offset=?2",
                    params![admission, offset, sealed],
                    |r| r.get::<_, bool>(0),
                )
                .optional()?;
            return Ok((same == Some(true)).then_some(None));
        }
        if position.checked_add(1) != Some(offset) {
            return Ok(None);
        }
        let packet = crate::pairing::receive(&tx, admission, offset, sealed)?;
        tx.execute(
            "INSERT INTO entries(admission,offset,sealed) VALUES(?1,?2,?3)",
            params![admission, offset, sealed],
        )?;
        advance(&tx, admission, offset)?;
        tx.commit()?;
        Ok(Some(packet))
    }

    pub fn gap(&self, admission: u64, first: u64) -> Result<Option<u64>> {
        if first == 0 {
            return Ok(None);
        }
        let last_lost = first - 1;
        let mut db = self.db();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let position = cursor(&tx, admission)?;
        if last_lost < position {
            return Ok(None);
        }
        if last_lost > position {
            tx.execute(
                "INSERT INTO gaps(admission,missing_from,first) VALUES(?1,?2,?3)",
                params![admission, position + 1, first],
            )?;
            advance(&tx, admission, last_lost)?;
            tx.commit()?;
            eprintln!(
                "local-relay: inbox offsets {} through {last_lost} expired before delivery; first available is {first}",
                position + 1
            );
        }
        Ok(Some(last_lost))
    }

    pub fn pending(&self, admission: u64) -> Result<Option<(u64, Vec<u8>)>> {
        self.db()
            .query_row(
                "SELECT offset,sealed FROM replies WHERE admission=?1 ORDER BY offset LIMIT 1",
                [admission],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
    }

    pub fn echoed(&self, admission: u64, offset: u64) -> Result<()> {
        self.db().execute(
            "DELETE FROM replies WHERE admission=?1 AND offset=?2",
            [admission, offset],
        )?;
        Ok(())
    }
}

fn cursor(db: &Connection, admission: u64) -> Result<u64> {
    Ok(db
        .query_row(
            "SELECT offset FROM cursors WHERE admission=?1",
            [admission],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0))
}

fn advance(db: &Connection, admission: u64, offset: u64) -> Result<()> {
    db.execute("INSERT INTO cursors VALUES(?1,?2) ON CONFLICT(admission) DO UPDATE SET offset=excluded.offset",
        [admission, offset])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reopened_store_scopes_cursors_gaps_and_pending_echoes_to_the_admission() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let open = || Store::open(dir.path(), "relay", "me", "alice", "work").unwrap();
        let db = open();
        let mut group = crate::test_group::Paired::new(dir.path(), "work", "me", 1);
        let one = group.seal(b"one");
        let four = group.seal(b"four");
        assert_eq!(db.keep(1, 2, b"out of order").unwrap(), None);
        assert_eq!(db.keep(1, 1, &one).unwrap(), Some(1));
        assert_eq!(db.keep(1, 1, &one).unwrap(), Some(1));
        assert_eq!(db.keep(1, 1, b"other").unwrap(), None);
        assert_eq!(db.gap(1, 4).unwrap(), Some(3));
        assert_eq!(db.gap(1, 4).unwrap(), Some(3));
        assert_eq!(db.keep(1, 4, &four).unwrap(), Some(4));
        drop(db);

        assert!(Store::open(dir.path(), "relay", "me", "bob", "work").is_err());
        let db = open();
        assert_eq!(db.position(1).unwrap(), 4);
        assert_eq!(db.position(2).unwrap(), 0);
        assert_eq!(db.pending(2).unwrap(), None);
        assert_eq!(
            group.read(false, db.pending(1).unwrap().into_iter().collect()),
            [(1, b"one".to_vec())]
        );
        db.echoed(1, 1).unwrap();
        assert_eq!(
            group.read(false, db.pending(1).unwrap().into_iter().collect()),
            [(4, b"four".to_vec())]
        );
        let lost: (u64, u64) = db
            .db()
            .query_row(
                "SELECT missing_from,first FROM gaps WHERE admission=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(lost, (2, 4));
    }
}
