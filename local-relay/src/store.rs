//! The receive cursor and Echo's pending writes survive either process restarting.
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, Result, params};

pub(crate) struct Store(Mutex<Connection>);

impl Store {
    pub fn open(
        dir: &Path,
        relay: &str,
        key: &str,
        user: &str,
        destination: &str,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let db = Connection::open(dir.join("local.db")).map_err(std::io::Error::other)?;
        let matches =
            Self::initialize(&db, relay, key, user, destination).map_err(std::io::Error::other)?;
        if !matches {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "local.db belongs to another relay, key, person or destination",
            ));
        }
        Ok(Self(Mutex::new(db)))
    }

    fn initialize(
        db: &Connection,
        relay: &str,
        key: &str,
        user: &str,
        destination: &str,
    ) -> Result<bool> {
        db.execute_batch("
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS identity (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                relay TEXT NOT NULL, key TEXT NOT NULL, user TEXT NOT NULL, destination TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cursors (admission INTEGER PRIMARY KEY, offset INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS entries (
                admission INTEGER NOT NULL, offset INTEGER NOT NULL, sealed BLOB NOT NULL,
                echoed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(admission, offset)
            );
            CREATE INDEX IF NOT EXISTS pending ON entries(admission, offset) WHERE echoed=0;
            CREATE TABLE IF NOT EXISTS gaps (
                admission INTEGER NOT NULL, missing_from INTEGER NOT NULL, first INTEGER NOT NULL,
                PRIMARY KEY(admission, missing_from)
            );")?;
        db.execute(
            "INSERT INTO identity VALUES(1, ?1, ?2, ?3, ?4) ON CONFLICT(singleton) DO NOTHING",
            params![relay, key, user, destination],
        )?;
        db.query_row(
            "SELECT relay=?1 AND key=?2 AND user=?3 AND destination=?4 FROM identity WHERE singleton=1",
            params![relay, key, user, destination], |row| row.get(0))
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().expect("local store lock poisoned")
    }

    pub fn position(&self, admission: u64) -> Result<u64> {
        cursor(&self.db(), admission)
    }

    pub fn keep(&self, admission: u64, offset: u64, sealed: &[u8]) -> Result<Option<u64>> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let position = cursor(&tx, admission)?;
        if offset <= position {
            let same = tx
                .query_row(
                    "SELECT sealed=?3 FROM entries WHERE admission=?1 AND offset=?2",
                    params![admission, offset, sealed],
                    |r| r.get::<_, bool>(0),
                )
                .optional()?;
            return Ok((same == Some(true)).then_some(offset));
        }
        if position.checked_add(1) != Some(offset) {
            return Ok(None);
        }
        // The presence of this row is both the received entry and the work Echo owes.
        tx.execute(
            "INSERT INTO entries(admission,offset,sealed) VALUES(?1,?2,?3)",
            params![admission, offset, sealed],
        )?;
        advance(&tx, admission, offset)?;
        tx.commit()?;
        Ok(Some(offset))
    }

    pub fn gap(&self, admission: u64, first: u64) -> Result<Option<u64>> {
        if first == 0 {
            return Ok(None);
        }
        let last_lost = first - 1;
        let mut db = self.db();
        let tx = db.transaction()?;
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
        self.db().query_row(
            "SELECT offset,sealed FROM entries WHERE admission=?1 AND echoed=0 ORDER BY offset LIMIT 1",
            [admission], |row| Ok((row.get(0)?, row.get(1)?))).optional()
    }

    pub fn echoed(&self, admission: u64, offset: u64) -> Result<()> {
        self.db().execute(
            "UPDATE entries SET echoed=1 WHERE admission=?1 AND offset=?2",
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
        assert_eq!(db.keep(1, 2, b"out of order").unwrap(), None);
        assert_eq!(db.keep(1, 1, b"one").unwrap(), Some(1));
        assert_eq!(db.keep(1, 1, b"one").unwrap(), Some(1));
        assert_eq!(db.keep(1, 1, b"other").unwrap(), None);
        assert_eq!(db.gap(1, 4).unwrap(), Some(3));
        assert_eq!(db.gap(1, 4).unwrap(), Some(3));
        assert_eq!(db.keep(1, 4, b"four").unwrap(), Some(4));
        drop(db);

        assert!(Store::open(dir.path(), "relay", "me", "bob", "work").is_err());
        let db = open();
        assert_eq!(db.position(1).unwrap(), 4);
        assert_eq!(db.position(2).unwrap(), 0);
        assert_eq!(db.pending(2).unwrap(), None);
        assert_eq!(db.pending(1).unwrap(), Some((1, b"one".to_vec())));
        db.echoed(1, 1).unwrap();
        assert_eq!(db.pending(1).unwrap(), Some((4, b"four".to_vec())));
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
