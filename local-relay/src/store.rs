//! The daemon's own tables, kept in `mls.db` beside plexus-mls's group, cursor
//! and queue, so that an enrolment, a device's row and the offset that carried
//! them commit together (`plexus_mls::Keep::transaction`).
//!
//! A data directory an earlier build paired holds `local.db` instead: its
//! group, cursor and pending posts are imported once, at the first start
//! (`State::import`), and its devices are read by their keys from the group's
//! roster. Then `local.db` is marked moved and its copy of the group's keys
//! is erased: restored again (by deleting `mls.db`, or by the earlier build),
//! that stale state would seal with ratchet secrets already used.
use plexus_mls::{
    Keep, State,
    endpoint::Endpoint,
    rusqlite::{self, Connection, OpenFlags, OptionalExtension, params},
};
use std::{
    io,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The identity a fresh group's machine leaf carries.
pub(crate) const HOST: &[u8] = b"relay";
const FILE: &str = "mls.db";
const LEGACY: &str = "local.db";

pub(crate) fn schema(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS identity (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            relay TEXT NOT NULL, key TEXT NOT NULL, user TEXT NOT NULL, destination TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pairing (
            id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL, key TEXT NOT NULL,
            origin TEXT NOT NULL, group_id BLOB NOT NULL, mls_key BLOB NOT NULL,
            secret BLOB, expires INTEGER NOT NULL, credential BLOB
        );
        CREATE TABLE IF NOT EXISTS devices (
            principal TEXT PRIMARY KEY, identity BLOB NOT NULL, watch_only INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS manual_desktop (principal TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS device_events (
            seq INTEGER PRIMARY KEY, at INTEGER NOT NULL DEFAULT (unixepoch()),
            principal TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS bound_device_events AFTER INSERT ON device_events BEGIN
            DELETE FROM device_events WHERE seq <= NEW.seq - 512;
        END;
        CREATE TRIGGER IF NOT EXISTS record_device AFTER INSERT ON devices BEGIN
            INSERT INTO device_events(principal,action,outcome) VALUES (NEW.principal,'register','allowed');
        END;
        CREATE TRIGGER IF NOT EXISTS retire_device AFTER DELETE ON devices BEGIN
            INSERT INTO device_events(principal,action,outcome) VALUES (OLD.principal,'remove','revoked');
        END;
        CREATE TRIGGER IF NOT EXISTS permission_device AFTER UPDATE OF watch_only ON devices
        WHEN OLD.watch_only <> NEW.watch_only BEGIN
            INSERT INTO device_events(principal,action,outcome)
                VALUES (NEW.principal,'input',CASE WHEN NEW.watch_only THEN 'denied' ELSE 'allowed' END);
        END;
        CREATE TABLE IF NOT EXISTS gaps (missing_from INTEGER PRIMARY KEY, first INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS imported (singleton INTEGER PRIMARY KEY CHECK(singleton=1), at INTEGER NOT NULL);
        -- PASSKEY-4: the nonces issued, each used once; a first pairing
        -- waiting for a keystroke at the machine (`--confirm`).
        CREATE TABLE IF NOT EXISTS device_passkeys (
            principal TEXT PRIMARY KEY, name TEXT NOT NULL, credential_id BLOB UNIQUE NOT NULL,
            credential BLOB NOT NULL
        );
        -- A local owner can replace the paired default for one named admission.
        -- An explicit withdrawal or temporary grant always supersedes this choice.
        CREATE TABLE IF NOT EXISTS desktop_choices (
            principal TEXT PRIMARY KEY, credential_id BLOB NOT NULL,
            control INTEGER NOT NULL CHECK(control IN(0,1))
        );
        CREATE TRIGGER IF NOT EXISTS withdraw_desktop AFTER INSERT ON manual_desktop BEGIN
            DELETE FROM desktop_choices WHERE principal=NEW.principal;
        END;
        CREATE TRIGGER IF NOT EXISTS forget_desktop AFTER DELETE ON devices BEGIN
            DELETE FROM desktop_choices WHERE principal=OLD.principal;
        END;
        CREATE TABLE IF NOT EXISTS hardware_only (singleton INTEGER PRIMARY KEY CHECK(singleton=1));
        CREATE TABLE IF NOT EXISTS local_approval_only (singleton INTEGER PRIMARY KEY CHECK(singleton=1));
        CREATE TABLE IF NOT EXISTS join_approval (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), secret BLOB NOT NULL,
            credentials TEXT NOT NULL, expires INTEGER NOT NULL, group_id BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS join_nonces (
            nonce BLOB PRIMARY KEY, device_key BLOB NOT NULL, identity BLOB NOT NULL, expires INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pending_pairing (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity BLOB NOT NULL,
            device_key BLOB NOT NULL, key_package BLOB NOT NULL, credential BLOB NOT NULL,
            fingerprint TEXT NOT NULL, expires INTEGER NOT NULL
        );",
    )
}

pub(crate) fn storage(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{FILE}: {error}"))
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `mls.db` as a second connection: the daemon's reads, and an invitation
/// written while another process holds the group.
pub(crate) fn connect(dir: &Path) -> io::Result<Connection> {
    let db = Connection::open_with_flags(
        dir.join(FILE),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(storage)?;
    schema(&db).map_err(storage)?;
    Ok(db)
}

/// This directory's group: kept in `mls.db`, else imported from an earlier
/// build's `local.db`, else (with `create`) a fresh machine with no group yet,
/// else `None`. `TimedOut` when another process holds it past `wait`.
pub(crate) fn open(dir: &Path, wait: Duration, create: bool) -> io::Result<Option<State>> {
    let state = match State::open_within(dir, wait) {
        Ok(state) => state,
        Err(e) if e.kind() == io::ErrorKind::NotFound => match legacy_group(dir)? {
            Some((snapshot, admission, position)) => {
                match State::import(dir, &snapshot, admission, position) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        State::open_within(dir, wait)?
                    }
                    imported => imported?,
                }
            }
            None if create => {
                let fresh =
                    Endpoint::new(HOST).map_err(|e| io::Error::other(format!("MLS: {e}")))?;
                match State::create(dir, &fresh) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        State::open_within(dir, wait)?
                    }
                    created => created?,
                }
            }
            None => return Ok(None),
        },
        Err(e) => return Err(e),
    };
    state.with(|keep| {
        schema(keep.transaction()).map_err(storage)?;
        upgrade(keep, dir)?;
        forget_seed(keep)
    })?;
    retire_legacy(dir)?;
    Ok(Some(state))
}

/// PASSKEY-4's build kept the seed its MLS key was made from (`signer`), to
/// sign a joining device's challenge. The endpoint signs with that key itself
/// now (`sign_labeled`, PASSKEY-5), for a machine paired by any build, so the
/// copy goes: overwritten, then its table dropped. The key it made stays the
/// endpoint's, so the card and every signature a device checks are the same.
fn forget_seed(keep: &mut Keep<'_>) -> io::Result<()> {
    let tx = keep.transaction();
    let kept: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='signer')",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if kept {
        tx.execute_batch("UPDATE signer SET seed=zeroblob(32); DROP TABLE signer;")
            .map_err(storage)?;
    }
    Ok(())
}

/// After the import has committed: `local.db` is marked moved, so it is
/// never imported again, and its group state is erased.
fn retire_legacy(dir: &Path) -> io::Result<()> {
    let Some(db) = legacy(dir)? else {
        return Ok(());
    };
    db.execute_batch(
        "PRAGMA secure_delete=ON;
         BEGIN IMMEDIATE;
         CREATE TABLE moved (at INTEGER NOT NULL, place TEXT NOT NULL);
         INSERT INTO moved VALUES(unixepoch(), 'mls.db');
         UPDATE pairing SET state=x'';
         COMMIT;",
    )
    .map_err(old)
}

/// The directory belongs to one relay, machine key, person and destination.
pub(crate) fn check_identity(
    state: &State,
    relay: &str,
    key: &str,
    user: &str,
    destination: &str,
) -> io::Result<()> {
    let matches = state.with(|keep| {
        let tx = keep.transaction();
        tx.execute(
            "INSERT INTO identity VALUES(1, ?1, ?2, ?3, ?4) ON CONFLICT(singleton) DO NOTHING",
            params![relay, key, user, destination],
        )
        .map_err(storage)?;
        tx.query_row(
            "SELECT relay=?1 AND key=?2 AND user=?3 AND destination=?4
             AND NOT EXISTS(SELECT 1 FROM pairing WHERE key!=?2 OR name!=?4)
             FROM identity WHERE singleton=1",
            params![relay, key, user, destination],
            |r| r.get::<_, bool>(0),
        )
        .map_err(storage)
    })?;
    if !matches {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "this data directory belongs to another relay, key, person or destination",
        ));
    }
    Ok(())
}

fn legacy(dir: &Path) -> io::Result<Option<Connection>> {
    let file = dir.join(LEGACY);
    if !file.exists() {
        return Ok(None);
    }
    let db = Connection::open_with_flags(
        file,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| io::Error::other(format!("{LEGACY}: {e}")))?;
    // An earlier build's, and not yet moved.
    let paired: bool = db
        .query_row(
            "SELECT count(*)=2 AND NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='moved')
             FROM sqlite_schema WHERE type='table' AND name IN ('pairing','cursors')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| io::Error::other(format!("{LEGACY}: {e}")))?;
    Ok(paired.then_some(db))
}

fn old(error: rusqlite::Error) -> io::Error {
    io::Error::other(format!("{LEGACY}: {error}"))
}

/// The admission an earlier build served last: its pairing's, or (after a
/// removal cleared that) the latest it kept a cursor for.
fn legacy_admission(db: &Connection) -> rusqlite::Result<Option<u64>> {
    db.query_row(
        "SELECT coalesce((SELECT admission FROM pairing), (SELECT max(admission) FROM cursors))",
        [],
        |r| r.get(0),
    )
}

/// An earlier build's group, its relay admission and the last offset it kept.
/// A group's snapshot, its relay admission, and the last offset kept.
type Legacy = (Vec<u8>, Option<u64>, u64);

fn legacy_group(dir: &Path) -> io::Result<Option<Legacy>> {
    let Some(db) = legacy(dir)? else {
        return Ok(None);
    };
    let Some(snapshot) = db
        .query_row("SELECT state FROM pairing", [], |r| r.get::<_, Vec<u8>>(0))
        .optional()
        .map_err(old)?
    else {
        return Ok(None);
    };
    let admission = legacy_admission(&db).map_err(old)?;
    let position = match admission {
        Some(a) => db
            .query_row("SELECT offset FROM cursors WHERE admission=?1", [a], |r| {
                r.get(0)
            })
            .optional()
            .map_err(old)?
            .unwrap_or(0),
        None => 0,
    };
    Ok(Some((snapshot, admission, position)))
}

/// Once, in the transaction that marks it done: an earlier build's identity,
/// invitation, devices and pending posts, read from `local.db`.
///
/// A device that build stored as `mls:<identity>` is found in the group's
/// roster (its pinned key, or, for a pairing too old to have pinned one, the
/// one leaf that is not the machine's) and keeps its permission. What waited
/// to be posted (a reply, a removal's commit, a session's end) is queued in
/// the order it would have gone.
fn upgrade(keep: &mut Keep<'_>, dir: &Path) -> io::Result<()> {
    let done: bool = keep
        .transaction()
        .query_row("SELECT EXISTS(SELECT 1 FROM imported)", [], |r| r.get(0))
        .map_err(storage)?;
    if done {
        return Ok(());
    }
    if let Some(db) = legacy(dir)? {
        import_rows(keep, &db).map_err(old)?;
    }
    keep.transaction()
        .execute("INSERT INTO imported VALUES(1, ?1)", [now()])
        .map_err(storage)?;
    Ok(())
}

/// An error of the group's, in the rusqlite error the import is written in.
fn queued(error: io::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(error))
}

fn import_rows(keep: &mut Keep<'_>, db: &Connection) -> rusqlite::Result<()> {
    let me = keep.endpoint().signature_key();
    let tx = keep.transaction();
    if let Some((relay, key, user, destination)) = db
        .query_row("SELECT relay,key,user,destination FROM identity", [], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .optional()?
    {
        tx.execute(
            "INSERT OR IGNORE INTO identity VALUES(1,?1,?2,?3,?4)",
            params![relay, key, user, destination],
        )?;
    }
    let pairing = db
        .query_row(
            "SELECT name,key,origin,group_id,secret,expires,credential,admission FROM pairing",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, u64>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                    r.get::<_, Option<u64>>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((name, key, origin, group, secret, expires, credential, enrolled)) = pairing else {
        return Ok(());
    };
    tx.execute(
        "INSERT OR IGNORE INTO pairing(id,name,key,origin,group_id,mls_key,secret,expires,credential)
         VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8)",
        params![name, key, origin, group, &me[..], secret, expires, credential],
    )?;
    // The device of the admission it was enrolled on (none after a removal).
    if let Some(admission) = enrolled {
        let pin = db
            .query_row(
                "SELECT identity,signing_key FROM device_pin WHERE admission=?1",
                [admission],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        let watch_only = db
            .query_row(
                "SELECT watch_only FROM device_policy WHERE admission=?1",
                [admission],
                |r| r.get::<_, bool>(0),
            )
            .optional()?
            .unwrap_or(false);
        let roster = keep.endpoint().members().unwrap_or_default();
        let tx = keep.transaction();
        for member in roster.iter().filter(|m| m.signature_key != me) {
            if pin
                .as_ref()
                .is_some_and(|(id, k)| *id != member.identity || k[..] != member.signature_key)
            {
                continue;
            }
            tx.execute(
                "INSERT OR IGNORE INTO devices(principal,identity,watch_only) VALUES(?1,?2,?3)",
                params![
                    plexus_mls::principal(&member.signature_key),
                    member.identity,
                    watch_only
                ],
            )?;
        }
    }
    // What waited to be posted, for the admission that was served.
    if let Some(admission) = legacy_admission(db)? {
        let mut gaps = db.prepare("SELECT missing_from,first FROM gaps WHERE admission=?1")?;
        for row in gaps.query_map([admission], |r| {
            Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?))
        })? {
            let (from, first) = row?;
            keep.transaction()
                .execute("INSERT OR IGNORE INTO gaps VALUES(?1,?2)", [from, first])?;
        }
        let mut replies =
            db.prepare("SELECT sealed FROM replies WHERE admission=?1 ORDER BY offset")?;
        for sealed in replies.query_map([admission], |r| r.get::<_, Vec<u8>>(0))? {
            keep.post(&sealed?).map_err(queued)?;
        }
        let live = db
            .query_row(
                "SELECT session,ended FROM live_channel WHERE admission=?1",
                [admission],
                |r| Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)),
            )
            .optional()?;
        match live {
            Some((_, Some(sealed))) => keep.post(&sealed),
            Some((id, None)) => keep.seal(&plexus_mls::wire::envelope(
                plexus_mls::wire::ENDED,
                &id,
                &[],
            )),
            None => Ok(()),
        }
        .map_err(queued)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        test_group::{Paired, queued},
        testing::{inbox, machine, outbox},
    };
    use plexus_mls::{OPEN_WAIT, wire};

    /// An earlier build's directory, mid-flight: a reply not yet echoed and a
    /// session not yet ended. Both go out once, in order, and nothing is
    /// imported a second time.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_earlier_store_is_imported_once_with_its_device_policy_and_pending_posts() {
        let dir = tempfile::tempdir().unwrap();
        let mut pair = Paired::new(dir.path(), "work", "machine", 1);
        let old = Connection::open(dir.path().join(LEGACY)).unwrap();
        old.execute_batch(
            "INSERT INTO identity VALUES(1,'relay','machine','person','work');
             INSERT INTO cursors VALUES(1,3);
             INSERT INTO device_policy VALUES(1,1);
             INSERT INTO replies VALUES(1,3,x'7265706c79');
             INSERT INTO live_channel VALUES(1,x'0102030405060708090a0b0c0d0e0f10',NULL);",
        )
        .unwrap();
        drop(old);

        let state = open(dir.path(), OPEN_WAIT, false).unwrap().unwrap();
        assert_eq!(state.position().unwrap(), 3);
        assert!(check_identity(&state, "relay", "machine", "someone else", "work").is_err());
        check_identity(&state, "relay", "machine", "person", "work").unwrap();
        let queue = queued(dir.path());
        assert_eq!(queue.len(), 2);
        assert_eq!(queue[0], b"reply");
        let id: wire::Id = *b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10";
        assert_eq!(
            pair.device.open(&queue[1]).unwrap(),
            wire::envelope(wire::ENDED, &id, &[])
        );
        let db = connect(dir.path()).unwrap();
        let device = plexus_mls::principal(&pair.device.signature_key());
        let row: (String, bool) = db
            .query_row("SELECT principal, watch_only FROM devices", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(row, (device, true));
        // The earlier store is marked moved and holds no keys any more.
        let old = Connection::open(dir.path().join(LEGACY)).unwrap();
        let erased: bool = old
            .query_row(
                "SELECT length(state)=0 AND EXISTS(SELECT 1 FROM moved) FROM pairing",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(erased);
        drop(state);

        // Reopened, the machine posts the queue once and opens the device's
        // next message as the text API, with nothing imported again.
        let machine = machine(dir.path());
        let (attached, posted) = inbox(&machine);
        assert_eq!(outbox(&posted, 2).await, queue);
        assert_eq!(attached.keep(4, pair.seal(b"after")).await.unwrap(), 4);
        let reply = outbox(&posted, 1).await.remove(0);
        assert_eq!(pair.device.open(&reply).unwrap(), b"after");
        assert!(queued(dir.path()).is_empty());
        let rows: u32 = db
            .query_row("SELECT count(*) FROM devices", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
        drop((attached, machine, db));

        // With `mls.db` gone, nothing is imported from the moved store again.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        for file in ["mls.db", "mls.db-wal", "mls.db-shm"] {
            let _ = std::fs::remove_file(dir.path().join(file));
        }
        assert!(open(dir.path(), OPEN_WAIT, false).unwrap().is_none());
    }
}
