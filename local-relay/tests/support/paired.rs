// Transport recovery tests start at an already-paired admission. The enrollment
// tests exercise the ceremony independently, including validation of its proof.
//
// The directory is written as the build before plexus-mls left it (RELAY-5 to
// RELAY-12): `local.db`, its group in `pairing.state`, no `device_pin`. The
// daemon imports it at its first start, so every test that starts from here
// also checks that a device paired before connects with no pairing again.
#![allow(dead_code)]
use plexus_mls_endpoint::Endpoint;
use rusqlite::{Connection, params};
use std::path::Path;

/// The earlier build's `local.db` schema, as it created it.
pub const LEGACY_SCHEMA: &str = "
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
    );
    CREATE TABLE IF NOT EXISTS pairing (
        id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL, key TEXT NOT NULL,
        origin TEXT NOT NULL, group_id BLOB NOT NULL, state BLOB NOT NULL,
        secret BLOB, expires INTEGER NOT NULL, credential BLOB, admission INTEGER
    );
    CREATE TABLE IF NOT EXISTS device_pin (
        admission INTEGER PRIMARY KEY, identity BLOB NOT NULL, signing_key BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS device_policy (
        admission INTEGER PRIMARY KEY, watch_only INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS live_channel (
        admission INTEGER PRIMARY KEY, session BLOB NOT NULL, ended BLOB
    );
    CREATE TABLE IF NOT EXISTS replies (
        admission INTEGER NOT NULL, offset INTEGER NOT NULL, sealed BLOB NOT NULL,
        PRIMARY KEY(admission, offset)
    );";

pub struct Paired {
    pub device: Endpoint,
    host_reader: Vec<u8>,
    device_reader: Vec<u8>,
}

impl Paired {
    pub fn new(dir: &Path, name: &str, key: &str, admission: u64) -> Self {
        Self::with_device(
            dir,
            name,
            key,
            admission,
            Endpoint::new(b"test device").unwrap(),
        )
    }

    pub fn with_device(
        dir: &Path,
        name: &str,
        key: &str,
        admission: u64,
        mut device: Endpoint,
    ) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let db = Connection::open(dir.join("local.db")).unwrap();
        db.execute_batch(LEGACY_SCHEMA).unwrap();
        let group = b"a group an earlier build paired".to_vec();
        let mut host = Endpoint::new(b"relay").unwrap();

        let welcome = host
            .invite_destination(
                &group,
                b"test device",
                &device.signature_key(),
                &device.key_package().unwrap(),
            )
            .unwrap();
        device
            .join_destination(&group, b"relay", &host.signature_key(), &welcome)
            .unwrap();
        host.acknowledge(&welcome).unwrap();
        let host_reader = host.snapshot().unwrap();
        db.execute(
            "INSERT INTO pairing(id,name,key,origin,group_id,state,secret,expires,credential,admission)
             VALUES(1,?1,?2,'http://localhost:43117',?3,?4,NULL,0,x'01',?5)",
            params![name, key, group, host_reader, admission],
        )
        .unwrap();
        Self {
            host_reader,
            device_reader: device.snapshot().unwrap(),
            device,
        }
    }

    pub fn seal(&mut self, data: &[u8]) -> Vec<u8> {
        let msg = self.device.seal(data).unwrap();
        self.device.acknowledge(&msg).unwrap();
        msg
    }

    pub fn read(&self, inbox: bool, rows: Vec<(u64, Vec<u8>)>) -> Vec<(u64, Vec<u8>)> {
        let mut reader = Endpoint::restore(if inbox {
            &self.host_reader
        } else {
            &self.device_reader
        })
        .unwrap();
        rows.into_iter()
            .map(|(off, sealed)| (off, reader.open_at(&sealed, off).unwrap()))
            .collect()
    }
}

/// The last inbox offset the daemon kept (0 before its group is opened).
pub fn position(dir: &Path) -> u64 {
    let Ok(db) = Connection::open_with_flags(
        dir.join("mls.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    ) else {
        return 0;
    };
    db.query_row("SELECT position FROM mls", [], |r| r.get(0))
        .unwrap_or(0)
}

/// What waits in the daemon's queue to be posted, in order.
pub fn queued(dir: &Path) -> Vec<Vec<u8>> {
    let db = Connection::open(dir.join("mls.db")).unwrap();
    let mut rows = db
        .prepare("SELECT bytes FROM outgoing ORDER BY seq")
        .unwrap();
    rows.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}
