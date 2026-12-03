// Transport recovery tests start at an already-paired admission. The enrollment
// tests exercise the ceremony independently, including validation of its proof.
use plexus_mls_endpoint::Endpoint;
use rusqlite::{Connection, params};
use std::path::Path;

pub struct Paired {
    pub device: Endpoint,
    host_reader: Vec<u8>,
    device_reader: Vec<u8>,
}

impl Paired {
    pub fn new(dir: &Path, name: &str, key: &str, admission: u64) -> Self {
        local_relay::pairing::issue(dir, name, key, "http://localhost:43117").unwrap();
        let db = Connection::open(dir.join("local.db")).unwrap();
        let (state, group): (Vec<u8>, Vec<u8>) = db
            .query_row("SELECT state, group_id FROM pairing", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let mut host = Endpoint::restore(&state).unwrap();
        let mut device = Endpoint::new(b"test device").unwrap();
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
            "UPDATE pairing SET state=?1, admission=?2, credential=x'01', secret=NULL",
            params![host_reader, admission],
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
