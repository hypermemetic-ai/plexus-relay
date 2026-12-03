//! Device policy is held on the machine. This activation is mounted only on
//! the machine-key loopback listener, never on a device or door connection.
use crate::store::Store;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use plexus_mls_endpoint::Endpoint;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

#[plexus::activation]
pub mod devices {
    use super::*;
    use std::sync::Arc;

    pub enum DeviceError {
        UnknownDevice,
        Storage,
    }

    pub struct Devices {
        db: Arc<Store>,
    }

    impl Devices {
        pub(crate) fn new(db: Arc<Store>) -> Self {
            Self { db }
        }

        /// Paired device identifiers for this destination.
        pub fn list(&self) -> Result<Vec<String>, DeviceError> {
            let db = self.db.db();
            let mut stmt = db
                .prepare("SELECT identity FROM device_pin JOIN pairing USING(admission)")
                .map_err(storage)?;
            stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))
                .map_err(storage)?
                .map(|id| Ok(format!("mls:{}", B64.encode(id.map_err(storage)?))))
                .collect()
        }

        /// Change the permission checked when a device starts or controls a terminal.
        pub fn watch_only(&self, device: String, enabled: bool) -> Result<(), DeviceError> {
            let id = identity(&device)?;
            let count = self
                .db
                .db()
                .execute(
                    "INSERT INTO device_policy(admission,watch_only)
                 SELECT admission,?1 FROM device_pin JOIN pairing USING(admission) WHERE identity=?2
                 ON CONFLICT(admission) DO UPDATE SET watch_only=excluded.watch_only",
                    params![enabled, id],
                )
                .map_err(storage)?;
            if count == 0 {
                return Err(DeviceError::UnknownDevice);
            }
            Ok(())
        }

        /// Commit the pinned leaf's removal and interrupt its live connection.
        pub async fn remove(&self, device: String) -> Result<(), DeviceError> {
            let id = identity(&device)?;
            let _posting = self.db.posting.write().await;
            self.db.remove_device(&id)?;
            self.db.removed.send_replace(());
            Ok(())
        }
    }
}

use devices::DeviceError;

fn storage(error: impl std::fmt::Display) -> DeviceError {
    eprintln!("local-relay: device policy: {error}");
    DeviceError::Storage
}

fn identity(device: &str) -> Result<Vec<u8>, DeviceError> {
    device
        .strip_prefix("mls:")
        .and_then(|id| B64.decode(id).ok())
        .ok_or(DeviceError::UnknownDevice)
}

impl Store {
    pub(crate) fn device_writable(
        &self,
        admission: u64,
        identity: &[u8],
    ) -> rusqlite::Result<Option<bool>> {
        self.db()
            .query_row(
                "SELECT NOT coalesce(watch_only,0) FROM device_pin JOIN pairing USING(admission)
             LEFT JOIN device_policy USING(admission) WHERE admission=?1 AND identity=?2",
                params![admission, identity],
                |r| r.get(0),
            )
            .optional()
    }

    fn remove_device(&self, identity: &[u8]) -> Result<(), DeviceError> {
        let mut db = self.db();
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let (admission, key, state): (u64, Vec<u8>, Vec<u8>) = tx.query_row(
            "SELECT admission,signing_key,state FROM device_pin JOIN pairing USING(admission) WHERE identity=?1",
            [identity], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).optional().map_err(storage)?.ok_or(DeviceError::UnknownDevice)?;
        let mut host = Endpoint::restore(&state).map_err(storage)?;
        let commit = host.remove(identity, &key).map_err(storage)?;
        host.acknowledge(&commit).map_err(storage)?;
        // RELAY-9 enrolls one leaf. Leave the credential with its owner and
        // disable the old admission, including previous-epoch MLS input.
        tx.execute(
            "UPDATE pairing SET state=?1,admission=NULL",
            [host.snapshot().map_err(storage)?],
        )
        .map_err(storage)?;
        for table in ["device_pin", "device_policy", "live_channel", "replies"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE admission=?1"),
                [admission],
            )
            .map_err(storage)?;
        }
        // Inbox offsets begin at one. Reserve zero for the machine-originated
        // removal so the existing durable post/retry path carries the commit.
        tx.execute(
            "INSERT INTO replies VALUES(?1,0,?2)",
            params![admission, commit],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{channel::PREFIX, test_group::Paired};
    use std::sync::Arc;

    #[tokio::test]
    async fn device_channels_cannot_reach_machine_administration() {
        let (near, far) = plexus::pair();
        let server = crate::paired_server(Default::default());
        tokio::spawn(server.serve_as(far, plexus::Caller::new("mls:dGVzdA")));
        let (conn, driver) = plexus::Connection::new(near, Some(crate::echo::HASH));
        tokio::spawn(driver);
        assert_eq!(
            conn.call("locus.sessions", serde_json::json!({}))
                .await
                .unwrap()
                .get(),
            "[]"
        );
        for method in ["list", "watch-only", "remove"] {
            let error = conn
                .call(&format!("devices.{method}"), serde_json::json!({}))
                .await
                .unwrap_err();
            assert_eq!(error.code(), Some("not-found"));
        }
    }

    #[tokio::test]
    async fn removal_retires_the_enrolled_leaf_and_keeps_its_commit_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let open =
            || Arc::new(Store::open(dir.path(), "service", "machine", "person", "work").unwrap());
        let store = open();
        let mut pair = Paired::new(dir.path(), "work", "machine", 1);
        let identity = b"test device";
        let id = format!("mls:{}", B64.encode(identity));
        // Exercise the RELAY-5 migration, using the MLS roster before trusting the pin.
        let handshake = [
            PREFIX,
            &[1],
            &[9; 16],
            &pair.device.signature_key(),
            identity,
        ]
        .concat();
        assert!(
            store
                .receive(1, 1, &pair.seal(&handshake))
                .unwrap()
                .unwrap()
                .is_some()
        );
        let owner = devices::Devices::new(store.clone());
        assert_eq!(owner.list().unwrap(), [id.clone()]);
        owner.watch_only(id.clone(), true).unwrap();
        assert_eq!(open().device_writable(1, identity).unwrap(), Some(false));
        owner.watch_only(id.clone(), false).unwrap();
        assert_eq!(store.device_writable(1, identity).unwrap(), Some(true));
        store.begin_channel(1, &[4; 16]).unwrap();
        let before = store.seal(1, b"before removal").unwrap();
        assert_eq!(pair.device.open(&before).unwrap(), b"before removal");
        let queued = pair.seal(&handshake);
        owner.remove(id.clone()).await.unwrap();
        assert!(owner.list().unwrap().is_empty());
        assert!(matches!(
            owner.watch_only(id, false),
            Err(DeviceError::UnknownDevice)
        ));
        drop(owner);
        drop(store);
        let store = open();
        assert!(store.channel_end(1).unwrap().is_none());
        let (offset, commit) = store.pending(1).unwrap().unwrap();
        assert_eq!(offset, 0);
        assert_eq!(open().pending(1).unwrap().unwrap().1, commit);

        // The removed endpoint may ignore the commit and continue sending
        // previous-epoch MLS messages. Neither fresh nor queued input dispatches.
        for (n, ciphertext) in [queued, pair.seal(&handshake), pair.seal(b"echo")]
            .into_iter()
            .enumerate()
        {
            assert!(matches!(
                store.receive(1, 2 + n as u64, &ciphertext).unwrap(),
                Some(None)
            ));
        }
        // Inspect the durable MLS state itself, independent of the RPC gate.
        let state: Vec<u8> = store
            .db()
            .query_row("SELECT state FROM pairing", [], |r| r.get(0))
            .unwrap();
        let after = Endpoint::restore(&state)
            .unwrap()
            .seal(b"after removal")
            .unwrap();
        assert!(pair.device.open(&after).is_err());
        store.echoed(1, offset).unwrap();
        assert!(store.pending(1).unwrap().is_none());
    }
}
