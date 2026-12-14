//! Device policy is held on the machine. This activation is mounted only on
//! the machine-key loopback listener, never on a device or door connection.
//!
//! A device is named by its key, `key:<lowercase hex>` of its MLS signature
//! key: the principal its sealed calls are served as.
use crate::{Group, store::storage};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use plexus_mls::rusqlite::{OptionalExtension, params};

#[plexus::activation]
pub mod devices {
    use super::*;
    use std::sync::Arc;

    pub enum DeviceError {
        UnknownDevice,
        Storage,
        InvalidMode,
        WatchOnly,
    }

    pub struct Devices {
        group: Arc<Group>,
    }

    impl Devices {
        pub(crate) fn new(group: Arc<Group>) -> Self {
            Self { group }
        }

        /// Paired device identifiers for this destination.
        pub fn list(&self) -> Result<Vec<String>, DeviceError> {
            let listed = self.group.read(|db| {
                let mut stmt = db.prepare("SELECT CASE WHEN p.name IS NULL THEN d.principal ELSE d.principal || char(9) || p.name END
                    FROM devices d LEFT JOIN device_passkeys p USING(principal) ORDER BY d.principal")?;
                stmt.query_map([], |r| r.get::<_, String>(0))?.collect()
            });
            listed.unwrap_or(Ok(Vec::new())).map_err(failed)
        }

        /// Machine-owner only. UTC, public device key, action and decision.
        pub fn audit(&self) -> Result<Vec<String>, DeviceError> {
            self.group.read(|db| {
                let mut stmt = db.prepare("SELECT strftime('%Y-%m-%dT%H:%M:%SZ',at,'unixepoch'),principal,action,outcome FROM device_events ORDER BY seq DESC LIMIT 512")?;
                stmt.query_map([], |r| Ok(format!("{}\t{}\t{}\t{}",r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))?.collect()
            }).unwrap_or(Ok(Vec::new())).map_err(failed)
        }

        /// Change the permission checked when a device starts or controls a terminal.
        pub fn watch_only(&self, device: String, enabled: bool) -> Result<(), DeviceError> {
            let principal = self.principal(&device)?;
            let count = self
                .group
                .read(|db| {
                    db.execute(
                        "UPDATE devices SET watch_only=?1 WHERE principal=?2",
                        params![enabled, principal],
                    )
                })
                .ok_or(DeviceError::UnknownDevice)?
                .map_err(failed)?;
            if count == 0 {
                return Err(DeviceError::UnknownDevice);
            }
            if enabled {
                self.group.desktop.grant.send_if_modified(|grant| {
                    if grant
                        .as_ref()
                        .is_some_and(|g| g.principal == principal && g.control)
                    {
                        *grant = None;
                        return true;
                    }
                    false
                });
            }
            Ok(())
        }

        /// Explicitly hand one item to the current desktop grantee.
        pub fn share(&self, device: String, kind: String, data: String) -> Result<(), DeviceError> {
            let principal = self.principal(&device)?;
            let held = self.group.desktop.grant.borrow();
            let grant = held
                .as_ref()
                .filter(|g| g.permits(&principal, false))
                .ok_or(DeviceError::UnknownDevice)?;
            if writable(&self.group, &principal).is_none() {
                return Err(DeviceError::UnknownDevice);
            }
            if !grant.shares.give(&kind, data) {
                return Err(DeviceError::InvalidMode);
            }
            Ok(())
        }

        /// The host has one shared screen. Granting another key ends the previous grant.
        pub fn desktop(&self, device: String, mode: String) -> Result<String, DeviceError> {
            use crate::desktop::Grant;
            let principal = self.principal(&device)?;
            let grants = &self.group.desktop.grant;
            let mut result = Err(DeviceError::UnknownDevice);
            grants.send_if_modified(|current| {
                let Some(can_write) = writable(&self.group, &principal) else {
                    return false;
                };
                if matches!(mode.as_str(), "admin" | "control") && !can_write {
                    result = Err(DeviceError::WatchOnly);
                    return false;
                }
                let mine = current.as_ref().filter(|g| g.permits(&principal, false));
                match mode.as_str() {
                    "status" => {
                        result = Ok(match mine {
                            Some(g) => g.mode(),
                            None => "off",
                        }
                        .into());
                        false
                    }
                    "off" => {
                        result = Ok(mode);
                        if mine.is_none() {
                            return false;
                        }
                        *current = None;
                        true
                    }
                    "view" | "control" | "admin" => {
                        *current = Some(Grant {
                            shares: Default::default(),
                            principal,
                            control: mode != "view",
                            until: (mode != "admin").then(|| {
                                tokio::time::Instant::now() + std::time::Duration::from_secs(900)
                            }),
                        });
                        result = Ok(mode);
                        true
                    }
                    _ => {
                        result = Err(DeviceError::InvalidMode);
                        false
                    }
                }
            });
            result
        }

        /// Commit the device's removal from the group and end its sessions.
        pub async fn remove(&self, device: String) -> Result<(), DeviceError> {
            let principal = self.principal(&device)?;
            let machine = self.group.machine().ok_or(DeviceError::UnknownDevice)?;
            // The commit is queued with the row's removal and posted before
            // anything sealed after it; the device's sessions end with it.
            let removed = machine.state().with(|keep| {
                let identity: Option<Vec<u8>> = keep
                    .transaction()
                    .query_row(
                        "SELECT identity FROM devices WHERE principal=?1",
                        [&principal],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(storage)?;
                let Some(identity) = identity else {
                    return Ok(false);
                };
                let key = key_of(&principal).ok_or_else(|| storage("a device row's key"))?;
                let listed = keep
                    .endpoint()
                    .members()
                    .is_ok_and(|m| m.iter().any(|m| m.signature_key == key));
                if listed {
                    keep.endpoint()
                        .remove(&identity, &key)
                        .map_err(|e| std::io::Error::other(format!("MLS: {e}")))?;
                }
                keep.transaction()
                    .execute("DELETE FROM devices WHERE principal=?1", [&principal])
                    .map_err(storage)?;
                keep.transaction()
                    .execute(
                        "DELETE FROM device_passkeys WHERE principal=?1",
                        [&principal],
                    )
                    .map_err(storage)?;
                keep.transaction()
                    .execute("INSERT OR IGNORE INTO local_approval_only VALUES(1)", [])
                    .map_err(storage)?;
                keep.transaction()
                    .execute("DELETE FROM join_approval", [])
                    .map_err(storage)?;
                Ok(true)
            });
            match removed {
                Ok(true) => {
                    self.group.desktop.grant.send_if_modified(|g| {
                        if g.as_ref().is_some_and(|v| v.principal == principal) {
                            *g = None;
                            return true;
                        }
                        false
                    });
                    Ok(())
                }
                Ok(false) => Err(DeviceError::UnknownDevice),
                Err(e) => Err(failed(e)),
            }
        }
    }

    impl Devices {
        /// A device as `relay devices` names it, or as an earlier build did
        /// (`mls:<base64url identity>`), as the key it is kept under.
        fn principal(&self, device: &str) -> Result<String, DeviceError> {
            let device = device.split_once('\t').map_or(device, |(key, _)| key);
            if !device.starts_with("key:") && !device.starts_with("mls:") {
                return self
                    .group
                    .read(|db| {
                        db.query_row(
                            "SELECT min(principal) FROM device_passkeys
                             WHERE name=?1 HAVING count(*)=1",
                            [device],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()
                    })
                    .ok_or(DeviceError::UnknownDevice)?
                    .map_err(failed)?
                    .ok_or(DeviceError::UnknownDevice);
            }
            if key_of(device).is_some() {
                return Ok(device.to_owned());
            }
            let identity = device
                .strip_prefix("mls:")
                .and_then(|id| B64.decode(id).ok())
                .ok_or(DeviceError::UnknownDevice)?;
            self.group
                .read(|db| {
                    db.query_row(
                        "SELECT principal FROM devices WHERE identity=?1",
                        [identity],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                })
                .ok_or(DeviceError::UnknownDevice)?
                .map_err(failed)?
                .ok_or(DeviceError::UnknownDevice)
        }
    }
}

use devices::DeviceError;

fn failed(error: impl std::fmt::Display) -> DeviceError {
    eprintln!("local-relay: device policy: {error}");
    DeviceError::Storage
}

/// The 32-byte key a `key:<64 lowercase hex>` principal names.
pub(crate) fn key_of(principal: &str) -> Option<[u8; 32]> {
    let hex = principal.strip_prefix("key:")?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut key = [0; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(key)
}

/// Whether a paired device may write: `None` for a key that is no device.
pub(crate) fn writable(group: &Group, principal: &str) -> Option<bool> {
    group
        .read(|db| {
            db.query_row(
                "SELECT NOT watch_only FROM devices WHERE principal=?1",
                [principal],
                |r| r.get(0),
            )
            .optional()
        })?
        .unwrap_or_else(|e| {
            eprintln!("local-relay: device policy: {e}");
            None
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        test_group::Paired,
        testing::{inbox, machine, outbox},
    };
    use plexus_mls::{endpoint::Endpoint, rusqlite::Connection, wire};
    use std::sync::Arc;

    #[test]
    fn audit_is_bounded_and_transactional() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::store::schema(&db).unwrap();
        db.execute("INSERT INTO devices VALUES('test',X'ff',0)", [])
            .unwrap();
        {
            let tx = db.transaction().unwrap();
            tx.execute("DELETE FROM devices", []).unwrap();
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM device_events", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        for _ in 0..520 {
            db.execute("UPDATE devices SET watch_only=NOT watch_only", [])
                .unwrap();
        }
        db.execute("DELETE FROM devices", []).unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM device_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 512);
        assert_eq!(
            db.query_row(
                "SELECT outcome FROM device_events ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "revoked"
        );
    }

    #[tokio::test]
    async fn device_channels_cannot_reach_machine_administration() {
        let (near, far) = plexus::pair();
        let server = crate::paired_server(Default::default());
        tokio::spawn(server.serve_as(far, plexus::Caller::new(format!("key:{}", "ab".repeat(32)))));
        let (conn, driver) = plexus::Connection::new(near, Some(crate::echo::HASH));
        tokio::spawn(driver);
        assert_eq!(
            conn.call("locus.sessions", serde_json::json!({}))
                .await
                .unwrap()
                .get(),
            "[]"
        );
        for method in ["share", "audit", "list", "watch-only", "desktop", "remove"] {
            let error = conn
                .call(&format!("devices.{method}"), serde_json::json!({}))
                .await
                .unwrap_err();
            assert_eq!(error.code(), Some("not-found"));
        }
    }

    fn held(dir: &std::path::Path) -> Arc<Group> {
        let group = Arc::new(Group::default());
        *group.lock() = Some((machine(dir), crate::store::connect(dir).unwrap()));
        group
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn removal_retires_the_enrolled_leaf_and_keeps_its_commit_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut pair = Paired::new(dir.path(), "work", "machine", 1);
        let identity = b"test device";
        let id = plexus_mls::principal(&pair.device.signature_key());
        // An earlier build's directory: its device is read from the group's roster.
        let group = held(dir.path());
        let owner = devices::Devices::new(group.clone());
        assert_eq!(owner.list().unwrap(), std::slice::from_ref(&id));
        let desktop = |mode: &str| owner.desktop(id.clone(), mode.into());
        assert_eq!(desktop("status").unwrap(), "off");
        assert_eq!(desktop("control").unwrap(), "control");
        assert_eq!(desktop("admin").unwrap(), "admin");
        assert_eq!(desktop("status").unwrap(), "admin");
        owner.watch_only(id.clone(), true).unwrap();
        assert!(matches!(desktop("admin"), Err(DeviceError::WatchOnly)));
        assert_eq!(desktop("status").unwrap(), "off");
        assert!(matches!(desktop("control"), Err(DeviceError::WatchOnly)));
        assert_eq!(desktop("view").unwrap(), "view");
        assert_eq!(writable(&group, &id), Some(false));
        owner.watch_only(id.clone(), false).unwrap();
        assert_eq!(writable(&group, &id), Some(true));
        // Its earlier name still finds it.
        owner
            .watch_only(format!("mls:{}", B64.encode(identity)), false)
            .unwrap();
        let machine = group.machine().unwrap();
        let (attached, posted) = inbox(&machine);
        let handshake = wire::open(&[9; 16], &pair.device.signature_key(), identity);
        assert_eq!(attached.keep(1, pair.seal(&handshake)).await.unwrap(), 1);
        let link = machine.accept().await.unwrap();
        assert_eq!(link.principal, id);
        let ready = outbox(&posted, 1).await.remove(0);
        assert!(matches!(
            wire::decode(&pair.device.open(&ready).unwrap()),
            Some(wire::Packet::Ready { .. })
        ));
        let queued = pair.seal(&handshake);
        owner.remove(id.clone()).await.unwrap();
        assert!(group.desktop.grant.borrow().is_none());
        assert!(matches!(
            desktop("control"),
            Err(DeviceError::UnknownDevice)
        ));
        assert!(owner.list().unwrap().is_empty());
        assert!(matches!(
            owner.watch_only(id.clone(), false),
            Err(DeviceError::UnknownDevice)
        ));
        // The commit goes first; the session's end, sealed after it, follows.
        let commit = outbox(&posted, 1).await.remove(0);
        assert!(
            pair.device.open(&commit).is_err(),
            "a commit, not a message"
        );
        drop((owner, attached, link, machine));
        drop(group);

        // Across a restart the commit is not posted again, and the removed
        // endpoint's previous-epoch messages, fresh or queued, open nothing.
        let group = held(dir.path());
        let machine = group.machine().unwrap();
        let (attached, posted) = inbox(&machine);
        for (n, ciphertext) in [queued, pair.seal(&handshake), pair.seal(b"echo")]
            .into_iter()
            .enumerate()
        {
            assert_eq!(
                attached.keep(2 + n as u64, ciphertext).await.unwrap(),
                2 + n as u64
            );
        }
        let none = tokio::time::timeout(std::time::Duration::from_millis(200), machine.accept());
        assert!(none.await.is_err(), "a removed key opened a session");
        assert!(
            posted
                .lock()
                .unwrap()
                .iter()
                .all(|bytes| bytes != &commit && pair.device.open(bytes).is_err())
        );
        // Inspect the durable group itself, independent of the RPC gate.
        let state: Vec<u8> = Connection::open(dir.path().join("mls.db"))
            .unwrap()
            .query_row("SELECT endpoint FROM mls", [], |r| r.get(0))
            .unwrap();
        let after = Endpoint::restore(&state)
            .unwrap()
            .seal(b"after removal")
            .unwrap();
        assert!(pair.device.open(&after).is_err());
    }
}
