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

        /// Hold a desktop-only, mutually pinned agent lease until cancellation.
        pub async fn axon(
            &self,
            key: String,
            rights: String,
        ) -> Result<impl futures::Stream<Item = String>, DeviceError> {
            crate::agent_desktop::open(self.group.desktop.clone(), key, rights).await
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
            let changed = self
                .group
                .read(|db| {
                    db.query_row(
                        "UPDATE devices SET watch_only=?1
                    WHERE principal=?2 AND watch_only<>?1
                    RETURNING NOT EXISTS(SELECT 1 FROM manual_desktop WHERE principal=?2)",
                        params![enabled, principal],
                        |r| r.get::<_, bool>(0),
                    )
                    .optional()
                    .and_then(|changed| {
                        if changed.is_some() {
                            self.group.retire(&principal);
                            return Ok(changed);
                        }
                        db.query_row(
                            "SELECT 1 FROM devices WHERE principal=?1",
                            [&principal],
                            |_| Ok(None),
                        )
                    })
                })
                .ok_or(DeviceError::UnknownDevice)?
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => DeviceError::UnknownDevice,
                    _ => failed(e),
                })?;
            if let Some(automatic) = changed {
                // Fresh sessions re-evaluate the local limit. A manual veto
                // remains effective, and no-op edits must not drop a session.
                if enabled {
                    self.group.screen(&principal).revoke(&principal, true)
                }
                if automatic && self.group.paired_desktop.get().is_some() {
                    self.group
                        .screens
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&principal);
                }
            }
            Ok(())
        }

        /// Explicitly hand one item to the current desktop grantee.
        pub fn share(&self, device: String, kind: String, data: String) -> Result<(), DeviceError> {
            let principal = self.principal(&device)?;
            self.group
                .screen(&principal)
                .share(&principal, kind, data, || writable(&self.group, &principal))
                .map_err(desktop_error)
        }

        /// The machine owner can remember a limit for one named, paired browser.
        /// Temporary grants and explicit withdrawals disable automatic access on restart.
        pub fn desktop(&self, device: String, mode: String) -> Result<String, DeviceError> {
            let principal = self.principal(&device)?;
            let policy = self.group.screen(&principal);
            use plexus_desktop::AccessError;
            policy
                .access_checked(principal.clone(), mode.clone(), || match mode.as_str() {
                    "remember-control" | "remember-view" => {
                        if self.group.paired_desktop.get().is_none() || principal != device {
                            return Err(AccessError::InvalidMode);
                        }
                        self.remember(&principal, mode == "remember-control")
                    }
                    "off" | "view" | "control" | "admin" => {
                        let can_write =
                            writable(&self.group, &principal).ok_or(AccessError::UnknownDevice)?;
                        if !can_write && matches!(mode.as_str(), "control" | "admin") {
                            return Err(AccessError::WatchOnly);
                        }
                        if !self.group.manual_desktop(&principal) {
                            return Err(AccessError::Storage);
                        }
                        Ok(can_write)
                    }
                    _ => writable(&self.group, &principal).ok_or(AccessError::UnknownDevice),
                })
                .map_err(desktop_error)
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
                    self.group.retire(&principal);
                    self.group.desktop.revoke(&principal, false);
                    if let Some(policy) = self
                        .group
                        .screens
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&principal)
                    {
                        policy.revoke(&principal, false);
                    }
                    Ok(())
                }
                Ok(false) => Err(DeviceError::UnknownDevice),
                Err(e) => Err(failed(e)),
            }
        }
    }

    impl Devices {
        // Recheck the exact credential and local access before modifying either
        // table. A failed, unknown or watch-only request keeps the old decision.
        fn remember(
            &self,
            principal: &str,
            control: bool,
        ) -> Result<bool, plexus_desktop::AccessError> {
            use plexus_desktop::AccessError;
            use plexus_mls::rusqlite::{Transaction, TransactionBehavior};
            self.group.read(|db| {
                // The MLS writer can commit on another connection. Reserve
                // the write before reading permissions, so we wait for that
                // commit and cannot try to promote a stale WAL snapshot.
                let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
                let writable = tx
                    .query_row(
                        "SELECT NOT d.watch_only FROM devices d JOIN device_passkeys USING(principal)
                         WHERE principal=?1", [principal], |r| r.get::<_, bool>(0)
                    ).optional()?;
                let Some(writable) = writable else {return Ok(Err(AccessError::UnknownDevice))};
                if control && !writable {
                    return Ok(Err(AccessError::WatchOnly));
                }
                tx.execute("DELETE FROM manual_desktop WHERE principal=?1", [principal])?;
                tx.execute(
                    "INSERT OR REPLACE INTO desktop_choices
                     SELECT principal, credential_id, ?2 FROM device_passkeys WHERE principal=?1",
                    params![principal,control],
                )?;
                tx.execute("INSERT INTO device_events(principal,action,outcome)
                            VALUES(?1,'desktop',?2)", [principal, if control {"control"} else {"view"}])?;
                tx.commit()?;
                Ok(Ok(writable))
            }).ok_or(AccessError::UnknownDevice)?.map_err(|_|AccessError::Storage)?
        }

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
    eprintln!("locus: device policy: {error}");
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
            eprintln!("locus: device policy: {e}");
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
            conn.call("dispatch.sessions", serde_json::json!({}))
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
    async fn automatic_desktop_is_named_and_local_override_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let pair = Paired::new(dir.path(), "work", "machine", 1);
        let id = plexus_mls::principal(&pair.device.signature_key());
        {
            let group = held(dir.path());
            group.paired_desktop.set(true).unwrap();
            let owner = devices::Devices::new(group.clone());
            assert_eq!(owner.desktop(id.clone(), "status".into()).unwrap(), "off");
            group
                .read(|db| {
                    db.execute(
                        "INSERT INTO device_passkeys VALUES(?1,'local',X'01',X'02')",
                        [&id],
                    )
                })
                .unwrap()
                .unwrap();
        }
        for (limit, expected) in [(false, "view"), (true, "control"), (true, "off")] {
            let group = held(dir.path());
            group.paired_desktop.set(limit).unwrap();
            let owner = devices::Devices::new(group.clone());
            assert_eq!(
                owner.desktop(id.clone(), "status".into()).unwrap(),
                expected
            );
            if expected == "control" {
                owner.watch_only(id.clone(), true).unwrap();
                assert_eq!(owner.desktop(id.clone(), "status".into()).unwrap(), "view");
                owner.watch_only(id.clone(), false).unwrap();
                assert_eq!(
                    owner.desktop(id.clone(), "status".into()).unwrap(),
                    "control"
                );
                owner.desktop(id.clone(), "off".into()).unwrap();
                assert_eq!(owner.desktop(id.clone(), "status".into()).unwrap(), "off");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remembered_desktop_belongs_to_one_named_admission_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let pair = Paired::new(dir.path(), "work", "machine", 1);
        let id = plexus_mls::principal(&pair.device.signature_key());
        let second = format!("key:{}", "ab".repeat(32));
        let restart = |enabled| {
            let group = held(dir.path());
            if enabled {
                group.paired_desktop.set(false).unwrap();
            }
            (group.clone(), devices::Devices::new(group))
        };
        let change = |owner: &devices::Devices, mode: &str| owner.desktop(id.clone(), mode.into());
        {
            let (group, owner) = restart(true);
            assert!(matches!(
                change(&owner, "remember-control"),
                Err(DeviceError::UnknownDevice)
            ));
            group.read(|db| {
                db.execute("INSERT INTO devices VALUES(?1, X'0a',0)",[&second])?;
                db.execute("INSERT INTO device_passkeys VALUES(?1,'first',X'01',X'02'),(?2,'second',X'02',X'03')",params![id, second])
            }).unwrap().unwrap();
            // An owner must name the exact key, never a mutable label.
            assert!(matches!(
                owner.desktop("first".into(), "remember-control".into()),
                Err(DeviceError::InvalidMode)
            ));
            assert_eq!(change(&owner, "off").unwrap(), "off");
            assert_eq!(change(&owner, "remember-control").unwrap(), "control");
            assert_eq!(change(&owner, "status").unwrap(), "control");
            assert_eq!(
                owner.desktop(second.clone(), "status".into()).unwrap(),
                "view"
            );
        }
        {
            let (_, owner) = restart(false);
            assert_eq!(change(&owner, "status").unwrap(), "off");
            assert!(matches!(
                change(&owner, "remember-control"),
                Err(DeviceError::InvalidMode)
            ));
        }
        {
            let (group, owner) = restart(true);
            assert_eq!(change(&owner, "status").unwrap(), "control");
            assert_eq!(
                owner.desktop(second.clone(), "status".into()).unwrap(),
                "view"
            );
            owner.watch_only(id.clone(), true).unwrap();
            assert_eq!(change(&owner, "status").unwrap(), "view");
            assert!(matches!(
                change(&owner, "remember-control"),
                Err(DeviceError::WatchOnly)
            ));
            assert_eq!(change(&owner, "remember-view").unwrap(), "view");
            owner.watch_only(id.clone(), false).unwrap();
            assert_eq!(change(&owner, "status").unwrap(), "view");
            assert_eq!(change(&owner, "remember-control").unwrap(), "control");
            // Rotate the credential without changing the principal.
            group
                .read(|db| {
                    db.execute(
                        "UPDATE device_passkeys SET credential_id=X'03' WHERE principal=?1",
                        [&id],
                    )
                })
                .unwrap()
                .unwrap();
        }
        {
            let (_, owner) = restart(true);
            assert_eq!(change(&owner, "status").unwrap(), "off");
            assert_eq!(change(&owner, "remember-control").unwrap(), "control");
            assert_eq!(change(&owner, "off").unwrap(), "off");
        }
        {
            let (group, owner) = restart(true);
            assert_eq!(change(&owner, "status").unwrap(), "off");
            assert_eq!(change(&owner, "remember-control").unwrap(), "control");
            assert_eq!(change(&owner, "view").unwrap(), "view");
            assert_eq!(group.paired_limit(&id, true), None);
            // The temporary grant superseded any persistent choice.
            assert_eq!(
                group
                    .read(
                        |db| db.query_row("SELECT count(*) FROM desktop_choices", [], |r| r
                            .get::<_, i64>(0))
                    )
                    .unwrap()
                    .unwrap(),
                0
            );
        }
        {
            let (group, owner) = restart(true);
            assert_eq!(change(&owner, "status").unwrap(), "off");
            assert_eq!(change(&owner, "remember-control").unwrap(), "control");
            owner.remove(id.clone()).await.unwrap();
            assert!(matches!(
                change(&owner, "remember-control"),
                Err(DeviceError::UnknownDevice)
            ));
            assert_eq!(
                group
                    .read(
                        |db| db.query_row("SELECT count(*) FROM desktop_choices", [], |r| r
                            .get::<_, i64>(0))
                    )
                    .unwrap()
                    .unwrap(),
                0
            );
            assert_eq!(owner.desktop(second, "status".into()).unwrap(), "view");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remembered_desktop_waits_for_the_writer_and_checks_the_committed_device() {
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let pair = Paired::new(dir.path(), "work", "machine", 1);
        let id = plexus_mls::principal(&pair.device.signature_key());
        let group = held(dir.path());
        group.paired_desktop.set(true).unwrap();
        let owner = devices::Devices::new(group.clone());
        group
            .read(|db| {
                db.execute(
                    "INSERT INTO device_passkeys VALUES(?1,'local',X'01',X'02')",
                    [&id],
                )
            })
            .unwrap()
            .unwrap();
        let change = |mode: &str| owner.desktop(id.clone(), mode.into());
        assert_eq!(change("status").unwrap(), "control");
        // The daemon commits encrypted messages on another WAL connection.
        // Hold a pending write before the owner tries to change this browser.
        let during_write = |mode: &str, watch_only: bool| {
            let writer = crate::store::connect(dir.path()).unwrap();
            writer.execute_batch("BEGIN IMMEDIATE").unwrap();
            writer
                .execute(
                    "UPDATE devices SET watch_only=?1 WHERE principal=?2",
                    params![watch_only, id],
                )
                .unwrap();
            // Commit only when the owner actually waits for this writer.
            // A deferred read followed by a write can fail immediately
            // instead of consulting the busy handler.
            let (waiting, ready) = std::sync::mpsc::channel();
            let (committed, done) = std::sync::mpsc::channel();
            group
                .lock()
                .as_mut()
                .unwrap()
                .1
                .busy_handler(Some(move |attempt| {
                    attempt == 0
                        && waiting.send(()).is_ok()
                        && done.recv_timeout(Duration::from_secs(2)).is_ok()
                }))
                .unwrap();
            let commit = std::thread::spawn(move || {
                if ready.recv_timeout(Duration::from_secs(2)).is_ok() {
                    writer.execute_batch("COMMIT").unwrap();
                    committed.send(()).unwrap();
                }
            });
            let result = change(mode);
            commit.join().unwrap();
            result
        };
        assert_eq!(during_write("remember-view", false).unwrap(), "view");
        assert_eq!(change("status").unwrap(), "view");
        assert!(matches!(
            during_write("remember-control", true),
            Err(DeviceError::WatchOnly)
        ));
        assert_eq!(change("status").unwrap(), "view");
        let reader = crate::store::connect(dir.path()).unwrap();
        let saved: (bool, i64) = reader
            .query_row(
                "SELECT control, (SELECT count(*) FROM device_events
                 WHERE principal=?1 AND action='desktop') FROM desktop_choices WHERE principal=?1",
                [&id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(saved, (false, 1));
        drop(owner);
        drop(group);
        let restored = held(dir.path());
        restored.paired_desktop.set(true).unwrap();
        let restored = devices::Devices::new(restored);
        assert_eq!(restored.desktop(id, "status".into()).unwrap(), "view");
    }

    #[tokio::test]
    async fn failed_persistence_cannot_upgrade_a_browser() {
        let dir = tempfile::tempdir().unwrap();
        let pair = Paired::new(dir.path(), "work", "machine", 1);
        let id = plexus_mls::principal(&pair.device.signature_key());
        let group = held(dir.path());
        group.paired_desktop.set(false).unwrap();
        let owner = devices::Devices::new(group.clone());
        group
            .read(|db| {
                db.execute(
                    "INSERT INTO device_passkeys VALUES(?1,'local',X'01',X'02')",
                    [&id],
                )
            })
            .unwrap()
            .unwrap();
        assert_eq!(owner.desktop(id.clone(), "off".into()).unwrap(), "off");
        group.read(|db|db.execute_batch("CREATE TRIGGER refuse_choice BEFORE INSERT ON desktop_choices BEGIN SELECT RAISE(ABORT,'refused choice'); END;")).unwrap().unwrap();
        assert!(matches!(
            owner.desktop(id.clone(), "remember-control".into()),
            Err(DeviceError::Storage)
        ));
        assert_eq!(owner.desktop(id.clone(), "status".into()).unwrap(), "off");
        assert_eq!(group.paired_limit(&id, true), None);
    }

    #[tokio::test]
    async fn an_original_pairing_needs_its_credential_and_is_view_only() {
        let dir = tempfile::tempdir().unwrap();
        let pair = Paired::new(dir.path(), "work", "machine", 1);
        let id = plexus_mls::principal(&pair.device.signature_key());
        let group = held(dir.path());
        let first = plexus_credentials::passkey::Enrolled {
            credential_id: vec![4],
            public_key: vec![5],
            sign_count: 0,
            aaguid: [0; 16],
            backup_eligible: false,
            backed_up: false,
        };
        group
            .read(|db| {
                db.execute(
                    "UPDATE pairing SET credential=?1",
                    [serde_json::to_vec(&first).unwrap()],
                )
            })
            .unwrap()
            .unwrap();
        assert_eq!(group.paired_limit(&id, true), None);
        group
            .read(|db| db.execute("INSERT INTO local_approval_only VALUES(1)", []))
            .unwrap()
            .unwrap();
        assert_eq!(group.paired_limit(&id, true), Some(false));
        assert_eq!(group.paired_limit("other", true), None);
        group
            .read(|db| db.execute("INSERT INTO devices VALUES('unknown',X'01',0)", []))
            .unwrap()
            .unwrap();
        assert_eq!(group.paired_limit(&id, true), None);
        group
            .read(|db| {
                db.execute(
                    "INSERT INTO device_passkeys VALUES('unknown','new',X'04',X'01')",
                    [],
                )
            })
            .unwrap()
            .unwrap();
        assert_eq!(group.paired_limit(&id, true), None);
        group
            .read(|db| db.execute("UPDATE device_passkeys SET credential_id=X'08'", []))
            .unwrap()
            .unwrap();
        assert_eq!(group.paired_limit(&id, true), Some(false));
        assert!(group.manual_desktop(&id));
        assert_eq!(group.paired_limit(&id, true), None);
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
        let before = group.local_lease(&id);
        let independent = group.local_lease("other");
        owner.watch_only(id.clone(), true).unwrap();
        let read_only = group.local_lease(&id);
        assert!(matches!(desktop("admin"), Err(DeviceError::WatchOnly)));
        assert_eq!(desktop("status").unwrap(), "off");
        assert!(matches!(desktop("control"), Err(DeviceError::WatchOnly)));
        assert_eq!(desktop("view").unwrap(), "view");
        assert_eq!(writable(&group, &id), Some(false));
        owner.watch_only(id.clone(), false).unwrap();
        assert_eq!(writable(&group, &id), Some(true));
        assert!(!before.live() && !read_only.live());
        assert!(independent.live());
        let fresh = group.local_lease(&id);
        // Its earlier name still finds it.
        owner
            .watch_only(format!("mls:{}", B64.encode(identity)), false)
            .unwrap();
        assert!(fresh.live(), "no-op edit keeps the fresh lease");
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
        assert!(!fresh.live());
        assert!(independent.live());
        assert_eq!(
            group
                .desktop
                .access(id.clone(), "status".into(), || Some(true))
                .unwrap(),
            "off"
        );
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

fn desktop_error(error: plexus_desktop::AccessError) -> devices::DeviceError {
    use devices::DeviceError;
    use plexus_desktop::AccessError;
    match error {
        AccessError::UnknownDevice => DeviceError::UnknownDevice,
        AccessError::Storage => DeviceError::Storage,
        AccessError::WatchOnly => DeviceError::WatchOnly,
        AccessError::InvalidMode => DeviceError::InvalidMode,
    }
}
