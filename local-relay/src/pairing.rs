//! One first-device invitation and the enrolled owner's credential live with the MLS state.
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hkdf::Hkdf;
use plexus_mls_endpoint::Endpoint;
use plexus_transport_mls::wire::Digest;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// The LMLS host exports only its studio service as a library. Compile its
// actual verifier directly until that crate exports auth::Verifier as well.
#[allow(dead_code)]
mod auth {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../plexus-transport-RELAY-4/crates/plexus-transport-mls/layers/src/auth.rs"
    ));
}

const TTL_SECONDS: u64 = 300;
const PREFIX: &[u8] = b"RLP1";
const HOST: &[u8] = b"relay";

pub(crate) fn schema(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "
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
        );",
    )
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn random() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| anyhow!("system RNG unavailable"))?;
    Ok(bytes)
}

fn aes_key(secret: &[u8], fingerprint: &[u8]) -> [u8; 32] {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(Some(fingerprint), secret)
        .expand(b"simple-relay/pair/v1", &mut key)
        .expect("32-byte HKDF output");
    key
}

/// Reissuing an unconsumed invitation rotates its secret. Once paired only
/// membership management can change the owner.
pub fn issue(dir: &Path, name: &str, tls_key: &str, origin: &str) -> Result<String> {
    ensure!(
        plexus::ContextKeys::valid_value(name),
        "invalid destination name"
    );
    let verifier = auth::Verifier::new(origin)?;
    let mut db = crate::store::open_db(dir)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // A running daemon may already have bound this directory to its destination.
    ensure!(
        tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM identity WHERE key!=?1 OR destination!=?2)",
            params![tls_key, name],
            |r| r.get::<_, bool>(0)
        )?,
        "local database has a different identity"
    );
    let old = tx
        .query_row(
            "SELECT name,key,state,credential IS NOT NULL,group_id FROM pairing",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?;
    let (host, group) = match old {
        Some((n, k, _, true, _)) if n == name && k == tls_key => {
            anyhow::bail!("destination already has an owner")
        }
        Some((n, k, state, false, id)) if n == name && k == tls_key => {
            (Endpoint::restore(&state)?, id)
        }
        Some(_) => anyhow::bail!("local database has a different identity"),
        None => (Endpoint::new(HOST)?, random()?.to_vec()),
    };
    let mls_key = host.signature_key();
    let fingerprint = Sha256::digest(mls_key);
    let secret = random()?;
    let expires = now()? + TTL_SECONDS;
    tx.execute(
        "INSERT INTO pairing(id,name,key,origin,group_id,state,secret,expires)
                VALUES(1,?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(id) DO UPDATE SET
                origin=excluded.origin,secret=excluded.secret,expires=excluded.expires",
        params![
            name,
            tls_key,
            origin,
            group,
            host.snapshot()?,
            aes_key(&secret, &fingerprint),
            expires
        ],
    )?;
    let token = serde_json::json!({"name":name,"key":tls_key,"mlsKey":B64.encode(mls_key),
        "fingerprint":B64.encode(fingerprint),"group":B64.encode(group),"secret":B64.encode(secret),
        "origin":origin,"expires":expires,"hardware":verifier.requires_hardware()});
    tx.commit()?;
    Ok(format!(
        "relay1.{}",
        B64.encode(serde_json::to_vec(&token)?)
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Registration {
    identity: String,
    device_key: String,
    key_package: String,
    credential_id: String,
    public_key_spki: String,
    attestation_object: String,
    #[serde(rename = "clientDataJSON")]
    client_data: String,
}

struct Enrollment {
    welcome: Vec<u8>,
    credential: Vec<u8>,
    identity: Vec<u8>,
    signing_key: Vec<u8>,
}

fn enroll(
    host: &mut Endpoint,
    verifier: &auth::Verifier,
    key: &[u8],
    group: &[u8],
    payload: &[u8],
) -> Result<Enrollment> {
    let (nonce, ciphertext) = payload
        .split_at_checked(12)
        .ok_or_else(|| anyhow!("truncated invitation"))?;
    let plain = Aes256Gcm::new_from_slice(key)?
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: group,
            },
        )
        .map_err(|_| anyhow!("invalid invitation"))?;
    let registration: Registration = serde_json::from_slice(&plain)?;
    let fingerprint = Sha256::digest(host.signature_key());
    let package = B64.decode(registration.key_package)?;
    let challenge = Sha256::new()
        .chain_update(fingerprint)
        .chain_update(&package)
        .finalize();
    let credential = verifier.enroll(
        &fingerprint,
        Digest(challenge.into()),
        &B64.decode(registration.credential_id)?,
        &B64.decode(registration.public_key_spki)?,
        B64.decode(registration.attestation_object)?,
        B64.decode(registration.client_data)?,
    )?;
    let identity = B64.decode(registration.identity)?;
    let signing_key = B64.decode(registration.device_key)?;
    let welcome = host.invite_destination(group, &identity, &signing_key, &package)?;
    Ok(Enrollment {
        welcome,
        credential: serde_json::to_vec(&credential)?,
        identity,
        signing_key,
    })
}

fn sql_error(error: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(std::io::Error::other(error.to_string()).into())
}

/// A malformed record advances only the transport cursor, so a bad ciphertext
/// cannot wedge all later deliveries. Failed local reads/writes abort the keep.
pub(crate) fn receive(
    tx: &Transaction<'_>,
    admission: u64,
    offset: u64,
    bytes: &[u8],
) -> rusqlite::Result<Option<crate::channel::Packet>> {
    let row = tx
        .query_row(
            "SELECT state,secret,group_id,origin,expires,admission FROM pairing",
            [],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Option<Vec<u8>>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, u64>(4)?,
                    r.get::<_, Option<u64>>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((state, key, group, origin, expires, enrolled)) = row else {
        return Ok(None);
    };
    let mut host = Endpoint::restore(&state).map_err(sql_error)?;
    let reply = if let Some(payload) = bytes.strip_prefix(PREFIX) {
        let Some(key) = key else { return Ok(None) };
        if now().map_err(sql_error)? >= expires {
            tx.execute("UPDATE pairing SET secret=NULL", [])?;
            return Ok(None);
        }
        let verifier = auth::Verifier::new(&origin).map_err(sql_error)?;
        let Ok(enrollment) = enroll(&mut host, &verifier, &key, &group, payload) else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE pairing SET credential=?1,secret=NULL,admission=?2",
            params![enrollment.credential, admission],
        )?;
        tx.execute(
            "INSERT INTO device_pin VALUES(?1,?2,?3)",
            params![admission, enrollment.identity, enrollment.signing_key],
        )?;
        enrollment.welcome
    } else {
        if enrolled != Some(admission) {
            return Ok(None);
        }
        let Ok(plaintext) = host.open_at(bytes, offset) else {
            return Ok(None);
        };
        if let Some(envelope) = plaintext.strip_prefix(crate::channel::PREFIX) {
            let packet = crate::channel::decode(envelope);
            let authenticated = match &packet {
                Some(crate::channel::Packet::Open { key, identity, .. }) => {
                    paired_sender(tx, admission, &host, key, identity)?
                }
                _ => true,
            };
            tx.execute(
                "UPDATE pairing SET state=?1",
                [host.snapshot().map_err(sql_error)?],
            )?;
            return Ok(packet.filter(|_| authenticated));
        }
        host.seal(&plaintext).map_err(sql_error)?
    };
    // Transfer the endpoint's exact queued bytes to the durable transport
    // queue in the same commit as the new ratchets, credential and offset.
    host.acknowledge(&reply).map_err(sql_error)?;
    tx.execute(
        "UPDATE pairing SET state=?1",
        [host.snapshot().map_err(sql_error)?],
    )?;
    tx.execute(
        "INSERT INTO replies VALUES(?1,?2,?3)",
        params![admission, offset, reply],
    )?;
    Ok(None)
}

// RELAY-5 forms exactly one two-member group. OpenMLS refuses our own
// messages, so the only possible remote MLS signer is the enrolled leaf.
fn paired_sender(
    tx: &Transaction<'_>,
    admission: u64,
    host: &Endpoint,
    key: &[u8],
    identity: &[u8],
) -> rusqlite::Result<bool> {
    let matches: Option<bool> = tx
        .query_row(
            "SELECT identity=?2 AND signing_key=?3 FROM device_pin WHERE admission=?1",
            params![admission, identity, key],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(matches) = matches {
        return Ok(matches);
    }
    // Older pairings retain the authenticated roster in the group snapshot,
    // but no separate pin. Ask the endpoint to resolve the exact pair on a
    // disposable copy. remove() checks both key and credential against the
    // member tree and excludes the local leaf. Never save or post this commit.
    let mut copy = Endpoint::restore(&host.snapshot().map_err(sql_error)?).map_err(sql_error)?;
    if copy.remove(identity, key).is_err() {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO device_pin VALUES(?1,?2,?3)",
        params![admission, identity, key],
    )?;
    Ok(true)
}

pub(crate) fn seal(
    tx: &Transaction<'_>,
    admission: u64,
    plain: &[u8],
) -> rusqlite::Result<Vec<u8>> {
    let snapshot: Vec<u8> = tx.query_row(
        "SELECT state FROM pairing WHERE admission=?1",
        [admission],
        |row| row.get(0),
    )?;
    let mut host = Endpoint::restore(&snapshot).map_err(sql_error)?;
    let sealed = host.seal(plain).map_err(sql_error)?;
    host.acknowledge(&sealed).map_err(sql_error)?;
    tx.execute(
        "UPDATE pairing SET state=?1",
        [host.snapshot().map_err(sql_error)?],
    )?;
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use serde_json::Value;

    mod registration {
        include!("../tests/support/registration.rs");
    }

    fn token(dir: &Path) -> Value {
        let text = issue(dir, "work", "test machine", "http://localhost:43117").unwrap();
        serde_json::from_slice(&B64.decode(text.strip_prefix("relay1.").unwrap()).unwrap()).unwrap()
    }

    #[test]
    fn consumed_secret_cannot_enroll_another_device_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let invite = token(dir.path());
        let store =
            || Store::open(dir.path(), "test relay", "test machine", "person", "work").unwrap();
        let mut device = Endpoint::new(b"test device").unwrap();
        let message = registration::request(&invite, &mut device, true);
        let db = store();
        assert_eq!(db.keep(1, 1, &message).unwrap(), Some(1));
        let (_, welcome) = db.pending(1).unwrap().unwrap();
        device
            .join_destination(
                &B64.decode(invite["group"].as_str().unwrap()).unwrap(),
                HOST,
                &B64.decode(invite["mlsKey"].as_str().unwrap()).unwrap(),
                &welcome,
            )
            .unwrap();
        db.echoed(1, 1).unwrap();
        drop(db);

        let db = store();
        let mut other = Endpoint::new(b"test device").unwrap();
        let fresh_message = registration::request(&invite, &mut other, true);
        for (offset, bytes) in [(2, &message), (3, &fresh_message)] {
            assert_eq!(db.keep(1, offset, bytes).unwrap(), Some(offset));
            assert!(db.pending(1).unwrap().is_none());
        }
        assert!(issue(dir.path(), "work", "test machine", "http://localhost:43117").is_err());
        let raw = Connection::open(dir.path().join("local.db")).unwrap();
        let cred: Vec<u8> = raw
            .query_row(
                "SELECT credential FROM pairing WHERE secret IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let cred: webauthn_rs_core::proto::Credential = serde_json::from_slice(&cred).unwrap();
        assert_eq!(cred.cred_id.as_slice(), b"test-ES256-key");
        assert_eq!(
            db.keep(1, 4, &device.seal(b"hello").unwrap()).unwrap(),
            Some(4)
        );
        assert_eq!(
            device.open(&db.pending(1).unwrap().unwrap().1).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn pairing_requires_user_verification_to_admit_a_device() {
        let dir = tempfile::tempdir().unwrap();
        let invite = token(dir.path());
        let db = Store::open(dir.path(), "test relay", "test machine", "person", "work").unwrap();
        let mut device = Endpoint::new(b"test device").unwrap();
        // Same secret and challenge binding. Presence alone cannot grant access.
        let message = registration::with_verification(&invite, &mut device, true, false);
        assert_eq!(db.keep(1, 1, &message).unwrap(), Some(1));
        assert!(db.pending(1).unwrap().is_none());
        assert_eq!(db.device_writable(1, b"test device").unwrap(), None);

        let verified = registration::request(&invite, &mut device, true);
        assert_eq!(db.keep(1, 2, &verified).unwrap(), Some(2));
        assert!(db.pending(1).unwrap().is_some());
        assert_eq!(db.device_writable(1, b"test device").unwrap(), Some(true));
    }

    #[test]
    fn expired_secret_and_wrong_registration_challenge_pair_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let invite = token(dir.path());
        let db = Store::open(dir.path(), "test relay", "test machine", "person", "work").unwrap();
        let mut device = Endpoint::new(b"test device").unwrap();
        let raw = Connection::open(dir.path().join("local.db")).unwrap();
        let state = || {
            raw.query_row("SELECT state,credential FROM pairing", [], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
            })
            .unwrap()
        };
        let before = state();
        let bad = registration::request(&invite, &mut device, false);
        assert_eq!(db.keep(1, 1, &bad).unwrap(), Some(1));
        assert_eq!(state(), before);
        assert!(db.pending(1).unwrap().is_none());
        let good = registration::request(&invite, &mut device, true);
        raw.execute("UPDATE pairing SET expires=?1", [now().unwrap()])
            .unwrap();
        assert_eq!(db.keep(1, 2, &good).unwrap(), Some(2));
        assert_eq!(state(), before);
        assert!(db.pending(1).unwrap().is_none());
        assert!(
            raw.query_row("SELECT secret IS NULL FROM pairing", [], |r| r
                .get::<_, bool>(0))
                .unwrap()
        );
    }
}
