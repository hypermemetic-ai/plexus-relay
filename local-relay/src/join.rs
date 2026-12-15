//! Local one-use approval for a fresh device passkey, with legacy
//! shared-passkey joins only until a named enrollment, approval or removal.
//!
//! The card is the machine's public keys, given to the new device by the
//! machine or by a device already paired, never through the relay. The
//! records here are inbox and outbox entries beside the pairing request,
//! not sealed (the device is in no group yet):
//!
//! ```text
//! ask        "RLA1" || device_key[32] || identity[1..=255]
//! challenge  "RLC1" || device_key[32] || nonce[32] || expires u64_be
//!                   || u16_be len || credential_id || signature[64]
//! fresh      "RLJ2" || nonce[32] || iv[12] || AES-GCM registration
//! join       "RLJ1" || nonce[32] || u32_be len || key_package
//!                   || u16_be len || credential_id || u32_be len || authenticator_data
//!                   || u32_be len || client_data_json || u16_be len || signature
//! ```
//!
//! The challenge's signature is Ed25519 by the machine's MLS key (the card's)
//! over `"simple-relay/challenge/1" || 0x00 || u8 len || group || ` the
//! record's bytes between its prefix and its signature: the endpoint's
//! `sign_labeled(CHALLENGE_LABEL, …)` (PASSKEY-5), which no MLS verifier
//! accepts. The join's
//! assertion is over `challenge("machine-join", nonce || device_key ||
//! machine_key || group)`. The machine then commits the add through the
//! ordered queue: the commit, then the Welcome, as a pairing posts them.
use crate::{
    pairing,
    store::{self, storage},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use plexus_mls::{
    Keep,
    rusqlite::{OptionalExtension, params},
};
use sha2::{Digest, Sha256};
use std::{io, path::Path};

pub const ASK: &[u8] = b"RLA1";
pub const CHALLENGE: &[u8] = b"RLC1";
pub const FRESH: &[u8] = b"RLJ2";
pub const JOIN: &[u8] = b"RLJ1";
/// What the machine's challenge signature begins with.
pub const CHALLENGE_LABEL: &str = "simple-relay/challenge/1";
/// The passkey purpose a join is asserted for.
pub const PURPOSE: &str = "machine-join";
/// How long a challenge may be answered.
pub const NONCE_TTL: u64 = 300;
/// Challenges open at once; past it an ask is passed over.
const OPEN_NONCES: u32 = 64;

/// The machine's card: what a joining device pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// The machine's TLS key: its principal is `key:<hex>`, what the relay admits.
    pub key: [u8; 32],
    /// The machine's MLS signing key: the group's committer, and the
    /// challenge's signer.
    pub mls_key: [u8; 32],
    /// The group's ID.
    pub group: Vec<u8>,
    /// The destination's name.
    pub name: String,
}

impl Card {
    pub const PREFIX: &str = "relaycard1.";

    /// `relaycard1.` and, in base64url with no padding,
    /// `key[32] || mls_key[32] || u8 len || group || name (UTF-8)`.
    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(65 + self.group.len() + self.name.len());
        bytes.extend(self.key);
        bytes.extend(self.mls_key);
        bytes.push(self.group.len() as u8);
        bytes.extend(&self.group);
        bytes.extend(self.name.as_bytes());
        format!("{}{}", Self::PREFIX, B64.encode(bytes))
    }

    pub fn decode(text: &str) -> Option<Card> {
        let bytes = B64.decode(text.strip_prefix(Self::PREFIX)?).ok()?;
        let (key, rest) = bytes.split_first_chunk::<32>()?;
        let (mls_key, rest) = rest.split_first_chunk::<32>()?;
        let (&len, rest) = rest.split_first()?;
        let (group, name) = rest.split_at_checked(len as usize)?;
        let name = String::from_utf8(name.to_vec()).ok()?;
        (len > 0 && plexus::ContextKeys::valid_value(&name)).then(|| Card {
            key: *key,
            mls_key: *mls_key,
            group: group.to_vec(),
            name,
        })
    }

    /// The machine's TLS principal, as the relay names it.
    pub fn principal(&self) -> String {
        plexus_mls::principal(&self.key)
    }
}

/// Issue one local, group-bound approval. Only the host CLI can write
/// this row. Its random secret travels inside the encrypted Menger key
/// envelope, never in a relay message or on the command line.
pub fn approve(dir: &Path) -> io::Result<String> {
    let card = card(dir)?;
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).map_err(|_| io::Error::other("random source unavailable"))?;
    let expires = store::now() + NONCE_TTL;
    let mut db = store::connect(dir)?;
    let tx = db
        .transaction_with_behavior(plexus_mls::rusqlite::TransactionBehavior::Immediate)
        .map_err(storage)?;
    let origin: String = tx
        .query_row("SELECT origin FROM pairing WHERE id=1", [], |r| r.get(0))
        .map_err(storage)?;
    let hardware = pairing::verifier(&origin)?.requires_attestation();
    pairing::enforce_policy(&tx, hardware)?;
    tx.execute("INSERT OR IGNORE INTO local_approval_only VALUES(1)", [])
        .map_err(storage)?;
    tx.execute(
        "INSERT OR REPLACE INTO join_approval VALUES(1,?1,?2,?3,?4)",
        params![&secret[..], "fresh", expires, card.group],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(
        serde_json::json!({"secret":B64.encode(secret),"expires":expires,"card":card.encode(),"hardware":hardware})
            .to_string(),
    )
}

/// The card of the machine paired in `dir`, read from `mls.db`. Refused
/// before a first pairing, and when the passkey it enrolled cannot be read.
/// A machine paired by any build gives one: its MLS key signs through the
/// endpoint (PASSKEY-5).
pub fn card(dir: &Path) -> io::Result<Card> {
    let db = store::connect(dir)?;
    let row = db
        .query_row(
            "SELECT name, key, group_id, mls_key, credential FROM pairing",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?;
    let refused = |why: &str| io::Error::new(io::ErrorKind::NotFound, why.to_owned());
    let Some((name, key, group, mls_key, Some(credential))) = row else {
        return Err(refused("no device has paired with this machine yet"));
    };
    if pairing::enrolled(&credential).is_none() {
        return Err(refused(
            "the passkey this machine enrolled cannot be read, so no device can join it",
        ));
    }
    let mls_key: [u8; 32] = mls_key
        .try_into()
        .map_err(|_| storage("the pairing's MLS key"))?;
    let key = crate::device_access::key_of(&key).ok_or_else(|| storage("the machine's key"))?;
    Ok(Card {
        key,
        mls_key,
        group,
        name,
    })
}

/// A device's request for a challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub device_key: [u8; 32],
    pub identity: Vec<u8>,
}

impl Ask {
    pub fn encode(&self) -> Vec<u8> {
        [ASK, &self.device_key, &self.identity].concat()
    }

    pub fn decode(bytes: &[u8]) -> Option<Ask> {
        let (device_key, identity) = bytes.strip_prefix(ASK)?.split_first_chunk::<32>()?;
        (1..=255).contains(&identity.len()).then(|| Ask {
            device_key: *device_key,
            identity: identity.to_vec(),
        })
    }
}

/// The machine's nonce for one device key, signed by the machine's MLS key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub device_key: [u8; 32],
    pub nonce: [u8; 32],
    pub expires: u64,
    /// The passkey the machine enrolled: what the device asks its
    /// authenticator for.
    pub credential_id: Vec<u8>,
    pub signature: [u8; 64],
}

impl Challenge {
    /// What is signed: the record between its prefix and its signature.
    fn body(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(74 + self.credential_id.len());
        body.extend(self.device_key);
        body.extend(self.nonce);
        body.extend(self.expires.to_be_bytes());
        body.extend((self.credential_id.len() as u16).to_be_bytes());
        body.extend(&self.credential_id);
        body
    }

    /// What the endpoint signs under `CHALLENGE_LABEL`: `u8 len || group || body`.
    fn content(&self, group: &[u8]) -> Vec<u8> {
        [&[group.len() as u8], group, &self.body()].concat()
    }

    /// `"simple-relay/challenge/1" || 0x00 || u8 len || group || body`: the
    /// bytes the signature is over (`Endpoint::sign_labeled`'s
    /// `label || 0x00 || content`), as PASSKEY-4 first signed them.
    pub fn signed(&self, group: &[u8]) -> Vec<u8> {
        [CHALLENGE_LABEL.as_bytes(), &[0], &self.content(group)].concat()
    }

    pub fn encode(&self) -> Vec<u8> {
        [CHALLENGE, &self.body(), &self.signature].concat()
    }

    pub fn decode(bytes: &[u8]) -> Option<Challenge> {
        let rest = bytes.strip_prefix(CHALLENGE)?;
        let (device_key, rest) = rest.split_first_chunk::<32>()?;
        let (nonce, rest) = rest.split_first_chunk::<32>()?;
        let (expires, rest) = rest.split_first_chunk::<8>()?;
        let (len, rest) = rest.split_first_chunk::<2>()?;
        let (credential_id, signature) = rest.split_at_checked(u16::from_be_bytes(*len) as usize)?;
        Some(Challenge {
            device_key: *device_key,
            nonce: *nonce,
            expires: u64::from_be_bytes(*expires),
            credential_id: credential_id.to_vec(),
            signature: signature.try_into().ok()?,
        })
    }

    /// Whether `mls_key` (the card's) signed it for `group`.
    pub fn verify(&self, mls_key: &[u8; 32], group: &[u8]) -> bool {
        ed25519_dalek::VerifyingKey::from_bytes(mls_key).is_ok_and(|key| {
            key.verify_strict(
                &self.signed(group),
                &ed25519_dalek::Signature::from_bytes(&self.signature),
            )
            .is_ok()
        })
    }
}

/// A key package and the passkey's assertion over the challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Join {
    pub nonce: [u8; 32],
    pub key_package: Vec<u8>,
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

fn put(out: &mut Vec<u8>, field: &[u8], wide: bool) {
    if wide {
        out.extend((field.len() as u32).to_be_bytes());
    } else {
        out.extend((field.len() as u16).to_be_bytes());
    }
    out.extend(field);
}

fn take<'a>(bytes: &mut &'a [u8], wide: bool) -> Option<&'a [u8]> {
    let len = if wide {
        let (len, rest) = bytes.split_first_chunk::<4>()?;
        *bytes = rest;
        u32::from_be_bytes(*len) as usize
    } else {
        let (len, rest) = bytes.split_first_chunk::<2>()?;
        *bytes = rest;
        u16::from_be_bytes(*len) as usize
    };
    let (field, rest) = bytes.split_at_checked(len)?;
    *bytes = rest;
    Some(field)
}

impl Join {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = [JOIN, &self.nonce].concat();
        put(&mut out, &self.key_package, true);
        put(&mut out, &self.credential_id, false);
        put(&mut out, &self.authenticator_data, true);
        put(&mut out, &self.client_data_json, true);
        put(&mut out, &self.signature, false);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Join> {
        let (nonce, mut rest) = bytes.strip_prefix(JOIN)?.split_first_chunk::<32>()?;
        let join = Join {
            nonce: *nonce,
            key_package: take(&mut rest, true)?.to_vec(),
            credential_id: take(&mut rest, false)?.to_vec(),
            authenticator_data: take(&mut rest, true)?.to_vec(),
            client_data_json: take(&mut rest, true)?.to_vec(),
            signature: take(&mut rest, false)?.to_vec(),
        };
        rest.is_empty().then_some(join)
    }
}

/// The statement a join's assertion is over:
/// `nonce || device_key || machine_key || group`.
pub fn statement(
    nonce: &[u8; 32],
    device_key: &[u8; 32],
    machine_key: &[u8; 32],
    group: &[u8],
) -> Vec<u8> {
    [&nonce[..], device_key, machine_key, group].concat()
}

/// The paired machine's group, origin and enrolled passkey (as kept).
type Paired = (Vec<u8>, String, Vec<u8>);

/// The paired machine's group, origin and enrolled passkey. `None` before a
/// first pairing.
fn paired(keep: &mut Keep<'_>) -> io::Result<Option<Paired>> {
    keep.transaction()
        .query_row(
            "SELECT group_id, origin, credential FROM pairing WHERE credential IS NOT NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(storage)
}

/// An ask: a nonce for that key, kept with the group's state, and the
/// challenge posted, signed. Anything refused changes nothing and posts
/// nothing (the inbox is the relay's to fill).
pub(crate) fn ask(keep: &mut Keep<'_>, bytes: &[u8]) -> io::Result<()> {
    let Some(ask) = Ask::decode(bytes) else {
        return Ok(());
    };
    let Some((group, _, credential)) = paired(keep)? else {
        return Ok(());
    };
    let member = keep
        .endpoint()
        .members()
        .is_ok_and(|m| m.iter().any(|m| m.signature_key == ask.device_key));
    let Some(held) = pairing::enrolled(&credential) else {
        return Ok(());
    };
    let now = store::now();
    let tx = keep.transaction();
    tx.execute("DELETE FROM join_nonces WHERE expires<=?1", [now])
        .map_err(storage)?;
    let open: u32 = tx
        .query_row("SELECT count(*) FROM join_nonces", [], |r| r.get(0))
        .map_err(storage)?;
    if member || open >= OPEN_NONCES {
        return Ok(());
    }
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("system RNG unavailable"))?;
    let expires = now + NONCE_TTL;
    tx.execute(
        "INSERT INTO join_nonces(nonce, device_key, identity, expires) VALUES(?1, ?2, ?3, ?4)",
        params![&nonce[..], &ask.device_key[..], ask.identity, expires],
    )
    .map_err(storage)?;
    let mut challenge = Challenge {
        device_key: ask.device_key,
        nonce,
        expires,
        credential_id: held.credential_id,
        signature: [0; 64],
    };
    // Signed with the machine's MLS key by the endpoint, under a label no
    // MLS signature can carry (PASSKEY-5).
    challenge.signature = keep
        .endpoint()
        .sign_labeled(CHALLENGE_LABEL, &challenge.content(&group))
        .map_err(|e| io::Error::other(format!("MLS: {e}")))?;
    keep.post(&challenge.encode())
}

/// The host verifies the signed challenge's nonce, both MLS keys, the group,
/// the approval secret and the exact key package in the registration proof.
/// Spend neither nonce nor approval until the member has actually been added.
pub(crate) fn fresh(keep: &mut Keep<'_>, bytes: &[u8]) -> io::Result<()> {
    let Some((nonce, payload)) = bytes
        .strip_prefix(FRESH)
        .and_then(|b| b.split_first_chunk::<32>())
    else {
        return Ok(());
    };
    let Some((group, origin, credential)) = paired(keep)? else {
        return Ok(());
    };
    let issued = keep.transaction().query_row(
        "SELECT n.device_key,n.identity,a.secret FROM join_nonces n CROSS JOIN join_approval a
         WHERE n.nonce=?1 AND n.expires>?2 AND a.expires>?2 AND a.group_id=?3 AND a.credentials='fresh'",
        params![&nonce[..], store::now(), group],
        |r| Ok((
            r.get::<_, [u8; 32]>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, [u8; 32]>(2)?,
        )),
    ).optional().map_err(storage)?;
    let Some((device_key, identity, secret)) = issued else {
        return Ok(());
    };
    let machine_key = keep.endpoint().signature_key();
    let mut proof = statement(nonce, &device_key, &machine_key, &group);
    proof.extend_from_slice(&secret);
    let key = pairing::aes_key(&secret, &Sha256::digest(machine_key));
    let verifier = pairing::verifier(&origin)?;
    pairing::enforce_policy(keep.transaction(), verifier.requires_attestation())?;
    let Ok(e) = pairing::enroll(
        keep.endpoint(),
        &verifier,
        &key,
        &group,
        payload,
        Some(&proof),
    ) else {
        return Ok(());
    };
    if e.name.is_none()
        || e.identity != identity
        || e.signing_key != device_key
        || pairing::enrolled(&credential)
            .is_none_or(|held| held.credential_id == e.enrolled.credential_id)
    {
        return Ok(());
    }
    let principal = plexus_mls::principal(&device_key);
    let duplicate = keep
        .transaction()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE principal=?1 OR identity=?2) OR
         EXISTS(SELECT 1 FROM device_passkeys WHERE credential_id=?3)",
            params![principal, identity, e.enrolled.credential_id],
            |r| r.get::<_, bool>(0),
        )
        .map_err(storage)?;
    if duplicate
        || keep
            .endpoint()
            .add(&identity, &device_key, &e.key_package)
            .is_err()
    {
        return Ok(());
    }
    let tx = keep.transaction();
    tx.execute("DELETE FROM join_approval", [])
        .map_err(storage)?;
    tx.execute("DELETE FROM join_nonces WHERE nonce=?1", [&nonce[..]])
        .map_err(storage)?;
    tx.execute(
        "INSERT INTO devices(principal,identity,watch_only) VALUES(?1,?2,0)",
        params![principal, identity],
    )
    .map_err(storage)?;
    pairing::save_passkey(tx, &e)
}

/// A join: the assertion checked against the enrolled passkey over the
/// nonce the machine issued for that key, which is then spent; the device
/// committed, its Welcome queued after the commit, and its row written.
pub(crate) fn join(keep: &mut Keep<'_>, bytes: &[u8]) -> io::Result<()> {
    let Some(join) = Join::decode(bytes) else {
        return Ok(());
    };
    let Some((group, origin, credential)) = paired(keep)? else {
        return Ok(());
    };
    let issued = keep
        .transaction()
        .query_row(
            "SELECT device_key, identity FROM join_nonces WHERE nonce=?1 AND expires>?2",
            params![&join.nonce[..], store::now()],
            |r| Ok((r.get::<_, [u8; 32]>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )
        .optional()
        .map_err(storage)?;
    let Some((device_key, identity)) = issued else {
        return Ok(());
    };
    let Some(mut held) = pairing::enrolled(&credential) else {
        return Ok(());
    };
    let machine_key = keep.endpoint().signature_key();
    let signed = statement(&join.nonce, &device_key, &machine_key, &group);
    if held.credential_id != join.credential_id
        || keep
            .transaction()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM local_approval_only)",
                [],
                |r| r.get::<_, bool>(0),
            )
            .map_err(storage)?
    {
        return Ok(());
    }
    let verifier = pairing::verifier(&origin)?;
    if verifier.requires_attestation() {
        return Ok(());
    }
    let asserted = match verifier.assert(
        &held,
        PURPOSE,
        &signed,
        &join.authenticator_data,
        &join.client_data_json,
        &join.signature,
    ) {
        Ok(asserted) => asserted,
        Err(refused) => {
            eprintln!("locus: a join was refused: {refused}");
            return Ok(());
        }
    };
    // Staged: a key package that is not the asking key's adds nothing.
    if let Err(e) = keep
        .endpoint()
        .add(&identity, &device_key, &join.key_package)
    {
        eprintln!("locus: a join was refused: MLS: {e}");
        return Ok(());
    }
    held.sign_count = asserted.sign_count;
    held.backed_up = asserted.backed_up;
    let principal = plexus_mls::principal(&device_key);
    let tx = keep.transaction();
    tx.execute(
        "UPDATE pairing SET credential=?1",
        [serde_json::to_vec(&held).map_err(io::Error::other)?],
    )
    .map_err(storage)?;
    tx.execute("DELETE FROM join_nonces WHERE nonce=?1", [&join.nonce[..]])
        .map_err(storage)?;
    tx.execute(
        "INSERT INTO devices(principal, identity, watch_only) VALUES(?1, ?2, 0)",
        params![principal, identity],
    )
    .map_err(storage)?;
    eprintln!("locus: {principal} joined with a verified passkey");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Group, devices,
        pairing::{issue, statement as pair_statement},
        serve_device,
        testing::{Attached, Posted, inbox, machine, outbox},
    };
    use ed25519_dalek::Signer as _;
    use futures::{StreamExt, future::BoxFuture, stream};
    use plexus_credentials::passkey::challenge;
    use plexus_mls::{
        Door, Machine, Member, Relay, State, Timing, Watched, endpoint::Endpoint, principal,
    };
    use serde_json::{Value, json};
    use simple_relay::simple_inbox::LocalInbox;
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::sync::watch;

    #[allow(dead_code)]
    mod registration {
        use aes_gcm::{
            Aes256Gcm, KeyInit, Nonce,
            aead::{Aead, Payload},
        };
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        use hkdf::Hkdf;
        use plexus_mls::endpoint::Endpoint;
        use sha2::Digest;
        use sha2::Sha256;
        fn aes_key(secret: &[u8], fingerprint: &[u8]) -> [u8; 32] {
            let mut key = [0; 32];
            Hkdf::<Sha256>::new(Some(fingerprint), secret)
                .expand(b"simple-relay/pair/v1", &mut key)
                .unwrap();
            key
        }
        include!("../tests/support/registration.rs");
        pub(super) fn sealed(
            token: &serde_json::Value,
            prefix: &[u8],
            plain: &serde_json::Value,
        ) -> Vec<u8> {
            seal(token, prefix, plain)
        }
    }
    use registration::{Authenticator, passkey};

    const ORIGIN: &str = "http://localhost:43117";

    fn token(dir: &Path) -> Value {
        let machine = format!("key:{}", "ab".repeat(32));
        let text = issue(dir, "work", &machine, ORIGIN).unwrap();
        serde_json::from_slice(&B64.decode(text.strip_prefix("relay1.").unwrap()).unwrap()).unwrap()
    }

    fn field(token: &Value, name: &str) -> Vec<u8> {
        B64.decode(token[name].as_str().unwrap()).unwrap()
    }

    /// A machine paired with its first device on `passkey()`, over the
    /// door that keeps what it posts.
    struct First {
        dir: std::path::PathBuf,
        machine: Machine,
        attached: Attached,
        posted: Posted,
        device: Endpoint,
        card: Card,
        next: u64,
    }

    impl First {
        async fn new(dir: &Path) -> First {
            let invite = token(dir);
            let machine = machine(dir);
            let (attached, posted) = inbox(&machine);
            let mut device = Endpoint::new(b"test device").unwrap();
            let request = registration::request(&invite, &mut device, true);
            assert_eq!(attached.keep(1, request).await.unwrap(), 1);
            let welcome = outbox(&posted, 1).await.remove(0);
            device
                .join_destination(
                    &field(&invite, "group"),
                    store::HOST,
                    &field(&invite, "mlsKey"),
                    &welcome,
                )
                .unwrap();
            let card = card(dir).unwrap();
            First {
                dir: dir.to_path_buf(),
                machine,
                attached,
                posted,
                device,
                card,
                next: 2,
            }
        }

        fn dir(&self) -> &Path {
            &self.dir
        }

        /// Deliver `bytes` at the next inbox offset.
        async fn deliver(&mut self, bytes: Vec<u8>) {
            assert_eq!(
                self.attached.keep(self.next, bytes).await.unwrap(),
                self.next
            );
            self.next += 1;
        }

        /// Nothing more was posted.
        async fn quiet(&self) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                self.posted.lock().unwrap().is_empty(),
                "something was posted"
            );
        }

        fn members(&self) -> usize {
            self.machine.state().members().unwrap().len()
        }

        /// Ask for `device` and take the challenge the machine posts.
        async fn ask(&mut self, device: &Endpoint, identity: &[u8]) -> Challenge {
            let ask = Ask {
                device_key: device.signature_key(),
                identity: identity.to_vec(),
            };
            self.deliver(ask.encode()).await;
            Challenge::decode(&outbox(&self.posted, 1).await.remove(0)).expect("a challenge")
        }
    }

    /// The join a device sends: its key package, and `passkey`'s assertion
    /// over the challenge `purpose` makes of the join's statement.
    fn join_record(
        card: &Card,
        challenged: &Challenge,
        device: &mut Endpoint,
        passkey: &mut Authenticator,
        purpose: &str,
    ) -> Vec<u8> {
        let statement = statement(
            &challenged.nonce,
            &device.signature_key(),
            &card.mls_key,
            &card.group,
        );
        let (authenticator_data, client_data_json, signature) =
            passkey.assert(ORIGIN, &challenge(purpose, &statement));
        Join {
            nonce: challenged.nonce,
            key_package: device.key_package().unwrap(),
            credential_id: passkey.id.clone(),
            authenticator_data,
            client_data_json,
            signature,
        }
        .encode()
    }

    #[tokio::test]
    async fn fresh_join_requires_one_current_approval_and_new_registration() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = First::new(dir.path()).await;
        let account = Authenticator::new(0x32, b"local");
        let issue = || {
            let grant: serde_json::Value =
                serde_json::from_str(&approve(dir.path()).unwrap()).unwrap();
            B64.decode(grant["secret"].as_str().unwrap()).unwrap()
        };
        let mut second = Endpoint::new(b"new").unwrap();
        let ask = first.ask(&second, b"new").await;
        let base = statement(
            &ask.nonce,
            &second.signature_key(),
            &first.card.mls_key,
            &first.card.group,
        );
        let fingerprint = B64.encode(Sha256::digest(first.card.mls_key));
        let group = B64.encode(&first.card.group);
        let package = second.key_package().unwrap();
        let proof = |secret: &[u8], valid: bool| {
            let signed = [base.as_slice(), if valid { secret } else { &[] }, &package].concat();
            let (object, client) = account.register(ORIGIN, &challenge(PURPOSE, &signed));
            registration::sealed(
                &json!({"fingerprint":fingerprint,"group":group,"secret":B64.encode(secret)}),
                &[FRESH, &ask.nonce].concat(),
                &json!({
                    "name":"Phone","identity":B64.encode(b"new"), "deviceKey":B64.encode(second.signature_key()),
                    "keyPackage":B64.encode(&package),"credentialId":B64.encode(&account.id),
                    "attestationObject":B64.encode(object),"clientDataJSON":B64.encode(client)
                }),
            )
        };
        let stale = issue();
        let expired = issue();
        first.deliver(proof(&stale, true)).await;
        first.deliver(proof(&expired, false)).await;
        store::connect(dir.path())
            .unwrap()
            .execute("UPDATE join_approval SET expires=0", [])
            .unwrap();
        first.deliver(proof(&expired, true)).await;
        first.quiet().await;
        assert_eq!(first.members(), 2);
        let accepted = proof(&issue(), true);
        first.deliver(accepted.clone()).await;
        outbox(&first.posted, 2).await;
        first.deliver(accepted).await;
        first.quiet().await;
        assert_eq!(first.members(), 3);
        let db = store::connect(dir.path()).unwrap();
        let count: u32 = db
            .query_row("SELECT count(*) FROM join_approval", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        let next = Endpoint::new(b"next").unwrap();
        assert_eq!(first.ask(&next, b"next").await.credential_id, passkey().id);
    }

    #[test]
    fn records_and_the_card_read_back_as_written() {
        let card = Card {
            key: [1; 32],
            mls_key: [2; 32],
            group: vec![3; 32],
            name: "work".into(),
        };
        let text = card.encode();
        assert!(text.starts_with("relaycard1."));
        assert_eq!(Card::decode(&text), Some(card.clone()));
        assert_eq!(
            Card::decode(&text.replace("relaycard1.", "relaycard2.")),
            None
        );
        let ask = Ask {
            device_key: [4; 32],
            identity: b"phone".to_vec(),
        };
        assert_eq!(Ask::decode(&ask.encode()), Some(ask));
        let challenge = Challenge {
            device_key: [5; 32],
            nonce: [6; 32],
            expires: 7,
            credential_id: b"id".to_vec(),
            signature: [8; 64],
        };
        assert_eq!(Challenge::decode(&challenge.encode()), Some(challenge));
        let join = Join {
            nonce: [9; 32],
            key_package: vec![1, 2],
            credential_id: vec![3],
            authenticator_data: vec![4; 37],
            client_data_json: vec![5],
            signature: vec![6; 70],
        };
        let bytes = join.encode();
        assert_eq!(Join::decode(&bytes), Some(join));
        assert_eq!(Join::decode(&[&bytes[..], &[0]].concat()), None);
        // The pairing's statement binds the fingerprint, the group and the key package.
        assert_eq!(
            pair_statement(&[1; 32], &[2; 32], b"kp")[32..],
            [&[2u8; 32][..], b"kp"].concat()[..]
        );
    }

    /// PASSKEY-1 › *a second browser*: given the card, a second device asks,
    /// checks the challenge against the card, asserts with the passkey the
    /// first pairing enrolled, and is committed. Both open the next message;
    /// the second opens none sent before it joined.
    #[tokio::test]
    async fn a_second_device_joins_on_the_enrolled_passkey_and_opens_only_what_follows() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = First::new(dir.path()).await;
        assert_eq!(first.card.mls_key, first.machine.state().signature_key());
        assert_eq!(
            Card::decode(&first.card.encode()).as_ref(),
            Some(&first.card)
        );
        let before = first.device.seal(b"before").unwrap();
        first.device.acknowledge(&before).unwrap();
        first.deliver(before).await;
        let echoed_before = outbox(&first.posted, 1).await.remove(0);
        assert_eq!(first.device.open(&echoed_before).unwrap(), b"before");

        let mut second = Endpoint::new(b"second device").unwrap();
        let challenged = first.ask(&second, b"second device").await;
        assert_eq!(challenged.device_key, second.signature_key());
        assert_eq!(challenged.credential_id, b"test-ES256-key");
        assert!(challenged.verify(&first.card.mls_key, &first.card.group));
        let join = join_record(
            &first.card,
            &challenged,
            &mut second,
            &mut passkey(),
            PURPOSE,
        );
        first.deliver(join).await;
        let [commit, welcome] = <[Vec<u8>; 2]>::try_from(outbox(&first.posted, 2).await).unwrap();
        second
            .join_destination(
                &first.card.group,
                store::HOST,
                &first.card.mls_key,
                &welcome,
            )
            .unwrap();
        first.device.apply_commit(&commit).unwrap();
        assert!(
            second.open(&echoed_before).is_err(),
            "opened a message from before it joined"
        );

        let after = first.device.seal(b"after").unwrap();
        first.device.acknowledge(&after).unwrap();
        first.deliver(after).await;
        let echoed = outbox(&first.posted, 1).await.remove(0);
        assert_eq!(first.device.open(&echoed).unwrap(), b"after");
        assert_eq!(second.open(&echoed).unwrap(), b"after");
        let db = store::connect(dir.path()).unwrap();
        let mut listed: Vec<String> = db
            .prepare("SELECT principal FROM devices")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        listed.sort();
        let mut want = vec![
            principal(&first.device.signature_key()),
            principal(&second.signature_key()),
        ];
        want.sort();
        assert_eq!(listed, want);
        // The nonce is spent, and the counter the assertion carried is kept.
        let open: u32 = db
            .query_row("SELECT count(*) FROM join_nonces", [], |r| r.get(0))
            .unwrap();
        assert_eq!(open, 0);
        let kept: Vec<u8> = db
            .query_row("SELECT credential FROM pairing", [], |r| r.get(0))
            .unwrap();
        assert_eq!(pairing::enrolled(&kept).unwrap().sign_count, 1);
    }

    /// PASSKEY-1 › *a passkey the machine never enrolled*: another passkey
    /// (another key under the same id, or another id), and the enrolled one
    /// without user verification, add nothing and post nothing.
    #[tokio::test]
    async fn a_passkey_never_enrolled_or_an_unverified_assertion_adds_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = First::new(dir.path()).await;
        let mut second = Endpoint::new(b"second device").unwrap();
        let challenged = first.ask(&second, b"second device").await;
        let mut unverified = passkey();
        unverified.verified = false;
        for mut other in [
            Authenticator::new(0x33, b"test-ES256-key"),
            Authenticator::new(0x21, b"another-key"),
            unverified,
        ] {
            let join = join_record(&first.card, &challenged, &mut second, &mut other, PURPOSE);
            first.deliver(join).await;
            first.quiet().await;
            assert_eq!(first.members(), 2);
        }
        // The nonce was not spent by them: the enrolled passkey, verified, still joins.
        let join = join_record(
            &first.card,
            &challenged,
            &mut second,
            &mut passkey(),
            PURPOSE,
        );
        first.deliver(join).await;
        assert_eq!(outbox(&first.posted, 2).await.len(), 2);
        assert_eq!(first.members(), 3);
    }

    /// PASSKEY-1 › *a challenge used twice*: the same join again adds
    /// nothing, and neither does a fresh assertion over the spent nonce.
    #[tokio::test]
    async fn a_join_sent_twice_adds_nothing_the_second_time() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = First::new(dir.path()).await;
        let mut second = Endpoint::new(b"second device").unwrap();
        let challenged = first.ask(&second, b"second device").await;
        let mut key = passkey();
        let join = join_record(&first.card, &challenged, &mut second, &mut key, PURPOSE);
        first.deliver(join.clone()).await;
        assert_eq!(outbox(&first.posted, 2).await.len(), 2);
        let state: Vec<u8> = store::connect(dir.path())
            .unwrap()
            .query_row("SELECT endpoint FROM mls", [], |r| r.get(0))
            .unwrap();
        first.deliver(join).await;
        first.quiet().await;
        // A third device, its own assertion over the spent nonce.
        let mut third = Endpoint::new(b"third device").unwrap();
        let replayed = join_record(&first.card, &challenged, &mut third, &mut key, PURPOSE);
        first.deliver(replayed).await;
        first.quiet().await;
        let after: Vec<u8> = store::connect(dir.path())
            .unwrap()
            .query_row("SELECT endpoint FROM mls", [], |r| r.get(0))
            .unwrap();
        assert!(state == after, "the group changed");
        assert_eq!(first.members(), 3);
        // Asked again, a member's key is given no challenge.
        first
            .deliver(
                Ask {
                    device_key: second.signature_key(),
                    identity: b"second device".to_vec(),
                }
                .encode(),
            )
            .await;
        first.quiet().await;
    }

    /// PASSKEY-1 › *a sign-in offered as an approval*: an assertion made for
    /// `sign-in` over the very statement bytes of the join is refused.
    #[tokio::test]
    async fn a_sign_in_assertion_over_the_same_bytes_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = First::new(dir.path()).await;
        let mut second = Endpoint::new(b"second device").unwrap();
        let challenged = first.ask(&second, b"second device").await;
        for purpose in ["sign-in", "machine-pair"] {
            let join = join_record(
                &first.card,
                &challenged,
                &mut second,
                &mut passkey(),
                purpose,
            );
            first.deliver(join).await;
            first.quiet().await;
            assert_eq!(first.members(), 2);
        }
    }

    /// PASSKEY-1 › *the relay stands in as the machine*, at the device's
    /// checks: a challenge signed by another key, or for another group, is
    /// refused against the card; so is a Welcome from a group the relay made.
    #[tokio::test]
    async fn a_challenge_or_welcome_not_signed_by_the_card_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = First::new(dir.path()).await;
        let mut second = Endpoint::new(b"second device").unwrap();
        let challenged = first.ask(&second, b"second device").await;
        let relay = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let mut forged = challenged.clone();
        forged.signature = relay.sign(&forged.signed(&first.card.group)).to_bytes();
        assert!(!forged.verify(&first.card.mls_key, &first.card.group));
        assert!(!challenged.verify(&first.card.mls_key, b"another group"));
        let mut renonced = challenged.clone();
        renonced.nonce = [0; 32];
        assert!(!renonced.verify(&first.card.mls_key, &first.card.group));
        // The relay's own group, for this device's key package.
        let mut stand_in = Endpoint::new(store::HOST).unwrap();
        let welcome = stand_in
            .invite_destination(
                &first.card.group,
                b"second device",
                &second.signature_key(),
                &second.key_package().unwrap(),
            )
            .unwrap();
        assert!(
            second
                .join_destination(
                    &first.card.group,
                    store::HOST,
                    &first.card.mls_key,
                    &welcome
                )
                .is_err()
        );
    }

    /// A machine whose kept passkey cannot be read (the earlier build's
    /// directory as `test_group` writes it) gives no card and answers no ask.
    #[tokio::test]
    async fn a_machine_with_no_readable_passkey_gives_no_card_and_answers_no_ask() {
        let dir = tempfile::tempdir().unwrap();
        let _pair = crate::test_group::Paired::new(dir.path(), "work", "machine", 1);
        let machine = machine(dir.path());
        let (attached, posted) = inbox(&machine);
        assert!(card(dir.path()).is_err());
        let device = Endpoint::new(b"second device").unwrap();
        let ask = Ask {
            device_key: device.signature_key(),
            identity: b"second device".to_vec(),
        };
        assert_eq!(attached.keep(1, ask.encode()).await.unwrap(), 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(posted.lock().unwrap().is_empty());
    }

    /// A second device joins `first` with the card and a touch: the
    /// challenge verifies against the card, the device is added, and both
    /// open the next message. Answers the challenge.
    async fn second_joins(first: &mut First) -> Challenge {
        let card = card(first.dir()).unwrap();
        assert_eq!(card, first.card);
        let mut second = Endpoint::new(b"second device").unwrap();
        let challenged = first.ask(&second, b"second device").await;
        assert!(challenged.verify(&card.mls_key, &card.group));
        let join = join_record(&card, &challenged, &mut second, &mut passkey(), PURPOSE);
        first.deliver(join).await;
        let [commit, welcome] = <[Vec<u8>; 2]>::try_from(outbox(&first.posted, 2).await).unwrap();
        second
            .join_destination(&card.group, store::HOST, &card.mls_key, &welcome)
            .unwrap();
        first.device.apply_commit(&commit).unwrap();
        let after = first.device.seal(b"after").unwrap();
        first.device.acknowledge(&after).unwrap();
        first.deliver(after).await;
        let echoed = outbox(&first.posted, 1).await.remove(0);
        assert_eq!(first.device.open(&echoed).unwrap(), b"after");
        assert_eq!(second.open(&echoed).unwrap(), b"after");
        assert_eq!(first.members(), 3);
        challenged
    }

    /// PASSKEY-5 › *a machine paired before*: a machine an earlier build
    /// paired (its MLS key made by the endpoint, no seed kept, its passkey
    /// kept as webauthn-rs-core's `Credential`), upgraded, gives its card
    /// and admits a second device on a touch, with no pairing again.
    #[tokio::test]
    async fn a_machine_paired_before_passkey_4_admits_a_second_device() {
        use webauthn_rs_core::proto::*;
        let dir = tempfile::tempdir().unwrap();
        let mut first = First::new(dir.path()).await;
        let db = store::connect(dir.path()).unwrap();
        let kept: Vec<u8> = db
            .query_row("SELECT credential FROM pairing", [], |r| r.get(0))
            .unwrap();
        let held = pairing::enrolled(&kept).unwrap();
        let cose: serde_cbor_2::Value = serde_cbor_2::from_slice(&held.public_key).unwrap();
        let earlier = Credential {
            cred_id: held.credential_id.clone().into(),
            cred: COSEKey::try_from(&cose).unwrap(),
            counter: held.sign_count,
            transports: None,
            user_verified: true,
            backup_eligible: false,
            backup_state: false,
            registration_policy: UserVerificationPolicy::Required,
            extensions: RegisteredExtensions::none(),
            attestation: ParsedAttestation {
                data: ParsedAttestationData::None,
                metadata: AttestationMetadata::None,
            },
            attestation_format: AttestationFormat::None,
        };
        db.execute(
            "UPDATE pairing SET credential=?1",
            [serde_json::to_vec(&earlier).unwrap()],
        )
        .unwrap();
        let no_seed: bool = db
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='signer')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(no_seed, "a seed kept for the MLS key");
        drop(db);
        second_joins(&mut first).await;
        // The passkey is kept as PASSKEY-2's `Enrolled` from now on.
        let db = store::connect(dir.path()).unwrap();
        let kept: Vec<u8> = db
            .query_row("SELECT credential FROM pairing", [], |r| r.get(0))
            .unwrap();
        assert!(serde_json::from_slice::<plexus_credentials::passkey::Enrolled>(&kept).is_ok());
    }

    /// A machine PASSKEY-4's build paired, its MLS key made from a seed it
    /// kept: the seed goes at the next start, the key stays, and the
    /// challenge's signature is the very one that build made from the seed,
    /// so a page built then checks it as before.
    #[tokio::test]
    async fn a_machine_paired_on_a_kept_seed_keeps_its_key_and_forgets_the_seed() {
        let dir = tempfile::tempdir().unwrap();
        let seed = [42; 32];
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        drop(State::create(dir.path(), &Endpoint::with_key(store::HOST, &seed).unwrap()).unwrap());
        let db = store::connect(dir.path()).unwrap();
        db.execute_batch(
            "CREATE TABLE signer (singleton INTEGER PRIMARY KEY CHECK(singleton=1), seed BLOB NOT NULL)",
        )
        .unwrap();
        db.execute("INSERT INTO signer VALUES(1, ?1)", [&seed[..]])
            .unwrap();
        drop(db);
        let mut first = First::new(dir.path()).await;
        assert_eq!(first.card.mls_key, public);
        let gone: bool = store::connect(dir.path())
            .unwrap()
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='signer')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(gone, "the seed is still kept");
        let challenged = second_joins(&mut first).await;
        let before = ed25519_dalek::SigningKey::from_bytes(&seed)
            .sign(&challenged.signed(&first.card.group));
        assert_eq!(challenged.signature, before.to_bytes());
    }

    // Two devices served at once, through a relay double that holds the two
    // logs, as plexus-mls's own tests do.

    #[derive(Clone)]
    struct Logs {
        inbox: Arc<Mutex<Vec<Vec<u8>>>>,
        outbox: Arc<Mutex<Vec<Vec<u8>>>>,
        changed: Arc<watch::Sender<u64>>,
    }

    impl Logs {
        fn new() -> Self {
            Self {
                inbox: Arc::default(),
                outbox: Arc::default(),
                changed: Arc::new(watch::channel(0).0),
            }
        }

        fn send_in(&self, bytes: Vec<u8>) -> u64 {
            let mut inbox = self.inbox.lock().unwrap();
            inbox.push(bytes);
            let offset = inbox.len() as u64;
            drop(inbox);
            self.changed.send_modify(|n| *n += 1);
            offset
        }

        /// The outbox entry at `offset`, once there.
        async fn at(&self, offset: u64) -> Vec<u8> {
            let mut changed = self.changed.subscribe();
            loop {
                if let Some(entry) = self
                    .outbox
                    .lock()
                    .unwrap()
                    .get(offset as usize - 1)
                    .cloned()
                {
                    return entry;
                }
                changed.changed().await.unwrap();
            }
        }

        fn posted(&self) -> u64 {
            self.outbox.lock().unwrap().len() as u64
        }

        fn attach(&self, machine: &Machine) -> tokio::task::JoinHandle<()> {
            let logs = self.clone();
            let machine = machine.clone();
            tokio::task::spawn_local(async move {
                let attachment = machine.attach(logs.clone());
                let inbox = attachment.inbox();
                let mut next = inbox.position(1).unwrap() + 1;
                let mut changed = logs.changed.subscribe();
                loop {
                    let entry = logs.inbox.lock().unwrap().get(next as usize - 1).cloned();
                    match entry {
                        Some(sealed) => {
                            assert_eq!(
                                inbox.keep(next, plexus::Bytes::from(sealed)).await,
                                Ok(next)
                            );
                            next += 1;
                        }
                        None => {
                            let _ = changed.changed().await;
                        }
                    }
                }
            })
        }
    }

    impl Door for Logs {
        fn post(&self, sealed: Vec<u8>) -> BoxFuture<'_, io::Result<u64>> {
            Box::pin(async move {
                let mut outbox = self.outbox.lock().unwrap();
                outbox.push(sealed);
                let offset = outbox.len() as u64;
                drop(outbox);
                self.changed.send_modify(|n| *n += 1);
                Ok(offset)
            })
        }
    }

    impl Relay for Logs {
        fn send(&self, sealed: Vec<u8>) -> BoxFuture<'_, io::Result<u64>> {
            Box::pin(async move { Ok(self.send_in(sealed)) })
        }

        fn watch(&self, after: u64) -> BoxFuture<'_, io::Result<Watched>> {
            let logs = self.clone();
            Box::pin(async move {
                let changed = logs.changed.subscribe();
                Ok(Watched::Entries(
                    stream::unfold(
                        (after, changed, logs),
                        |(after, mut changed, logs)| async move {
                            loop {
                                let entry =
                                    logs.outbox.lock().unwrap().get(after as usize).cloned();
                                if let Some(sealed) = entry {
                                    return Some((
                                        Ok((after + 1, sealed)),
                                        (after + 1, changed, logs),
                                    ));
                                }
                                changed.changed().await.ok()?;
                            }
                        },
                    )
                    .boxed(),
                ))
            })
        }

        fn connected(&self) -> BoxFuture<'_, io::Result<bool>> {
            Box::pin(async { Ok(true) })
        }
    }

    const QUICK: Timing = Timing {
        handshake: Duration::from_secs(5),
        receipt: Duration::from_secs(5),
        probe: Duration::from_millis(100),
    };

    /// `echo.say` over a fresh session of `member`: the caller it answers.
    async fn caller(member: &Member) -> io::Result<String> {
        call_service(member, "echo.say").await
    }

    async fn call_service(member: &Member, method: &str) -> io::Result<String> {
        let link = member.connect().await?;
        let (conn, driver) = plexus::Connection::new(link.channel, None);
        tokio::spawn(driver);
        let reply = conn
            .call(method, json!({"text": "who"}))
            .await
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        let reply: Value = serde_json::from_str(reply.get()).unwrap();
        Ok(reply["caller"].as_str().unwrap().to_owned())
    }

    /// PASSKEY-4 › *two devices at once*, and a removal: the first pairing
    /// and a join through the relay double; both devices call at once and
    /// each is answered its own key under its own row; one is removed and
    /// the other keeps working.
    #[test]
    fn two_devices_are_served_at_once_and_one_removed_leaves_the_other() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        runtime.block_on(local.run_until(async {
            tokio::time::timeout(Duration::from_secs(60), two_devices())
                .await
                .expect("in time");
        }));
    }

    async fn two_devices() {
        let dir = tempfile::tempdir().unwrap();
        let invite = token(dir.path());
        let group = Arc::new(Group::default());
        let machine = machine(dir.path());
        *group.lock() = Some((machine.clone(), store::connect(dir.path()).unwrap()));
        let logs = Logs::new();
        let _attached = logs.attach(&machine);
        let serving = {
            let (machine, group) = (machine.clone(), group.clone());
            tokio::task::spawn_local(async move {
                let terminal = agent_terminal::AgentTerminal::default();
                let services = [crate::authorized_service(
                    crate::Device::can_write,
                    |_, server| {
                        crate::echo::serve(crate::echo::Echo, server, "extra");
                    },
                )];
                while let Ok(link) = machine.accept().await {
                    if let Some(session) = serve_device(&group, &terminal, &services, link, None) {
                        tokio::spawn(session);
                    }
                }
            })
        };

        // The request's identity is the first device's, `test device`.
        let mut ada = Endpoint::new(b"test device").unwrap();
        logs.send_in(registration::request(&invite, &mut ada, true));
        let welcome = logs.at(1).await;
        ada.join_destination(
            &field(&invite, "group"),
            store::HOST,
            &field(&invite, "mlsKey"),
            &welcome,
        )
        .unwrap();

        let card = card(dir.path()).unwrap();
        let mut bea = Endpoint::new(b"bea").unwrap();
        logs.send_in(
            Ask {
                device_key: bea.signature_key(),
                identity: b"bea".to_vec(),
            }
            .encode(),
        );
        let challenged = Challenge::decode(&logs.at(2).await).unwrap();
        assert!(challenged.verify(&card.mls_key, &card.group));
        logs.send_in(join_record(
            &card,
            &challenged,
            &mut bea,
            &mut passkey(),
            PURPOSE,
        ));
        let (commit, welcome) = (logs.at(3).await, logs.at(4).await);
        bea.join_destination(&card.group, store::HOST, &card.mls_key, &welcome)
            .unwrap();
        ada.apply_commit(&commit).unwrap();

        let member = |name: &str, endpoint: &Endpoint| {
            let state = State::import(
                &dir.path().join(name),
                &endpoint.snapshot().unwrap(),
                None,
                logs.posted(),
            )
            .unwrap();
            Member::new(state, logs.clone()).unwrap().with_timing(QUICK)
        };
        let (ada_member, bea_member) = (member("ada", &ada), member("bea", &bea));
        let (ada_key, bea_key) = (
            principal(&ada.signature_key()),
            principal(&bea.signature_key()),
        );
        let (a, b) = futures::join!(caller(&ada_member), caller(&bea_member));
        assert_eq!((a.unwrap(), b.unwrap()), (ada_key.clone(), bea_key.clone()));

        // Each its own row: one made watch-only leaves the other writable.
        let owner = devices::Devices::new(group.clone());
        let mut listed = owner.list().unwrap();
        listed.sort();
        let mut want = vec![ada_key.clone(), bea_key.clone()];
        want.sort();
        assert_eq!(listed, want);
        owner.watch_only(ada_key.clone(), true).unwrap();
        assert_eq!(
            crate::device_access::writable(&group, &ada_key),
            Some(false)
        );
        assert_eq!(crate::device_access::writable(&group, &bea_key), Some(true));

        // Same controller, different authorized service sets.
        assert!(call_service(&ada_member, "extra.say").await.is_err());
        assert_eq!(
            call_service(&bea_member, "extra.say").await.unwrap(),
            bea_key
        );
        assert_eq!(caller(&ada_member).await.unwrap(), ada_key);

        // ada removed: bea keeps working, ada is served no more.
        owner.remove(ada_key.clone()).await.unwrap();
        assert_eq!(owner.list().unwrap(), vec![bea_key.clone()]);
        assert_eq!(caller(&bea_member).await.unwrap(), bea_key);
        assert!(
            caller(&ada_member).await.is_err(),
            "a removed device was served"
        );
        assert_eq!(caller(&bea_member).await.unwrap(), bea_key);
        serving.abort();
    }
}
