//! Explicit, bilateral management of provider profiles. No adapter inspects
//! another program's login state. The only enrolled material lives in this
//! manager's private store. Neither the UI nor the policy issuer has a key.
use hpke_rs::{
    Hpke, HpkeKeyPair, HpkePublicKey, Mode,
    hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm},
    rustcrypto::HpkeRustCrypto,
};
use plexus::{Bytes, PeerLease};
use plexus_dispatch::{
    Dispatch, ModelAvailability, ProviderAccess, ProviderError, ProviderRequest, ProviderStatus,
};
use plexus_permissions::computer::Permit;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

#[plexus::activation]
pub mod provisioning {
    use super::*;

    pub enum Failure {
        Denied,
        Conflict,
        Expired,
        Unavailable,
    }

    pub enum Direction {
        Source,
        Target,
    }

    pub enum Method {
        #[wire("portable_key")]
        PortableKey,
        Delegated,
    }

    pub enum State {
        Available,
        Pending,
        Active,
        Withdrawn,
        Expired,
        Changed,
    }

    /// Only public aliases and the status of this exact authorized route.
    pub struct Link {
        pub id: String,
        pub group: String,
        pub peer: String,
        pub provider: String,
        pub profile: String,
        pub direction: Direction,
        pub method: Method,
        pub scope: String,
        pub version: u32,
        pub duration: u32,
        pub program: String,
        pub project: String,
        pub models: Vec<String>,
        pub state: State,
        pub request: Option<String>,
        pub expires: Option<u64>,
        pub rotation: bool,
    }

    #[derive(Clone, Default)]
    pub struct Provisioning {
        pub(super) store: Store,
        pub(super) authority: Arc<OnceLock<(Permit, PeerLease)>>,
    }

    impl Provisioning {
        /// Check both registrations. No request is issued by a read.
        pub fn links(&self) -> Result<Vec<Link>, Failure> {
            self.inspect()
        }
        /// The source can only address a pre-approved, pinned recipient.
        pub fn offer(&self, id: String, request: String) -> Result<Bytes, Failure> {
            self.issue(&id, &request)
        }
        /// The target has its own local policy. A repeated request cannot
        /// replace an account. Resolve uncertain outcomes through links.
        pub fn accept(&self, id: String, request: String, packet: Bytes) -> Result<Link, Failure> {
            self.receive(&id, &request, &packet)
        }
        /// Discard this target's sealed grant. This cannot revoke a key at
        /// its provider. The rotation flag survives a restart.
        pub fn withdraw(&self, id: String, request: String) -> Result<Link, Failure> {
            self.remove(&id, &request)
        }
    }
}

use Failure::{Conflict, Denied, Expired, Unavailable};
use provisioning::{Direction, Failure, Link, Method, Provisioning, State};

const DOMAIN: &[u8] = b"menger/locus/managed-provider/1";
const WINDOW: u64 = 90;
const MAX_SECRET: usize = 16384;
const FILE: &str = "dispatch-providers.json";
const SEED: &str = "dispatch-provider-identity";
type Check<T> = Result<T, Failure>;

fn clock() -> Check<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Unavailable)?
        .as_secs())
}

fn hpke() -> Hpke<HpkeRustCrypto> {
    Hpke::new(
        Mode::Auth,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    )
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid managed provider configuration",
    )
}

// These files are owner-managed inputs, never user-supplied paths over RPC.
fn private(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > 262144 {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
            return Err(invalid());
        }
    }
    let mut input = fs::OpenOptions::new();
    input.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        input.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    let file = input.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        if opened.dev() != meta.dev()
            || opened.ino() != meta.ino()
            || opened.mode() & 0o077 != 0
            || opened.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(invalid());
        }
    }
    let mut data = Zeroizing::new(Vec::new());
    file.take(262145).read_to_end(&mut data)?;
    if data.len() > 262144 {
        return Err(invalid());
    }
    Ok(data)
}

fn identity(dir: &Path) -> io::Result<HpkeKeyPair> {
    let seed = private(&dir.join(SEED))?;
    if seed.len() != 32 {
        return Err(invalid());
    }
    hpke().derive_key_pair(&seed).map_err(|_| invalid())
}

/// Create a dedicated private key on first enrollment. Only the public pin
/// is returned. Never derive it from a computer, account or pairing key.
pub fn public_identity(dir: &Path) -> io::Result<String> {
    use std::io::Write;
    let mut create = fs::OpenOptions::new();
    create.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create.mode(0o600);
    }
    match create.open(dir.join(SEED)) {
        Ok(mut file) => {
            let mut seed = Zeroizing::new([0; 32]);
            getrandom::fill(seed.as_mut()).map_err(|_| invalid())?;
            file.write_all(seed.as_ref())?;
            file.sync_all()?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    Ok(hex::encode(identity(dir)?.public_key().as_slice()))
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Role {
    Source,
    Target,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ModeOfAccess {
    PortableKey,
    Delegated,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    id: String,
    owner: String,
    group: String,
    host: String,
    peer: String,
    peer_key: String,
    direction: Role,
    provider: String,
    profile: String,
    method: ModeOfAccess,
    scope: String,
    duration: u32,
    version: u32,
    program: String,
    project: PathBuf,
    models: BTreeSet<String>,
    // Only a source enrolled for export or a local provider-issued delegation.
    // A target for a portable key must have a vacant, dedicated slot.
    credential: Option<String>,
}

impl Drop for Route {
    fn drop(&mut self) {
        self.credential.zeroize()
    }
}

fn valid_secret(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_SECRET && !value.chars().any(char::is_control)
}

impl Route {
    fn source(&self) -> bool {
        self.direction == Role::Source
    }
    fn portable(&self) -> bool {
        self.method == ModeOfAccess::PortableKey
    }
    fn validate(&self, local: &HpkeKeyPair) -> io::Result<()> {
        let peer = hex::decode(&self.peer_key).map_err(|_| invalid())?;
        if peer.len() != 32
            || peer == [0u8; 32]
            || peer == local.public_key().as_slice()
            || self.host == self.peer
            || self.version == 0
            || !(60..=86400).contains(&self.duration)
            || self.models.is_empty()
            || self.models.len() > 128
            || !self.project.is_absolute()
            || !self.project.is_dir()
            || self.project.canonicalize()? != self.project
            || [
                &self.id,
                &self.owner,
                &self.group,
                &self.host,
                &self.peer,
                &self.provider,
                &self.profile,
                &self.scope,
                &self.program,
            ]
            .into_iter()
            .chain(self.models.iter())
            .any(|s| s.trim().is_empty() || s.len() > 256 || s.chars().any(char::is_control))
            || self.credential.is_some() != (self.source() || !self.portable())
            || self.credential.as_ref().is_some_and(|v| !valid_secret(v))
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn public(&self) -> Check<HpkePublicKey> {
        Ok(HpkePublicKey::new(
            hex::decode(&self.peer_key).map_err(|_| Denied)?,
        ))
    }
    fn local_use(&self, p: &Permit) -> bool {
        self.group == p.group
            && self.host == p.host
            && self.owner == p.user
            && !p.generation.is_empty()
    }
    fn permits(&self, p: &Permit) -> bool {
        self.local_use(p)
            && p.provider_peers
                .get(&self.peer)
                .is_some_and(|g| !g.is_empty())
    }
    fn matches(&self, q: &ProviderRequest) -> bool {
        self.provider == q.provider
            && self.profile == q.profile
            && self.program == q.kind
            && Path::new(&q.cwd) == self.project
            && self.models.contains(&q.model)
            && matches!(
                (&self.method, &q.access),
                (ModeOfAccess::PortableKey, ProviderAccess::PortableKey)
                    | (ModeOfAccess::Delegated, ProviderAccess::Delegated)
            )
    }
    // Both endpoints construct this independently. Neither accepts public
    // metadata (especially a recipient public key) from the requester.
    fn context(&self, p: &Permit, request: &str, issued: u64) -> Check<Vec<u8>> {
        let peer = p.provider_peers.get(&self.peer).ok_or(Denied)?;
        let (from, to) = if self.source() {
            ((&self.host, &p.generation), (&self.peer, peer))
        } else {
            ((&self.peer, peer), (&self.host, &p.generation))
        };
        serde_json::to_vec(&(
            &self.id,
            &self.owner,
            &self.group,
            from,
            to,
            &self.provider,
            &self.profile,
            self.portable(),
            &self.scope,
            self.version,
            self.duration,
            request,
            issued,
        ))
        .map_err(|_| Unavailable)
    }
    fn slot(&self) -> Check<String> {
        let encoded =
            serde_json::to_vec(&(&self.owner, &self.group, &self.host, &self.id, self.version))
                .map_err(|_| Unavailable)?;
        Ok(hex::encode(Sha256::digest(encoded)))
    }
}

#[derive(Clone, Default)]
pub struct Store(Option<Arc<Manager>>);
struct Manager {
    local: HpkeKeyPair,
    entries: Vec<Route>,
    db: Mutex<Connection>,
    path: PathBuf,
    fingerprint: [u8; 32],
}

impl Store {
    pub fn load(dir: &Path) -> io::Result<Self> {
        let path = dir.join(FILE);
        let raw = match private(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let local = identity(dir)?;
        let entries: Vec<Route> = serde_json::from_slice(&raw).map_err(|_| invalid())?;
        let mut ids = BTreeSet::new();
        let mut slots = BTreeMap::new();
        let mut targets = BTreeSet::new();
        for item in &entries {
            item.validate(&local)?;
            let slot = (
                &item.group,
                &item.host,
                &item.owner,
                &item.provider,
                &item.profile,
                &item.program,
                &item.project,
            );
            if !ids.insert((&item.group, &item.host, &item.id))
                || !targets.insert((slot, &item.peer))
            {
                return Err(invalid());
            }
            // One owner may explicitly nominate several peers for the same
            // source profile. Never accept a second writer to a target slot.
            if let Some(other) = slots.insert(slot, item)
                && (!other.source()
                    || !item.source()
                    || item.credential != other.credential
                    || item.version != other.version
                    || item.method != other.method)
            {
                return Err(invalid());
            }
        }
        let db_path = dir.join("dispatch-provisions.sqlite3");
        let mut open = fs::OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open.mode(0o600);
        }
        match open.open(&db_path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&db_path)?;
                if !meta.is_file() {
                    return Err(invalid());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.mode() & 0o077 != 0
                        || meta.nlink() != 1
                        || meta.uid() != rustix::process::geteuid().as_raw()
                    {
                        return Err(invalid());
                    }
                }
            }
            Err(e) => return Err(e),
            Ok(_) => (),
        }
        let db = Connection::open(db_path).map_err(|_| invalid())?;
        db.execute_batch("PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS provisions(slot TEXT PRIMARY KEY, request TEXT UNIQUE NOT NULL,
                issued INTEGER NOT NULL, envelope BLOB, withdrawn INTEGER);
            CREATE TABLE IF NOT EXISTS requests(request TEXT PRIMARY KEY, slot TEXT, actor TEXT, outcome TEXT, time INTEGER);
        ").map_err(|_|invalid())?;
        Ok(Self(Some(Arc::new(Manager {
            local,
            entries,
            db: Mutex::new(db),
            path,
            fingerprint: Sha256::digest(&raw).into(),
        }))))
    }
    pub fn enabled(&self) -> bool {
        self.0.is_some()
    }
    pub(crate) fn session(&self) -> Provisioning {
        Provisioning {
            store: self.clone(),
            authority: Arc::default(),
        }
    }
}
struct Record {
    request: String,
    issued: u64,
    envelope: Option<Bytes>,
    withdrawn: Option<u64>,
}

impl Manager {
    fn record(&self, route: &Route) -> Check<Option<Record>> {
        let db = self.db.lock().map_err(|_| Unavailable)?;
        db.query_row(
            "SELECT request,issued,envelope,withdrawn FROM provisions WHERE slot=?",
            [route.slot()?],
            |r| {
                Ok(Record {
                    request: r.get(0)?,
                    issued: r.get(1)?,
                    envelope: r.get(2)?,
                    withdrawn: r.get(3)?,
                })
            },
        )
        .optional()
        .map_err(|_| Unavailable)
    }
    fn open(
        &self,
        p: &Permit,
        route: &Route,
        record: &Record,
        now: u64,
    ) -> Check<Zeroizing<Vec<u8>>> {
        if route.source() || record.withdrawn.is_some() {
            return Err(Denied);
        }
        if now >= record.issued.saturating_add(route.duration.into())
            || record.issued > now.saturating_add(10)
        {
            return Err(Expired);
        }
        let packet = record.envelope.as_deref().ok_or(Denied)?;
        if !(56..=MAX_SECRET + 56).contains(&packet.len()) {
            return Err(Denied);
        }
        let aad = route.context(p, &record.request, record.issued)?;
        let bytes = Zeroizing::new(
            hpke()
                .open(
                    &packet[8..40],
                    self.local.private_key(),
                    DOMAIN,
                    &aad,
                    &packet[40..],
                    None,
                    None,
                    Some(&route.public()?),
                )
                .map_err(|_| Denied)?,
        );
        if route.portable() {
            if !valid_secret(std::str::from_utf8(&bytes).map_err(|_| Denied)?) {
                return Err(Denied);
            }
            Ok(bytes)
        } else {
            // Delegations are issued for this target, locally. The message
            // authorizes use and cannot be used as a provider token itself.
            if !bytes.is_empty() {
                return Err(Denied);
            }
            Ok(Zeroizing::new(
                route
                    .credential
                    .as_deref()
                    .ok_or(Denied)?
                    .as_bytes()
                    .to_vec(),
            ))
        }
    }
    fn link(&self, p: &Permit, route: &Route) -> Check<Link> {
        let mut state = State::Available;
        let mut request = None;
        let mut expires = None;
        let mut rotation = false;
        if let Some(row) = self.record(route)? {
            let now = clock()?;
            let expiry = row.issued.saturating_add(if route.source() {
                WINDOW
            } else {
                u64::from(route.duration)
            });
            state = if row.withdrawn.is_some() {
                State::Withdrawn
            } else if now >= expiry {
                State::Expired
            } else if route.source() {
                State::Pending
            } else if self.open(p, route, &row, now).is_ok() {
                State::Active
            } else {
                State::Changed
            };
            request = Some(row.request);
            expires = Some(expiry);
            rotation = route.portable() && !route.source() && !matches!(state, State::Active);
        }
        Ok(Link {
            id: route.id.clone(),
            group: route.group.clone(),
            peer: route.peer.clone(),
            provider: route.provider.clone(),
            profile: route.profile.clone(),
            direction: if route.source() {
                Direction::Source
            } else {
                Direction::Target
            },
            method: if route.portable() {
                Method::PortableKey
            } else {
                Method::Delegated
            },
            scope: route.scope.clone(),
            duration: route.duration,
            version: route.version,
            program: route.program.clone(),
            project: route.project.to_string_lossy().into_owned(),
            models: route.models.iter().cloned().collect(),
            state,
            request,
            expires,
            rotation,
        })
    }
    fn commit(
        &self,
        p: &Permit,
        route: &Route,
        request: &str,
        issued: u64,
        packet: Option<&[u8]>,
    ) -> Check<()> {
        let mut db = self.db.lock().map_err(|_| Unavailable)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| Unavailable)?;
        let slot = route.slot()?;
        if route.source() {
            // A second confirmation can replace a never-delivered offer only
            // after its acceptance window closes. Never reissue a request ID.
            tx.execute("DELETE FROM provisions WHERE slot=? AND issued<=? AND envelope IS NULL AND withdrawn IS NULL",
                params![slot,issued.saturating_sub(WINDOW)]).map_err(|_|Unavailable)?;
        }
        let outcome = if route.source() {
            "offered"
        } else {
            "accepted"
        };
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO requests VALUES(?,?,?,?,?)",
                params![request, slot, p.user, outcome, issued],
            )
            .map_err(|_| Unavailable)?;
        if inserted != 1 {
            return Err(Conflict);
        }
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO provisions(slot,request,issued,envelope) VALUES(?,?,?,?)",
                params![slot, request, issued, packet],
            )
            .map_err(|_| Unavailable)?;
        if inserted != 1 {
            return Err(Conflict);
        }
        tx.commit().map_err(|_| Unavailable)
    }
}

fn request_id(request: &str) -> Check<()> {
    if request.len() != 32
        || !request
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Denied);
    }
    Ok(())
}

impl Provisioning {
    pub(crate) fn admit(&self, permit: Permit, lease: PeerLease) {
        let _ = self.authority.set((permit, lease));
    }
    fn authorize(&self) -> Check<(&Manager, &Permit)> {
        let (p, lease) = self.authority.get().ok_or(Denied)?;
        if !lease.live()
            || !p.operations.contains("terminal.read")
            || !p.operations.contains("terminal.write")
        {
            return Err(Denied);
        }
        let manager = self.store.0.as_deref().ok_or(Denied)?;
        // Removing or rotating the enrollment stops use on existing channels
        // immediately. The next host start loads the replacement.
        if Sha256::digest(&private(&manager.path).map_err(|_| Denied)?[..])[..]
            != manager.fingerprint
        {
            return Err(Denied);
        }
        Ok((manager, p))
    }
    fn route(&self, id: &str, source: bool) -> Check<(&Manager, &Permit, &Route)> {
        let (m, p) = self.authorize()?;
        let entry = m
            .entries
            .iter()
            .find(|r| r.id == id && r.source() == source && r.permits(p))
            .ok_or(Denied)?;
        Ok((m, p, entry))
    }
    fn inspect(&self) -> Check<Vec<Link>> {
        let (m, p) = self.authorize()?;
        m.entries
            .iter()
            .filter(|r| r.permits(p))
            .map(|r| m.link(p, r))
            .collect()
    }
    fn issue(&self, id: &str, request: &str) -> Check<Bytes> {
        request_id(request)?;
        let (m, p, route) = self.route(id, true)?;
        let issued = clock()?;
        let aad = route.context(p, request, issued)?;
        let payload = if route.portable() {
            route.credential.as_deref().ok_or(Denied)?.as_bytes()
        } else {
            b""
        };
        let (enc, sealed) = hpke()
            .seal(
                &route.public()?,
                DOMAIN,
                &aad,
                payload,
                None,
                None,
                Some(m.local.private_key()),
            )
            .map_err(|_| Denied)?;
        let packet = [issued.to_be_bytes().as_slice(), &enc, &sealed].concat();
        self.authorize()?;
        m.commit(p, route, request, issued, None)?;
        Ok(packet)
    }
    fn receive(&self, id: &str, request: &str, packet: &[u8]) -> Check<Link> {
        request_id(request)?;
        let (m, p, route) = self.route(id, false)?;
        if !(56..=MAX_SECRET + 56).contains(&packet.len()) {
            return Err(Denied);
        }
        let issued = u64::from_be_bytes(packet[..8].try_into().map_err(|_| Denied)?);
        let now = clock()?;
        if issued > now.saturating_add(10) || issued.saturating_add(WINDOW) <= now {
            return Err(Expired);
        }
        let row = Record {
            request: request.into(),
            issued,
            envelope: Some(packet.into()),
            withdrawn: None,
        };
        m.open(p, route, &row, now)?;
        self.authorize()?;
        m.commit(p, route, request, issued, Some(packet))?;
        m.link(p, route)
    }
    fn remove(&self, id: &str, request: &str) -> Check<Link> {
        request_id(request)?;
        let (m, p, route) = self.route(id, false)?;
        let now = clock()?;
        {
            let mut db = m.db.lock().map_err(|_| Unavailable)?;
            let tx = db.transaction().map_err(|_| Unavailable)?;
            let n=tx.execute("UPDATE provisions SET envelope=NULL,withdrawn=coalesce(withdrawn,?) WHERE slot=? AND request=?",
                params![now,route.slot()?,request]).map_err(|_|Unavailable)?;
            if n != 1 {
                return Err(Conflict);
            }
            tx.execute("UPDATE requests SET outcome='withdrawn',time=? WHERE request=? AND outcome!='withdrawn'",
                params![now,request]).map_err(|_|Unavailable)?;
            tx.commit().map_err(|_| Unavailable)?;
        }
        m.link(p, route)
    }
    fn profile(&self, q: &ProviderRequest) -> Check<(String, Zeroizing<Vec<u8>>)> {
        let (m, p) = self.authorize()?;
        let r = m
            .entries
            .iter()
            .find(|r| {
                r.matches(q)
                    && (if r.source() {
                        r.local_use(p)
                    } else {
                        r.permits(p)
                    })
            })
            .ok_or(Denied)?;
        let (context, bytes) = if r.source() {
            (
                serde_json::to_vec(&(
                    "owner",
                    &p.group,
                    &p.host,
                    &p.generation,
                    &p.user,
                    &r.provider,
                    &r.profile,
                    r.version,
                ))
                .map_err(|_| Unavailable)?,
                Zeroizing::new(r.credential.as_deref().ok_or(Denied)?.as_bytes().to_vec()),
            )
        } else {
            let row = m.record(r)?.ok_or(Denied)?;
            (
                r.context(p, &row.request, row.issued)?,
                m.open(p, r, &row, clock()?)?,
            )
        };
        Ok((hex::encode(Sha256::digest(context)), bytes))
    }
    pub(crate) fn bind(&self, d: &Dispatch) -> Dispatch {
        if !self.store.enabled() {
            return d.clone();
        }
        let access = self.clone();
        let resolve = self.clone();
        d.with_provider_access(move |q| match access.profile(q) {
            Ok((revision, _)) => Ok(ProviderStatus {
                availability: ModelAvailability::Ready,
                revision,
            }),
            Err(Unavailable) => Err(ProviderError::Unavailable),
            Err(_) => Ok(ProviderStatus {
                availability: ModelAvailability::SignInRequired,
                revision: String::new(),
            }),
        })
        .with_provider_env(move |q| {
            let (_, secret) = resolve.profile(q).map_err(|_| ProviderError::Refused)?;
            let name = match (&*q.harness, &q.access) {
                ("codex", ProviderAccess::PortableKey | ProviderAccess::Delegated) => {
                    "OPENAI_API_KEY"
                }
                ("claude", ProviderAccess::PortableKey) => "ANTHROPIC_API_KEY",
                ("claude", ProviderAccess::Delegated) => "ANTHROPIC_AUTH_TOKEN",
                // Only the exact approved program/project/model receives
                // this binding. Never inherit a native harness sign-in.
                ("jsonl", ProviderAccess::PortableKey | ProviderAccess::Delegated) => {
                    "DISPATCH_PROVIDER_TOKEN"
                }
                _ => return Err(ProviderError::Refused),
            };
            let value = std::str::from_utf8(&secret).map_err(|_| ProviderError::Refused)?;
            Ok(BTreeMap::from([(name.to_owned(), value.to_owned())]))
        })
    }
}

#[cfg(test)]
mod tests;
