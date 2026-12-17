//! A machine serves SimpleInbox to the relay and local activations to its
//! paired devices. The sealed channel is plexus-mls's `Machine`: this daemon
//! attaches it to the relay's door, serves each device session it accepts
//! as that device's key, and keeps pairing and device policy beside its group.
mod agent_desktop;
pub mod computer;
mod device_access;
pub use device_access::devices;
#[cfg(test)]
extern crate self as plexus_locus;
pub mod join;
pub mod pairing;
pub mod providers;
mod store;
#[cfg(test)]
#[path = "../tests/support/paired.rs"]
mod test_group;

use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use futures::future::{BoxFuture, LocalBoxFuture};
use plexus::peer::{self, Side};
use plexus::tls::{Dial, Identity};
use plexus::{Bytes, Caller, Link, PeerInterface, Server};
use plexus_dispatch::Dispatch;
use plexus_mls::{Machine, OPEN_WAIT, State, rusqlite::Connection};
use simple_relay::door::{RPC_TIMEOUT, door_interface, relay_door::RelayDoor};
use simple_relay::simple_inbox::{self, InboxError, LocalInbox, SimpleInbox};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

const HANDSHAKE: Duration = Duration::from_secs(10);

/// A service is selected locally for a specific authenticated device.
/// Check can_write at each modifying RPC, including on an established session.
#[derive(Clone)]
pub struct Device {
    group: Arc<Group>,
    principal: String,
}

impl Device {
    pub fn principal(&self) -> &str {
        &self.principal
    }

    pub fn can_write(&self) -> bool {
        device_access::writable(&self.group, &self.principal) == Some(true)
    }
}

type Mount = Arc<dyn Fn(&Device, &mut Server) + Send + Sync>;

fn authorized_service(
    allowed: impl Fn(&Device) -> bool + Send + Sync + 'static,
    mount: impl Fn(Device, &mut Server) + Send + Sync + 'static,
) -> Mount {
    Arc::new(move |device, server| {
        if allowed(device) {
            mount(device.clone(), server);
        }
    })
}

/// The owner and each authorized device mount handles to the same sessions.
fn mount_dispatch(server: &mut Server, terminal: Dispatch) {
    plexus_dispatch::dispatch::serve(terminal, server, Dispatch::NAMESPACE);
}

/// The computer's controller for authorized Plexus services.
pub struct Locus {
    dir: PathBuf,
    enrollment_origin: Option<String>,
    dial: Dial,
    home: String,
    expects: String,
    /// The relay, this machine's TLS key, the person and the destination.
    identity: [String; 4],
    group: Arc<Group>,
    terminal: Dispatch,
    services: Vec<Mount>,
    /// Started `--confirm`: a first pairing waits for a keystroke here.
    confirm: Arc<AtomicBool>,
}

/// The paired group, once the directory holds one: the machine, and a
/// connection of its own to `mls.db` for the daemon's reads.
#[derive(Default)]
pub(crate) struct Group {
    providers: providers::Store,
    state: Mutex<Option<(Machine, Connection)>>,
    desktop: plexus_desktop::Policy,
    // A computer opts in at startup. This applies only to approved browser
    // admissions. The independent local agent lease has no such grant.
    paired_desktop: OnceLock<bool>,
    screens: Mutex<std::collections::HashMap<String, plexus_desktop::Policy>>,
    local_grants: Mutex<plexus_permissions::Leases<String>>,
}

impl Group {
    fn manual_desktop(&self, key: &str) -> bool {
        self.read(|db| {
            db.execute(
                "INSERT OR IGNORE INTO manual_desktop(principal)
                SELECT principal FROM devices WHERE principal=?1",
                [key],
            )?;
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM manual_desktop WHERE principal=?1)",
                [key],
                |row| row.get::<_, bool>(0),
            )
        })
        .is_some_and(|r| matches!(r, Ok(true)))
    }

    // The first browser on older App2 computers predates named devices.
    // Only accept an unambiguous first enrollment with a stored passkey on
    // a host that disabled shared-passkey joins. Missing records fail closed.
    fn paired_limit(&self, key: &str, default_control: bool) -> Option<bool> {
        self.read(|db| {
            db.query_row(
                "SELECT (NOT d.watch_only) AND COALESCE(c.control, ?2),
                    p.principal IS NOT NULL,
                    (SELECT credential FROM pairing WHERE id=1
                     AND EXISTS(SELECT 1 FROM local_approval_only)
                     AND NOT EXISTS(SELECT 1 FROM devices x
                         LEFT JOIN device_passkeys y USING(principal)
                         WHERE x.principal<>?1 AND y.principal IS NULL))
                 FROM devices d LEFT JOIN device_passkeys p USING(principal)
                 LEFT JOIN desktop_choices c USING(principal)
                 WHERE d.principal=?1 AND (c.principal IS NULL OR c.credential_id=p.credential_id)
                 AND NOT EXISTS(
                    SELECT 1 FROM manual_desktop m WHERE m.principal=d.principal)",
                plexus_mls::rusqlite::params![key, default_control],
                |r| {
                    Ok((
                        r.get::<_, bool>(0)?,
                        r.get::<_, bool>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .map(|(writable, named, old)| {
                if named {
                    return Some(writable);
                }
                // Old enrollments did not record a per-key control decision.
                // They may only view, even on a control-enabled computer.
                let first = pairing::enrolled(old.as_deref()?)?;
                let matched: bool = db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM device_passkeys WHERE credential_id=?1)",
                        [first.credential_id],
                        |row| row.get(0),
                    )
                    .ok()?;
                (!matched).then_some(false)
            })
        })
        .and_then(Result::ok)
        .flatten()
    }

    fn screen(self: &Arc<Self>, key: &str) -> plexus_desktop::Policy {
        let Some(default_control) = self.paired_desktop.get().copied() else {
            return self.desktop.clone();
        };
        let mut screens = self.screens.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = screens.get(key) {
            return p.clone();
        }
        let limit = self.paired_limit(key, default_control);
        let target = key.to_owned();
        let group = Arc::downgrade(self);
        let policy = self.desktop.for_browser(key.to_owned(), limit, move || {
            group.upgrade().is_some_and(|g| g.manual_desktop(&target))
        });
        screens.insert(key.to_owned(), policy.clone());
        policy
    }

    fn local_lease(&self, key: &str) -> plexus::PeerLease {
        let mut grants = self.local_grants.lock().unwrap_or_else(|e| e.into_inner());
        grants.retain(|_| true);
        grants.subscribe(key.to_owned())
    }
    fn retire(&self, key: &str) {
        self.local_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }

    fn machine(&self) -> Option<Machine> {
        self.lock().as_ref().map(|(machine, _)| machine.clone())
    }

    /// `None` while nothing is paired.
    pub(crate) fn read<T>(
        &self,
        query: impl FnOnce(&Connection) -> plexus_mls::rusqlite::Result<T>,
    ) -> Option<plexus_mls::rusqlite::Result<T>> {
        self.lock().as_ref().map(|(_, db)| query(db))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<(Machine, Connection)>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The serving end over a directory's group, with this daemon's part of its
/// inbox (pairing, joins and the text API).
pub(crate) fn machine_of(state: State, confirm: Arc<AtomicBool>) -> io::Result<Machine> {
    Machine::new(state.with_entries(pairing::Pairing { confirm }))
}

impl Locus {
    /// Add one service to authorized sessions. The controller derives the
    /// device from MLS. A remote caller cannot choose the mounts or identity.
    /// The admission predicate runs on connection. Services retain their own
    /// method and resource permissions throughout the session.
    ///
    /// ```
    /// use plexus_locus::{Device, Locus, echo};
    /// fn add_echo(locus: Locus) -> Locus {
    ///     locus.with_service(Device::can_write, |_, server| {
    ///         echo::serve(echo::Echo, server, "extra");
    ///     })
    /// }
    /// ```
    pub fn with_service(
        mut self,
        allowed: impl Fn(&Device) -> bool + Send + Sync + 'static,
        mount: impl Fn(Device, &mut Server) + Send + Sync + 'static,
    ) -> Self {
        self.services.push(authorized_service(allowed, mount));
        self
    }

    pub fn open(
        dir: &Path,
        me: &Identity,
        relay_key: &str,
        user: &str,
        destination: &str,
    ) -> io::Result<Self> {
        let dial = Dial::new(me, relay_key)?;
        if user.is_empty() || !plexus::ContextKeys::valid_value(destination) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a person and an addressable destination name",
            ));
        }
        let relay = Self {
            dir: dir.to_owned(),
            enrollment_origin: None,
            dial,
            home: relay_key.into(),
            expects: door_interface(user, destination),
            identity: [relay_key, me.principal(), user, destination].map(str::to_owned),
            group: Arc::new(Group {
                providers: providers::Store::load(dir)?,
                desktop: plexus_desktop::Policy::new(dir),
                ..Default::default()
            }),
            services: Vec::new(),
            terminal: Dispatch::new(
                Box::new(plexus_dispatch::terminal::pty::Pty),
                plexus_dispatch::Programs::load(&dir.join("locus.json"))?,
            ),
            confirm: Arc::default(),
        };
        relay.paired()?;
        Ok(relay)
    }

    /// Permit already enrolled browsers to use their signed desktop
    /// grants directly. The local owner can override this default for one
    /// named browser. Requires the private session,
    /// device admission and service grant even when the limit allows control.
    pub fn with_paired_desktop(self, control: bool) -> Self {
        let _ = self.group.paired_desktop.set(control);
        self
    }

    /// Opt this host into the first-device flow for one exact relying party.
    /// A later device must use the normal passkey-authorized join.
    pub fn with_first_device(mut self, origin: &str) -> io::Result<Self> {
        let configured = url::Url::parse(origin).is_ok_and(|u| {
            (u.scheme() == "https"
                || (u.scheme() == "http"
                    && u.host_str() == Some("localhost")
                    && u.port().is_some()))
                && u.origin().ascii_serialization() == origin
        });
        if !configured {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid first-device origin",
            ));
        }
        pairing::verifier(origin)?;
        self.enrollment_origin = Some(origin.to_owned());
        self.paired()?;
        Ok(self)
    }

    /// The directory's group, held from the first time there is one: kept
    /// in `mls.db`, or imported once from an earlier build's `local.db`.
    /// `None` until `relay pair` has made one.
    fn paired(&self) -> io::Result<Option<Machine>> {
        if let Some(machine) = self.group.machine() {
            return Ok(Some(machine));
        }
        let Some(state) = store::open(&self.dir, OPEN_WAIT, self.enrollment_origin.is_some())?
        else {
            return Ok(None);
        };
        let [relay, key, user, destination] = &self.identity;
        store::check_identity(&state, relay, key, user, destination)?;
        let db = store::connect(&self.dir)?;
        // Do not carry a pending software registration across a switch
        // to attested enrollment. Reject loss of the required policy.
        state.with(|keep| {
            let tx = keep.transaction();
            let origin = tx
                .query_row("SELECT min(origin) FROM pairing", [], |r| {
                    r.get::<_, Option<String>>(0)
                })
                .map_err(store::storage)?;
            if let Some(origin) = origin {
                pairing::enforce_policy(tx, pairing::verifier(&origin)?.requires_attestation())?;
            }
            Ok(())
        })?;
        // An App2 host may already have a group created before named keys.
        // Retire the shared-passkey join on upgrade, before accepting traffic.
        // Keep existing leaves and make the decision survive a daemon restart.
        if std::env::var_os("RELAY_REQUIRE_LOCAL_APPROVAL").is_some() {
            db.execute("INSERT OR IGNORE INTO local_approval_only VALUES(1)", [])
                .map_err(store::storage)?;
        }
        let machine = machine_of(state, self.confirm.clone())?;
        *self.group.lock() = Some((machine.clone(), db));
        Ok(Some(machine))
    }

    /// Hold each first pairing for a keystroke at the machine (`--confirm`):
    /// [`Locus::confirm`] shows it and takes the keystroke.
    pub fn confirming(self) -> Self {
        self.confirm.store(true, Ordering::SeqCst);
        self
    }

    /// Show each first pairing that waits by its fingerprint (`say`), and
    /// add it only when the next line is `y`. Ends when `lines` does.
    pub async fn confirm(
        &self,
        lines: impl futures::Stream<Item = String> + Unpin,
        say: impl FnMut(&str),
    ) -> io::Result<()> {
        let machine = loop {
            match self.paired()? {
                Some(machine) => break machine,
                None => sleep(Duration::from_millis(200)).await,
            }
        };
        let db = store::connect(&self.dir)?;
        pairing::confirm(&machine, &db, lines, say).await
    }

    /// The machine-key listener and sealed sessions share the same PTYs.
    pub fn shared_terminal(&self) -> Dispatch {
        self.terminal.clone()
    }

    /// The existing machine identity signs conversation assignments inside
    /// Dispatch. Signing alone confers no permission to read or send.
    pub fn with_conversation_key(mut self, seed: [u8; 32]) -> Self {
        self.terminal = self.terminal.with_conversation_key(seed);
        self
    }
    pub fn owner_server(&self) -> Arc<Server> {
        let mut server = Server::new();
        devices::serve(
            devices::Devices::new(self.group.clone()),
            &mut server,
            "devices",
        );
        // terminal_cli::listen pins the local machine principal. Keep this
        // opt-in on the owner listener, outside the shared terminal handle.
        mount_dispatch(&mut server, self.terminal.with_harness_history(true));
        server.hello(Dispatch::HASH);
        Arc::new(server)
    }

    /// Serve the door session, and every device session the machine accepts
    /// while it stays connected. With nothing paired the door is still
    /// dialed (so a refusal is seen), then the session ends.
    pub async fn session(&self, url: &str) -> io::Result<()> {
        let machine = self.paired()?;
        let door = Arc::new(OnceLock::new());
        let mut attachment = machine
            .as_ref()
            .map(|machine| machine.attach(DoorPost(door.clone())));
        let shake = async {
            let (channel, key) = self.dial.connect(url).await?;
            let mut inbox = Server::new();
            let local = Inbox(machine.clone().zip(attachment.as_ref().map(|a| a.inbox())));
            simple_inbox::serve(
                SimpleInbox::new(self.home.clone(), local.with(self)),
                &mut inbox,
                SimpleInbox::NAMESPACE,
            );
            inbox.method("computer.version", |_| async {
                plexus::raw(&simple_relay::door::COMPUTER_VERSION)
            });
            peer::connect(
                channel,
                Side::Dial,
                Caller::new(key),
                Arc::new(inbox),
                &self.expects,
            )
            .await
        };
        let (conn, driver) = timeout(HANDSHAKE, shake).await??;
        let (Some(machine), Some(attachment)) = (machine, attachment.as_mut()) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "{} holds no pairing: run `relay pair --name NAME` first",
                    self.dir.display()
                ),
            ));
        };
        let _ = door.set(RelayDoor::client(conn.clone()));
        tokio::pin!(driver);
        // Each device session lives no longer than the door session.
        let mut served = JoinSet::new();
        loop {
            tokio::select! {
                result = &mut driver => return result,
                result = attachment.closed() => return result,
                link = machine.accept() => self.serve(link?, &mut served,conn.clone()),
                Some(_) = served.join_next(), if !served.is_empty() => {}
            }
        }
    }

    /// A device's session, served as its key, with agent terminal writes gated on
    /// that device's permission. A member with no device row has no session.
    fn serve(&self, link: Link, served: &mut JoinSet<io::Result<()>>, conn: plexus::Connection) {
        if let Some(session) = serve_device(
            &self.group,
            &self.terminal,
            &self.services,
            link,
            Some(computer::Remote {
                door: conn,
                identity: self.identity.clone(),
            }),
        ) {
            served.spawn(session);
        }
    }

    /// Dial again after loss or refusal. A stable connection resets the backoff.
    pub async fn run(&self, url: &str) {
        let initial = Duration::from_millis(150);
        let mut backoff = initial;
        loop {
            let began = Instant::now();
            if let Err(e) = self.session(url).await {
                eprintln!("locus: {e}");
            }
            if began.elapsed() > HANDSHAKE {
                backoff = initial;
            }
            sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    }
}

/// One device's session, as its own key: `None` for a member with no
/// device row. Each device has its own row, so its own permission.
pub(crate) fn serve_device(
    group: &Arc<Group>,
    terminal: &Dispatch,
    services: &[Mount],
    link: Link,
    remote: Option<computer::Remote>,
) -> Option<impl std::future::Future<Output = io::Result<()>> + Send + 'static> {
    let principal = link.principal;
    // Record the decision in the same statement that reads membership.
    // Only the MLS-authenticated key enters the log, never a supplied label.
    let allowed = group
        .read(|db| {
            db.query_row(
                "INSERT INTO device_events(principal,action,outcome)
            VALUES(?1,'session',CASE WHEN EXISTS(SELECT 1 FROM devices WHERE principal=?1)
            THEN 'allowed' ELSE 'denied' END) RETURNING outcome='allowed'",
                [&principal],
                |r| r.get::<_, bool>(0),
            )
        })?
        .ok()?;
    if !allowed {
        return None;
    }
    let group = group.clone();
    let device = Device {
        group: group.clone(),
        principal: principal.clone(),
    };
    let (lifetime, closed) = tokio::sync::watch::channel(());
    let viewer = device.clone();
    let context = group
        .screen(&principal)
        .session(principal.clone(), closed, move || {
            device_access::writable(&viewer.group, &viewer.principal)
        });
    let writer = device.clone();
    let terminal = terminal.clone();
    let provision = group.providers.session();
    let services = services.to_vec();
    Some(async move {
        let _lifetime = lifetime;
        let Some(remote) = remote else {
            #[cfg(test)]
            {
                let server = echo_activation::session_server(
                    terminal.with_write_access(move || writer.can_write()).with_harness_history(false),
                    provision,
                    Some(context),
                    |server| {
                        for service in services {
                            service(&device, server);
                        }
                    },
                );
                return server.serve_as(link.channel, Caller::new(principal)).await;
            }
            #[cfg(not(test))]
            return Err(io::Error::other("missing policy issuer"));
        };
        // Subscribe before sampling either side. A local withdrawal during
        // negotiation cannot be lost to a quick restoration between renewals.
        let local_grant = group.local_lease(&principal);
        let mut label = [0; 16];
        getrandom::fill(&mut label).map_err(|_| io::Error::other("random source"))?;
        let trace = hex::encode(label);
        let permit = remote.check(&principal, &trace, group.providers.enabled()).await?;
        let local = device_access::writable(&group, &principal)
            .ok_or_else(|| io::Error::other("no local admission"))?;
        let mut effective = permit.clone();
        if !local {
            effective.operations.remove("terminal.write");
            effective.operations.remove("desktop.control");
        }
        let (end, closed) = tokio::sync::oneshot::channel::<()>();
        let lease = local_grant.clone().and_until(async move {
            let _ = closed.await;
        });
        let run = async {
            let (wire, session, pump) =
                plexus_mls::paired::accept(link.channel, &principal, &permit.host, &permit.group)
                    .await?;
            let write = effective.operations.contains("terminal.read")
                && effective.operations.contains("terminal.write");
            let access = lease.clone();
            let scoped = computer::history_mount(&terminal, &effective, "paired", lease.clone())
                .with_write_access(move || write && access.live() && writer.can_write());
            if !group.providers.enabled() {
                effective.provider_peers.clear();
            }
            provision.admit(effective.clone(), lease.clone());
            if write { provision.bind(&scoped).restore_agents().await; }
            let mut server = echo_activation::session_server(
                scoped, provision, Some(context),
                |server| {
                    for service in services {
                        service(&device, server);
                    }
                },
            );
            computer::gate(
                Arc::get_mut(&mut server).ok_or_else(|| io::Error::other("shared server"))?,
                &terminal,
                effective,
                "paired".into(),
                session,
                lease,
                Some((trace.clone(), remote.reporter())),
            );
            tokio::select! {
                r=pump=>r,
                r=server.serve_as(wire, Caller::new(principal.clone()))=>r,
            }
        };
        let renew = async {
            loop {
                sleep(Duration::from_millis(850)).await;
                if device_access::writable(&group, &principal) != Some(local)
                    || remote.check(&principal, &trace, group.providers.enabled()).await? != permit
                {
                    return Err(io::Error::other("computer permissions changed"));
                }
            }
        };
        let result = tokio::select! {
            biased;
            _=local_grant.revoked()=>Err(io::Error::other("local permissions changed")),
            r=renew=>r,
            r=run=>r,
        };
        drop(end);
        result
    })
}

/// The door's client, once the handshake has made it: the machine posts
/// every record and queued entry through it.
struct DoorPost(Arc<OnceLock<<RelayDoor as PeerInterface>::Client>>);

impl plexus_mls::Door for DoorPost {
    fn post(&self, sealed: Vec<u8>) -> BoxFuture<'_, io::Result<u64>> {
        Box::pin(async move {
            let door = self
                .0
                .get()
                .ok_or_else(|| io::Error::other("the door is not open"))?;
            timeout(RPC_TIMEOUT, door.post(sealed))
                .await?
                .map_err(io::Error::other)
        })
    }
}

/// The machine's inbox on one connection, which also says (and keeps) the
/// entries the relay no longer holds. `None` with nothing paired.
struct Inbox(Option<(Machine, plexus_mls::Inbox)>);

struct Gaps {
    inbox: Inbox,
    group: Arc<Group>,
    enrollment: Option<Enrollment>,
}

struct Enrollment {
    dir: PathBuf,
    destination: String,
    key: String,
    origin: String,
}

impl Inbox {
    fn with(self, relay: &Locus) -> Gaps {
        Gaps {
            inbox: self,
            group: relay.group.clone(),
            enrollment: relay.enrollment_origin.as_ref().map(|origin| Enrollment {
                dir: relay.dir.clone(),
                destination: relay.identity[3].clone(),
                key: relay.identity[1].clone(),
                origin: origin.clone(),
            }),
        }
    }
}

impl LocalInbox for Gaps {
    fn invitation(&self) -> Result<String, InboxError> {
        let e = self.enrollment.as_ref().ok_or(InboxError::Forbidden)?;
        let (machine, _) = self.inbox.0.as_ref().ok_or(InboxError::Forbidden)?;
        let verifier = pairing::verifier(&e.origin).map_err(|_| InboxError::Forbidden)?;
        pairing::issue_for(
            &e.dir,
            &e.destination,
            &e.key,
            &e.origin,
            &verifier,
            Some(machine.state().signature_key()),
        )
        .map_err(|_| InboxError::Forbidden)
    }

    fn position(&self, admission: u64) -> Result<u64, InboxError> {
        match &self.inbox.0 {
            Some((_, inbox)) => inbox.position(admission),
            None => Err(InboxError::Forbidden),
        }
    }

    fn gap(&self, first: u64) -> Result<u64, InboxError> {
        let Some((machine, inbox)) = &self.inbox.0 else {
            return Err(InboxError::Forbidden);
        };
        let before = machine.state().position().map_err(|e| {
            eprintln!("locus: {e}");
            InboxError::CouldNotKeep
        })?;
        let last_lost = inbox.gap(first)?;
        if last_lost > before {
            eprintln!(
                "locus: inbox offsets {} through {last_lost} expired before delivery; first available is {first}",
                before + 1
            );
            let kept = self.group.read(|db| {
                db.execute(
                    "INSERT OR IGNORE INTO gaps(missing_from,first) VALUES(?1,?2)",
                    [before + 1, first],
                )
            });
            if let Some(Err(e)) = kept {
                eprintln!("locus: mls.db: {e}");
            }
        }
        Ok(last_lost)
    }

    fn keep(&self, offset: u64, sealed: Bytes) -> LocalBoxFuture<'_, Result<u64, InboxError>> {
        match &self.inbox.0 {
            Some((_, inbox)) => inbox.keep(offset, sealed),
            None => Box::pin(async { Err(InboxError::Forbidden) }),
        }
    }
}

mod echo_activation;
pub use echo_activation::{echo, echo_server, paired_server};

#[cfg(test)]
pub(crate) mod testing {
    //! The daemon's machine over a directory, attached to a door that keeps
    //! what it posts, for tests of what the daemon keeps and answers.
    use super::*;
    use std::sync::Mutex;

    pub type Posted = Arc<Mutex<Vec<Vec<u8>>>>;

    struct Keeps(Posted);

    impl plexus_mls::Door for Keeps {
        fn post(&self, sealed: Vec<u8>) -> BoxFuture<'_, io::Result<u64>> {
            let mut posted = self.0.lock().unwrap();
            posted.push(sealed);
            let offset = posted.len() as u64;
            Box::pin(async move { Ok(offset) })
        }
    }

    pub fn machine(dir: &Path) -> Machine {
        machine_of(
            store::open(dir, OPEN_WAIT, false)
                .unwrap()
                .expect("a group"),
            Arc::default(),
        )
        .unwrap()
    }

    pub struct Attached {
        pub inbox: plexus_mls::Inbox,
        _attachment: plexus_mls::Attachment,
    }

    impl Attached {
        pub async fn keep(&self, offset: u64, sealed: Vec<u8>) -> Result<u64, InboxError> {
            self.inbox.keep(offset, sealed).await
        }
    }

    /// Attached, and the relay's first `position` asked (admission 1).
    pub fn inbox(machine: &Machine) -> (Attached, Posted) {
        let posted = Posted::default();
        let attachment = machine.attach(Keeps(posted.clone()));
        let inbox = attachment.inbox();
        inbox.position(1).unwrap();
        let attached = Attached {
            inbox,
            _attachment: attachment,
        };
        (attached, posted)
    }

    /// The next `count` posts, in order, taken off.
    pub async fn outbox(posted: &Posted, count: usize) -> Vec<Vec<u8>> {
        timeout(Duration::from_secs(10), async {
            loop {
                {
                    let mut posted = posted.lock().unwrap();
                    if posted.len() >= count {
                        return posted.drain(..count).collect();
                    }
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("posted")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use plexus::tls::Listen;
    use simple_relay::store::{Direction, RelayStore};
    use tokio::net::TcpListener;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_post_answer_is_retried_after_reopening_without_a_second_outbox_entry() {
        // RelayStore resolves PLEXUS_DATA process-wide. Isolate the fixture
        // even when the test runner has a real data directory configured.
        if std::env::var_os("PLEXUS_DATA").is_some() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::a_lost_post_answer_is_retried_after_reopening_without_a_second_outbox_entry"])
                .env_remove("PLEXUS_DATA").status().unwrap();
            assert!(status.success());
            return;
        }
        timeout(Duration::from_secs(15), async {
            let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
            let home = Identity::generate().unwrap();
            let machine = Identity::generate().unwrap();
            let person = Identity::generate().unwrap();
            let user = person.principal();
            let relay = RelayStore::open();
            relay.accept(user, "laptop", machine.principal()).unwrap();
            let id = relay.resolve(user, "laptop").unwrap();
            let listen = Listen::new(&home, [machine.principal()]).unwrap();
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("wss://{}/", tcp.local_addr().unwrap());

            let mut group = crate::test_group::Paired::new(
                dir.path(),
                "laptop",
                machine.principal(),
                id as u64,
            );
            let message = group.seal(&[0xff, 0]);
            let mut first_post = None;
            for lose_answer in [true, false] {
                let (posted, mut received) = tokio::sync::mpsc::channel(1);
                let store = relay.clone();
                let mut door = Server::new();
                door.hello(&door_interface(user, "laptop"));
                // Hold the reply at the exact point where the append has committed.
                door.method(&format!("{}.post", RelayDoor::NAMESPACE), move |args| {
                    let store = store.clone();
                    let posted = posted.clone();
                    async move {
                        let params: serde_json::Value = serde_json::from_str(args.get()).unwrap();
                        let sealed = STANDARD.decode(params["sealed"].as_str().unwrap()).unwrap();
                        let offset = store.append(id, Direction::Outbox, &sealed).unwrap();
                        posted.send((offset, sealed)).await.unwrap();
                        if lose_answer {
                            futures::future::pending::<()>().await;
                        }
                        plexus::raw(&offset)
                    }
                });

                let local =
                    Locus::open(dir.path(), &machine, home.principal(), user, "laptop").unwrap();
                let url = url.clone();
                let running = tokio::spawn(async move { local.session(&url).await });
                let (wire, peer) = listen.accept(tcp.accept().await.unwrap().0).await.unwrap();
                let (conn, offered, drive) = peer::accept(wire, Caller::new(peer), Arc::new(door))
                    .await
                    .unwrap();
                assert_eq!(offered, SimpleInbox::HASH);
                let driver = tokio::spawn(drive);
                let inbox = SimpleInbox::client(conn);
                let position = inbox.position(id as u64).await.unwrap();
                if lose_answer {
                    assert_eq!(position, 0);
                    assert_eq!(inbox.deliver(1, message.clone()).await.unwrap(), 1);
                } else {
                    assert_eq!(position, 1);
                }
                let (out_offset, posted) = received.recv().await.unwrap();
                assert_eq!(out_offset, 1);
                if let Some(first) = &first_post {
                    assert_eq!(&posted, first);
                } else {
                    first_post = Some(posted.clone());
                }
                assert_eq!(
                    group.read(false, vec![(1, posted.clone())]),
                    [(1, vec![0xff, 0])]
                );
                let queued = || crate::test_group::queued(dir.path());
                if lose_answer {
                    assert_eq!(queued(), [posted]);
                } else {
                    while !queued().is_empty() {
                        tokio::task::yield_now().await;
                    }
                }
                driver.abort();
                let _ = driver.await;
                let _ = running.await.unwrap();
            }
            let (echoes, _) = relay.read(id, Direction::Outbox, 0, 2).unwrap();
            assert_eq!(echoes.len(), 1);
            assert_eq!(echoes[0].offset, 1);
            assert_eq!(Some(&echoes[0].sealed), first_post.as_ref());
            relay.forget(user, "laptop").unwrap();
        })
        .await
        .expect("Echo reopens pending writes after the first reply is lost");
    }
}
