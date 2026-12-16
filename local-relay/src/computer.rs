//! A machine obtains authority only for a leaf authenticated by its own MLS
//! session. The connection ends if a renewal is missed or policy changes.
use plexus::{Connection, Server};
use plexus_dispatch::Dispatch;
use plexus_permissions::computer::{Delegation, Permit};
use plexus_permissions::receipt::Receipt;
use serde_json::json;
use std::{io, time::Duration};
use tokio::sync::mpsc;

pub(crate) struct Remote {
    pub door: Connection,
    pub identity: [String; 4],
}
impl Remote {
    // The reporter can fall behind or disconnect without tying up MLS
    // dispatch. The issuer validates each receipt against the current host,
    // registration and session before admitting it to personal history.
    pub fn reporter(&self) -> mpsc::Sender<Receipt> {
        let door = self.door.clone();
        let (tx, mut rx) = mpsc::channel(512);
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(32);
            while rx.recv_many(&mut batch, 32).await != 0 {
                match tokio::time::timeout(
                    Duration::from_secs(3),
                    door.call("computer.audit", &batch),
                )
                .await
                {
                    Ok(Ok(_)) => (),
                    _ => eprintln!("Locus audit batch was not accepted"),
                }
                batch.clear();
            }
        });
        tx
    }

    pub async fn check(
        &self,
        browser: &str,
        trace: &str,
        provisioning: bool,
    ) -> io::Result<Permit> {
        let [issuer, host, user, _] = &self.identity;
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|_| io::Error::other("random source"))?;
        let nonce = hex::encode(random);
        let raw = tokio::time::timeout(
            Duration::from_secs(3),
            self.door.call(
                "computer.permit",
                json!({"browser":browser,"nonce":nonce,"audit":trace,"provisioning":provisioning}),
            ),
        )
        .await?
        .map_err(io::Error::other)?;
        let ticket: Delegation = serde_json::from_str(raw.get())?;
        ticket
            .check(issuer, nonce, host, user, browser)
            .map_err(|_| io::Error::other("invalid delegation"))
    }
}

fn terminal_writer(permit: &Permit, workload: &str) -> bool {
    matches!(workload, "paired" | "terminal.read")
        && permit.operations.contains("terminal.read")
        && permit.operations.contains("terminal.write")
}

/// Bind the signed owner, registration and peer roster before stripping
/// provisioning capabilities on a computer with no provider service.
fn history_reader(permit: &Permit, workload: &str) -> bool {
    matches!(workload, "paired" | "terminal.read") && permit.can_read_history()
}

pub(crate) fn history_mount(
    terminal: &Dispatch,
    permit: &Permit,
    workload: &str,
    lease: plexus::PeerLease,
) -> Dispatch {
    if !history_reader(permit, workload) {
        return terminal.with_harness_history(false);
    }
    terminal
        .with_harness_history(true)
        .with_history_read_access(move || lease.live())
        .with_conversation_scope(
            &permit.group,
            &permit.user,
            &permit.host,
            &permit.generation,
            permit.computer_peers.clone(),
        )
}

fn access(permit: &Permit, workload: &str, terminal: &Dispatch) -> serde_json::Value {
    let write = terminal_writer(permit, workload);
    let mut reply = json!({"canWrite":write});
    if history_reader(permit, workload) {
        reply["canReadHistory"] = json!(true);
    }
    if write && !permit.provider_peers.is_empty() {
        reply["canProvision"] = json!(true);
    }
    if write {
        reply["choices"] = json!(terminal.launch_choices());
    }
    reply
}

pub fn gate(
    server: &mut Server,
    terminal: &Dispatch,
    permit: Permit,
    workload: String,
    session: String,
    lease: plexus::PeerLease,
    reporter: Option<(String, mpsc::Sender<Receipt>)>,
) {
    // Return only this browser's effective modes, inside its private channel.
    let mut reply = access(&permit, &workload, terminal);
    if let Some((trace, tx)) = reporter {
        reply["trace"] = json!(trace);
        server.audit_calls(move |call| Receipt::watch(&trace, call, tx.clone()));
    }
    server.method("computer.access", move |_| {
        let value = plexus::raw(&reply);
        async move { value }
    });
    server.authorize_calls(move |call| {
        if !lease.live() || !permit.admits(call, &workload, &session) {
            return Err(plexus::fail("forbidden", "computer permission denied", ()));
        }
        Ok(lease.clone())
    });
}

/// Host services shared across the separately authorized group channels.
pub struct Services {
    pub terminal: Dispatch,
    pub profiles: crate::providers::Store,
    pub desktop: plexus_desktop::Policy,
}

/// A group connection exposes the same terminal and desktop server. Its
/// operations are already intersected with the locally selected mode.
pub fn server(
    permit: Permit,
    workload: String,
    session: String,
    lease: plexus::PeerLease,
    services: Services,
    closed: tokio::sync::watch::Receiver<()>,
    reporter: Option<(String, mpsc::Sender<Receipt>)>,
) -> std::sync::Arc<Server> {
    admitted_server(permit, workload, session, lease, services, closed, reporter).0
}

/// The recovery handle has the same live grant as this server. Keep it
/// out of the wire interface and never use a global provider resolver.
pub fn admitted_server(
    permit: Permit,
    workload: String,
    session: String,
    lease: plexus::PeerLease,
    services: Services,
    closed: tokio::sync::watch::Receiver<()>,
    reporter: Option<(String, mpsc::Sender<Receipt>)>,
) -> (std::sync::Arc<Server>, Dispatch) {
    let Services {
        terminal,
        profiles,
        desktop,
    } = services;
    let write = terminal_writer(&permit, &workload);
    let control = permit.operations.contains("desktop.control");
    let ctx =
        (workload == "desktop.view" && permit.operations.contains("desktop.view")).then(|| {
            desktop
                .for_browser(permit.browser.clone(), Some(control), || true)
                .session(permit.browser.clone(), closed, move || Some(control))
        });
    let providers = profiles.session();
    let history = history_mount(&terminal, &permit, &workload, lease.clone());
    let mut permit = permit;
    if !profiles.enabled() {
        permit.provider_peers.clear();
    }
    providers.admit(permit.clone(), lease.clone());
    let access = lease.clone();
    let scoped = history.with_write_access(move || write && access.live());
    let recovery = providers.bind(&scoped);
    let server = crate::echo_activation::session_server(scoped, providers, ctx, |s| {
        gate(s, &terminal, permit, workload, session, lease, reporter)
    });
    (server, recovery)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_choices_are_visible_only_on_a_writable_terminal_channel() {
        let terminal = Dispatch::default();
        let mut permit = Permit {
            harness_history: false,
            computer_peers: Default::default(),
            provider_peers: Default::default(),
            group: "studio".into(),
            user: "ada".into(),
            browser: "browser".into(),
            host: "computer".into(),
            generation: "current".into(),
            revision: 0,
            operations: ["desktop.view".to_owned(), "terminal.read".to_owned()].into(),
        };
        for workload in ["paired", "desktop.view", "terminal.read"] {
            assert_eq!(
                access(&permit, workload, &terminal),
                json!({"canWrite":false})
            );
        }
        permit.operations.insert("terminal.write".into());
        for workload in ["desktop.view", "chat", "other"] {
            assert_eq!(
                access(&permit, workload, &terminal),
                json!({"canWrite":false})
            );
        }
        for workload in ["paired", "terminal.read"] {
            assert_eq!(
                access(&permit, workload, &terminal),
                json!({"canWrite":true, "choices":{"folders":[],"agents":{}}})
            );
        }
        permit.operations.remove("terminal.read");
        assert_eq!(
            access(&permit, "paired", &terminal),
            json!({"canWrite":false})
        );
    }
}
