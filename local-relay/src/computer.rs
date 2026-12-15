//! A machine obtains authority only for a leaf authenticated by its own MLS
//! session. The connection ends if a renewal is missed or policy changes.
use plexus::{Connection, Server};
use plexus_permissions::computer::{Delegation, Permit};
use serde_json::json;
use std::{io, time::Duration};

pub(crate) struct Remote {
    pub door: Connection,
    pub identity: [String; 4],
}
impl Remote {
    pub async fn check(&self, browser: &str) -> io::Result<Permit> {
        let [issuer, host, user, _] = &self.identity;
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|_| io::Error::other("random source"))?;
        let nonce = hex::encode(random);
        let raw = tokio::time::timeout(
            Duration::from_secs(3),
            self.door
                .call("computer.permit", json!({"browser":browser,"nonce":nonce})),
        )
        .await?
        .map_err(io::Error::other)?;
        let ticket: Delegation = serde_json::from_str(raw.get())?;
        ticket
            .check(issuer, nonce, host, user, browser)
            .map_err(|_| io::Error::other("invalid delegation"))
    }
}

pub fn gate(
    server: &mut Server,
    permit: Permit,
    workload: String,
    session: String,
    lease: plexus::PeerLease,
) {
    // Return only this browser's effective modes, inside its private channel.
    let can_write =
        permit.operations.contains("terminal.read") && permit.operations.contains("terminal.write");
    server.method("computer.access", move |_| async move {
        plexus::raw(&json!({"canWrite":can_write}))
    });
    server.authorize_calls(move |call| {
        if !lease.live() || !permit.admits(call, &workload, &session) {
            return Err(plexus::fail("forbidden", "computer permission denied", ()));
        }
        Ok(lease.clone())
    });
}

/// A group connection exposes the same terminal and desktop server. Its
/// operations are already intersected with the locally selected mode.
pub fn server(
    permit: Permit,
    workload: String,
    session: String,
    lease: plexus::PeerLease,
    terminal: agent_terminal::AgentTerminal,
    desktop: plexus_desktop::Policy,
    closed: tokio::sync::watch::Receiver<()>,
) -> std::sync::Arc<Server> {
    let write = permit.operations.contains("terminal.write");
    let control = permit.operations.contains("desktop.control");
    let ctx = if permit.operations.contains("desktop.view") {
        let mode = if control { "control" } else { "view" };
        desktop
            .access(permit.browser.clone(), mode.into(), || Some(control))
            .ok()
            .map(|_| desktop.session(permit.browser.clone(), closed, move || Some(control)))
    } else {
        None
    };
    crate::echo_activation::session_server(terminal.with_write_access(move || write), ctx, |s| {
        gate(s, permit, workload, session, lease)
    })
}
