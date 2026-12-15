//! A machine obtains authority only for a leaf authenticated by its own MLS
//! session. The connection ends if a renewal is missed or policy changes.
use plexus::{Connection, Server};
use plexus_permissions::computer::{Delegation, Permit};
use serde_json::{Value, json};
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

pub fn gate(server: &mut Server, permit: Permit) {
    server.monitor_calls(move |caller, name, raw| {
        let deny = || plexus::fail("forbidden", "computer permission denied", ());
        if caller.is_none_or(|c| c.principal() != permit.browser || c.forwarded()) {
            return Err(deny());
        }
        let Some((root, method)) = name.split_once('.') else {
            return Err(deny());
        };
        if matches!(method, "_hash" | "_ir") || root == "echo" {
            return Ok(None);
        }
        let has = |s: &str| permit.operations.contains(s);
        let allowed = match root {
            "locus" => match method {
                "sessions" | "watch" | "screen" | "events" => has("terminal.read"),
                "start" | "type" | "write" | "attach" | "resize" | "stop" => {
                    has("terminal.read") && has("terminal.write")
                }
                _ => false,
            },
            "desktop" => match method {
                "access" | "permissions" | "revoke" => true,
                "open" => {
                    has("desktop.view")
                        && match raw
                            .and_then(|r| serde_json::from_str::<Value>(r.get()).ok())
                            .and_then(|v| v["mode"].as_str().map(String::from))
                            .as_deref()
                        {
                            Some("view") => true,
                            Some("control") => has("desktop.control"),
                            _ => false,
                        }
                }
                "observe" | "snapshot" | "changes" | "recall" | "region" | "wait-for-change"
                | "inspect" | "windows" => has("desktop.view"),
                "focus" | "activate" | "pointer" | "click" | "scroll" | "keyboard" | "hotkey"
                | "type" | "supervise" => has("desktop.view") && has("desktop.control"),
                _ => false,
            },
            "turn" | "transfer" | "rtc" => has("desktop.view"),
            _ => false,
        };
        if !allowed {
            return Err(deny());
        }
        Ok(None)
    });
}

/// A group connection exposes the same terminal and desktop server. Its
/// operations are already intersected with the locally selected mode.
pub fn server(
    permit: Permit,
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
        gate(s, permit)
    })
}
