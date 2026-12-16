//! A release can restart an idle remembered agent. Refuse when a session
//! has unfinished work or no restart record. Report aggregate counts only.
//! Use the two stable read methods shared by both sides of an upgrade.
use plexus::{
    Connection,
    tls::{Dial, Identity},
};
use serde_json::{Value, json};
use std::{
    io,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn defer() -> io::Error {
    io::Error::other("host upgrade deferred to preserve unfinished or unrecorded work")
}

async fn ready(dir: &Path, key: &Path) -> io::Result<usize> {
    let port: u16 = std::fs::read_to_string(dir.join("terminal.port"))?
        .trim()
        .parse()
        .map_err(|_| defer())?;
    let identity = Identity::from_key_file(key)?;
    let (wire, _) = Dial::new(&identity, identity.principal())?
        .connect(&format!("wss://127.0.0.1:{port}/"))
        .await?;
    let (conn, driver) = Connection::new(wire, None);
    tokio::spawn(driver);
    conn.ready().await.map_err(|_| defer())?;
    let sessions = conn
        .call("dispatch.sessions", json!({}))
        .await
        .map_err(|_| defer())?;
    let sessions: Vec<Value> = serde_json::from_str(sessions.get()).map_err(|_| defer())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| defer())?
        .as_millis();
    let mut count = 0;
    for session in sessions {
        if !session["alive"].as_bool().ok_or_else(defer)? {
            continue;
        }
        let id = session["id"]
            .as_str()
            .filter(|s| s.len() == 36 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
            .ok_or_else(defer)?;
        let started = session["started"].as_u64().ok_or_else(defer)?;
        let record: Value =
            serde_json::from_slice(&std::fs::read(dir.join("agent-sessions").join(id))?)
                .map_err(|_| defer())?;
        if record["running"] != true
            || record["id"] != id
            || record["started"] != started
            || record["agent"] != session["agent"]
            || !record["native"].as_str().is_some_and(|s| s.len() == 36)
            || !matches!(session["agent"].as_str(), Some("claude" | "codex"))
            || !record["choice"]["profile"].is_null()
        {
            return Err(defer());
        }
        let policy: Value =
            serde_json::from_slice(&std::fs::read(dir.join("locus.json"))?).map_err(|_| defer())?;
        if policy["remember_agents"] != true || policy["restart_agents"] == false {
            return Err(defer());
        }
        let mut before = None::<u64>;
        let mut settled = false;
        // Look only for a root turn boundary. Do not persist or print any
        // prompt, tool arguments, provider result, path or account detail.
        'pages: for _ in 0..10 {
            let result = conn
                .call(
                    "dispatch.messages",
                    json!({"id":id,"started":started,"before":before,"limit":30}),
                )
                .await
                .map_err(|_| defer())?;
            let page: Value = serde_json::from_str(result.get()).map_err(|_| defer())?;
            for row in page["messages"].as_array().ok_or_else(defer)?.iter().rev() {
                let time = row["time"].as_u64().ok_or_else(defer)?;
                if now.saturating_sub(u128::from(time)) < 15_000 {
                    return Err(defer());
                }
                let event = &row["response"];
                if !row["actor"].is_null() {
                    continue;
                }
                if event.get("turn.terminal").is_some() {
                    settled = true;
                    break 'pages;
                }
                if [
                    "turn.started",
                    "turn.parked",
                    "input.requested",
                    "user.message",
                    "tool.call",
                    "text.delta",
                    "gap",
                    "task.started",
                    "subagent.started",
                ]
                .iter()
                .any(|key| event.get(*key).is_some())
                {
                    return Err(defer());
                }
            }
            before = page["previous"].as_u64();
            if before.is_none() {
                break;
            }
        }
        if !settled {
            return Err(defer());
        }
        count += 1;
    }
    Ok(count)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args = std::env::args_os().collect::<Vec<_>>();
    if args.len() != 3 {
        return Err(io::Error::other("expected data directory and machine key"));
    }
    let count = tokio::time::timeout(
        Duration::from_secs(15),
        ready(Path::new(&args[1]), Path::new(&args[2])),
    )
    .await??;
    println!("Idle agents with a restart record: {count}");
    Ok(())
}
