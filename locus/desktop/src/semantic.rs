use super::{
    Context, actions,
    desktop::{DesktopError as Error, Element},
};
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub(super) async fn call(
    ctx: &Context,
    op: &'static str,
    target: Option<String>,
) -> Result<Vec<Element>, Error> {
    actions::native(ctx)?;
    let mut auth = ctx.policy.observations.permission(&ctx.principal, "inspect")?;
    if (ctx.writable)().is_none() || ctx.closed.has_changed().unwrap_or(true) {
        return Err(Error::Denied);
    }
    if !cfg!(target_os = "linux") {
        return Err(Error::Unavailable);
    }
    if target
        .as_ref()
        .is_some_and(|id| id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(Error::InvalidInput);
    }
    let permit = target
        .as_ref()
        .map(|_| actions::Permit::new(ctx))
        .transpose()?;
    let _guard = if permit.is_some() {
        Some(
            ctx.policy
                .input
                .clone()
                .try_lock_owned()
                .map_err(|_| Error::Busy)?,
        )
    } else {
        None
    };
    let _inspection = ctx.policy.inspection.try_lock().map_err(|_| Error::Busy)?;
    let mut closed = ctx.closed.clone();
    let run = async {
        let mut child = tokio::process::Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-c",
                include_str!("accessibility.py"),
                op,
                target.as_deref().unwrap_or(""),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| Error::Unavailable)?;
        if let Some(permit) = permit {
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            if lines.next_line().await.ok().flatten().as_deref() != Some("ready") {
                return Err(Error::Unavailable);
            }
            permit.check()?;
            ctx.policy.observations.permission(&ctx.principal, "inspect")?;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"go\n")
                .await
                .map_err(|_| Error::Unavailable)?;
            if child.wait().await.is_ok_and(|s| s.success()) {
                return Ok(vec![]);
            }
            return Err(Error::Unavailable);
        }
        let result = child
            .wait_with_output()
            .await
            .map_err(|_| Error::Unavailable)?;
        if !result.status.success() {
            return Err(Error::Unavailable);
        }
        ctx.policy.observations.permission(&ctx.principal, "inspect")?;
        if (ctx.writable)().is_none() {
            return Err(Error::Denied);
        }
        let rows: Vec<[String; 4]> =
            serde_json::from_slice(&result.stdout).map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(|[id, parent, role, name]| Element {
                id,
                parent,
                role,
                name,
            })
            .collect())
    };
    tokio::select! {biased;
        _=auth.changed()=>Err(Error::Denied),
        _=closed.changed()=>Err(Error::Denied),
        result=tokio::time::timeout(Duration::from_secs(5),run)=>result.unwrap_or(Err(Error::Unavailable))
    }
}
