//! A foreground host grant. Only the local machine-key service can create one.
//! The caller pins this listener's ephemeral key. No relay or terminal mounts.
use crate::device_access::devices::DeviceError;
use plexus::tls::{Identity, Listen};
use plexus_desktop::Policy;
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::watch,
    time::{Instant, timeout},
};

struct Lease {
    desktop: Policy,
    id: String,
    _closed: watch::Sender<()>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.desktop.revoke(&self.id, false);
    }
}

pub(crate) async fn open(
    policy: Policy,
    key: String,
    rights: String,
) -> Result<impl futures::Stream<Item = String>, DeviceError> {
    let scopes = rights.split(',').collect::<Vec<_>>();
    if scopes.is_empty()
        || scopes.len() > 5
        || scopes
            .iter()
            .any(|s| !matches!(*s, "observe" | "changes" | "recall" | "input" | "inspect"))
    {
        return Err(DeviceError::InvalidMode);
    }
    let me = Identity::generate().map_err(|_| DeviceError::Storage)?;
    let tls = Arc::new(Listen::new(&me, [key.as_str()]).map_err(|_| DeviceError::UnknownDevice)?);
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| DeviceError::Storage)?;
    let addr = listener.local_addr().map_err(|_| DeviceError::Storage)?;
    let (closed, mut revoked) = watch::channel(());
    let lease = Lease {
        desktop: policy.clone(),
        id: format!("axon:{key}@{}", me.principal()),
        _closed: closed,
    };
    let until = Instant::now() + Duration::from_secs(900);
    for scope in scopes {
        policy
            .access(lease.id.clone(), scope.into(), || Some(true))
            .map_err(|_| DeviceError::InvalidMode)?;
    }
    let id = lease.id.clone();
    tokio::spawn(async move {
        let mut workers = tokio::task::JoinSet::new();
        loop {
            tokio::select! {biased;
                _=revoked.changed()=>break,
                _=tokio::time::sleep_until(until)=>break,
                Some(_)=workers.join_next(),if !workers.is_empty()=>{},
                socket=listener.accept(),if workers.len()<8=>{
                    let Ok((socket,_))=socket else {break};
                    let (policy,tls,id,live)=(policy.clone(),tls.clone(),id.clone(),revoked.clone());
                    workers.spawn(async move{
                        let Ok(Ok((channel,peer)))=timeout(Duration::from_secs(5),tls.accept(socket)).await else{return};
                        let (_life,closed)=watch::channel(());
                        let ctx=policy.session(id,closed,move ||{
                            (Instant::now()<until && !live.has_changed().unwrap_or(true)).then_some(true)
                        });
                        let mut server=plexus::Server::new();
                        plexus_desktop::mount_desktop(&mut server,Some(ctx));
                        let _=Arc::new(server).serve_as(channel,plexus::Caller::new(peer)).await;
                    });
                }
            }
        }
    });
    let endpoint = format!("wss://{addr}/ {}", me.principal());
    Ok(futures::stream::unfold(
        (lease, Some(endpoint)),
        move |(lease, next)| async move {
            if let Some(line) = next {
                Some((line, (lease, None)))
            } else {
                tokio::time::sleep_until(until).await;
                None
            }
        },
    ))
}
