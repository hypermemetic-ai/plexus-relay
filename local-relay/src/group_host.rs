//! Opt-in outbound group connection. The configured App2 origin authenticates
//! people and projects grants. Only a browser holding the pinned MLS key can
//! sign an opening. Only explicitly selected local services are mounted.
use anyhow::{Result, bail, ensure};
use ed25519_dalek::{Signer, SigningKey};
use futures::{FutureExt, SinkExt, StreamExt};
use plexus::Caller;
use plexus_dispatch::Dispatch;
use plexus_mls::{
    principal,
    workload::{Channel, Direction, Resource},
};
use plexus_permissions::{
    Book, Lease,
    authority::{AuthorityContext, Opening, Protection, RoutePolicy, Scope},
    computer::{Delegation, Permit, Policy, service},
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    path::Path,
    time::Duration,
};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

struct Rpc {
    channel: plexus::Channel,
    task: tokio::task::JoinHandle<()>,
    _lifetime: tokio::sync::watch::Sender<()>,
}
impl Drop for Rpc {
    fn drop(&mut self) {
        self.task.abort()
    }
}
struct Session {
    workload: String,
    rpc: Option<Rpc>,
    permit: Permit,
    input: Channel,
    output: Channel,
    queue: VecDeque<String>,
}
impl Session {
    fn live(&self) -> bool {
        [&self.input, &self.output].iter().all(|ch| {
            ch.lease()
                .is_some_and(|l| l.revoked().now_or_never().is_none())
        })
    }
}
struct Host {
    seed: [u8; 32],
    scopes: [Scope; 6],
    policy: Policy,
    modes: std::collections::BTreeSet<String>,
    issuer: Option<String>,
    roster: String,
    computer_roster: String,
    providers: plexus_locus::providers::Store,
    terminal: Dispatch,
    desktop: plexus_desktop::Policy,
    book: Book,
    prefix: String,
    chat: bool,
    sessions: HashMap<String, Session>,
    reports: tokio::sync::mpsc::Sender<plexus_permissions::receipt::Receipt>,
    events: tokio::sync::mpsc::Receiver<plexus_permissions::receipt::Receipt>,
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .ok_or_else(|| anyhow::anyhow!("missing field"))
}
fn random() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("rng"))?;
    Ok(hex::encode(bytes))
}
impl Host {
    fn new(
        seed: [u8; 32],
        group: String,
        mode: &str,
        dir: &Path,
        issuer: Option<String>,
    ) -> Result<Self> {
        let host = principal(&SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let modes: std::collections::BTreeSet<String> = mode.split(',').map(String::from).collect();
        ensure!(
            modes.iter().all(|s| s == "connect" || service(s).is_some()),
            "unknown service"
        );
        ensure!(
            modes.iter().all(|s| s == "connect") || issuer.is_some(),
            "pin --server-key for all services"
        );
        ensure!(!modes.contains("terminal.write") || modes.contains("terminal.read"));
        ensure!(!modes.contains("terminal.history") || modes.contains("terminal.read"));
        ensure!(!modes.contains("desktop.control") || modes.contains("desktop.view"));
        let chat = modes.contains("chat");
        let scopes = [
            "chat.read",
            "chat.write",
            "terminal.read.output",
            "terminal.read.input",
            "desktop.view.output",
            "desktop.view.input",
        ]
        .map(|method| Scope {
            host: host.clone(),
            group: group.clone(),
            method: method.into(),
            target: Value::Null,
        });
        let book = Book::new(vec![], vec![], |m, t| {
            if matches!(
                m,
                "chat.read"
                    | "chat.write"
                    | "terminal.read.output"
                    | "terminal.read.input"
                    | "desktop.view.output"
                    | "desktop.view.input"
            ) && t.is_null()
            {
                Ok(())
            } else {
                Err("unmounted".into())
            }
        })
        .map_err(anyhow::Error::msg)?
        .with_ceiling({
            let limits = modes.clone();
            move |s, b| {
                s.group == group
                    && s.host == host
                    && (!b.enabled || limits.contains(s.method.rsplit_once('.').unwrap().0))
            }
        })
        .map_err(|_| anyhow::anyhow!("book"))?;
        let (reports, events) = tokio::sync::mpsc::channel(512);
        Ok(Self {
            reports,
            events,
            seed,
            scopes,
            issuer,
            modes,
            policy: Policy::default(),
            roster: String::new(),
            computer_roster: String::new(),
            providers: plexus_locus::providers::Store::load(dir)?,
            terminal: Dispatch::new(
                Box::new(plexus_dispatch::terminal::pty::Pty),
                plexus_dispatch::Programs::load(&dir.join("locus.json"))?,
            )
            .with_conversation_key(seed),
            desktop: plexus_desktop::Policy::new(dir),
            book,
            chat,
            prefix: random()?,
            sessions: HashMap::new(),
        })
    }
    fn policy(&mut self, v: &Value) -> Result<Value> {
        let next: Policy = serde_json::from_value(v.clone())?;
        self.prefix = random()?;
        let mut revisions = vec![];
        self.sessions.retain(|_, s| {
            s.live()
                && s.permit.still_valid(&self.policy, &next)
                && (!self.providers.enabled()
                    || s.permit.provider_peers.is_empty()
                    || v["roster"].as_str() == Some(self.roster.as_str()))
                && (!s.permit.harness_history
                    || v["computer_roster"].as_str().unwrap_or_default() == self.computer_roster)
        });
        self.roster = v["roster"].as_str().unwrap_or_default().to_owned();
        self.computer_roster = v["computer_roster"].as_str().unwrap_or_default().to_owned();
        self.policy = next;
        for s in &self.scopes {
            let op = s.method.rsplit_once('.').unwrap().0;
            let mut b = self
                .policy
                .rights(op)
                .cloned()
                .unwrap_or_default()
                .boundary();
            b.enabled &= self.modes.contains(op);
            let (rev, prior, protection) =
                self.book.policy(s).map_err(|_| anyhow::anyhow!("read"))?;
            let policy = RoutePolicy {
                ingress: Protection::PrivateWorkload {
                    host: s.host.clone(),
                    workload: s.method.clone(),
                },
                egress: None,
            };
            revisions.push(if prior == b && protection.as_ref() == Some(&policy) {
                rev
            } else {
                self.book
                    .replace_policy(s, rev, &b, &policy)
                    .map_err(|_| anyhow::anyhow!("policy update"))?
            });
        }
        Ok(
            json!({"prefix":self.prefix,"generation":self.policy.generation,"revisions":&revisions[..2],"terminal.read":&revisions[2..4],"desktop.view":&revisions[4..],"modes":self.modes,"chat":self.chat}),
        )
    }
    fn open(&mut self, id: &str, user: &str, browser: &str, v: &Value) -> Result<Value> {
        ensure!(
            self.sessions.len() < 64
                && !self.sessions.contains_key(id)
                && id.len() == 64
                && id.starts_with(&self.prefix)
                && id.bytes().all(|b| b.is_ascii_hexdigit())
        );
        let workload = v["workload"].as_str().unwrap_or("chat");
        let base = match workload {
            "chat" => 0,
            "terminal.read" => 2,
            "desktop.view" => 4,
            _ => bail!("unknown workload"),
        };
        let host = &self.scopes[0].host;
        ensure!(
            self.modes.contains(workload) && self.policy.permits(workload, user, browser, host)
        );
        let permit = if let Some(issuer) = &self.issuer {
            let d: Delegation = serde_json::from_value(v["delegation"].clone())?;
            let mut permit = d
                .check(issuer, id.into(), host, user, browser)
                .map_err(|_| anyhow::anyhow!("signature"))?;
            ensure!(
                permit.group == self.scopes[0].group
                    && permit.generation == self.policy.generation
                    && permit.revision == self.policy.revision
            );
            if self.providers.enabled() && !permit.provider_peers.is_empty() {
                ensure!(
                    plexus_permissions::computer::roster_hash(&permit.provider_peers)
                        == self.roster
                );
            }
            if !permit.computer_peers.is_empty() {
                ensure!(
                    permit.harness_history
                        && plexus_permissions::computer::roster_hash(&permit.computer_peers)
                            == self.computer_roster
                );
            }
            permit.operations.retain(|op| {
                (self.modes.contains(op)
                    || (op == "terminal.history" && self.modes.contains("terminal.read")))
                    && self.policy.permits(op, user, browser, host)
                    && op.split('.').next() == workload.split('.').next()
            });
            ensure!(permit.operations.contains(workload));
            permit
        } else {
            bail!("missing issuer")
        };
        let client: [u8; 32] = hex::decode(browser.strip_prefix("key:").unwrap_or(""))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("client"))?;
        let mut ctx = AuthorityContext::new(
            &Caller::new(browser),
            Lease::until(sleep(Duration::from_secs(300))),
        );
        for actor in [
            user,
            &self.scopes[0].host,
            "app:menger",
            service(workload).unwrap(),
        ] {
            ctx.include(&Caller::new(actor));
        }
        let accept = |index: usize, dir, key: &str| -> Result<_> {
            let scope = &self.scopes[index + base];
            let o: Opening = serde_json::from_value(v[key]["opening"].clone())?;
            ensure!(o.nonce == format!("{id}.{}", scope.method));
            let r = Resource {
                book: &self.book,
                scope,
                direction: dir,
                host_seed: &self.seed,
            };
            let (ch, w) = r.accept(
                &ctx,
                client,
                &hex::decode(field(&v[key], "package")?)?,
                &[],
                &o,
            )?;
            Ok((ch, hex::encode(w)))
        };
        let (output, read) = accept(0, Direction::Read, "read")?;
        let (input, write) = accept(1, Direction::Write, "write")?;
        let rpc = if base != 0 {
            let (channel, wire) = plexus::pair();
            let wire = wire.with_private_mls(browser, host, &permit.group, workload, id);
            let (life, closed) = tokio::sync::watch::channel(());
            let lease = input
                .lease()
                .unwrap()
                .and_until(output.lease().unwrap().revoked())
                .and_until({
                    let mut stopping = closed.clone();
                    async move {
                        let _ = stopping.changed().await;
                    }
                });
            let (server, terminal) = plexus_locus::computer::admitted_server(
                permit.clone(),
                workload.into(),
                id.into(),
                lease.clone(),
                plexus_locus::computer::Services {
                    terminal: self.terminal.clone(),
                    profiles: self.providers.clone(),
                    desktop: self.desktop.clone(),
                },
                closed,
                v["audit"]
                    .as_str()
                    .filter(|s| plexus_permissions::receipt::trace_id(s))
                    .map(|s| (s.to_owned(), self.reports.clone())),
            );
            let run = server.serve_as(wire, Caller::new(browser));
            let task = tokio::spawn(async move {
                // A group policy alone is insufficient. The first live,
                // signed terminal writer can restore the shared registry.
                let serve = async {
                    terminal.restore_agents().await;
                    run.await
                };
                tokio::select! {_=serve=>{},_=lease.revoked()=>{}}
            });
            Some(Rpc {
                channel,
                task,
                _lifetime: life,
            })
        } else {
            None
        };
        let write_access = permit.operations.contains("terminal.write");
        self.sessions.insert(
            id.into(),
            Session {
                workload: workload.into(),
                rpc,
                permit,
                input,
                output,
                queue: VecDeque::new(),
            },
        );
        Ok(json!({"read":read,"write":write,"canWrite":write_access}))
    }
    async fn request(&mut self, v: &Value) -> Result<Value> {
        let op = field(v, "op")?;
        if op == "policy" {
            return self.policy(v);
        }
        if op == "ping" {
            return Ok(json!({"host":self.scopes[0].host}));
        }
        let id = field(v, "id")?;
        let user = field(v, "user")?;
        let browser = field(v, "browser")?;
        if op == "open" {
            return self.open(id, user, browser, v);
        }
        let s = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("expired"))?;
        ensure!(s.permit.user == user && s.permit.browser == browser && s.live());
        ensure!(s.workload == v["workload"].as_str().unwrap_or("chat"));
        if let Some(rpc) = s.rpc.as_mut() {
            use base64::{Engine, engine::general_purpose::STANDARD};
            match op {
                "send" => {
                    let data = s.input.open(&hex::decode(field(v, "frame")?)?)?;
                    let bytes = STANDARD.decode(data)?;
                    ensure!(bytes.len() <= 100000);
                    rpc.channel.send.send(bytes.into()).await?;
                    return Ok(json!({"received":true}));
                }
                "poll" => {
                    let frame =
                        match timeout(Duration::from_millis(8), rpc.channel.receive.next()).await {
                            Err(_) => None,
                            Ok(Some(Ok(bytes))) => {
                                ensure!(bytes.len() <= 100000);
                                Some(hex::encode(
                                    s.output.seal(STANDARD.encode(bytes).as_bytes())?,
                                ))
                            }
                            _ => bail!("closed"),
                        };
                    return Ok(json!({"frame":frame}));
                }
                "close" => {}
                _ => bail!("unmounted"),
            }
        }
        match op {
            "send" => {
                let text = String::from_utf8(s.input.open(&hex::decode(field(v, "frame")?)?)?)?;
                ensure!(!text.is_empty() && text.len() <= 4096 && s.live());
                println!("{}", json!({"id":id,"user":user,"text":text}));
                Ok(json!({"received":true}))
            }
            "poll" => Ok(json!({"frame":s.queue.pop_front()})),
            "close" => {
                self.sessions.remove(id);
                Ok(Value::Null)
            }
            _ => bail!("unmounted"),
        }
    }
    fn reply(&mut self, line: &str) -> Result<()> {
        let v: Value = serde_json::from_str(line)?;
        let s = self
            .sessions
            .get_mut(field(&v, "id")?)
            .ok_or_else(|| anyhow::anyhow!("expired"))?;
        let text = field(&v, "text")?;
        ensure!(
            s.rpc.is_none()
                && s.live()
                && s.queue.len() < 32
                && !text.is_empty()
                && text.len() <= 4096
        );
        s.queue
            .push_back(hex::encode(s.output.seal(text.as_bytes())?));
        Ok(())
    }
}

pub async fn run(
    origin: &str,
    group: &str,
    path: &Path,
    wait: bool,
    mode: &str,
    dir: &Path,
    issuer: Option<String>,
) -> Result<()> {
    let _agents = super::terminal_cli::own_agents(dir)?;
    let seed = std::fs::read(path)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32 byte seed"))?;
    // The agent submits a signed proof over its own channel. A closed
    // socket before the first accepted policy can mean a pending receipt.
    // Never silently reconnect a session after removal or policy failure.
    let mut waiting = wait;
    let end = tokio::time::Instant::now() + Duration::from_secs(240);
    loop {
        let result = serve(
            origin,
            group,
            seed,
            mode,
            dir,
            issuer.clone(),
            None,
            &mut waiting,
        )
        .await;
        if !waiting || tokio::time::Instant::now() >= end {
            return result;
        }
        sleep(Duration::from_secs(3)).await;
    }
}
pub async fn serve(
    origin: &str,
    group: &str,
    seed: [u8; 32],
    mode: &str,
    dir: &Path,
    issuer: Option<String>,
    terminal: Option<Dispatch>,
    waiting: &mut bool,
) -> Result<()> {
    let mut url = url::Url::parse(origin)?;
    ensure!(
        url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none()
    );
    let scheme = match url.scheme() {
        "https" => "wss",
        "http" if matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")) => "ws",
        _ => bail!("HTTPS required"),
    };
    url.set_scheme(scheme)
        .map_err(|_| anyhow::anyhow!("scheme"))?;
    url.set_path("/group-host/v1");
    let mut h = Host::new(seed, group.into(), mode, dir, issuer)?;
    if let Some(shared) = terminal {
        h.terminal = shared;
    }
    let (mut ws, _) = connect_async_with_config(
        url.as_str(),
        Some(WebSocketConfig::default().max_message_size(Some(512 * 1024))),
        false,
    )
    .await?;
    let challenge = timeout(Duration::from_secs(10), ws.next())
        .await?
        .ok_or_else(|| anyhow::anyhow!("closed"))??
        .into_text()?;
    ensure!(challenge.len() == 64 && challenge.bytes().all(|x| x.is_ascii_hexdigit()));
    let host = &h.scopes[0].host;
    let proof = serde_json::to_vec(&(
        "locus/group-host",
        simple_relay::door::COMPUTER_VERSION,
        url.as_str(),
        challenge.as_str(),
        group,
        host,
    ))?;
    let sig = hex::encode(SigningKey::from_bytes(&seed).sign(&proof).to_bytes());
    ws.send(Message::text(
        json!({"host":host,"group":group,"signature":sig}).to_string(),
    ))
    .await?;
    // Complete registration before reading any stdin or starting a
    // heartbeat. One unsuccessful attempt must not leave threads behind.
    let first = timeout(Duration::from_secs(10), ws.next())
        .await?
        .ok_or_else(|| anyhow::anyhow!("waiting for registration"))??;
    let policy: Value = serde_json::from_str(first.to_text()?)?;
    ensure!(
        policy["op"] == "policy",
        "expected the initial computer policy"
    );
    let reply = h.policy(&policy)?;
    timeout(
        Duration::from_secs(10),
        ws.send(Message::text(json!({"ok":reply}).to_string())),
    )
    .await??;
    *waiting = false;
    eprintln!("Locus connected to the group.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    std::thread::spawn(move || {
        for line in std::io::stdin().lines().map_while(Result::ok) {
            if tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    let mut last = std::time::Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
        _=tick.tick()=>{ensure!(last.elapsed().as_secs()<6,"heartbeat expired");h.sessions.retain(|_,s|s.live())},
        Some(line)=rx.recv()=>if h.reply(&line).is_err(){eprintln!("reply refused")},

        msg=ws.next()=>{
        let Some(msg)=msg else{bail!("disconnected")};
        match msg? {
        Message::Text(t)=>{last=std::time::Instant::now();
        let v:Value=serde_json::from_str(&t)?;
        let mut result=match h.request(&v).await{Ok(data)=>json!({"ok":data}),Err(_) if v["op"]=="policy"=>bail!("invalid policy"),Err(_)=>json!({"denied":true})};
        // Heartbeats drain the last batch even when the private connection
        // is quiet. App2 consumes this field before replying to a browser.
        let mut batch = Vec::new();
        while batch.len() < 32 {
            let Ok(r) = h.events.try_recv() else { break };
            batch.push(r);
        }
        if !batch.is_empty() { result["audit"] = json!(batch); }
        timeout(Duration::from_secs(10),ws.send(Message::text(result.to_string()))).await??;
        },
        Message::Close(_)=>bail!("disconnected"),
        _=>{}
        }
        }
        }
    }
}
