//! Opt-in outbound group connection. The configured App2 origin authenticates
//! people and projects grants. Only a browser holding the pinned MLS key can
//! sign an opening. This process mounts no shell, agent tools or desktop.
use anyhow::{Result, bail, ensure};
use ed25519_dalek::{Signer, SigningKey};
use futures::{FutureExt, SinkExt, StreamExt};
use plexus::Caller;
use plexus_mls::{
    principal,
    workload::{Channel, Direction, Resource},
};
use plexus_permissions::{
    Book, Lease,
    authority::{AuthorityContext, Boundary, Opening, Rule, Scope},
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

struct Session {
    user: String,
    browser: String,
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
    scopes: [Scope; 2],
    book: Book,
    prefix: String,
    chat: bool,
    sessions: HashMap<String, Session>,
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
    fn new(seed: [u8; 32], group: String, chat: bool) -> Result<Self> {
        let host = principal(&SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let scopes = ["chat.read", "chat.write"].map(|method| Scope {
            host: host.clone(),
            group: group.clone(),
            method: method.into(),
            target: Value::Null,
        });
        let book = Book::new(vec![], vec![], |m, t| {
            if matches!(m, "chat.read" | "chat.write") && t.is_null() {
                Ok(())
            } else {
                Err("unmounted".into())
            }
        })
        .map_err(anyhow::Error::msg)?
        .with_ceiling(move |s, b| s.group == group && s.host == host && (!b.enabled || chat))
        .map_err(|_| anyhow::anyhow!("book"))?;
        Ok(Self {
            seed,
            scopes,
            book,
            chat,
            prefix: random()?,
            sessions: HashMap::new(),
        })
    }
    fn policy(&mut self, v: &Value) -> Result<Value> {
        self.sessions.clear();
        self.prefix = random()?;
        let mut revisions = vec![];
        for s in &self.scopes {
            let mut b = Boundary {
                enabled: self.chat && v["cap"] == true,
                ..Default::default()
            };
            for a in v["actors"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("policy"))?
            {
                b.members.insert(
                    a.as_str().ok_or_else(|| anyhow::anyhow!("actor"))?.into(),
                    Rule {
                        host_allows: true,
                        direct: true,
                        may_delegate: false,
                    },
                );
            }
            let rev = self
                .book
                .boundary(s)
                .map_err(|_| anyhow::anyhow!("read"))?
                .0;
            revisions.push(
                self.book
                    .replace_boundary(s, rev, &b)
                    .map_err(|_| anyhow::anyhow!("policy update"))?,
            );
        }
        Ok(json!({"prefix":self.prefix,"revisions":revisions,"chat":self.chat}))
    }
    fn open(&mut self, id: &str, user: &str, browser: &str, v: &Value) -> Result<Value> {
        ensure!(
            self.sessions.len() < 64
                && !self.sessions.contains_key(id)
                && id.len() == 64
                && id.starts_with(&self.prefix)
                && id.bytes().all(|b| b.is_ascii_hexdigit())
        );
        let client: [u8; 32] = hex::decode(browser.strip_prefix("key:").unwrap_or(""))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("client"))?;
        let mut ctx = AuthorityContext::new(
            &Caller::new(browser),
            Lease::until(sleep(Duration::from_secs(300))),
        );
        for actor in [user, &self.scopes[0].host, "app:menger", "agent:inbox"] {
            ctx.include(&Caller::new(actor));
        }
        let accept = |index: usize, dir, key: &str| -> Result<_> {
            let scope = &self.scopes[index];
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
        self.sessions.insert(
            id.into(),
            Session {
                user: user.into(),
                browser: browser.into(),
                input,
                output,
                queue: VecDeque::new(),
            },
        );
        Ok(json!({"read":read,"write":write}))
    }
    fn request(&mut self, v: &Value) -> Result<Value> {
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
        ensure!(s.user == user && s.browser == browser && s.live());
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
        ensure!(s.live() && s.queue.len() < 32 && !text.is_empty() && text.len() <= 4096);
        s.queue
            .push_back(hex::encode(s.output.seal(text.as_bytes())?));
        Ok(())
    }
}

pub async fn run(origin: &str, group: &str, path: &Path, mode: &str) -> Result<()> {
    ensure!(matches!(mode, "chat" | "connect"));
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
    let seed = std::fs::read(path)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32 byte seed"))?;
    let mut h = Host::new(seed, group.into(), mode == "chat")?;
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
        "locus/group-host/v1",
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
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    std::thread::spawn(move || {
        for line in std::io::stdin().lines().map_while(Result::ok) {
            if tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
        _=tick.tick()=>h.sessions.retain(|_,s|s.live()),
        Some(line)=rx.recv()=>if h.reply(&line).is_err(){eprintln!("reply refused")},
        msg=ws.next()=>{
        let Some(msg)=msg else{bail!("disconnected")};
        match msg? {
        Message::Text(t)=>{
        let v:Value=serde_json::from_str(&t)?;
        let result=match h.request(&v){Ok(data)=>json!({"ok":data}),Err(_) if v["op"]=="policy"=>bail!("invalid policy"),Err(_)=>json!({"denied":true})};
        timeout(Duration::from_secs(10),ws.send(Message::text(result.to_string()))).await??;
        },
        Message::Close(_)=>bail!("disconnected"),
        _=>{}
        }
        }
        }
    }
}
