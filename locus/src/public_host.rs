//! Outbound enrollment and transport for an installed host. The public
//! websocket carries opaque TLS records. Locus still authenticates the
//! inner connection against the separately configured relay pin.
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use futures::{SinkExt, StreamExt};
use hkdf::Hkdf;
use plexus::tls::Identity;
use plexus_locus::{Locus, join, pairing};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

const HEARTBEAT: Duration = Duration::from_secs(20);
const WAIT: Duration = Duration::from_secs(8);
const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Host<'a> {
    key: SigningKey,
    name: &'a str,
    origin: &'a str,
    uri: String,
    principal: String,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("random source unavailable"))?;
    Ok(bytes)
}

fn grouped(raw: &str) -> String {
    raw.as_bytes()
        .chunks(4)
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join("-")
}

async fn text(ws: &mut Socket) -> Result<String> {
    loop {
        match ws.next().await.context("public host connection closed")?? {
            Message::Text(s) => return Ok(s.to_string()),
            Message::Ping(_) | Message::Pong(_) => continue,
            _ => bail!("unexpected host response"),
        }
    }
}

impl<'a> Host<'a> {
    fn new(key: SigningKey, name: &'a str, origin: &'a str) -> Result<Self> {
        ensure!(
            (1..=48).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "use 1–48 lowercase letters, digits or hyphens for the computer name"
        );
        let url = url::Url::parse(origin)?;
        ensure!(
            url.origin().ascii_serialization() == origin
                && (url.scheme() == "https"
                    || (url.scheme() == "http"
                        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
                        && url.port().is_some())),
            "expected an HTTPS origin or a loopback test origin"
        );
        let principal = format!("key:{}", hex::encode(key.verifying_key().as_bytes()));
        Ok(Self {
            key,
            name,
            origin,
            uri: format!("ws{}/host/v1", &origin[4..]),
            principal,
        })
    }

    fn sign(&self, value: &str) -> String {
        B64.encode(self.key.sign(value.as_bytes()).to_bytes())
    }

    async fn request(&self, op: &str, offer: Option<(String, String)>) -> Result<(Socket, String)> {
        let config = WebSocketConfig::default()
            .max_message_size(Some(65536))
            .max_frame_size(Some(65536));
        let (mut ws, _) = timeout(
            WAIT,
            connect_async_with_config(&self.uri, Some(config), true),
        )
        .await??;
        let nonce = timeout(WAIT, text(&mut ws)).await??;
        ensure!(
            B64.decode(&nonce).is_ok_and(|n| n.len() == 32),
            "invalid host challenge"
        );
        let mut body = json!({"op":op,"name":self.name,"pin":self.principal});
        if let Some((locator, boxed)) = offer {
            body["locator"] = locator.into();
            body["boxed"] = boxed.into();
        }
        let request = body.to_string();
        let sig = self.sign(&format!("menger-host/v1\n{nonce}\n{request}"));
        let signed = json!({"request":request,"sig":sig});
        timeout(WAIT, ws.send(Message::Text(signed.to_string().into()))).await??;
        let reply = timeout(WAIT, text(&mut ws)).await??;
        Ok((ws, reply))
    }

    // The preview locator is the digest of the ASCII claim proof. Only
    // the browser holding the code can release the proof or decrypt the box.
    fn seal(&self, token: &str, code: &[u8; 16]) -> Result<(String, String)> {
        let hkdf = Hkdf::<Sha256>::new(Some(b"menger-pair/v1"), code);
        let mut lookup = [0; 32];
        let mut key = [0; 32];
        hkdf.expand(b"lookup", &mut lookup).expect("32 byte HKDF");
        hkdf.expand(b"invitation", &mut key).expect("32 byte HKDF");
        let locator = hex::encode(Sha256::digest(hex::encode(lookup)));
        let signature = self.sign(&format!("menger-pair/host/v1\n{token}"));
        let plain = serde_json::to_vec(&json!({"token":token,"signature":signature}))?;
        let iv = random::<12>()?;
        let encrypted = Aes256Gcm::new((&key).into())
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &plain,
                    aad: self.origin.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("could not encrypt invitation"))?;
        Ok((locator, B64.encode([&iv[..], &encrypted].concat())))
    }

    async fn publish(&self, dir: &Path, token: &str) -> Result<()> {
        let code = random::<16>()?.map(|b| ALPHABET[(b & 31) as usize]);
        let offer = self.seal(token, &code)?;
        let (_, reply) = self
            .request("offer", Some(offer))
            .await
            .context("could not publish the computer key")?;
        ensure!(
            reply == "ok",
            "computer key refused, wait one minute before retrying"
        );
        tempfile::NamedTempFile::new_in(dir)?.persist(dir.join("pending"))?;
        let digest = hex::encode_upper(Sha256::digest(self.key.verifying_key().as_bytes()));
        eprintln!(
            "{}/app/?pair=1   Computer name: {}\nPair within five minutes",
            self.origin, self.name
        );
        eprintln!(
            "Computer fingerprint {}",
            grouped(&digest[..16]).replace('-', " ")
        );
        writeln!(
            std::io::stdout().lock(),
            "{}",
            grouped(std::str::from_utf8(&code)?)
        )?;
        Ok(())
    }

    async fn account(&self, dir: &Path) -> Result<String> {
        let account = dir.join("account");
        loop {
            if account.try_exists()? {
                let owner = fs::read_to_string(&account)?;
                ensure!(valid_owner(&owner), "invalid saved owner");
                return Ok(owner);
            }
            // A pending file survives a restart. Never bind this computer
            // to a server account outside a locally initiated claim window.
            let pending = dir.join("pending");
            ensure!(
                pending.try_exists()?
                    && pending.metadata()?.modified()?.elapsed()? < Duration::from_secs(360),
                "no pending enrollment, run locus connect to issue another key"
            );
            if let Ok((_, reply)) = self.request("status", None).await {
                if let Some(owner) = reply.strip_prefix("owner ") {
                    ensure!(valid_owner(owner), "invalid host owner");
                    let mut file = tempfile::NamedTempFile::new_in(dir)?;
                    file.write_all(owner.as_bytes())?;
                    file.as_file().sync_all()?;
                    file.persist_noclobber(&account)?;
                    return Ok(owner.to_owned());
                }
                ensure!(reply == "pending", "unexpected host status");
            }
            sleep(Duration::from_secs(2)).await;
        }
    }

    async fn forward(&self, mut stream: TcpStream, owner: &str, heartbeat: Duration) -> Result<()> {
        let (mut ws, reply) = self.request("open", None).await?;
        ensure!(
            reply.strip_prefix("owner ") == Some(owner),
            "computer admission changed"
        );
        // A lost network can strand the authenticated inner TLS connection
        // forever. Require a matching pong and bound both writes, so Locus
        // sees EOF and can re-dial after a dead or half-open connection.
        let mut pending = None;
        let mut next = tokio::time::Instant::now() + heartbeat;
        let mut buf = [0; 32768];
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(next) => {
                    ensure!(pending.is_none(), "public host heartbeat timed out");
                    let nonce = random::<8>()?;
                    timeout(WAIT, ws.send(Message::Ping(nonce.to_vec().into()))).await??;
                    pending = Some(nonce);
                    next = tokio::time::Instant::now() + heartbeat;
                }
                n = stream.read(&mut buf) => {
                    let n = n?;
                    if n == 0 { break; }
                    timeout(WAIT, ws.send(Message::Binary(buf[..n].to_vec().into()))).await??;
                }
                frame = ws.next() => match frame.transpose()? {
                    Some(Message::Binary(data)) => timeout(WAIT, stream.write_all(&data)).await??,
                    Some(Message::Ping(_)) => timeout(WAIT, ws.flush()).await??,
                    Some(Message::Pong(data)) => {
                        if pending.as_ref().is_some_and(|n| data.as_ref() == n) {
                            pending = None;
                        }
                    }
                    _ => break,
                }
            }
        }
        Ok(())
    }

    async fn bridge(&self, listener: TcpListener, owner: &str) -> Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let active = self.forward(stream, owner, HEARTBEAT);
            tokio::pin!(active);
            loop {
                tokio::select! {
                    _ = &mut active => break,
                    extra = listener.accept() => drop(extra?),
                }
            }
        }
    }
}

fn valid_owner(owner: &str) -> bool {
    !owner.is_empty() && owner.trim() == owner && !owner.chars().any(char::is_control)
}

// Check the original relying party on resume as well as on reissue. Do
// this before rotating a secret or sending a signed request anywhere.
fn enrollment(host: &Host<'_>, dir: &Path, pin: &str, pair: bool) -> Result<Option<String>> {
    let path = dir.join("mls.db");
    if path.try_exists()? {
        let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        if db.table_exists(None, "identity")? {
            let changed: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM identity WHERE relay!=?1 OR key!=?2 OR destination!=?3)",
                [pin, &host.principal, host.name], |r| r.get(0),
            )?;
            ensure!(!changed, "relay pin or computer identity changed. Check the original App2 server key and restore relay.key. Verify the fingerprint before reconnecting.");
        }
        if db.table_exists(None, "pairing")? {
            let row = db
                .query_row(
                    "SELECT name=?1 AND key=?2 AND origin=?3, credential IS NOT NULL
                 FROM pairing WHERE id=1",
                    [host.name, &host.principal, host.origin],
                    |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
                )
                .optional()?;
            if let Some((matches, paired)) = row {
                ensure!(matches, "computer name, identity or origin changed. Restore the original relay.key and verify the computer fingerprint before reconnecting.");
                if !pair {
                    return Ok(None);
                }
                if paired {
                    return Ok(Some(format!(
                        "menger-local/v1.{}",
                        B64.encode(join::approve(dir)?)
                    )));
                }
            }
        }
    }
    ensure!(pair, "no enrollment to resume, run locus connect first");
    pairing::issue(dir, host.name, &host.principal, host.origin).map(Some)
}

#[cfg(test)]
async fn run(dir: &Path, name: &str, origin: &str, pin: &str, pair: bool) -> Result<()> {
    serve(dir, name, origin, pin, pair, None, None).await
}

pub async fn serve(
    dir: &Path,
    name: &str,
    origin: &str,
    pin: &str,
    pair: bool,
    share: Option<(&str, &str)>,
    desktop: Option<bool>,
) -> Result<()> {
    let seed: [u8; 32] = fs::read(dir.join("relay.key"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid relay.key"))?;
    let me = Identity::from_seed(seed)?;
    // Reject a malformed server pin before publishing any invitation.
    plexus::tls::Dial::new(&me, pin)?;
    let host = Host::new(SigningKey::from_bytes(&seed), name, origin)?;
    let token = enrollment(&host, dir, pin, pair)?;
    // Disable legacy shared-passkey joins without changing the process
    // environment. This leaves the first encrypted invitation usable.
    let db = Connection::open_with_flags(dir.join("mls.db"), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute("INSERT OR IGNORE INTO local_approval_only VALUES(1)", [])?;
    drop(db);
    if let Some(token) = token {
        host.publish(dir, &token).await?;
        if super::terminal_cli::connect(dir, &me).await.is_ok() {
            return Ok(());
        }
    }
    // There is no terminal listener during first enrollment. A second
    // connect may rotate the pending code, but only one process may claim
    // the account and start serving it.
    let lease = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("public-host.lock"))?;
    match lease.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) if pair => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    let owner = host.account(dir).await?;
    let _agents = super::terminal_cli::own_agents(dir)?;
    let mut local = Locus::open(dir, &me, pin, &owner, name)?.with_conversation_key(seed);
    if let Some(control) = desktop {
        local = local.with_paired_desktop(control);
    }
    let _terminal = super::terminal_cli::listen(dir, &me, &local).await?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let url = format!("wss://{}", listener.local_addr()?);
    // Keep the two long-lived runtimes off the caller’s stack. A second
    // enrollment may run beside an owner that is still waiting for approval.
    tokio::select! {
        result = host.bridge(listener, &owner) => result,
        result = async {
            let Some((group,mode))=share else{return std::future::pending::<Result<()>>().await};
            Box::pin(super::group_host::serve(origin,group,seed,mode,dir,Some(pin.into()),Some(local.shared_terminal()),&mut false)).await
        } => result,
        () = Box::pin(local.run(&url)) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signature;
    use serde_json::Value;
    use tokio_tungstenite::accept_async;

    #[test]
    fn invitation_matches_browser_derivation_and_is_bound_to_site_and_host() -> Result<()> {
        let host = Host::new(
            SigningKey::from_bytes(&[7; 32]),
            "studio",
            "https://example.test",
        )?;
        let directory = tempfile::tempdir()?;
        let token = enrollment(&host, directory.path(), "relay", true)?.unwrap();
        ensure!(token.starts_with("relay1."));
        let (locator, boxed) = host.seal(&token, b"23456789ABCDEFGH")?;
        // Independently derived using the browser's HKDF inputs.
        assert_eq!(
            locator,
            "0dd997eb254c9232d4196961fef20b092d1dd239fac4887861ca6a085c2e028e"
        );
        let key = hex::decode("065505ad515dc8ed99ec05a3b18f9dc46253a0decf818080ca52a80e9f521ae1")?;
        let boxed = B64.decode(boxed)?;
        let (iv, body) = boxed.split_at(12);
        let open = |aad: &[u8]| {
            Aes256Gcm::new_from_slice(&key)
                .unwrap()
                .decrypt(Nonce::from_slice(iv), Payload { msg: body, aad })
        };
        assert!(open(b"https://other.test").is_err());
        let envelope: Value = serde_json::from_slice(&open(host.origin.as_bytes()).unwrap())?;
        ensure!(envelope["token"] == token);
        host.key.verifying_key().verify_strict(
            format!("menger-pair/host/v1\n{token}").as_bytes(),
            &Signature::from_slice(&B64.decode(envelope["signature"].as_str().unwrap())?)?,
        )?;
        let other = Host::new(host.key.clone(), host.name, "https://other.test")?;
        for pair in [true, false] {
            assert!(enrollment(&other, directory.path(), "relay", pair).is_err());
        }
        Ok(())
    }

    async fn broker(
        listener: &TcpListener,
        host: &Host<'_>,
        op: &str,
        reply: &str,
    ) -> Result<WebSocketStream<TcpStream>> {
        let mut ws = accept_async(listener.accept().await?.0).await?;
        let nonce = B64.encode(random::<32>()?);
        ws.send(Message::Text(nonce.clone().into())).await?;
        let raw = ws.next().await.unwrap()?.into_text()?;
        let signed: Value = serde_json::from_str(&raw)?;
        let body = signed["request"].as_str().unwrap();
        let request: Value = serde_json::from_str(body)?;
        ensure!(
            request["op"] == op && request["pin"] == host.principal && request["name"] == host.name
        );
        let signature = Signature::from_slice(&B64.decode(signed["sig"].as_str().unwrap())?)?;
        host.key.verifying_key().verify_strict(
            format!("menger-host/v1\n{nonce}\n{body}").as_bytes(),
            &signature,
        )?;
        ws.send(Message::Text(reply.to_owned().into())).await?;
        Ok(ws)
    }

    #[tokio::test]
    async fn claim_persists_and_tunnel_rejects_changed_owner() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", listener.local_addr()?);
        let host = Host::new(SigningKey::from_bytes(&[3; 32]), "studio", &origin)?;
        let dir = tempfile::tempdir()?;
        assert!(host.account(dir.path()).await.is_err());
        fs::write(dir.path().join("pending"), [])?;
        let (owner, _) = tokio::try_join!(
            host.account(dir.path()),
            broker(&listener, &host, "status", "owner alice")
        )?;
        assert_eq!(owner, "alice");
        assert_eq!(host.account(dir.path()).await?, owner);

        let local = TcpListener::bind("127.0.0.1:0").await?;
        let client = TcpStream::connect(local.local_addr()?).await?;
        let (socket, _) = local.accept().await?;
        let (denied, remote) = tokio::join!(
            host.forward(socket, &owner, HEARTBEAT),
            broker(&listener, &host, "open", "owner bob")
        );
        remote?;
        assert!(denied.is_err());
        drop(client);

        let mut client = TcpStream::connect(local.local_addr()?).await?;
        let (socket, _) = local.accept().await?;
        let round_trip = async {
            let mut ws = broker(&listener, &host, "open", "owner alice").await?;
            client.write_all(b"outbound").await?;
            assert_eq!(ws.next().await.unwrap()?.into_data().as_ref(), b"outbound");
            ws.send(Message::Binary(b"inbound".to_vec().into())).await?;
            let mut buf = [0; 7];
            client.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"inbound");
            ws.close(None).await?;
            Ok::<_, anyhow::Error>(())
        };
        timeout(WAIT, async {
            tokio::try_join!(host.forward(socket, &owner, HEARTBEAT), round_trip)
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn matching_pongs_keep_the_tunnel_alive_and_silence_ends_it() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", listener.local_addr()?);
        let host = Host::new(SigningKey::from_bytes(&[3; 32]), "studio", &origin)?;
        let local = TcpListener::bind("127.0.0.1:0").await?;
        let mut client = TcpStream::connect(local.local_addr()?).await?;
        let (socket, _) = local.accept().await?;
        let remote = async {
            let mut ws = broker(&listener, &host, "open", "owner alice").await?;
            // Tungstenite queues matching pongs when a ping is read.
            for _ in 0..2 {
                ensure!(matches!(ws.next().await.unwrap()?, Message::Ping(_)));
                ws.flush().await?;
            }
            // Leave the socket open without reading or responding further.
            let mut buf = [0; 1];
            ensure!(client.read(&mut buf).await? == 0);
            Ok::<_, anyhow::Error>(())
        };
        let (result, remote) = timeout(WAIT, async {
            tokio::join!(
                host.forward(socket, "alice", Duration::from_millis(150)),
                remote
            )
        })
        .await?;
        remote?;
        assert_eq!(
            result.unwrap_err().to_string(),
            "public host heartbeat timed out"
        );
        Ok(())
    }

    #[tokio::test]
    async fn second_connect_rotates_pending_code_without_a_second_owner_loop() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://localhost:{}", listener.local_addr()?.port());
        let seed = random::<32>()?;
        let host = Host::new(SigningKey::from_bytes(&seed), "studio", &origin)?;
        fs::write(dir.path().join("relay.key"), seed)?;
        let server = Identity::generate()?;
        let connect = || run(dir.path(), host.name, &origin, server.principal(), true);
        let rotate = async {
            broker(&listener, &host, "offer", "ok").await?;
            broker(&listener, &host, "status", "pending").await?;
            let db = Connection::open(dir.path().join("mls.db"))?;
            let read = || {
                db.query_row("SELECT group_id, secret FROM pairing", [], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
            };
            let original = read()?;
            tokio::try_join!(connect(), broker(&listener, &host, "offer", "ok"))?;
            let rotated = read()?;
            ensure!(original.0 == rotated.0 && original.1 != rotated.1);
            ensure!(!dir.path().join("account").exists());
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            result = connect() => {
                result?;
                bail!("the first daemon exited while waiting for approval")
            }
            result = timeout(WAIT, rotate) => result?,
        }
    }

    #[test]
    fn first_launch_and_resume_reach_the_pinned_dialer() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data = dir.path();
        let address = std::net::TcpListener::bind("127.0.0.1:0")?;
        address.set_nonblocking(true)?;
        let origin = format!("http://localhost:{}", address.local_addr()?.port());
        let seed = random::<32>()?;
        fs::write(data.join("relay.key"), seed)?;
        let host = Host::new(SigningKey::from_bytes(&seed), "studio", &origin)?;
        let server = Identity::generate()?;
        for pair in [true, false] {
            // The local owner listener holds the group until process exit.
            // Drop its entire runtime to simulate a real restart.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let listener = TcpListener::from_std(address.try_clone()?)?;
                let exercise = async {
                    if pair {
                        broker(&listener, &host, "offer", "ok").await?;
                        broker(&listener, &host, "status", "owner alice").await?;
                    }
                    let mut ws = broker(&listener, &host, "open", "owner alice").await?;
                    let packet = ws.next().await.context("missing TLS handshake")??;
                    ensure!(
                        matches!(packet,Message::Binary(frame) if frame.starts_with(&[0x16,0x03]))
                    );
                    let me = Identity::from_seed(seed)?;
                    super::super::terminal_cli::connect(data, &me).await?;
                    if pair {
                        // Stored registration fixture. WebAuthn itself is tested by
                        // the enrollment suite. This checks which token is issued.
                        let db = Connection::open(data.join("mls.db"))?;
                        let credential = serde_json::to_vec(&json!({
                            "credential_id":"AQ", "public_key":"Ag", "sign_count":0,
                            "aaguid":"00000000-0000-0000-0000-000000000000",
                            "backup_eligible":false, "backed_up":false
                        }))?;
                        db.execute("UPDATE pairing SET credential=?1,secret=NULL", [credential])?;
                        let card = join::card(data)?.encode();
                        let code = enrollment(&host, data, server.principal(), true)?.unwrap();
                        let token = B64.decode(code.strip_prefix("menger-local/v1.").unwrap())?;
                        let grant: Value = serde_json::from_slice(&token)?;
                        ensure!(grant["card"] == card);
                        tokio::try_join!(
                            run(data, host.name, &origin, server.principal(), true),
                            broker(&listener, &host, "offer", "ok"),
                        )?;
                        let secret: Vec<u8> =
                            db.query_row("SELECT secret FROM join_approval", [], |r| r.get(0))?;
                        ensure!(grant["secret"] != B64.encode(secret));
                        ensure!(join::card(data)?.encode() == card);
                        super::super::terminal_cli::connect(data, &me).await?;
                    }
                    Ok::<_, anyhow::Error>(())
                };
                tokio::select! {
                    result = run(data, host.name, &origin, server.principal(), pair) => {
                        result?;
                        bail!("unexpected daemon exit");
                    }
                    result = timeout(WAIT, exercise) => result??,
                }
                Ok::<_, anyhow::Error>(())
            })?;
            assert_eq!(fs::read_to_string(data.join("account"))?, "alice");
            assert!(enrollment(&host, data, "other-relay", false).is_err());
        }
        Ok(())
    }
}
