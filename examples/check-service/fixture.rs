use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures::{SinkExt, StreamExt, future};
use plexus::{Caller, Channel, tls::Identity};
use plexus_permissions::computer::{Delegation, OPERATIONS, Permit};
use serde_json::{Value, json};
use simple_relay::{application, door::Door, store::RelayStore};
use std::{
    fs::File,
    io::{self, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
        http::{StatusCode, Uri},
    },
};

pub async fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [key_file, person, origin] = args.as_slice() else {
        return Err(io::Error::other(
            "expected KEY_FILE PERSON LOCALHOST_ORIGIN",
        ));
    };
    let uri: Uri = origin.parse().map_err(io::Error::other)?;
    if uri.host() != Some("localhost")
        || !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.path_and_query().is_some_and(|p| p.as_str() != "/")
    {
        return Err(io::Error::other("expected a localhost page origin"));
    }
    let data = std::env::var_os("PLEXUS_DATA")
        .filter(|p| !p.is_empty())
        .ok_or_else(|| io::Error::other("set PLEXUS_DATA to the private check directory"))?;
    let capture = Arc::new(Mutex::new(File::create_new(
        PathBuf::from(data).join("frames.ndjson"),
    )?));
    let identity = Identity::from_key_file(key_file)?;
    let browser = TcpListener::bind(("127.0.0.1", 0)).await?;
    let peers = TcpListener::bind(("127.0.0.1", 0)).await?;
    let path = format!("/{}", Identity::generate()?.principal());
    println!(
        "{}",
        json!({
            "url": format!("ws://{}{path}", browser.local_addr()?),
            "door": format!("wss://{}/", peers.local_addr()?),
            "key": identity.principal(),
        })
    );

    let store = RelayStore::open();
    // This loopback fixture explicitly grants its diagnostic service. The
    // application never issues an echo permit, even to an administrator.
    let signing = SigningKey::from_bytes(
        &std::fs::read(key_file)?
            .try_into()
            .map_err(|_| io::Error::other("expected a test seed"))?,
    );
    let door =
        Door::new(store.clone(), identity).with_computers(move |pin, epoch, owner, name, raw| {
            let denied = || plexus::fail("forbidden", "invalid test request", ());
            let v: Value = serde_json::from_str(raw.get()).map_err(|_| denied())?;
            let permit = Permit {
                harness_history: false,
                computer_peers: Default::default(),
                provider_peers: Default::default(),
                group: format!("check/{name}"),
                host: pin.into(),
                user: owner.into(),
                browser: v["browser"].as_str().ok_or_else(denied)?.into(),
                generation: epoch.to_string(),
                revision: 1,
                operations: OPERATIONS
                    .into_iter()
                    .chain(["echo"])
                    .map(String::from)
                    .collect(),
            };
            let nonce = v["nonce"].as_str().ok_or_else(denied)?.into();
            plexus::raw(&Delegation::issue(&signing, permit, nonce).map_err(|_| denied())?)
        });
    let door_capture = capture.clone();
    let person = person.clone();
    let origin = origin.clone();
    application(store)
        .with_listener(move |_| async move {
            door.serve_with(peers, move |ch| observe(ch, door_capture.clone(), "door"))
                .await
        })
        .with_listener(move |server| async move {
            loop {
                let (socket, _) = browser.accept().await?;
                let (server, capture) = (server.clone(), capture.clone());
                let (person, origin, path) = (person.clone(), origin.clone(), path.clone());
                tokio::spawn(async move {
                    match browser_channel(socket, origin, path).await {
                        Ok(channel) => {
                            let channel = observe(channel, capture, "browser");
                            if let Err(err) = server.serve_as(channel, Caller::new(person)).await {
                                eprintln!("browser session ended: {err}");
                            }
                        }
                        Err(error) => eprintln!("browser handshake refused: {error}"),
                    }
                });
            }
        })
        .run_async()
        .await
}

async fn browser_channel(socket: TcpStream, origin: String, path: String) -> io::Result<Channel> {
    socket.set_nodelay(true)?;
    let ws = accept_hdr_async(socket, move |req: &Request, response: Response| {
        if req.uri().path_and_query().map(|p| p.as_str()) == Some(&path)
            && req.headers().get("origin").and_then(|v| v.to_str().ok()) == Some(&origin)
        {
            Ok(response)
        } else {
            Err(Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(None)
                .expect("valid status"))
        }
    })
    .await
    .map_err(io::Error::other)?;
    let (writer, reader) = ws.split();
    let send = writer.sink_map_err(io::Error::other).with(|bytes: Bytes| {
        future::ready(
            String::from_utf8(bytes.into())
                .map(|s| Message::Text(s.into()))
                .map_err(io::Error::other),
        )
    });
    let read = reader.filter_map(|message| {
        future::ready(match message {
            Ok(Message::Text(text)) => Some(Ok(Bytes::from(text))),
            Ok(Message::Binary(bytes)) => Some(Ok(bytes)),
            Ok(_) => None,
            Err(error) => Some(Err(io::Error::other(error))),
        })
    });
    Ok(Channel::new(send, read))
}

fn observe(ch: Channel, file: Arc<Mutex<File>>, link: &'static str) -> Channel {
    let record = move |direction, bytes: &Bytes| -> io::Result<()> {
        let event = match std::str::from_utf8(bytes) {
            Ok(frame) => {
                if let Ok(Value::Array(parts)) = serde_json::from_str(frame)
                    && parts.get(1) == Some(&json!(1))
                    && let Some(body) = parts.get(2)
                {
                    // Verbose service request log for the check, including the arguments on the wire.
                    io::stderr()
                        .write_all(format!("{link} {direction} open {body}\n").as_bytes())?;
                }
                json!({"link": link, "direction": direction, "frame": frame})
            }
            Err(_) => {
                json!({"link": link, "direction": direction, "base64": STANDARD.encode(bytes)})
            }
        };
        // The live prototype reads this journal while the service is still
        // appending. Serialize first so a reader sees a complete NDJSON line.
        let line = format!("{event}\n");
        file.lock()
            .expect("frame journal")
            .write_all(line.as_bytes())
    };
    let sent = record.clone();
    let mut view = Channel::new(
        ch.send
            .with(move |bytes: Bytes| future::ready(sent("sent", &bytes).map(|()| bytes))),
        ch.receive.map(move |result| {
            let bytes = result?;
            record("received", &bytes)?;
            Ok(bytes)
        }),
    );
    view.binary_input = ch.binary_input;
    view
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn stand_in_requires_its_session_url_and_page_origin() {
        let origin = "http://localhost:54321";
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        for (path, presented_origin, status) in [
            ("/session", "http://localhost:3000", "403"),
            ("/unknown", origin, "403"),
            ("/session", origin, "101"),
        ] {
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let handshake = tokio::spawn(browser_channel(socket, origin.into(), "/session".into()));
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: {presented_origin}\r\n\
                 Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.unwrap();
            let mut line = String::new();
            BufReader::new(client).read_line(&mut line).await.unwrap();
            assert_eq!(line.split_whitespace().nth(1), Some(status));
            assert_eq!(handshake.await.unwrap().is_ok(), status == "101");
        }
    }
}
