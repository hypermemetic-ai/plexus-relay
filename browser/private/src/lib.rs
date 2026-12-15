//! Browser half of plexus_mls::workload. No server ever receives the seed.
use ed25519_dalek::{Signer, SigningKey};
use plexus_mls_endpoint::Endpoint;
use serde_json::json;
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
fn deny<T>(_: T) -> JsValue {
    JsValue::from_str("private chat refused")
}
fn key(seed: &[u8]) -> Result<SigningKey, JsValue> {
    Ok(SigningKey::from_bytes(seed.try_into().map_err(deny)?))
}
#[wasm_bindgen]
pub fn principal(seed: &[u8]) -> Result<String, JsValue> {
    Ok(format!(
        "key:{}",
        hex::encode(key(seed)?.verifying_key().to_bytes())
    ))
}
#[wasm_bindgen]
pub struct Chat {
    endpoint: Endpoint,
    host: [u8; 32],
    id: [u8; 32],
    read: bool,
    envelope: String,
}
#[wasm_bindgen]
impl Chat {
    #[wasm_bindgen(constructor)]
    pub fn new(
        seed: &[u8],
        group: &str,
        host: &str,
        user: &str,
        session: &str,
        read: bool,
        revision: u32,
        now: u32,
        workload: Option<String>,
    ) -> Result<Chat, JsValue> {
        let mut endpoint =
            Endpoint::with_key(b"workload-client", seed.try_into().map_err(deny)?).map_err(deny)?;
        let package = endpoint.key_package().map_err(deny)?;
        let me = principal(seed)?;
        let (method, service) = match workload.as_deref().unwrap_or("chat") {
            "chat" => (if read { "chat.read" } else { "chat.write" }, "agent:inbox"),
            "terminal.read" => (
                if read {
                    "terminal.read.output"
                } else {
                    "terminal.read.input"
                },
                "service:terminal",
            ),
            "desktop.view" => (
                if read {
                    "desktop.view.output"
                } else {
                    "desktop.view.input"
                },
                "service:desktop",
            ),
            _ => return Err(deny(())),
        };
        let mut actors = vec![me.as_str(), user, host, "app:menger", service];
        actors.sort();

        let scope = format!(
            r#"{{"group":{},"host":{},"method":{},"target":null}}"#,
            json!(group),
            json!(host),
            json!(method)
        );
        let mut intent = b"plexus/workload/v1\0".to_vec();
        intent.push(if read { 0 } else { 1 });
        intent.extend_from_slice(&Sha256::digest(&package));
        let id = Sha256::new()
            .chain_update(&intent)
            .chain_update(&scope)
            .finalize()
            .into();
        let nonce = format!("{session}.{method}");
        let digest = hex::encode(Sha256::digest(intent));
        let body = format!(
            "[{},{},{},{},{},{},{},[],{}]",
            json!(nonce),
            now,
            now + 90,
            revision,
            json!(me),
            json!(actors),
            scope,
            json!(digest)
        );
        let signature = hex::encode(
            key(seed)?
                .sign(format!("plexus/open/v1\0{body}").as_bytes())
                .to_bytes(),
        );
        let envelope=json!({"package":hex::encode(package),"opening":{"nonce":nonce,"issued":now,"expires":now+90,"revision":revision,"signature":signature}}).to_string();
        let host = hex::decode(host.strip_prefix("key:").ok_or_else(|| deny(()))?)
            .map_err(deny)?
            .try_into()
            .map_err(deny)?;
        Ok(Chat {
            endpoint,
            host,
            id,
            read,
            envelope,
        })
    }
    pub fn request(&self) -> String {
        self.envelope.clone()
    }
    pub fn join(&mut self, welcome: &str) -> Result<(), JsValue> {
        self.endpoint
            .join_destination(
                &self.id,
                b"workload-host",
                &self.host,
                &hex::decode(welcome).map_err(deny)?,
            )
            .map_err(deny)?;
        if self.endpoint.members().map_err(deny)?.len() != 2 {
            return Err(deny(()));
        }
        Ok(())
    }
    pub fn send(&mut self, text: &str) -> Result<String, JsValue> {
        if self.read {
            return Err(deny(()));
        }
        let f = self.endpoint.seal(text.as_bytes()).map_err(deny)?;
        self.endpoint.acknowledge(&f).map_err(deny)?;
        Ok(hex::encode(f))
    }
    pub fn receive(&mut self, frame: &str) -> Result<String, JsValue> {
        if !self.read {
            return Err(deny(()));
        }
        let m = self
            .endpoint
            .open_from(&hex::decode(frame).map_err(deny)?)
            .map_err(deny)?;
        if m.sender.signature_key != self.host {
            return Err(deny(()));
        }
        String::from_utf8(m.plaintext).map_err(deny)
    }
}
