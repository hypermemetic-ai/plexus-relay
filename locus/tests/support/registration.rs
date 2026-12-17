// A software ES256 authenticator with anonymous ("none") attestation, for
// the pairing and join tests. Chromium's virtual authenticator exercises the
// browser ceremony in the loopback check.
//
// Included into a module of `src/pairing.rs` or `src/join.rs` (`super::*`
// is that module's): it builds an `RLP2` pairing request, the `RLP1` of the
// build before, and a join's assertion.
use super::*;
#[allow(unused_imports)]
use p256::{
    SecretKey,
    ecdsa::{DerSignature, SigningKey, signature::Signer as _},
    elliptic_curve::sec1::ToEncodedPoint,
    pkcs8::EncodePublicKey,
};
use plexus_credentials::passkey::challenge;
use serde_cbor_2::Value::{Bytes, Integer, Map, Text};

/// A passkey: its key, its id, its counter, and whether it verifies the user.
pub struct Authenticator {
    pub id: Vec<u8>,
    secret: SecretKey,
    pub counter: u32,
    pub verified: bool,
}

impl Authenticator {
    pub fn new(seed: u8, id: &[u8]) -> Self {
        Self {
            id: id.to_vec(),
            secret: SecretKey::from_slice(&[seed; 32]).unwrap(),
            counter: 0,
            verified: true,
        }
    }

    fn flags(&self, attested: bool) -> u8 {
        // UP, UV when the user was verified, AT when a credential is attested.
        0x01 | if self.verified { 0x04 } else { 0 } | if attested { 0x40 } else { 0 }
    }

    /// `navigator.credentials.create()`: the attestation object and client data.
    pub fn register(&self, origin: &str, challenge: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let point = self.secret.public_key().to_encoded_point(false);
        let cose = Map([
            (Integer(1), Integer(2)),
            (Integer(3), Integer(-7)),
            (Integer(-1), Integer(1)),
            (Integer(-2), Bytes(point.x().unwrap().to_vec())),
            (Integer(-3), Bytes(point.y().unwrap().to_vec())),
        ]
        .into());
        let mut auth = Sha256::digest(b"localhost").to_vec();
        auth.push(self.flags(true));
        auth.extend(self.counter.to_be_bytes());
        auth.extend([0u8; 16]); // anonymous AAGUID
        auth.extend((self.id.len() as u16).to_be_bytes());
        auth.extend(&self.id);
        auth.extend(serde_cbor_2::to_vec(&cose).unwrap());
        let object = Map([
            (Text("fmt".into()), Text("none".into())),
            (Text("authData".into()), Bytes(auth)),
            (Text("attStmt".into()), Map(Default::default())),
        ]
        .into());
        let client_data = serde_json::json!({"type":"webauthn.create", "origin":origin,
            "crossOrigin":false, "challenge":B64.encode(challenge)});
        (
            serde_cbor_2::to_vec(&object).unwrap(),
            serde_json::to_vec(&client_data).unwrap(),
        )
    }

    /// `navigator.credentials.get()`: authenticator data, client data and
    /// the DER signature over both.
    pub fn assert(&mut self, origin: &str, challenge: &[u8; 32]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        self.counter += 1;
        let mut auth = Sha256::digest(b"localhost").to_vec();
        auth.push(self.flags(false));
        auth.extend(self.counter.to_be_bytes());
        let client_data = serde_json::to_vec(&serde_json::json!({"type":"webauthn.get",
            "origin":origin, "crossOrigin":false, "challenge":B64.encode(challenge)}))
        .unwrap();
        let signed = [&auth[..], &Sha256::digest(&client_data)].concat();
        let signature: DerSignature = SigningKey::from(&self.secret).sign(&signed);
        (auth, client_data, signature.as_bytes().to_vec())
    }
}

fn field(token: &serde_json::Value, name: &str) -> Vec<u8> {
    B64.decode(token[name].as_str().unwrap()).unwrap()
}

fn seal(token: &serde_json::Value, prefix: &[u8], plain: &serde_json::Value) -> Vec<u8> {
    let key = aes_key(&field(token, "secret"), &field(token, "fingerprint"));
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &serde_json::to_vec(plain).unwrap(),
                aad: &field(token, "group"),
            },
        )
        .unwrap();
    [prefix, &nonce, &cipher].concat()
}

/// An `RLP2` request from `device`, registering `passkey` over the
/// `machine-pair` challenge (`valid_challenge`), or over a challenge of
/// another purpose's (`!valid_challenge`).
pub fn request_with(
    token: &serde_json::Value,
    device: &mut Endpoint,
    passkey: &Authenticator,
    valid_challenge: bool,
) -> Vec<u8> {
    let package = device.key_package().unwrap();
    let said = crate::pairing::statement(&field(token, "mlsKey"), &field(token, "group"), &package);
    let purpose = if valid_challenge { "machine-pair" } else { "sign-in" };
    let (attestation, client_data) =
        passkey.register(token["origin"].as_str().unwrap(), &challenge(purpose, &said));
    seal(
        token,
        b"RLP2",
        &serde_json::json!({
            "identity": B64.encode(b"test device"), "deviceKey": B64.encode(device.signature_key()),
            "keyPackage": B64.encode(package), "credentialId": B64.encode(&passkey.id),
            "attestationObject": B64.encode(attestation), "clientDataJSON": B64.encode(client_data)
        }),
    )
}

/// The machine's passkey, `test-ES256-key`.
pub fn passkey() -> Authenticator {
    Authenticator::new(0x21, b"test-ES256-key")
}

pub fn request(token: &serde_json::Value, device: &mut Endpoint, valid_challenge: bool) -> Vec<u8> {
    with_verification(token, device, valid_challenge, true)
}

pub fn with_verification(
    token: &serde_json::Value,
    device: &mut Endpoint,
    valid_challenge: bool,
    verified: bool,
) -> Vec<u8> {
    let mut passkey = passkey();
    passkey.verified = verified;
    request_with(token, device, &passkey, valid_challenge)
}

/// The request an earlier page sent: `RLP1`, a raw challenge
/// `SHA-256(fingerprint || key_package)` and the key's SPKI beside it.
pub fn old_request(token: &serde_json::Value, device: &mut Endpoint) -> Vec<u8> {
    let passkey = passkey();
    let package = device.key_package().unwrap();
    let raw: [u8; 32] = Sha256::new()
        .chain_update(field(token, "fingerprint"))
        .chain_update(&package)
        .finalize()
        .into();
    let (attestation, client_data) = passkey.register(token["origin"].as_str().unwrap(), &raw);
    let spki = passkey.secret.public_key().to_public_key_der().unwrap();
    seal(
        token,
        b"RLP1",
        &serde_json::json!({
            "identity": B64.encode(b"test device"), "deviceKey": B64.encode(device.signature_key()),
            "keyPackage": B64.encode(package), "credentialId": B64.encode(&passkey.id),
            "publicKeySpki": B64.encode(spki.as_bytes()),
            "attestationObject": B64.encode(attestation), "clientDataJSON": B64.encode(client_data)
        }),
    )
}
