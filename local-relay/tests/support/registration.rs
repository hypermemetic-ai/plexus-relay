// A software ES256 credential with anonymous WebAuthn attestation. Chromium's
// virtual authenticator exercises the browser ceremony in the loopback check.
use super::*;
use p256::{SecretKey, elliptic_curve::sec1::ToEncodedPoint, pkcs8::EncodePublicKey};
use serde_cbor_2::Value::{Bytes, Integer, Map, Text};

pub fn request(token: &serde_json::Value, device: &mut Endpoint, valid_challenge: bool) -> Vec<u8> {
    with_verification(token, device, valid_challenge, true)
}

pub fn with_verification(
    token: &serde_json::Value,
    device: &mut Endpoint,
    valid_challenge: bool,
    verified: bool,
) -> Vec<u8> {
    let field = |name: &str| B64.decode(token[name].as_str().unwrap()).unwrap();
    let fingerprint = field("fingerprint");
    let package = device.key_package().unwrap();
    let challenge = Sha256::new()
        .chain_update(&fingerprint)
        .chain_update(&package)
        .finalize();
    let key = SecretKey::from_slice(&[0x21; 32]).unwrap().public_key();
    let point = key.to_encoded_point(false);
    let credential_id = b"test-ES256-key";
    let cose = Map([
        (Integer(1), Integer(2)),
        (Integer(3), Integer(-7)),
        (Integer(-1), Integer(1)),
        (Integer(-2), Bytes(point.x().unwrap().to_vec())),
        (Integer(-3), Bytes(point.y().unwrap().to_vec())),
    ]
    .into());
    let mut auth = Sha256::digest(b"localhost").to_vec();
    auth.push(if verified { 0x45 } else { 0x41 }); // UP and AT, with UV only for a verified user
    auth.extend([0u8; 20]); // counter and anonymous AAGUID
    auth.extend((credential_id.len() as u16).to_be_bytes());
    auth.extend(credential_id);
    auth.extend(serde_cbor_2::to_vec(&cose).unwrap());
    let object = Map([
        (Text("fmt".into()), Text("none".into())),
        (Text("authData".into()), Bytes(auth)),
        (Text("attStmt".into()), Map(Default::default())),
    ]
    .into());
    let client_data = serde_json::json!({"type":"webauthn.create", "origin":token["origin"],
        "crossOrigin":false, "challenge":if valid_challenge { B64.encode(challenge) } else { B64.encode([0;32]) }});
    let plain = serde_json::to_vec(&serde_json::json!({
        "identity": B64.encode(b"test device"),"deviceKey": B64.encode(device.signature_key()),
        "keyPackage": B64.encode(package),"credentialId":B64.encode(credential_id),
        "publicKeySpki":B64.encode(key.to_public_key_der().unwrap().as_bytes()),
        "attestationObject":B64.encode(serde_cbor_2::to_vec(&object).unwrap()),
        "clientDataJSON":B64.encode(serde_json::to_vec(&client_data).unwrap())
    }))
    .unwrap();
    let key = aes_key(&field("secret"), &fingerprint);
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &field("group"),
            },
        )
        .unwrap();
    [PREFIX, &nonce, &cipher].concat()
}
