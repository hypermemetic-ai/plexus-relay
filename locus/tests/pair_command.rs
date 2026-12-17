use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use plexus::tls::Identity;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command, time::SystemTime};

fn issue(binary: &str, dir: &Path) -> Value {
    let result = Command::new(binary)
        .args(["pair", "--name", "work", "--data"])
        .arg(dir)
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let text = std::str::from_utf8(&result.stdout).unwrap();
    assert_eq!(text.lines().count(), 1);
    let value = text.trim_end().strip_prefix("relay1.").unwrap();
    serde_json::from_slice(&B64.decode(value).unwrap()).unwrap()
}

#[test]
fn pair_command_prints_one_invitation_and_rotates_only_its_secret() {
    let dir = tempfile::tempdir().unwrap();
    let first = issue(env!("CARGO_BIN_EXE_relay"), dir.path());
    let second = issue(env!("CARGO_BIN_EXE_locus"), dir.path());
    let key = Identity::from_key_file(dir.path().join("relay.key")).unwrap();
    assert_eq!(first["key"], key.principal());
    assert_eq!(first["name"], "work");
    assert_eq!(first["origin"], "http://localhost:43117");
    let mls_key = B64.decode(first["mlsKey"].as_str().unwrap()).unwrap();
    assert_eq!(mls_key.len(), 32);
    assert_eq!(first["fingerprint"], B64.encode(Sha256::digest(mls_key)));
    for field in ["group", "key", "mlsKey", "fingerprint"] {
        assert!(first[field] == second[field]);
    }
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for token in [&first, &second] {
        assert_eq!(
            B64.decode(token["secret"].as_str().unwrap()).unwrap().len(),
            32
        );
        assert!(token["expires"].as_u64().unwrap() > now);
    }
    assert!(first["secret"] != second["secret"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in ["mls.db", "relay.key"] {
            let mode = dir
                .path()
                .join(file)
                .metadata()
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
    }
}
