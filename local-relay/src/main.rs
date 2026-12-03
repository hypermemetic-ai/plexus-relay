use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::{Path, PathBuf},
};

use local_relay::{LocalRelay, pairing};
use plexus::tls::Identity;

const USAGE: &str = "relay pair --name NAME [--data DIR] [--key-file FILE] [--origin http://localhost:PORT]\nrelay --destination NAME --server-key PIN --user PERSON --url wss://HOST:PORT [--data DIR] [--key-file FILE]";

fn local_identity(dir: &Path, explicit: Option<&OsString>, create: bool) -> io::Result<Identity> {
    if let Some(file) = explicit {
        return Identity::from_key_file(file);
    }
    let file = dir.join("relay.key");
    if create && !file.exists() {
        let mut directories = std::fs::DirBuilder::new();
        directories.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directories.mode(0o700);
        }
        directories.create(dir)?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(|_| io::Error::other("system RNG unavailable"))?;
        temp.write_all(&seed)?;
        temp.as_file().sync_all()?;
        if let Err(e) = temp.persist_noclobber(&file)
            && e.error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e.error);
        }
    }
    Identity::from_key_file(file)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let usage = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let mut args = std::env::args_os().skip(1).peekable();
    let pair = args.next_if(|a| a == "pair").is_some();
    let mut options = HashMap::new();
    while let Some(arg) = args.next() {
        if arg == "--help" {
            println!("{USAGE}");
            return Ok(());
        }
        let name = arg.to_str().ok_or_else(usage)?;
        if !(matches!(name, "--data" | "--key-file")
            || pair && matches!(name, "--origin" | "--name")
            || !pair && matches!(name, "--server-key" | "--user" | "--destination" | "--url"))
        {
            return Err(usage());
        }
        if options
            .insert(arg, args.next().ok_or_else(usage)?)
            .is_some()
        {
            return Err(usage());
        }
    }
    let get = |name: &str| options.get(OsStr::new(name)).filter(|v| !v.is_empty());
    let text = |name: &str| get(name).and_then(|v| v.to_str()).ok_or_else(usage);
    let name = text(if pair { "--name" } else { "--destination" })?;
    if !plexus::ContextKeys::valid_value(name) {
        return Err(usage());
    }
    let dir = if let Some(dir) = get("--data") {
        PathBuf::from(dir)
    } else {
        let home = std::env::var_os("HOME").ok_or_else(usage)?;
        // Encode the name as a single filesystem component, including "." and "..".
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        PathBuf::from(home)
            .join(".local/share/simple-relay")
            .join(URL_SAFE_NO_PAD.encode(name))
    };
    let me = local_identity(&dir, get("--key-file"), pair)?;
    if pair {
        let origin = match get("--origin") {
            Some(value) => value.to_str().ok_or_else(usage)?,
            None => "http://localhost:43117",
        };
        let token = pairing::issue(&dir, name, me.principal(), origin).map_err(io::Error::other)?;
        println!("{token}");
        return Ok(());
    }
    let url = text("--url")?;
    if !url.starts_with("wss://") {
        return Err(usage());
    }
    let local = LocalRelay::open(&dir, &me, text("--server-key")?, text("--user")?, name)?;
    local.run(url).await;
    Ok(())
}
