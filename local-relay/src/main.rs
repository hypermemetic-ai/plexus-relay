use std::{ffi::OsStr, io, path::Path};

use local_relay::LocalRelay;
use plexus::tls::Identity;

const USAGE: &str = "local-relay --data DIR --key-file FILE --server-key PIN --user PERSON --destination NAME --url wss://HOST:PORT";

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let usage = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let mut args = std::env::args_os().skip(1);
    let mut options = std::collections::HashMap::new();
    while let Some(arg) = args.next() {
        if arg == "--help" {
            println!("{USAGE}");
            return Ok(());
        }
        let name = arg.to_str().ok_or_else(usage)?;
        if !matches!(
            name,
            "--data" | "--key-file" | "--server-key" | "--user" | "--destination" | "--url"
        ) {
            return Err(usage());
        }
        if options
            .insert(arg, args.next().ok_or_else(usage)?)
            .is_some()
        {
            return Err(usage());
        }
    }
    let get = |name: &str| {
        options
            .get(OsStr::new(name))
            .filter(|v| !v.is_empty())
            .ok_or_else(usage)
    };
    let text = |name: &str| get(name)?.to_str().ok_or_else(usage);
    let url = text("--url")?;
    if !url.starts_with("wss://") {
        return Err(usage());
    }
    let me = Identity::from_key_file(get("--key-file")?)?;
    let local = LocalRelay::open(
        Path::new(get("--data")?),
        &me,
        text("--server-key")?,
        text("--user")?,
        text("--destination")?,
    )?;
    local.run(url).await;
    Ok(())
}
