use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::{Path, PathBuf},
};

mod terminal_cli;

use local_relay::{LocalRelay, devices::Devices, join, pairing};
use locus::locus::Locus;
use plexus::PeerInterface;
use plexus::tls::Identity;

const USAGE: &str = "\
relay pair --name NAME [--origin http://localhost:PORT]
relay --destination NAME --server-key PIN --user PERSON --url wss://HOST:PORT [--confirm]
relay card [--destination NAME]
relay run PROGRAM [--cwd DIR] [--destination NAME]
relay join SESSION [--after OFFSET] [--destination NAME]
relay devices [--destination NAME]
relay watch-only DEVICE | allow-input DEVICE | remove DEVICE [--destination NAME]
relay desktop DEVICE [--mode off|view|control] [--destination NAME]
All commands accept --data DIR and --key-file FILE.";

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
    let command = args
        .next_if(|arg| !arg.to_string_lossy().starts_with('-'))
        .unwrap_or_default();
    let command = command.to_str().ok_or_else(usage)?;
    let subject = match command {
        "run" | "join" | "watch-only" | "allow-input" | "remove" | "desktop" => {
            let subject = args.next().ok_or_else(usage)?;
            subject.into_string().map_err(|_| usage())?
        }
        "" | "pair" | "devices" | "card" => String::new(),
        _ => return Err(usage()),
    };
    let mut options = HashMap::new();
    let mut confirm = false;
    while let Some(arg) = args.next() {
        if arg == "--help" {
            println!("{USAGE}");
            return Ok(());
        }
        // A first pairing waits for a keystroke at this terminal (PASSKEY-4).
        if arg == "--confirm" && command.is_empty() && !confirm {
            confirm = true;
            continue;
        }
        let flag = arg.to_str().ok_or_else(usage)?;
        let allowed = matches!(flag, "--data" | "--key-file")
            || flag == "--destination" && command != "pair"
            || match command {
                "" => matches!(flag, "--server-key" | "--user" | "--url"),
                "pair" => matches!(flag, "--origin" | "--name"),
                "run" => flag == "--cwd",
                "desktop" => flag == "--mode",
                "join" => flag == "--after",
                _ => false,
            };
        if !allowed
            || options
                .insert(arg, args.next().ok_or_else(usage)?)
                .is_some()
        {
            return Err(usage());
        }
    }
    let get = |name: &str| options.get(OsStr::new(name)).filter(|v| !v.is_empty());
    let text = |name: &str| get(name).and_then(|v| v.to_str()).ok_or_else(usage);
    let flag = if command == "pair" {
        "--name"
    } else {
        "--destination"
    };
    let name = get(flag).map(|_| text(flag)).transpose()?;
    if name.is_some_and(|n| !plexus::ContextKeys::valid_value(n))
        || matches!(command, "" | "pair") && name.is_none()
    {
        return Err(usage());
    }
    let dir = if let Some(dir) = get("--data") {
        PathBuf::from(dir)
    } else {
        let home = std::env::var_os("HOME").ok_or_else(usage)?;
        let root = PathBuf::from(home).join(".local/share/simple-relay");
        // Encode the name as a single filesystem component, including "." and "..".
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        match name {
            Some(name) => root.join(URL_SAFE_NO_PAD.encode(name)),
            None => terminal_cli::running(&root)?,
        }
    };
    if command == "card" {
        // The machine's public keys, for a further device to pin: no secret.
        println!("{}", join::card(&dir)?.encode());
        return Ok(());
    }
    let me = local_identity(&dir, get("--key-file"), command == "pair")?;
    if !matches!(command, "pair" | "") {
        let conn = terminal_cli::connect(&dir, &me).await?;
        match command {
            "run" | "join" => {
                let client = Locus::client(conn);
                let id = if command == "run" {
                    let cwd = get("--cwd")
                        .map_or_else(std::env::current_dir, |p| Ok(PathBuf::from(p)))?;
                    terminal_cli::start(&client, &subject, &cwd).await?
                } else {
                    subject
                };
                let after = get("--after")
                    .map(|_| text("--after")?.parse().map_err(|_| usage()))
                    .transpose()?
                    .or((command == "run").then_some(0));
                return terminal_cli::join(&client, &id, after).await;
            }
            "devices" => {
                for device in Devices::client(conn)
                    .list()
                    .await
                    .map_err(io::Error::other)?
                {
                    println!("{device}");
                }
            }
            "desktop" => {
                let mode = if get("--mode").is_some() {
                    text("--mode")?
                } else {
                    "status"
                };
                let result = Devices::client(conn)
                    .desktop(subject, mode.into())
                    .await
                    .map_err(io::Error::other)?;
                println!("{result}");
            }
            "remove" => Devices::client(conn)
                .remove(subject)
                .await
                .map_err(io::Error::other)?,
            "watch-only" | "allow-input" => Devices::client(conn)
                .watch_only(subject, command == "watch-only")
                .await
                .map_err(io::Error::other)?,
            _ => unreachable!(),
        }
        return Ok(());
    }
    let name = name.ok_or_else(usage)?;
    if command == "pair" {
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
    let mut local = LocalRelay::open(&dir, &me, text("--server-key")?, text("--user")?, name)?;
    if let Some(origin) = std::env::var_os("MENGER_FIRST_DEVICE") {
        local = local.with_first_device(origin.to_str().ok_or_else(usage)?)?;
    }
    if confirm {
        local = local.confirming();
    }
    let _terminal = terminal_cli::listen(&dir, &me, local.owner_server()).await?;
    if !confirm {
        local.run(url).await;
        return Ok(());
    }
    let (typed, lines) = futures::channel::mpsc::unbounded();
    std::thread::spawn(move || {
        for line in io::stdin().lines() {
            let Ok(line) = line else { break };
            if typed.unbounded_send(line).is_err() {
                break;
            }
        }
    });
    let confirming = async {
        if let Err(e) = local.confirm(lines, |said| println!("{said}")).await {
            eprintln!("local-relay: confirming pairings: {e}");
        }
        eprintln!("local-relay: no more input: further first pairings wait unconfirmed");
        futures::future::pending::<()>().await
    };
    tokio::join!(local.run(url), confirming);
    Ok(())
}
