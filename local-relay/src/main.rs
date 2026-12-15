use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::{Path, PathBuf},
};

mod group_host;
mod public_host;
mod terminal_cli;

#[cfg(unix)]
use agent_terminal::AgentTerminal;
use plexus::PeerInterface;
use plexus::tls::Identity;
use plexus_locus::{Locus, devices::Devices, join, pairing};

const USAGE: &str = "\
locus group --origin URL --group ID --key-file HOST --mode connect|chat|terminal.read,terminal.write|desktop.view,desktop.control [--data DIR --server-key PIN]
locus connect --name NAME [--origin URL --server-key PIN] [--group ID --mode SERVICES]
locus resume --name NAME [--origin URL --server-key PIN] [--group ID --mode SERVICES]
locus pair --name NAME [--origin http://localhost:PORT]
locus --destination NAME --server-key PIN --user PERSON --url wss://HOST:PORT [--confirm]
locus card [--destination NAME]
locus run PROGRAM [--cwd DIR] [--destination NAME]
locus join SESSION [--after OFFSET] [--destination NAME]
locus approve-join [--data DIR]
locus devices | audit [--destination NAME]
locus watch-only DEVICE | allow-input DEVICE | remove DEVICE [--destination NAME]
locus share DEVICE --mode clipboard|file < input
locus axon KEY --mode observe,changes,recall,input,inspect [--destination NAME]
locus desktop [DEVICE] [--mode off|view|control|admin|observations|observe|changes|recall|no-observe|no-changes|no-recall|input|no-input|inspect|no-inspect|supervise|no-supervise] [--destination NAME]
All commands accept --data DIR. Connect and resume use its saved computer key.";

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
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("--desktop-provider")])
    {
        println!("{}", plexus_desktop::PROVIDER);
        return Ok(());
    }
    let usage = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let mut args = std::env::args_os().skip(1).peekable();
    let command = args
        .next_if(|arg| !arg.to_string_lossy().starts_with('-'))
        .unwrap_or_default();
    let command = command.to_str().ok_or_else(usage)?;
    let subject = match command {
        "desktop"
            if args
                .peek()
                .is_none_or(|s| s.to_string_lossy().starts_with('-')) =>
        {
            String::new()
        }
        "axon" | "share" | "run" | "join" | "watch-only" | "allow-input" | "remove" | "desktop" => {
            let subject = args.next().ok_or_else(usage)?;
            subject.into_string().map_err(|_| usage())?
        }
        "group" | "" | "connect" | "resume" | "pair" | "audit" | "devices" | "card"
        | "approve-join" => String::new(),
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
                "group" => matches!(flag, "--origin" | "--group" | "--mode" | "--server-key"),
                "" => matches!(flag, "--server-key" | "--user" | "--url"),
                "connect" | "resume" => matches!(
                    flag,
                    "--origin" | "--server-key" | "--name" | "--group" | "--mode"
                ),
                "pair" => matches!(flag, "--origin" | "--name"),
                "run" => flag == "--cwd",
                "axon" | "share" | "desktop" => flag == "--mode",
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
    if command == "group" {
        return group_host::run(
            text("--origin")?,
            text("--group")?,
            Path::new(get("--key-file").ok_or_else(usage)?),
            text("--mode")?,
            get("--data").map(Path::new).unwrap_or(Path::new(".")),
            get("--server-key")
                .map(|_| text("--server-key").map(String::from))
                .transpose()?,
        )
        .await
        .map_err(io::Error::other);
    }
    let flag = if matches!(command, "pair" | "connect" | "resume") {
        "--name"
    } else {
        "--destination"
    };
    let name = get(flag).map(|_| text(flag)).transpose()?;
    if name.is_some_and(|n| !plexus::ContextKeys::valid_value(n))
        || matches!(command, "" | "pair" | "connect" | "resume") && name.is_none()
    {
        return Err(usage());
    }
    let dir = if let Some(dir) = get("--data") {
        PathBuf::from(dir)
    } else {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(usage)?;
        let root = PathBuf::from(home).join(".local/share/simple-relay");
        // Encode the name as a single filesystem component, including "." and "..".
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        match name {
            Some(name) => root.join(URL_SAFE_NO_PAD.encode(name)),
            None => terminal_cli::running(&root)?,
        }
    };
    if matches!(command, "connect" | "resume") {
        if options.contains_key(OsStr::new("--key-file"))
            || options.contains_key(OsStr::new("--destination"))
        {
            return Err(usage());
        }
        let origin = get("--origin")
            .map(|_| text("--origin"))
            .transpose()?
            .unwrap_or("https://app2.menger.sh");
        let pin = match get("--server-key") {
            Some(_) => text("--server-key")?,
            None if origin == "https://app2.menger.sh" => option_env!("MENGER_PUBLIC_PIN")
                .ok_or_else(|| {
                    io::Error::other("Build with MENGER_PUBLIC_PIN or supply --server-key PIN")
                })?,
            None => return Err(usage()),
        };
        if pin.len() != 68
            || !pin.starts_with("key:")
            || !pin[4..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(usage());
        }
        local_identity(&dir, None, command == "connect")?;
        let share = match (get("--group"), get("--mode")) {
            (None, None) => None,
            (Some(_), Some(_)) => Some((text("--group")?, text("--mode")?)),
            _ => return Err(usage()),
        };
        return public_host::serve(
            &dir,
            name.unwrap(),
            origin,
            pin,
            command == "connect",
            share,
        )
        .await
        .map_err(io::Error::other);
    }
    if command == "approve-join" {
        println!("{}", join::approve(&dir)?);
        return Ok(());
    }
    if command == "card" {
        // The machine's public keys, for a further device to pin: no secret.
        println!("{}", join::card(&dir)?.encode());
        return Ok(());
    }
    let me = local_identity(&dir, get("--key-file"), command == "pair")?;
    if !matches!(command, "pair" | "") {
        let conn = terminal_cli::connect(&dir, &me).await?;
        match command {
            #[cfg(windows)]
            "run" | "join" => {
                return Err(io::Error::other(
                    "Native terminal sessions are unavailable on Windows.",
                ));
            }
            #[cfg(unix)]
            "run" | "join" => {
                let client = AgentTerminal::client(conn);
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
            "axon" => {
                use futures::StreamExt;
                use std::io::Write;
                let mut stream = Devices::client(conn)
                    .axon(subject, text("--mode")?.into())
                    .map_err(io::Error::other)?;
                while let Some(endpoint) = stream.next().await {
                    println!("{}", endpoint.map_err(io::Error::other)?);
                    io::stdout().flush()?;
                }
            }
            "share" => {
                use base64::{Engine, engine::general_purpose::STANDARD};
                use std::io::Read;
                let kind = text("--mode")?;
                if !matches!(kind, "clipboard" | "file") {
                    return Err(usage());
                }
                let mut data = Vec::new();
                io::stdin().take(65537).read_to_end(&mut data)?;
                if data.is_empty() || data.len() > 65536 {
                    return Err(io::Error::other("Share 1 to 65536 bytes"));
                }
                Devices::client(conn)
                    .share(subject, kind.into(), STANDARD.encode(data))
                    .await
                    .map_err(io::Error::other)?;
            }
            "audit" => {
                for entry in Devices::client(conn)
                    .audit()
                    .await
                    .map_err(io::Error::other)?
                {
                    println!("{entry}");
                }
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
            "desktop" if subject.is_empty() => {
                if get("--mode").is_some() {
                    return Err(usage());
                }
                return setup_desktop(conn).await;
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
    let mut local = Locus::open(&dir, &me, text("--server-key")?, text("--user")?, name)?;
    if let Some(origin) = std::env::var_os("RELAY_FIRST_DEVICE_ORIGIN") {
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
            eprintln!("locus: confirming pairings: {e}");
        }
        eprintln!("locus: no more input: further first pairings wait unconfirmed");
        futures::future::pending::<()>().await
    };
    tokio::join!(local.run(url), confirming);
    Ok(())
}

fn prompt(label: &str) -> io::Result<String> {
    print!("{label} ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

async fn setup_desktop(conn: plexus::Connection) -> io::Result<()> {
    let owner = Devices::client(conn);
    let mut devices = owner.list().await.map_err(io::Error::other)?;
    // Named passkeys append a tab and display name. Only the verified key
    // belongs in the matching code and the node's permission request.
    for device in &mut devices {
        if let Some(end) = device.find('\t') {
            device.truncate(end);
        }
    }
    if devices.is_empty() {
        return Err(io::Error::other("Pair a device first."));
    }
    println!("Match the browser code before granting access.");
    for (i, device) in devices.iter().enumerate() {
        let key = device
            .strip_prefix("key:")
            .filter(|k| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| io::Error::other("Invalid device key"))?;
        println!("{}  {}-{}", i + 1, &key[..8], &key[56..]);
    }
    let device = if devices.len() == 1 {
        &devices[0]
    } else {
        let choice = prompt("Choose the matching device number")?;
        choice
            .parse::<usize>()
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| devices.get(i))
            .ok_or_else(|| io::Error::other("No device selected"))?
    };
    let current = owner
        .desktop(device.clone(), "status".into())
        .await
        .map_err(io::Error::other)?;
    println!("Current access is {current}. A new grant replaces the previous device’s access.");
    println!("1  View for 15 minutes");
    println!("2  View and control for 15 minutes");
    println!("3  Desktop admin — start 15-minute sessions until revoked or this node restarts");
    println!("4  Revoke access");
    let mode = match prompt("Choose 1–4, or press Enter to cancel")?.as_str() {
        "1" => "view",
        "2" => "control",
        "3" => "admin",
        "4" => "off",
        _ => {
            println!("No changes made.");
            return Ok(());
        }
    };
    owner
        .desktop(device.clone(), mode.into())
        .await
        .map_err(io::Error::other)?;
    if mode == "off" {
        println!("Access revoked.");
    } else {
        println!(
            "Access granted. Choose an action in your browser and approve any screen sharing prompt."
        );
    }
    Ok(())
}
