use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::{Path, PathBuf},
};

mod group_host;
mod install;
mod public_host;
mod terminal_cli;

use plexus::PeerInterface;
use plexus::tls::Identity;
#[cfg(unix)]
use plexus_dispatch::Dispatch;
use plexus_locus::{Locus, devices::Devices, join, pairing};
use zeroize::Zeroizing;

const USAGE: &str = "\
locus install
locus rollback
locus group --origin URL --group ID [--name NAME | --key-file HOST] [--wait-registration] --mode connect|chat|terminal.read,terminal.write|desktop.view,desktop.control [--data DIR --server-key PIN]
locus connect --name NAME [--origin URL --server-key PIN] [--group ID --mode SERVICES]
locus resume --name NAME [--origin URL --server-key PIN] [--group ID --mode SERVICES]
locus pair --name NAME [--origin http://localhost:PORT]
locus --destination NAME --server-key PIN --user PERSON --url wss://HOST:PORT [--confirm]
locus card [--destination NAME]
locus run PROGRAM [--cwd DIR] [--destination NAME]
locus join SESSION [--after OFFSET] [--destination NAME]
locus approve-join [--data DIR]
locus provider-identity --data DIR
locus devices | audit [--destination NAME]
locus watch-only DEVICE | allow-input DEVICE | remove DEVICE [--destination NAME]
locus share DEVICE --mode clipboard|file < input
locus axon KEY --mode observe,changes,recall,input,inspect [--destination NAME]
locus desktop [DEVICE] [--mode off|view|control|remember-view|remember-control|admin|observations|observe|changes|recall|no-observe|no-changes|no-recall|input|no-input|inspect|no-inspect|supervise|no-supervise] [--destination NAME]
All commands accept --data DIR. Named computers use ~/.local/share/locus/computers/NAME.
Connect and resume reuse that private identity. --paired-desktop off|view|control sets
the local default for paired browsers with a current signed desktop grant.
Use remember-view or remember-control for one named browser across restarts.
Off revokes that browser. Temporary view and control expire after 15 minutes.";

fn local_identity(
    dir: &Path,
    explicit: Option<&OsString>,
    create: bool,
) -> io::Result<(Identity, Zeroizing<[u8; 32]>)> {
    let file = explicit
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.join("relay.key"));
    if create && explicit.is_none() && !file.exists() {
        let mut directories = std::fs::DirBuilder::new();
        directories.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directories.mode(0o700);
        }
        directories.create(dir)?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| io::Error::other("system RNG unavailable"))?;
        temp.write_all(seed.as_ref())?;
        temp.as_file().sync_all()?;
        if let Err(e) = temp.persist_noclobber(&file)
            && e.error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e.error);
        }
    }
    // Read once so the TLS identity and Dispatch signer always describe
    // the same registration, even if the key file is rotated during startup.
    // Match Identity::from_key_file's raw and Synapse base64 formats.
    use base64::{
        Engine,
        alphabet::{STANDARD, URL_SAFE},
        engine::DecodePaddingMode,
        engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig},
    };
    let bytes = Zeroizing::new(std::fs::read(file)?);
    let mut seed = Zeroizing::new([0; 32]);
    if bytes.len() == seed.len() {
        seed.copy_from_slice(&bytes);
    } else {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Ed25519 seed file");
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?.trim();
        let config = GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent);
        if ![&STANDARD, &URL_SAFE].into_iter().any(|alphabet| {
            GeneralPurpose::new(alphabet, config).decode_slice(text, seed.as_mut()) == Ok(32)
        }) {
            return Err(invalid());
        }
    }
    Ok((Identity::from_seed(*seed)?, seed))
}

// Keep the CLI, App2 installer and desktop command on the same identity.
// Existing MLS state is never copied or merged. A second live identity
// must be disambiguated by the owner.
fn computer_dir(home: &Path, name: Option<&str>) -> io::Result<PathBuf> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let root = home.join(".local/share/locus/computers");
    let old = home.join(".local/share/simple-relay");
    let ambiguous = || {
        io::Error::other("Multiple Locus installations. Choose the original one with --data DIR.")
    };
    if let Some(name) = name {
        let existing = old.join(URL_SAFE_NO_PAD.encode(name));
        let safe = !name.is_empty()
            && name.len() <= 48
            && !name.starts_with('-')
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        // Other Plexus destinations may contain arbitrary bytes, including
        // dot segments. They cannot alias any ordinary computer name.
        let folder = if safe {
            name.to_owned()
        } else {
            format!("_{}", URL_SAFE_NO_PAD.encode(name))
        };
        let path = root.join(folder);
        let mut found = None;
        for candidate in [&path, &existing] {
            if candidate.try_exists()? {
                if found.is_some() {
                    return Err(ambiguous());
                }
                found = Some(candidate.clone());
            }
        }
        let legacy = home.join(".app2-locus");
        if legacy.join("mls.db").try_exists()? {
            let db = rusqlite::Connection::open_with_flags(
                legacy.join("mls.db"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(io::Error::other)?;
            if db.table_exists(None, "pairing").map_err(io::Error::other)?
                && db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM pairing WHERE name=?1)",
                        [name],
                        |row| row.get::<_, bool>(0),
                    )
                    .map_err(io::Error::other)?
            {
                if found.is_some() {
                    return Err(ambiguous());
                }
                return Ok(legacy);
            }
        }
        return Ok(found.unwrap_or(path));
    }
    let mut found = None;
    for parent in [root, old] {
        if !parent.try_exists()? {
            continue;
        }
        if let Some(dir) = terminal_cli::running(&parent)? {
            if found.replace(dir).is_some() {
                return Err(ambiguous());
            }
        }
    }
    let legacy = home.join(".app2-locus");
    if terminal_cli::active(&legacy)? && found.replace(legacy).is_some() {
        return Err(ambiguous());
    }
    found.ok_or_else(|| {
        io::Error::other("No running Locus computer. Use --destination NAME or --data DIR.")
    })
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
    if matches!(command, "install" | "rollback") {
        if args.next().is_some() {
            return Err(usage());
        }
        return install::run(command == "rollback").map_err(io::Error::other);
    }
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
        | "approve-join" | "provider-identity" => String::new(),
        _ => return Err(usage()),
    };
    let mut options = HashMap::new();
    let mut confirm = false;
    let mut wait = false;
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
        if arg == "--wait-registration" && command == "group" && !wait {
            wait = true;
            continue;
        }
        let flag = arg.to_str().ok_or_else(usage)?;
        let allowed = matches!(flag, "--data" | "--key-file")
            || flag == "--destination" && command != "pair"
            || match command {
                "group" => matches!(
                    flag,
                    "--origin" | "--group" | "--name" | "--mode" | "--server-key"
                ),
                "" => matches!(
                    flag,
                    "--server-key" | "--user" | "--url" | "--paired-desktop"
                ),
                "connect" | "resume" => matches!(
                    flag,
                    "--origin"
                        | "--server-key"
                        | "--name"
                        | "--group"
                        | "--mode"
                        | "--initial-desktop"
                        | "--paired-desktop"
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
    let paired_desktop = match get("--paired-desktop")
        .map(|_| text("--paired-desktop"))
        .transpose()?
    {
        Some("view") => Some(false),
        Some("control") => Some(true),
        Some("off") | None => None,
        _ => return Err(usage()),
    };
    if command == "group" {
        let dir = if let Some(d) = get("--data") {
            PathBuf::from(d)
        } else if get("--name").is_some() {
            let home = std::env::home_dir().ok_or_else(usage)?;
            computer_dir(Path::new(&home), Some(text("--name")?))?
        } else if let Some(key) = get("--key-file") {
            Path::new(key)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .to_owned()
        } else {
            return Err(usage());
        };
        let key = get("--key-file")
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.join("host.key"));
        return group_host::run(
            text("--origin")?,
            text("--group")?,
            &key,
            wait,
            text("--mode")?,
            &dir,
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
    if command == "provider-identity" {
        if options.len() != 1 {
            return Err(usage());
        }
        let dir = Path::new(get("--data").ok_or_else(usage)?);
        println!("{}", plexus_locus::providers::public_identity(dir)?);
        return Ok(());
    }
    let dir = if let Some(dir) = get("--data") {
        PathBuf::from(dir)
    } else {
        let home = std::env::home_dir().ok_or_else(usage)?;
        computer_dir(Path::new(&home), name)?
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
        if !name.is_some_and(|n| {
            !n.starts_with('-')
                && !n.is_empty()
                && n.len() <= 48
                && n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }) {
            return Err(io::Error::other(
                "Use 1–48 lowercase letters, digits or hyphens, starting with a letter or digit.",
            ));
        }
        if command == "connect"
            && !dir.join("relay.key").try_exists()?
            && ["mls.db", "account", "host.key", "local.db", "pending"]
                .iter()
                .any(|file| dir.join(file).exists())
        {
            return Err(io::Error::other(
                "Missing relay.key in existing Locus data. Restore the original key.",
            ));
        }
        let paired_desktop = if get("--initial-desktop").is_some() {
            let initial = text("--initial-desktop")?;
            if get("--paired-desktop").is_some()
                || !matches!(
                    (command, initial),
                    ("connect", "view" | "control" | "off") | ("resume", "resume")
                )
            {
                return Err(usage());
            }
            install::initial(&dir, name.unwrap(), origin, pin, initial).map_err(io::Error::other)?
        } else {
            paired_desktop
        };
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
            paired_desktop,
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
    let (me, seed) = local_identity(&dir, get("--key-file"), command == "pair")?;
    if !matches!(command, "pair" | "") {
        drop(seed);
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
                let client = Dispatch::client(conn);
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
    let _agents = terminal_cli::own_agents(&dir)?;
    let mut local = Locus::open(&dir, &me, text("--server-key")?, text("--user")?, name)?
        .with_conversation_key(*seed);
    drop(seed);
    if let Some(control) = paired_desktop {
        local = local.with_paired_desktop(control);
    }
    if let Some(origin) = std::env::var_os("RELAY_FIRST_DEVICE_ORIGIN") {
        local = local.with_first_device(origin.to_str().ok_or_else(usage)?)?;
    }
    if confirm {
        local = local.confirming();
    }
    let _terminal = terminal_cli::listen(&dir, &me, &local).await?;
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
    let devices = owner.list().await.map_err(io::Error::other)?;
    // Labels are untrusted. Only the verified key belongs in the code and
    // the authorization request. An unnamed browser can never be remembered.
    let devices: Vec<_> = devices
        .iter()
        .map(|entry| match entry.split_once('\t') {
            Some((key, _)) => (key, true),
            None => (entry.as_str(), false),
        })
        .collect();
    if devices.is_empty() {
        return Err(io::Error::other("Pair a device first."));
    }
    println!("Match the browser code before granting access.");
    for (i, (device, _)) in devices.iter().enumerate() {
        let key = device
            .strip_prefix("key:")
            .filter(|k| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| io::Error::other("Invalid device key"))?;
        println!("{}  {}-{}", i + 1, &key[..8], &key[56..]);
    }
    let &(device, named) = if devices.len() == 1 {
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
        .desktop(device.to_owned(), "status".into())
        .await
        .map_err(io::Error::other)?;
    println!("Current desktop access is {current}. Check the matching browser code above.");
    println!("1  View for 15 minutes");
    println!("2  View and control for 15 minutes");
    println!("3  View and control until revoked or this node restarts");
    println!("4  Revoke access");
    if named {
        println!("With paired desktop enabled, remember this browser across restarts");
        println!("5  Remember view only");
        println!("6  Remember view and control");
    }
    let mode = match prompt("Choose a number, or press Enter to cancel")?.as_str() {
        "1" => "view",
        "2" => "control",
        "3" => "admin",
        "4" => "off",
        "5" if named => "remember-view",
        "6" if named => "remember-control",
        _ => {
            println!("No changes made.");
            return Ok(());
        }
    };
    owner
        .desktop(device.to_owned(), mode.into())
        .await
        .map_err(io::Error::other)?;
    if mode == "off" {
        println!("Access revoked.");
    } else if mode.starts_with("remember-") {
        println!(
            "Saved for this browser. Reopen Desktop in App2. App2 permissions and the 15-minute session limit still apply."
        );
    } else {
        println!(
            "Access granted. Choose an action in your browser and approve any screen sharing prompt."
        );
    }
    Ok(())
}

#[cfg(test)]
mod paths {
    use super::*;
    #[test]
    fn paired_dispatch_and_tls_use_the_same_selected_machine_key() {
        use base64::{
            Engine,
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        };
        let dir = tempfile::tempdir().unwrap();
        let (paired, key) = local_identity(dir.path(), None, true).unwrap();
        assert_eq!(
            paired.principal(),
            Identity::from_seed(*key).unwrap().principal()
        );
        let path = dir.path().join("explicit.key");
        let seed = [0xff; 32];
        for bytes in [
            seed.to_vec(),
            format!("{}\n", STANDARD.encode(seed)).into_bytes(),
            URL_SAFE_NO_PAD.encode(seed).into_bytes(),
        ] {
            std::fs::write(&path, &bytes).unwrap();
            let explicit = path.clone().into_os_string();
            let (me, key) = local_identity(dir.path(), Some(&explicit), false).unwrap();
            assert_eq!(*key, seed);
            assert_eq!(
                me.principal(),
                Identity::from_key_file(&path).unwrap().principal()
            );
        }
    }

    #[test]
    fn private_named_folder_and_old_identity_never_shadow_each_other() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        let canonical = home.join(".local/share/locus/computers/studio");
        let old = home.join(".local/share/simple-relay/c3R1ZGlv");
        assert_eq!(computer_dir(home, Some("studio")).unwrap(), canonical);
        assert_eq!(
            computer_dir(home, Some("..")).unwrap().parent(),
            canonical.parent()
        );
        std::fs::create_dir_all(&old).unwrap();
        assert_eq!(computer_dir(home, Some("studio")).unwrap(), old);
        std::fs::create_dir_all(&canonical).unwrap();
        assert!(computer_dir(home, Some("studio")).is_err());
    }
}
