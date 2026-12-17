//! Install the already verified native executable. Computer data is never copied.
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

fn private(dir: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)?;
    ensure!(
        dir.symlink_metadata()?.is_dir(),
        "expected a real directory at {}",
        dir.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let stat = dir.metadata()?;
        ensure!(
            stat.mode() & 0o022 == 0,
            "installer directory writable by other users"
        );
    }
    Ok(())
}

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    let m = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        m.is_file() && m.len() > 0 && m.len() <= 128 << 20,
        "expected a regular Locus executable at {}",
        path.display()
    );
    Ok(Some(fs::read(path)?))
}

fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("missing installation directory")?;
    let mut temp = NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    temp.as_file().sync_all()?;
    temp.persist(path).with_context(|| {
        format!(
            "cannot replace {}. Stop the installed Locus and retry from the downloaded executable",
            path.display()
        )
    })?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn apply(home: &Path, source: &Path, rollback: bool) -> Result<PathBuf> {
    ensure!(home.is_absolute(), "expected an absolute user home");
    let root = home.join(".local/share/locus");
    let bin = root.join("bin");
    private(&root)?;
    private(&bin)?;
    let lock = root.join("install.lock");
    ensure!(!lock.is_symlink(), "unexpected install.lock link");
    let handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock)?;
    handle
        .try_lock()
        .context("another Locus installer is running")?;
    let exe = bin.join(if cfg!(windows) { "locus.exe" } else { "locus" });
    let previous = bin.join("locus.previous");
    let checksum = bin.join("locus.previous.sha256");
    let old = read(&exe)?;
    let next = if rollback {
        let bytes = read(&previous)?.context("no previous Locus release")?;
        let expected = hex::encode(Sha256::digest(&bytes));
        ensure!(
            read(&checksum)?.as_deref() == Some(expected.as_bytes()),
            "previous release checksum mismatch"
        );
        bytes
    } else {
        read(source)?.context("missing installer executable")?
    };
    if old.as_ref() == Some(&next) {
        return Ok(exe);
    }
    if !rollback && let Some(bytes) = old {
        replace(&previous, &bytes)?;
        replace(&checksum, hex::encode(Sha256::digest(&bytes)).as_bytes())?;
    }
    replace(&exe, &next)?;
    Ok(exe)
}

pub(super) fn run(rollback: bool) -> Result<()> {
    let home = std::env::home_dir().context("missing home directory")?;
    let path = apply(&home, &std::env::current_exe()?, rollback)?;
    println!(
        "{} {}",
        if rollback { "Restored" } else { "Installed" },
        path.display()
    );
    println!("Computer identities and grants remain in place. Restart Locus to use this version.");
    Ok(())
}

// Only the installer sets the initial default. Re-running it must never
// broaden an existing computer's grant, even when a different mode is copied.
pub(super) fn initial(
    dir: &Path,
    name: &str,
    origin: &str,
    pin: &str,
    mode: &str,
) -> Result<Option<bool>> {
    let record = dir.join("node.json");
    ensure!(
        !dir.is_symlink() && !record.is_symlink() && !dir.join("relay.key").is_symlink(),
        "Unexpected link in computer data"
    );
    ensure!(
        !dir.join("host.key").try_exists()?,
        "Use the original group installation"
    );
    let saved: serde_json::Value = if record.try_exists()? {
        ensure!(
            dir.join("relay.key").is_file(),
            "Restore the original relay.key"
        );
        serde_json::from_slice(&fs::read(&record)?)?
    } else {
        let prior = dir.join("relay.key").try_exists()?;
        ensure!(
            mode != "resume" || prior,
            "Run the install command before resuming"
        );
        let settings = serde_json::json!({"name":name,"origin":origin,"server_key":pin,"group":null,
            "desktop":if prior {"off"} else {mode}});
        super::local_identity(dir, None, true)?;
        let mut temp = NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut temp, &settings)?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(&record)?;
        settings
    };
    ensure!(
        saved["name"] == name
            && saved["origin"] == origin
            && saved["server_key"] == pin
            && saved["group"].is_null(),
        "Use the original computer name and App2 server. Verify the fingerprint before reconnecting."
    );
    match saved["desktop"].as_str() {
        Some("control") => Ok(Some(true)),
        Some("view") => Ok(Some(false)),
        Some("off") => Ok(None),
        _ => anyhow::bail!("Check the saved desktop setting in node.json"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_new_computers_take_the_requested_default() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let setup = |pin, mode| initial(dir, "studio", "https://app2.menger.sh", pin, mode);
        assert_eq!(setup("server", "view")?, Some(false));
        assert_eq!(setup("server", "control")?, Some(false));
        assert!(setup("other", "control").is_err());
        fs::remove_file(dir.join("relay.key"))?;
        assert!(setup("server", "view").is_err());
        Ok(())
    }
    #[test]
    fn upgrade_repeat_and_rollback_leave_state_alone() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let home = tmp.path();
        let source = home.join("download");
        fs::write(&source, b"v1")?;
        let installed = apply(home, &source, false)?;
        let state = home.join(".local/share/locus/computers/studio");
        fs::create_dir_all(&state)?;
        for name in ["relay.key", "mls.db", "node.json", "locus.json"] {
            fs::write(state.join(name), name)?;
        }
        ensure!(apply(home, &source, true).is_err());
        fs::write(&source, b"v2")?;
        apply(home, &source, false)?;
        apply(home, &source, false)?;
        assert_eq!(fs::read(&installed)?, b"v2");
        let backup = installed.with_file_name("locus.previous");
        fs::write(&backup, b"bad")?;
        ensure!(apply(home, &source, true).is_err());
        assert_eq!(fs::read(&installed)?, b"v2");
        fs::write(backup, b"v1")?;
        apply(home, &source, true)?;
        assert_eq!(fs::read(installed)?, b"v1");
        for name in ["relay.key", "mls.db", "node.json", "locus.json"] {
            assert_eq!(fs::read_to_string(state.join(name))?, name);
        }
        Ok(())
    }
}
