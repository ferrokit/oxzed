//! Writing a file so that it is either complete or absent.
//!
//! An archive is written beside its destination, under a temporary name,
//! and renamed into place once finished: a reader never sees half of one,
//! and a failure leaves what was there untouched.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::error::{Error, Result};

/// What to do when the destination already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Existing {
    /// Put the new file in its place.
    Replace,
    /// Fail with [`Error::AlreadyExists`].
    Refuse,
}

/// Writes a file at `path` through `write`, which is given the temporary
/// path to fill.
///
/// A symbolic link is followed, as writing through it would: the file it
/// names is the destination, and the link stays a link. A destination that
/// exists keeps its permissions, and is refused when it is read-only:
/// renaming over it would get past the flag.
pub(crate) fn write(
    path: &Path,
    existing: Existing,
    write: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let target = resolve(path);
    let before = std::fs::metadata(&target).ok();
    if let Some(before) = &before {
        if existing == Existing::Refuse {
            return Err(Error::AlreadyExists(target));
        }
        if before.permissions().readonly() {
            return Err(Error::ReadOnly(target));
        }
    }
    sweep_stale(&target);

    let tmp = temporary(&target);
    let result = (|| {
        // The temporary name is never opened if something is already there,
        // a link included. A file that replaces another is private until it
        // is complete, whatever the umask; a new one gets the permissions
        // any new file gets.
        create_new(&tmp, before.is_some())?;
        write(&tmp)?;
        if let Some(before) = &before {
            std::fs::set_permissions(&tmp, before.permissions())?;
        }
        // On disk before it takes the name: a crash must not leave an empty
        // file where the original was. Opened for writing: Windows refuses
        // to flush a file opened for reading.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&tmp)?
            .sync_all()?;
        match existing {
            Existing::Replace => std::fs::rename(&tmp, &target)?,
            Existing::Refuse => link_new(&tmp, &target)?,
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// The file `path` leads to: itself, or what a symbolic link names, whether
/// or not that exists yet.
fn resolve(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    // A link to a file that does not exist: the file is created where the
    // link points.
    let Ok(link) = std::fs::read_link(path) else {
        return path.to_path_buf();
    };
    let named = path.parent().unwrap_or(Path::new("")).join(link);
    match (named.parent(), named.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            std::fs::canonicalize(parent).map_or(named.clone(), |p| p.join(name))
        }
        _ => named,
    }
}

/// Gives the finished file its name without replacing anything: a file that
/// appeared there since the first check wins.
fn link_new(tmp: &Path, target: &Path) -> Result<()> {
    match std::fs::hard_link(tmp, target) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(Error::AlreadyExists(target.to_path_buf()))
        }
        // A file system without hard links: the check, then the rename.
        Err(_) if std::fs::symlink_metadata(target).is_ok() => {
            Err(Error::AlreadyExists(target.to_path_buf()))
        }
        Err(_) => Ok(std::fs::rename(tmp, target)?),
    }
}

/// A name beside `target` that no other write of this process uses.
fn temporary(target: &Path) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(format!(
        ".oxzed-{}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    target.with_file_name(name)
}

/// Creates an empty file, failing if the name is taken.
fn create_new(path: &Path, private: bool) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    options.open(path)?;
    Ok(())
}

/// Removes what a killed oxzed left beside this file: temporary files whose
/// process is gone. Only where the system says which processes run.
fn sweep_stale(target: &Path) {
    let (Some(dir), Some(name)) = (target.parent(), target.file_name().and_then(|n| n.to_str()))
    else {
        return;
    };
    if !Path::new("/proc/self").exists() {
        return;
    }
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let prefix = format!("{name}.oxzed-");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid) = file_name
            .to_str()
            .and_then(|n| n.strip_prefix(&prefix))
            .and_then(|n| n.strip_suffix(".tmp"))
            // `<pid>`, or `<pid>-<counter>`.
            .map(|n| n.split_once('-').map_or(n, |(pid, _)| pid))
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        if !Path::new("/proc").join(pid).exists() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}
