mod cli;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use oxzed::meta::{AccessKind, Metadata};
use zeroize::Zeroizing;

/// Set when standard output refused a line for a reason other than its
/// reader going away.
static OUTPUT_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Prints a line to standard output without ever panicking.
///
/// `println!` panics when the line cannot be written, which `oxzed list
/// a.zed | head` triggers as soon as `head` has read enough. A reader that
/// went away is not an error: the command carries on, so that a change
/// under way is still completed. Any other failure is reported once the
/// command is done.
fn print_line(args: std::fmt::Arguments) {
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout
        .write_fmt(args)
        .and_then(|()| stdout.write_all(b"\n"))
    {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            OUTPUT_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

macro_rules! out {
    () => { print_line(format_args!("")) };
    ($($arg:tt)*) => { print_line(format_args!($($arg)*)) };
}

/// The padlock of the logo, its shackle half a cogwheel, shown above the
/// commands when `oxzed` is run with nothing after it.
fn banner(color: bool) -> String {
    // Copper for the shackle, rust for the body, steel for the keyhole:
    // the logo's own palette, in the 256-colour set.
    let paint = |code: &str, text: &str| {
        if color {
            format!("\x1b[38;5;{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    };
    let (copper, rust, steel) = ("130", "166", "110");
    let version = format!("oxzed {}", env!("CARGO_PKG_VERSION"));
    [
        format!("     {}", paint(copper, ".-^-^-^-.")),
        format!("    {}", paint(copper, "/ .-----. \\")),
        format!("    {}", paint(copper, "| |     | |")),
        format!("  {}", paint(rust, ".-'-'-----'-'-.")),
        format!("  {}    {version}", paint(rust, "|             |")),
        format!(
            "  {}{}{}",
            paint(rust, "|     "),
            paint(steel, "(o)"),
            paint(rust, "     |")
        ),
        format!(
            "  {}{}{}",
            paint(rust, "|      "),
            paint(steel, "V"),
            paint(rust, "      |")
        ),
        format!("  {}", paint(rust, "'-------------'")),
    ]
    .join("\n")
}

/// `oxzed` alone: the padlock, then the commands, as the usage error it
/// is, on standard error and with clap's own exit status.
fn bare_command() -> ! {
    use clap::CommandFactory;
    use std::io::IsTerminal;

    let stderr = std::io::stderr();
    let color = stderr.is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let help = cli::Cli::command().render_help();
    let help = if color {
        help.ansi().to_string()
    } else {
        help.to_string()
    };
    let _ = write!(stderr.lock(), "{}\n\n{help}", banner(color));
    std::process::exit(2);
}

fn main() -> Result<()> {
    if std::env::args_os().len() == 1 {
        bare_command();
    }
    run()?;
    if OUTPUT_FAILED.load(std::sync::atomic::Ordering::Relaxed) {
        anyhow::bail!("the command completed, but its output could not be written");
    }
    Ok(())
}

fn run() -> Result<()> {
    match cli::Cli::parse().command {
        cli::Command::List {
            archive,
            verbose,
            with_names,
            login,
            password,
        } => list(&archive, verbose, with_names, login.as_deref(), &password),
        cli::Command::Extract {
            archive,
            output,
            login,
            password,
            dry_run,
            overwrite,
            no_verify,
        } => extract(
            &archive,
            &output,
            login.as_deref(),
            &password,
            dry_run,
            overwrite,
            no_verify,
        ),
        cli::Command::Create {
            files,
            output,
            overwrite,
            quiet,
            login,
            key_size,
            kdf,
            template,
            password,
        } => {
            let derivation = match kdf {
                cli::KdfArg::Pkcs12Sha256 => oxzed::crypto::HashFunc::Sha256,
                cli::KdfArg::Pbkdf2Sha512 => oxzed::crypto::HashFunc::Pbkdf2Sha512,
            };
            let size = match key_size {
                cli::KeySizeArg::Aes128 => oxzed::create::KeySize::Aes128,
                cli::KeySizeArg::Aes256 => oxzed::create::KeySize::Aes256,
            };
            create(
                &files,
                &output,
                overwrite,
                quiet,
                &login,
                size,
                derivation,
                template.as_deref(),
                &password,
            )
        }
        cli::Command::Add {
            archive,
            files,
            login,
            password,
        } => add(&archive, &files, login.as_deref(), &password),
        cli::Command::Rm {
            archive,
            names,
            login,
            password,
        } => rm(&archive, &names, login.as_deref(), &password),
        cli::Command::AddUser {
            archive,
            new_login,
            login,
            password,
        } => add_user(&archive, &new_login, login.as_deref(), &password),
        cli::Command::RmUser {
            archive,
            login_to_remove,
            login,
            password,
        } => rm_user(&archive, &login_to_remove, login.as_deref(), &password),
        cli::Command::Passwd {
            archive,
            login,
            password,
        } => passwd(&archive, login.as_deref(), &password),
    }
}

#[allow(clippy::too_many_arguments)]
fn create(
    files: &[PathBuf],
    output: &Path,
    overwrite: bool,
    quiet: bool,
    login: &str,
    key_size: oxzed::create::KeySize,
    derivation: oxzed::crypto::HashFunc,
    template: Option<&Path>,
    password_src: &cli::PasswordSource,
) -> Result<()> {
    // Checked before anything is asked or read: `-o` given a file that
    // matters, one of the inputs included, must not cost that file.
    let same = |p: &PathBuf| match (fs::canonicalize(p), fs::canonicalize(output)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if files.iter().any(same) {
        anyhow::bail!(
            "{} is one of the files to encrypt: it cannot also be the archive",
            output.display()
        );
    }
    if !overwrite && output.symlink_metadata().is_ok() {
        anyhow::bail!(
            "{} already exists; use --overwrite to replace it",
            output.display()
        );
    }
    if !quiet {
        eprintln!(
            "WARNING: `create` is young. Encryption, integrity seals and the seal stream are\n\
             verified against the official ZED! client, which accepts these archives without\n\
             a warning, but keep another copy of anything that matters."
        );
    }

    let inputs = read_inputs(files)?;

    let template = match template {
        None => None,
        Some(p) => {
            let t = oxzed::create::Template::read(p)
                .with_context(|| format!("reading the reference archive {}", p.display()))?;
            eprintln!(
                "Auxiliary property set copied from {}: {} B + {} B{}",
                p.display(),
                t.contents.len(),
                t.prop0005.len(),
                match &t.seal_root {
                    Some(_) => ", seal root available",
                    None => ", no seal stream in the reference",
                }
            );
            Some(t)
        }
    };

    let password = read_new_password(password_src)?;
    let opts = oxzed::create::Options {
        login: login.to_string(),
        key_size,
        derivation,
        template,
        seal_stream: true,
        unchecked_names: false,
    };
    oxzed::create::create_full(output, &password, &inputs, &opts)
        .with_context(|| format!("creating {}", output.display()))?;

    out!(
        "Archive written: {} ({}, {} seal pairs, seal stream emitted)",
        output.display(),
        count(inputs.len(), "file", "files"),
        if opts.template.is_some() { 3 } else { 2 }
    );
    Ok(())
}

/// Reads the files given on the command line, each under its base name.
fn read_inputs(files: &[PathBuf]) -> Result<Vec<oxzed::create::Input>> {
    let mut inputs = Vec::with_capacity(files.len());
    for path in files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("unreadable file name: {}", path.display()))?
            .to_string();
        if path.is_dir() {
            anyhow::bail!(
                "{} is a directory: give the files themselves, directories are not added",
                path.display()
            );
        }
        let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        // The file's own date, as the client records it.
        let modified = fs::metadata(path).and_then(|m| m.modified()).ok().map(|t| {
            match t.duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => d.as_secs() as i64,
                Err(e) => -(e.duration().as_secs() as i64),
            }
        });
        inputs.push(oxzed::create::Input {
            name,
            data,
            modified,
        });
    }
    Ok(inputs)
}

fn add(
    archive: &Path,
    files: &[PathBuf],
    login: Option<&str>,
    password_src: &cli::PasswordSource,
) -> Result<()> {
    check_access(archive, login)?;
    let same = |p: &PathBuf| match (fs::canonicalize(p), fs::canonicalize(archive)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if files.iter().any(same) {
        anyhow::bail!("{} cannot be added to itself", archive.display());
    }
    let inputs = read_inputs(files)?;
    let password = read_password(password_src)?;
    oxzed::edit::add_files(archive, login, &password, &inputs)
        .with_context(|| format!("adding to {}", archive.display()))?;
    for input in &inputs {
        out!(
            "  added  {} ({} bytes)",
            printable(&input.name),
            input.data.len()
        );
    }
    out!(
        "Archive updated: {} ({} added)",
        archive.display(),
        count(inputs.len(), "file", "files")
    );
    Ok(())
}

fn rm(
    archive: &Path,
    names: &[String],
    login: Option<&str>,
    password_src: &cli::PasswordSource,
) -> Result<()> {
    check_access(archive, login)?;
    let password = read_password(password_src)?;
    let removed = oxzed::edit::remove_files(archive, login, &password, names)
        .with_context(|| format!("removing from {}", archive.display()))?;
    for name in &removed {
        out!("  removed  {}", printable(name));
    }
    out!(
        "Archive updated: {} ({} removed)",
        archive.display(),
        count(removed.len(), "file", "files")
    );
    Ok(())
}

fn add_user(
    archive: &Path,
    new_login: &str,
    login: Option<&str>,
    password_src: &cli::PasswordSource,
) -> Result<()> {
    let meta = check_access(archive, login)?;
    let password = read_password_as(password_src, "Password of the archive: ")?;
    check_password(&meta, login, &password)?;
    let new_password = read_confirmed_password(
        password_src,
        &format!("New password for {}: ", printable(new_login)),
    )?;
    oxzed::edit::add_password_access(archive, login, &password, new_login, &new_password)
        .with_context(|| format!("adding an access to {}", archive.display()))?;
    out!(
        "Archive updated: {} (access {} added)",
        archive.display(),
        printable(new_login)
    );
    Ok(())
}

/// Refuses, before any password is asked, an archive that cannot be read or
/// a login that is missing, unknown or ambiguous.
fn check_access(archive: &Path, login: Option<&str>) -> Result<oxzed::meta::Metadata> {
    let meta =
        oxzed::read_metadata(archive).with_context(|| format!("reading {}", archive.display()))?;
    oxzed::extract::pick_access(&meta, login)?;
    Ok(meta)
}

/// Refuses a wrong password as soon as it is given, before a new one is
/// asked: nobody should choose and confirm a password to learn that the
/// first one was mistyped.
fn check_password(meta: &oxzed::meta::Metadata, login: Option<&str>, password: &str) -> Result<()> {
    oxzed::extract::unlock(meta, login, password)?;
    Ok(())
}

/// An empty password protects nothing, and is what a broken pipeline feeds
/// `--password-stdin`: it is never set.
fn refuse_empty(password: &str) -> Result<()> {
    if password.is_empty() {
        anyhow::bail!("an empty password is refused; nothing was written");
    }
    Ok(())
}

/// Asks for a new password, twice when it is typed.
fn read_confirmed_password(src: &cli::PasswordSource, prompt: &str) -> Result<Zeroizing<String>> {
    let new_password = read_password_as(src, prompt)?;
    refuse_empty(&new_password)?;
    if !src.password_stdin {
        let again = read_password_as(src, "Confirm new password: ")?;
        if *again != *new_password {
            anyhow::bail!("the two passwords differ; nothing was written");
        }
    }
    Ok(new_password)
}

fn rm_user(
    archive: &Path,
    doomed: &str,
    login: Option<&str>,
    password_src: &cli::PasswordSource,
) -> Result<()> {
    check_access(archive, login)?;
    let password = read_password(password_src)?;
    oxzed::edit::remove_access(archive, login, &password, doomed)
        .with_context(|| format!("removing an access from {}", archive.display()))?;
    out!(
        "Archive updated: {} (access {} removed)",
        archive.display(),
        printable(doomed)
    );
    Ok(())
}

fn passwd(archive: &Path, login: Option<&str>, password_src: &cli::PasswordSource) -> Result<()> {
    let meta = check_access(archive, login)?;
    let password = read_password_as(password_src, "Current password: ")?;
    check_password(&meta, login, &password)?;
    let new_password = read_confirmed_password(password_src, "New password: ")?;
    oxzed::edit::change_password(archive, login, &password, &new_password)
        .with_context(|| format!("changing a password of {}", archive.display()))?;
    out!("Archive updated: {} (password changed)", archive.display());
    Ok(())
}

fn read_password(src: &cli::PasswordSource) -> Result<Zeroizing<String>> {
    read_password_as(src, "Password: ")
}

/// Reads one password: the next line of standard input, or a prompt.
fn read_password_as(src: &cli::PasswordSource, prompt: &str) -> Result<Zeroizing<String>> {
    if src.password_stdin {
        // The line is wiped as well as the trimmed copy made from it.
        let mut s = Zeroizing::new(String::new());
        let read = std::io::stdin()
            .read_line(&mut s)
            .context("reading the password from standard input")?;
        // End of input is not an empty password: a command that was meant
        // to supply one and printed nothing must not pass for it.
        if read == 0 {
            anyhow::bail!("no password on standard input: one line is expected per password");
        }
        Ok(Zeroizing::new(s.trim_end_matches(['\n', '\r']).to_string()))
    } else {
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .context("reading the password at the terminal (without one, use --password-stdin)")
    }
}

/// Reads the password of an archive about to be created.
///
/// Typed interactively, it is asked twice: a typo here produces an archive
/// nobody can open, and there is no way back from that.
fn read_new_password(src: &cli::PasswordSource) -> Result<Zeroizing<String>> {
    let password = read_password(src)?;
    refuse_empty(&password)?;
    if !src.password_stdin {
        let again = read_password_as(src, "Confirm password: ")?;
        if *again != *password {
            anyhow::bail!("the two passwords differ; nothing was written");
        }
    }
    Ok(password)
}

/// Makes a string taken from the archive safe to print.
///
/// Names, logins and the like are data the archive's author chose. Printed
/// raw, a control character in them reaches the terminal, escape sequences
/// included.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '\u{00b7}' } else { c })
        .collect()
}

fn extract(
    path: &Path,
    out_dir: &Path,
    login: Option<&str>,
    password_src: &cli::PasswordSource,
    dry_run: bool,
    overwrite: bool,
    no_verify: bool,
) -> Result<()> {
    use oxzed::seals::Verdict;

    let meta = oxzed::read_metadata(path).with_context(|| format!("reading {}", path.display()))?;
    oxzed::extract::pick_access(&meta, login)?;

    let password = read_password(password_src)?;
    let key = oxzed::extract::unlock(&meta, login, &password)?;
    // Absent from archives that predate the seals: nothing to check then.
    let seal_key = oxzed::seals::archive_seal_key(path, &key)?;

    // The container as a whole, as the client checks it when it opens one.
    // A mismatch does not say which file changed, if any: it is reported,
    // and each file's own seal decides below whether that file is extracted.
    if let Some(seal_key) = &seal_key {
        for defect in oxzed::seals::container_defects(path, seal_key)? {
            eprintln!(
                "warning: {defect}: the archive was modified after it was last sealed; \
                 the official client would open it read-only"
            );
        }
    }

    let mut container = oxzed::cfb::Container::open(path).with_context(|| {
        format!(
            "reading {}: the file is truncated or damaged",
            path.display()
        )
    })?;

    // Topological order: every parent is created before its children,
    // including nested directories.
    let mut paths: HashMap<Vec<u8>, PathBuf> = HashMap::new();
    // Destinations already claimed by an entry of this archive: two entries
    // with the same name in the same directory would otherwise overwrite one
    // another, and only the last would survive.
    let mut claimed: HashSet<PathBuf> = HashSet::new();
    let mut plan = Vec::new();
    for entry in meta.hierarchy_order()? {
        // `safe_filename` rejects names that would allow writing outside the
        // destination directory; the check lives in the library so that every
        // caller benefits from it.
        let name = oxzed::extract::safe_filename(&meta, &key, entry)
            .with_context(|| format!("entry {}", hex::encode(&entry.file_id)))?;

        let parent = if entry.parent_id.iter().all(|&b| b == 0) {
            out_dir.to_path_buf()
        } else {
            paths
                .get(&entry.parent_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("parent directory not found for {name:?}"))?
        };
        let dest = parent.join(&name);
        if !claimed.insert(dest.clone()) {
            return Err(oxzed::Error::DuplicateName(name).into());
        }
        if entry.is_dir {
            paths.insert(entry.file_id.clone(), dest.clone());
        }
        plan.push((entry, name, dest));
    }

    // Every destination is looked at before the first file is written, so
    // that a conflict does not leave half of the archive on disk.
    if !overwrite && !dry_run {
        for (entry, _, dest) in &plan {
            if !entry.is_dir && dest.symlink_metadata().is_ok() {
                anyhow::bail!(
                    "{} already exists; use --overwrite to replace it (nothing was written)",
                    dest.display()
                );
            }
        }
    }
    if !dry_run {
        fs::create_dir_all(out_dir).with_context(|| format!("creating {}", out_dir.display()))?;
    }

    for (entry, name, dest) in plan {
        if entry.is_dir {
            if !dry_run {
                fs::create_dir_all(&dest)
                    .with_context(|| format!("creating {}", dest.display()))?;
            }
            out!("  dir    {}", dest.display());
            continue;
        }

        let stored = oxzed::extract::file_stream(&mut container, entry)
            .with_context(|| format!("reading {name:?}"))?;

        // The stream seal is checked before anything is decrypted, as the
        // client does: it is what tells a stream the creator wrote from one
        // substituted afterwards.
        if let Some(seal_key) = &seal_key {
            let verdict = oxzed::seals::check_file_seal(
                seal_key,
                &entry.file_id,
                entry.stream_seal.as_deref(),
                &stored,
            );
            if verdict == Verdict::Altered {
                if no_verify {
                    eprintln!("warning: {name:?}: the stored stream does not match its seal");
                } else {
                    anyhow::bail!(
                        "{name:?}: the stored stream does not match its seal; the archive \
                         was modified after its creation (--no-verify extracts it anyway)"
                    );
                }
            }
        }

        let compressed = oxzed::extract::decrypt_stream(&meta, &key, entry, &stored)
            .with_context(|| format!("decrypting {name:?}"))?;
        let data = oxzed::extract::decompress(entry, &compressed)
            .with_context(|| format!("decompressing {name:?}"))?;

        // The content seal is not something the client checks on extraction,
        // so a mismatch is reported without refusing the file.
        if let Some(seal_key) = &seal_key {
            let verdict = oxzed::seals::check_file_seal(
                seal_key,
                &entry.file_id,
                entry.content_seal.as_deref(),
                &data,
            );
            if verdict == Verdict::Altered {
                eprintln!("warning: {name:?}: the content does not match its content seal");
            }
        }

        // The catalog declares the plaintext size: a mismatch signals a corrupt
        // archive or a flaw in our decryption.
        if let Some(expected) = entry.size {
            if data.len() as u64 != expected {
                anyhow::bail!(
                    "{name:?}: {} bytes decrypted, {expected} declared by the catalog",
                    data.len()
                );
            }
        }

        if !dry_run {
            if let Some(p) = dest.parent() {
                fs::create_dir_all(p).with_context(|| format!("creating {}", p.display()))?;
            }
            // `create_new` refuses an existing file atomically, and does not
            // follow a symbolic link planted at the destination.
            let mut options = fs::OpenOptions::new();
            options.write(true);
            if overwrite {
                // A link planted at the destination is replaced, not
                // followed: nothing is written outside the directory.
                if dest
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    fs::remove_file(&dest)
                        .with_context(|| format!("replacing {}", dest.display()))?;
                }
                options.create(true).truncate(true);
            } else {
                options.create_new(true);
            }
            let mut file = options.open(&dest).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    anyhow::anyhow!(
                        "{} already exists; use --overwrite to replace it",
                        dest.display()
                    )
                } else {
                    anyhow::Error::new(e).context(format!("writing {}", dest.display()))
                }
            })?;
            file.write_all(&data)
                .with_context(|| format!("writing {}", dest.display()))?;
            // The date the archive recorded for the file, as the client
            // restores it. Failing to set it is not failing to extract.
            if let Some(t) = entry.last_write {
                let span = std::time::Duration::from_secs(t.unsigned_abs());
                let when = if t >= 0 {
                    std::time::UNIX_EPOCH.checked_add(span)
                } else {
                    std::time::UNIX_EPOCH.checked_sub(span)
                };
                if let Some(when) = when {
                    let _ = file.set_modified(when);
                }
            }
        }
        out!("  file   {} ({} bytes)", dest.display(), data.len());
    }

    if dry_run {
        out!("\n(dry run: nothing was written)");
    }
    Ok(())
}

fn list(
    path: &Path,
    verbose: bool,
    with_names: bool,
    login: Option<&str>,
    password_src: &cli::PasswordSource,
) -> Result<()> {
    let meta = oxzed::read_metadata(path).with_context(|| format!("reading {}", path.display()))?;

    // Real names are encrypted with the archive key: without the secret, only
    // the half-anonymized name the format leaves in clear is available.
    let key = if with_names {
        oxzed::extract::pick_access(&meta, login)?;
        let password = read_password(password_src)?;
        Some(oxzed::extract::unlock(&meta, login, &password)?)
    } else {
        None
    };

    print_archive(&meta);
    print_access(&meta);
    print_entries(&meta, verbose, key.as_ref().map(|k| k.as_slice()))?;
    warn_unknown_properties(&meta);

    if verbose {
        print_streams(path)?;
    }
    Ok(())
}

fn print_archive(m: &Metadata) {
    out!("Archive");
    if let Some(name) = &m.global.archive_pathname {
        out!("  original name       : {}", printable(name));
    }
    if let Some(app) = &m.extra.created_with {
        out!("  created with        : {}", printable(app));
    }
    if let Some(t) = m.extra.creation_time {
        out!("  created on          : {}", fmt_time(t));
    }

    match m.global.mode {
        Some(mode) => out!(
            "  encryption          : {} / AES-{} bits",
            mode.label(),
            m.global.strength_bytes * 8
        ),
        // Show the raw code: it is the useful piece of information to diagnose
        // a newer format version.
        None => out!(
            "  encryption          : unknown mode (code {}) / AES-{} bits",
            m.global.mode_code,
            m.global.strength_bytes * 8
        ),
    }
    out!(
        "  global IV           : {}",
        hex::encode(&m.global.files_iv)
    );
}

fn print_access(m: &Metadata) {
    out!("\nAccess entries ({})", m.access.len());
    for a in &m.access {
        let mut tags = Vec::new();
        if a.is_admin {
            tags.push("admin");
        }
        if a.is_mandatory {
            tags.push("mandatory");
        }
        let suffix = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(", "))
        };

        match &a.kind {
            AccessKind::Password {
                pbe_iter,
                pba_iter,
                hashfunc,
                hashfunc_code,
                pbe_salt,
                pba_salt,
                ..
            } => {
                let h = match (hashfunc, hashfunc_code) {
                    (Some(h), _) => h.label().to_string(),
                    (None, Some(c)) => format!("unknown (code {c})"),
                    (None, None) => "unspecified".to_string(),
                };
                out!("  password · {}{suffix}", printable(&a.login));
                out!(
                    "      {h} derivation · PBE {} iter. ({}-byte salt) · PBA {} iter. ({}-byte salt)",
                    opt(*pbe_iter),
                    pbe_salt.len(),
                    opt(*pba_iter),
                    pba_salt.len()
                );
            }
            AccessKind::Rsa { certificate } => {
                out!("  RSA certificate · {}{suffix}", printable(&a.login));
                out!("      {}-byte X509 certificate", certificate.len());
            }
        }
        if let Some(t) = a.creation_time {
            out!("      added on {}", fmt_time(t));
        }
    }
}

/// A count with its noun, singular for one.
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Prints the content as a tree, each directory followed by what it contains.
///
/// Without a key, only the half-anonymized name the format leaves in clear is
/// available; with one, the real name.
fn print_entries(m: &Metadata, verbose: bool, key: Option<&[u8]>) -> Result<()> {
    let dirs = m.entries.iter().filter(|e| e.is_dir).count();
    let files = m.entries.len() - dirs;
    out!(
        "\nContent ({}: {}, {})",
        count(m.entries.len(), "entry", "entries"),
        count(files, "file", "files"),
        count(dirs, "directory", "directories")
    );
    if key.is_none() {
        out!("  Half-anonymized names: real names require the secret (--with-names).");
    }
    out!();

    // The topological order validates the hierarchy (orphans, cycles); the
    // display itself uses a recursive descent to get the indentation.
    m.hierarchy_order()?;

    let root: Vec<&oxzed::meta::Entry> = m
        .entries
        .iter()
        .filter(|e| e.parent_id.iter().all(|&b| b == 0))
        .collect();
    print_level(m, &root, 0, verbose, key)?;
    Ok(())
}

fn print_level(
    m: &Metadata,
    level: &[&oxzed::meta::Entry],
    depth: usize,
    verbose: bool,
    key: Option<&[u8]>,
) -> Result<()> {
    // Compute the displayed name first, then sort on it: sorting on the
    // half-anonymized name while displaying the real one would give a
    // meaningless order.
    let mut sorted: Vec<(String, &oxzed::meta::Entry)> = level
        .iter()
        .map(|e| {
            let name = match key {
                Some(k) => oxzed::extract::filename(m, k, e)
                    .unwrap_or_else(|_| "(undecryptable name)".into()),
                None => e.halfanon.clone().unwrap_or_else(|| "(no name)".into()),
            };
            (name, *e)
        })
        .collect();
    sorted.sort_by(|a, b| (!a.1.is_dir, &a.0).cmp(&(!b.1.is_dir, &b.0)));

    for (name, e) in sorted {
        let name = printable(&name);
        let indent = "  ".repeat(depth + 1);
        if e.is_dir {
            out!("{indent}{name}/");
        } else {
            let size = e.size.map_or_else(|| "-".into(), |s| s.to_string());
            let date = e.last_write.map(fmt_time).unwrap_or_default();
            out!("{indent}{name:<34} {size:>10}  {date}");
        }
        if verbose {
            out!(
                "{indent}    id={} stream={}",
                hex::encode(&e.file_id),
                e.stream_name().unwrap_or_else(|| "(invalid id)".into())
            );
        }
        if e.is_dir {
            let children: Vec<&oxzed::meta::Entry> = m
                .entries
                .iter()
                .filter(|c| c.parent_id == e.file_id)
                .collect();
            print_level(m, &children, depth + 1, verbose, key)?;
        }
    }
    Ok(())
}

/// Reports any OLEPS property oxzed does not know.
///
/// Keeping quiet about one would suggest that the archive is fully read.
fn warn_unknown_properties(m: &Metadata) {
    let unknown: Vec<&str> = m
        .property_names
        .iter()
        .map(String::as_str)
        .filter(|n| !oxzed::KNOWN_PROPERTIES.contains(n))
        .collect();
    let unknown: Vec<String> = unknown.into_iter().map(printable).collect();
    if !unknown.is_empty() {
        out!(
            "\nNote: this archive holds metadata oxzed does not know: {}",
            unknown.join(", ")
        );
    }
}

fn print_streams(path: &Path) -> Result<()> {
    let container = oxzed::cfb::Container::open(path)?;
    out!("\nMS-CFB streams");
    for (name, len) in container.stream_names() {
        let shown = printable(&name);
        out!("  {shown:<40} {len:>8} B");
    }
    Ok(())
}

fn opt(v: Option<u32>) -> String {
    v.map_or_else(|| "?".to_string(), |n| n.to_string())
}

/// Formats a Unix timestamp in UTC, without any date dependency.
fn fmt_time(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Howard Hinnant's "civil_from_days" algorithm (public domain), proleptic
/// Gregorian calendar.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
