mod cli;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use oxzed::meta::{AccessKind, Metadata};
use zeroize::Zeroizing;

fn main() -> Result<()> {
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
        } => extract(&archive, &output, login.as_deref(), &password, dry_run),
        cli::Command::Create {
            files,
            output,
            login,
            key_size,
            template,
            no_seal_stream,
            password,
        } => {
            let size = match key_size {
                cli::KeySizeArg::Aes128 => oxzed::create::KeySize::Aes128,
                cli::KeySizeArg::Aes256 => oxzed::create::KeySize::Aes256,
            };
            create(
                &files,
                &output,
                &login,
                size,
                template.as_deref(),
                !no_seal_stream,
                &password,
            )
        }
    }
}

fn create(
    files: &[PathBuf],
    output: &Path,
    login: &str,
    key_size: oxzed::create::KeySize,
    template: Option<&Path>,
    seal_stream: bool,
    password_src: &cli::PasswordSource,
) -> Result<()> {
    if !seal_stream {
        eprintln!(
            "WARNING: --no-seal-stream produces an archive the official client reports as\n\
             altered and opens read-only."
        );
    }
    eprintln!(
        "WARNING: `create` is young. Encryption, integrity seals and the seal stream are\n\
         verified against the official ZED! client, which accepts these archives without\n\
         a warning, but keep another copy of anything that matters."
    );

    let mut inputs = Vec::with_capacity(files.len());
    for path in files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("unreadable file name: {}", path.display()))?
            .to_string();
        let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        inputs.push(oxzed::create::Input { name, data });
    }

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

    let password = Zeroizing::new(read_password(password_src)?);
    let opts = oxzed::create::Options {
        login: login.to_string(),
        key_size,
        template,
        seal_stream,
    };
    oxzed::create::create_full(output, &password, &inputs, &opts)
        .with_context(|| format!("creating {}", output.display()))?;

    println!(
        "Archive written: {} ({} files, {} seal pairs{})",
        output.display(),
        inputs.len(),
        if opts.template.is_some() { 3 } else { 2 },
        if opts.seal_stream {
            ", seal stream emitted"
        } else {
            ""
        }
    );
    Ok(())
}

fn read_password(src: &cli::PasswordSource) -> Result<String> {
    if src.password_stdin {
        let mut s = String::new();
        std::io::stdin()
            .read_line(&mut s)
            .context("reading the password from standard input")?;
        Ok(s.trim_end_matches(['\n', '\r']).to_string())
    } else {
        rpassword::prompt_password("Password: ").context("reading the password")
    }
}

fn extract(
    path: &Path,
    out_dir: &Path,
    login: Option<&str>,
    password_src: &cli::PasswordSource,
    dry_run: bool,
) -> Result<()> {
    let meta = oxzed::read_metadata(path).with_context(|| format!("reading {}", path.display()))?;

    let password = Zeroizing::new(read_password(password_src)?);
    let key = oxzed::extract::unlock(&meta, login, &password)?;

    let mut container = oxzed::cfb::Container::open(path)?;

    // Topological order: every parent is created before its children,
    // including nested directories.
    let mut paths: HashMap<Vec<u8>, PathBuf> = HashMap::new();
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

        if entry.is_dir {
            paths.insert(entry.file_id.clone(), dest.clone());
            if !dry_run {
                fs::create_dir_all(&dest)?;
            }
            println!("  dir    {}", dest.display());
            continue;
        }

        let data = oxzed::extract::file_contents(&mut container, &meta, &key, entry)
            .with_context(|| format!("decrypting {name:?}"))?;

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
                fs::create_dir_all(p)?;
            }
            fs::write(&dest, &data)?;
        }
        println!("  file   {} ({} bytes)", dest.display(), data.len());
    }

    if dry_run {
        println!("\n(dry run: nothing was written)");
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
        let password = Zeroizing::new(read_password(password_src)?);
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
    println!("Archive");
    if let Some(name) = &m.global.archive_pathname {
        println!("  original name       : {name}");
    }
    if let Some(app) = &m.extra.created_with {
        println!("  created with        : {app}");
    }
    if let Some(t) = m.extra.creation_time {
        println!("  created on          : {}", fmt_time(t));
    }

    match m.global.mode {
        Some(mode) => println!(
            "  encryption          : {} / AES-{} bits",
            mode.label(),
            m.global.strength_bytes * 8
        ),
        // Show the raw code: it is the useful piece of information to diagnose
        // a newer format version.
        None => println!(
            "  encryption          : unknown mode (code {}) / AES-{} bits",
            m.global.mode_code,
            m.global.strength_bytes * 8
        ),
    }
    println!(
        "  global IV           : {}",
        hex::encode(&m.global.files_iv)
    );
}

fn print_access(m: &Metadata) {
    println!("\nAccess entries ({})", m.access.len());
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
                println!("  password · {}{suffix}", a.login);
                println!(
                    "      PKCS#12 {h} derivation · PBE {} iter. ({}-byte salt) · PBA {} iter. ({}-byte salt)",
                    opt(*pbe_iter),
                    pbe_salt.len(),
                    opt(*pba_iter),
                    pba_salt.len()
                );
            }
            AccessKind::Rsa { certificate } => {
                println!("  RSA certificate · {}{suffix}", a.login);
                println!("      {}-byte X509 certificate", certificate.len());
            }
        }
        if let Some(t) = a.creation_time {
            println!("      added on {}", fmt_time(t));
        }
    }
}

/// Prints the content as a tree, each directory followed by what it contains.
///
/// Without a key, only the half-anonymized name the format leaves in clear is
/// available; with one, the real name.
fn print_entries(m: &Metadata, verbose: bool, key: Option<&[u8]>) -> Result<()> {
    let dirs = m.entries.iter().filter(|e| e.is_dir).count();
    println!(
        "\nContent ({} entries: {} files, {dirs} directories)",
        m.entries.len(),
        m.entries.len() - dirs
    );
    if key.is_none() {
        println!("  Half-anonymized names: real names require the secret (--with-names).");
    }
    println!();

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
        let indent = "  ".repeat(depth + 1);
        if e.is_dir {
            println!("{indent}{name}/");
        } else {
            let size = e.size.map_or_else(|| "-".into(), |s| s.to_string());
            let date = e.last_write.map(fmt_time).unwrap_or_default();
            println!("{indent}{name:<34} {size:>10}  {date}");
        }
        if verbose {
            println!(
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

/// Reports any OLEPS property absent from the 2017 specification.
///
/// 2025 archives add one (`_seals`); keeping quiet about it would suggest that
/// the format is fully covered.
fn warn_unknown_properties(m: &Metadata) {
    let unknown: Vec<&str> = m
        .property_names
        .iter()
        .map(String::as_str)
        .filter(|n| !oxzed::KNOWN_PROPERTIES.contains(n))
        .collect();
    if !unknown.is_empty() {
        println!(
            "\nNote: properties not documented by the 2017 specification: {}",
            unknown.join(", ")
        );
    }
}

fn print_streams(path: &Path) -> Result<()> {
    let container = oxzed::cfb::Container::open(path)?;
    println!("\nMS-CFB streams");
    for (name, len) in container.stream_names() {
        let shown: String = name
            .chars()
            .map(|c| if c.is_control() { '·' } else { c })
            .collect();
        println!("  {shown:<40} {len:>8} B");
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
