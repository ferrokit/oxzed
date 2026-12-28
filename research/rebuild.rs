//! Diagnostic tool: rebuilds an archive by copying its blobs verbatim, so that
//! a defect in container writing can be told apart from a defect in TLV
//! content. Each optional flag applies **one** mutation, so that the official
//! client's reaction to the result can be attributed to that single change.
//!
//! Usage: rebuild <source.zed> <output.zed> [flags...]
//!
//! - `--with-extras`: also copy the `_seals` property and the `~...` seal
//!   stream. Without it, only `_ctlfile`, `_catalog` and the file streams are
//!   written, isolates whether the seals are needed.
//! - `--reobfuscate`: decrypt then re-encrypt the `_ctlfile` without changing
//!   its content, isolates our obfuscation envelope.
//! - `--strip-unknown`: keep only the TLV types listed in `KEPT`, isolates
//!   whether the other fields are required.
//! - `--strip-tag <hex>`: remove one TLV type from the `_ctlfile`, at every
//!   level, isolates whether that field is required.
//! - `--randomize-tag <hex>`: replace one `_ctlfile` field with random bytes of
//!   the same size, isolates whether its value is checked.
//! - `--randomize-cat <hex>`: same, in the (unobfuscated) `_catalog`.
//! - `--strip-cat-header`: remove the five `_catalog` header fields, isolates
//!   whether the header is required.
//! - `--replace-access <old_pw> <new_pw>`: replace the access list with one
//!   built by oxzed, re-wrapping the **same** archive key under a new
//!   password, isolates our access-entry generation.

use std::io::Write;

/// TLV types kept by `--strip-unknown`: those documented by the 2017
/// specification, plus a few 2025 fields re-added during an earlier bisection.
const KEPT: &[[u8; 4]] = &[
    [0x80, 0x10, 0x02, 0x00],
    [0x00, 0x22, 0x03, 0x00],
    [0x80, 0x25, 0x03, 0x00],
    [0x80, 0x29, 0x02, 0x00],
    [0x80, 0x1c, 0x06, 0x00],
    [0x00, 0x1d, 0x06, 0x00],
    [0x80, 0x11, 0x06, 0x00],
    [0x00, 0x1b, 0x06, 0x00],
    [0x80, 0x14, 0x06, 0x00],
    [0x00, 0x23, 0x04, 0x00],
    [0x80, 0x27, 0x02, 0x00],
    [0x80, 0x26, 0x02, 0x00],
    [0x80, 0x28, 0x05, 0x00],
    [0x00, 0xc4, 0x05, 0x00],
    [0x00, 0xc0, 0x04, 0x00],
    [0x80, 0x61, 0x06, 0x00],
    [0x80, 0x62, 0x06, 0x00],
    [0x80, 0x71, 0x04, 0x00],
    [0x80, 0x72, 0x03, 0x00],
    [0x80, 0x7e, 0x01, 0x00],
    [0x00, 0x83, 0x02, 0x00],
    [0x80, 0x74, 0x05, 0x00],
    [0x00, 0x84, 0x05, 0x00],
    [0x80, 0x76, 0x05, 0x00],
    [0x80, 0x77, 0x02, 0x00],
    [0x80, 0x78, 0x02, 0x00],
    [0x80, 0x79, 0x05, 0x00],
    [0x80, 0x7a, 0x05, 0x00],
    [0x80, 0x7b, 0x02, 0x00],
    [0x80, 0x7d, 0x05, 0x00],
];

/// Rewrites a TLV keeping only the types in `KEPT`, recursively.
fn strip_unknown(data: &[u8]) -> Vec<u8> {
    let Ok(tlv) = oxzed::tlv::Tlv::parse(data) else {
        return data.to_vec();
    };
    let mut out = Vec::new();
    for f in &tlv.fields {
        if !KEPT.contains(&f.tag.0) {
            println!("  removed: {} ({} B)", f.tag, f.value.len());
            continue;
        }
        // "Container" types (3rd byte 0x06) carry nested structures.
        let value = if f.tag.0[2] == 0x06 {
            strip_unknown(&f.value)
        } else {
            f.value.clone()
        };
        out.extend_from_slice(&f.tag.0);
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(&value);
    }
    out
}

/// Replaces the value of the first field of this type, keeping the order.
fn replace_field(data: &[u8], tag: [u8; 4], value: &[u8]) -> Vec<u8> {
    let Ok(tlv) = oxzed::tlv::Tlv::parse(data) else {
        return data.to_vec();
    };
    let mut out = Vec::new();
    for f in &tlv.fields {
        let v: &[u8] = if f.tag.0 == tag { value } else { &f.value };
        out.extend_from_slice(&f.tag.0);
        out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        out.extend_from_slice(v);
    }
    out
}

/// Replaces the value of this type with random bytes, at constant size.
fn randomize_tag(data: &[u8], tag: [u8; 4]) -> Vec<u8> {
    let Ok(tlv) = oxzed::tlv::Tlv::parse(data) else {
        return data.to_vec();
    };
    let mut out = Vec::new();
    for f in &tlv.fields {
        let v = if f.tag.0 == tag {
            let mut r = vec![0u8; f.value.len()];
            getrandom::fill(&mut r).expect("system randomness");
            r
        } else if f.tag.0[2] == 0x06 {
            randomize_tag(&f.value, tag)
        } else {
            f.value.clone()
        };
        out.extend_from_slice(&f.tag.0);
        out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        out.extend_from_slice(&v);
    }
    out
}

fn hex_tag(s: &str) -> [u8; 4] {
    let v = hex::decode(s).expect("TLV type in hexadecimal");
    [v[0], v[1], v[2], v[3]]
}

/// Removes every field of this type, at every level.
fn remove_tag(data: &[u8], tag: [u8; 4]) -> Vec<u8> {
    let Ok(tlv) = oxzed::tlv::Tlv::parse(data) else {
        return data.to_vec();
    };
    let mut out = Vec::new();
    for f in &tlv.fields {
        if f.tag.0 == tag {
            continue;
        }
        let v = if f.tag.0[2] == 0x06 {
            remove_tag(&f.value, tag)
        } else {
            f.value.clone()
        };
        out.extend_from_slice(&f.tag.0);
        out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        out.extend_from_slice(&v);
    }
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: rebuild <source.zed> <output.zed> [flags...], see the source header");
        std::process::exit(2);
    }
    let with_extras = args.iter().any(|a| a == "--with-extras");

    let src = std::path::Path::new(&args[1]);
    let dst = std::path::Path::new(&args[2]);

    let mut container = oxzed::cfb::Container::open(src)?;
    let stream = container.metadata_stream()?;
    let props = oxzed::oleps::parse(&stream)?;

    println!("source properties: {:?}", props.names());

    // --replace-access <old_pw> <new_pw>: replaces the access list with ours,
    // re-wrapping the SAME archive key. The rest of the archive (catalog,
    // streams) remains the official client's: if the result opens, our access
    // generation is correct.
    let replace_access = args.iter().position(|a| a == "--replace-access");

    let strip = args.iter().any(|a| a == "--strip-unknown");
    let reobf = args.iter().any(|a| a == "--reobfuscate");
    let mut ctlfile = props.get("_ctlfile")?.to_vec();
    if reobf {
        let plain = oxzed::meta::deobfuscate_ctlfile(&ctlfile)?;
        ctlfile = oxzed::meta::obfuscate_ctlfile(&plain)?;
        println!(
            "ctlfile re-obfuscated unchanged ({} plaintext bytes)",
            plain.len()
        );
    }
    if let Some(i) = replace_access {
        let old_pw = &args[i + 1];
        let new_pw = &args[i + 2];

        let meta = oxzed::read_metadata(src)?;
        let key = oxzed::extract::unlock(&meta, None, old_pw)?;
        println!("archive key recovered ({} bytes)", key.len());

        let plain = oxzed::meta::deobfuscate_ctlfile(&ctlfile)?;
        let access = oxzed::create::build_password_access(
            oxzed::crypto::Derivation::Pkcs12Sha256,
            "oxidezed",
            new_pw,
            &key,
            0,
            true,
        )?;
        let patched = replace_field(&plain, [0x80, 0x14, 0x06, 0x00], &access);
        println!(
            "accesslist replaced: {} -> {} bytes",
            plain.len(),
            patched.len()
        );
        ctlfile = oxzed::meta::obfuscate_ctlfile(&patched)?;
    }

    // --strip-tag <hex>: removes a single TLV type from the _ctlfile, to find
    // out whether it is required.
    if let Some(i) = args.iter().position(|a| a == "--strip-tag") {
        let want = hex_tag(&args[i + 1]);
        let plain = oxzed::meta::deobfuscate_ctlfile(&ctlfile)?;
        let kept = remove_tag(&plain, want);
        println!(
            "removed {}: {} -> {} bytes",
            args[i + 1],
            plain.len(),
            kept.len()
        );
        ctlfile = oxzed::meta::obfuscate_ctlfile(&kept)?;
    }

    // --randomize-tag <hex>: replaces the value of a type with random bytes,
    // keeping its size. If the archive still opens, the field is not checked.
    if let Some(i) = args.iter().position(|a| a == "--randomize-tag") {
        let want = hex_tag(&args[i + 1]);
        let plain = oxzed::meta::deobfuscate_ctlfile(&ctlfile)?;
        let patched = randomize_tag(&plain, want);
        println!("randomized {}", args[i + 1]);
        ctlfile = oxzed::meta::obfuscate_ctlfile(&patched)?;
    }

    if strip {
        let plain = oxzed::meta::deobfuscate_ctlfile(&ctlfile)?;
        let kept = strip_unknown(&plain);
        println!(
            "ctlfile: {} -> {} bytes after filtering",
            plain.len(),
            kept.len()
        );
        ctlfile = oxzed::meta::obfuscate_ctlfile(&kept)?;
    }
    let mut catalog = props.get("_catalog")?.to_vec();
    // --strip-cat-header: removes the five catalog header fields, to find out
    // whether they are required.
    if args.iter().any(|a| a == "--strip-cat-header") {
        for t in ["80100200", "00120100", "00130100", "00140200", "00150100"] {
            catalog = remove_tag(&catalog, hex_tag(t));
        }
        println!("catalog: header removed");
    }
    // --randomize-cat <hex>: same thing, but in the (unobfuscated) catalog.
    if let Some(i) = args.iter().position(|a| a == "--randomize-cat") {
        catalog = randomize_tag(&catalog, hex_tag(&args[i + 1]));
        println!("catalog: {} randomized", args[i + 1]);
    }
    let seals = props.get("_seals").ok().map(<[u8]>::to_vec);

    // --verbatim-metadata: copy the metadata stream byte for byte instead of
    // rebuilding its OLEPS envelope. Isolates our envelope's layout, which is
    // 24 bytes shorter than the client's for identical properties.
    if args.iter().any(|a| a == "--verbatim-metadata") {
        let mut out = cfb::create(dst)?;
        let paths: Vec<String> = container.stream_paths();
        for path in paths {
            if let Some(data) = container.read_stream(&path)? {
                let rel = path.trim_start_matches('/');
                if let Some((parent, _)) = rel.rsplit_once('/') {
                    if !parent.is_empty() {
                        out.create_storage_all(parent)?;
                    }
                }
                let mut s = out.create_stream(rel)?;
                s.write_all(&data)?;
            }
        }
        out.flush()?;
        println!("wrote {} (every stream verbatim)", dst.display());
        return Ok(());
    }

    let metadata = if with_extras {
        oxzed::oleps::build_with_seals(&ctlfile, &catalog, seals.as_deref())?
    } else {
        oxzed::oleps::build(&ctlfile, &catalog)?
    };

    // Every stream except the metadata one, copied as is.
    //
    // Full **paths**, not base names: the auxiliary property set lives in its
    // own storage, and reading it by base name silently found nothing, which
    // is why earlier rebuilds never copied it at all.
    let paths: Vec<String> = container
        .stream_paths()
        .into_iter()
        .filter(|p| p.trim_start_matches('/') != oxzed::cfb::METADATA_STREAM)
        .collect();

    let mut copied = Vec::new();
    for path in paths {
        let base = path.rsplit('/').next().unwrap_or(&path);
        if !with_extras && base.starts_with('~') {
            println!("skipped (without --with-extras): {path}");
            continue;
        }
        if let Some(data) = container.read_stream(&path)? {
            copied.push((path, data));
        }
    }

    let mut out = cfb::create(dst)?;
    {
        let mut s = out.create_stream(oxzed::cfb::METADATA_STREAM)?;
        s.write_all(&metadata)?;
    }
    for (path, data) in &copied {
        // Recreate the storage the stream lives in, if any.
        if let Some((parent, _)) = path.trim_start_matches('/').rsplit_once('/') {
            if !parent.is_empty() {
                out.create_storage_all(parent)?;
            }
        }
        let mut s = out.create_stream(path.trim_start_matches('/'))?;
        s.write_all(data)?;
    }
    out.flush()?;

    println!(
        "wrote {} ({} streams copied, extras={})",
        dst.display(),
        copied.len(),
        with_extras
    );
    Ok(())
}
