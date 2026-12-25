//! Applies byte patches to an archive, then recomputes the `_catalog` seal
//! pair and the seal stream root digest, so that the client's reaction tells
//! what the patched bytes are checked against, not that the seals went stale.
//!
//! usage: reseal <in.zed> <out.zed> <password> <findhex>=<replacehex>...
//!
//! Each `findhex` must occur exactly once in the file and keep its length.

use oxzed::crypto::mac::hmac_sha256;
use sha2::{Digest, Sha256};

fn locate(hay: &[u8], needle: &[u8]) -> Result<usize, String> {
    let hits: Vec<usize> = hay
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [one] => Ok(*one),
        other => Err(format!(
            "{} occurrences of {}",
            other.len(),
            hex::encode(needle)
        )),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 5 {
        return Err("usage: reseal <in.zed> <out.zed> <password> <findhex>=<replacehex>...".into());
    }
    let path = std::path::Path::new(&a[1]);
    let meta = oxzed::read_metadata(path)?;
    let key = oxzed::extract::unlock(&meta, None, &a[3])?;
    let mut c = oxzed::cfb::Container::open(path)?;
    let props = oxzed::oleps::parse(&c.metadata_stream()?)?;
    let plain = oxzed::meta::deobfuscate_ctlfile(props.get("_ctlfile")?)?;
    let seal_key = oxzed::seals::seal_key(&plain, &key)?;
    let mut catalog = props.get("_catalog")?.to_vec();
    drop(c);

    let mut file = std::fs::read(path)?;
    let (old_sha, old_mac) = oxzed::seals::pair(&seal_key, &catalog);
    for p in &a[4..] {
        let (f, r) = p.split_once('=').ok_or("patch must be find=replace")?;
        let (f, r) = (hex::decode(f)?, hex::decode(r)?);
        if f.len() != r.len() {
            return Err("a patch must keep its length".into());
        }
        let at = locate(&file, &f)?;
        file[at..at + r.len()].copy_from_slice(&r);
        if let Ok(at) = locate(&catalog, &f) {
            catalog[at..at + r.len()].copy_from_slice(&r);
        }
    }
    let new_sha: [u8; 32] = Sha256::digest(&catalog).into();
    if new_sha != old_sha {
        let at = locate(&file, &old_sha)?;
        file[at..at + 32].copy_from_slice(&new_sha);
        let at = locate(&file, &old_mac)?;
        file[at..at + 32].copy_from_slice(&hmac_sha256(&seal_key, &new_sha));
        println!("catalog seal pair recomputed");
    }
    let at = oxzed::seals::find_payload(&file)?;
    let root = oxzed::seals::root_digest(&file, at, &seal_key)?;
    file[at + 116..at + 148].copy_from_slice(&root);
    std::fs::write(&a[2], &file)?;
    println!("written {}", a[2]);
    Ok(())
}
