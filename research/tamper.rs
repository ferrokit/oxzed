//! Changes an archive the way someone who holds none of its passwords can,
//! to see what the client and oxzed then say of it.
//!
//! usage: tamper <archive.zed> <change>
//!
//!   byte <offset>   flips one bit of the file; a negative offset counts
//!                   from the end
//!   seal-filler     flips one bit of the seal stream, after its payload
//!   seal-key        takes the seal key out of `_ctlfile`
//!   access-field    takes the salt out of every password access
//!
//! The last two write the container anew: `_ctlfile` is only protected by a
//! key every archive shares, and the container is an ordinary compound file.
//! They are the changes the tests make, from `tests/tamper`.

#[path = "../tests/tamper/mod.rs"]
mod tamper;

const USAGE: &str =
    "usage: tamper <archive.zed> byte <offset> | seal-filler | seal-key | access-field";

fn flip(path: &std::path::Path, at: usize) -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = std::fs::read(path)?;
    let len = raw.len();
    let byte = raw
        .get_mut(at)
        .ok_or(format!("offset {at} is past the {len} bytes of the file"))?;
    *byte ^= 1;
    std::fs::write(path, raw)?;
    println!("one bit flipped at offset {at} of {len}");
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().collect();
    let (Some(path), Some(change)) = (a.get(1), a.get(2)) else {
        return Err(USAGE.into());
    };
    let path = std::path::Path::new(path);
    match change.as_str() {
        "byte" => {
            let offset: i64 = a.get(3).ok_or(USAGE)?.parse()?;
            let len = std::fs::metadata(path)?.len() as i64;
            let at = if offset < 0 { len + offset } else { offset };
            flip(path, usize::try_from(at)?)?;
        }
        "seal-filler" => {
            let raw = std::fs::read(path)?;
            let at = oxzed::seals::find_payload(&raw)?;
            flip(path, at + oxzed::seals::PAYLOAD_LEN + 4)?;
        }
        "seal-key" => {
            tamper::rewrite_ctlfile(path, |ctlfile| {
                ctlfile.fields.retain(|f| f.tag != tamper::SEAL_KEY_BLOCK);
            });
            println!("seal key taken out, container written anew");
        }
        "access-field" => {
            tamper::rewrite_ctlfile(path, |ctlfile| {
                tamper::drop_from_accesses(ctlfile, tamper::PBE_SALT);
            });
            println!("salt taken out of every access, container written anew");
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
