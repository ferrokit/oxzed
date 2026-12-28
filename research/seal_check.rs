//! Checks an archive's seal stream root digest against the formula oxzed
//! implements. On an archive written by the client, this is the comparison
//! that tells whether the formula is the client's own.
//!
//! usage: `seal_check` <archive.zed> <password> [login]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().collect();
    let path = std::path::Path::new(
        a.get(1)
            .ok_or("usage: seal_check <archive.zed> <password> [login]")?,
    );
    let password = a
        .get(2)
        .ok_or("usage: seal_check <archive.zed> <password> [login]")?;

    let meta = oxzed::read_metadata(path)?;
    let key = oxzed::extract::unlock(&meta, a.get(3).map(String::as_str), password)?;
    let mut c = oxzed::cfb::Container::open(path)?;
    let props = oxzed::oleps::parse(&c.metadata_stream()?)?;
    let plain = oxzed::meta::deobfuscate_ctlfile(props.get("_ctlfile")?)?;
    let seal_key = oxzed::seals::seal_key(&plain, &key)?;
    drop(c);

    let file = std::fs::read(path)?;
    let at = oxzed::seals::find_payload(&file)?;
    let stored = &file[at + 116..at + 148];
    let computed = oxzed::seals::root_digest(&file, at, &seal_key)?;
    let segments = file.len().div_ceil(oxzed::seals::SEGMENT_SIZE);
    println!(
        "{} bytes, {segments} segment(s), payload at {at}",
        file.len()
    );
    println!("stored   {}", hex(stored));
    println!("computed {}", hex(&computed));
    if stored == computed {
        println!("MATCH");
        Ok(())
    } else {
        Err("root digest mismatch".into())
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
