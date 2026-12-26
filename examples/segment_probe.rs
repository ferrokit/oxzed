//! Probe: rewrites the seal stream of an oxzed archive larger than 1 MiB
//! under one hypothesis about multi-segment sealing, for the client to judge.
//!
//! usage: segment_probe <in.zed> <out.zed> <password> <layout:A|B> <mask:new|148> <count:1|n> <msg:date|idx|plain>

use sha2::{Digest, Sha256};

use oxzed::crypto::mac::hmac_sha256;

const SEG: usize = 0x0010_0000;

fn field(tag: [u8; 4], value: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn payload(date: &[u8], roots: &[[u8; 32]], layout: &str, count: u32) -> Vec<u8> {
    let mut params = Vec::new();
    params.extend(field([0x80, 0x21, 0x02, 0x00], &1u32.to_be_bytes()));
    params.extend(field([0x80, 0x22, 0x02, 0x00], &(SEG as u32).to_be_bytes()));
    params.extend(field([0x80, 0x23, 0x02, 0x00], &2u32.to_be_bytes()));

    let mut records = field([0x80, 0x10, 0x02, 0x00], &1u32.to_be_bytes());
    if layout == "A" {
        let mut all = Vec::new();
        for r in roots {
            all.extend(field([0x80, 0x30, 0x05, 0x00], r));
        }
        records.extend(field([0x80, 0x12, 0x06, 0x00], &all));
    } else {
        for r in roots {
            records.extend(field(
                [0x80, 0x12, 0x06, 0x00],
                &field([0x80, 0x30, 0x05, 0x00], r),
            ));
        }
    }

    let mut p = field([0x80, 0x10, 0x02, 0x00], &1u32.to_be_bytes());
    p.extend(field([0x80, 0x11, 0x05, 0x00], date));
    p.extend(field([0x80, 0x12, 0x06, 0x00], &params));
    p.extend(field([0x80, 0x13, 0x06, 0x00], &records));

    let mut out = count.to_le_bytes().to_vec();
    out.extend_from_slice(&(p.len() as u32).to_le_bytes());
    out.extend(p);
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().collect();
    let (input, output, password) = (&a[1], &a[2], &a[3]);
    let (layout, mask, count, msg) = (a[4].as_str(), a[5].as_str(), a[6].as_str(), a[7].as_str());

    let path = std::path::Path::new(input);
    let meta = oxzed::read_metadata(path)?;
    let key = oxzed::extract::unlock(&meta, None, password)?;
    let mut c = oxzed::cfb::Container::open(path)?;
    let props = oxzed::oleps::parse(&c.metadata_stream()?)?;
    let plain = oxzed::meta::deobfuscate_ctlfile(props.get("_ctlfile")?)?;
    let seal_key = oxzed::seals::seal_key(&plain, &key)?;
    drop(c);

    let mut file = std::fs::read(path)?;
    let at = oxzed::seals::find_payload(&file)?;
    let date: [u8; 8] = file[at + 28..at + 36].try_into()?;
    let n = file.len().div_ceil(SEG);

    if layout == "S" {
        // Single stored root, payload untouched: only its derivation varies.
        let mut masked = file.clone();
        masked[at..at + 148].fill(0xa5);
        let leaves: Vec<Vec<u8>> = masked
            .chunks(SEG)
            .map(|s| Sha256::digest(s).to_vec())
            .collect();
        let cat = leaves.concat();
        let with_date = |mut v: Vec<u8>| {
            v.extend_from_slice(&date);
            v
        };
        let root = match msg {
            // hash of the concatenated leaves, then the usual HMAC
            "t1" => hmac_sha256(&seal_key, &with_date(Sha256::digest(&cat).to_vec())),
            // leaves concatenated straight into the HMAC
            "t2" => hmac_sha256(&seal_key, &with_date(cat.clone())),
            // per-leaf HMAC with date, then HMAC of those
            "t3" => {
                let l: Vec<u8> = leaves
                    .iter()
                    .flat_map(|h| hmac_sha256(&seal_key, &with_date(h.clone())))
                    .collect();
                hmac_sha256(&seal_key, &l)
            }
            "t4" => {
                let l: Vec<u8> = leaves
                    .iter()
                    .flat_map(|h| hmac_sha256(&seal_key, &with_date(h.clone())))
                    .collect();
                hmac_sha256(&seal_key, &with_date(l))
            }
            // only the first segment is covered
            "t5" => hmac_sha256(&seal_key, &with_date(leaves[0].clone())),
            // only the last
            "t6" => hmac_sha256(&seal_key, &with_date(leaves[n - 1].clone())),
            _ => return Err("unknown".into()),
        };
        file[at + 116..at + 148].copy_from_slice(&root);
        std::fs::write(output, &file)?;
        eprintln!("{n} segments, single root, {msg}");
        return Ok(());
    }

    let zero = vec![[0u8; 32]; n];
    let count_v = if count == "n" { n as u32 } else { 1 };
    let shape = payload(&date, &zero, layout, count_v);
    let mask_len = if mask == "new" { shape.len() } else { 148 };

    // The payload goes in first, so that whatever the mask leaves visible is
    // what the client will read back.
    file[at..at + shape.len()].copy_from_slice(&shape);
    let mut masked = file.clone();
    masked[at..at + mask_len].fill(0xa5);

    let mut roots = Vec::new();
    for (i, seg) in masked.chunks(SEG).enumerate() {
        let sha = Sha256::digest(seg);
        let mut m = sha.to_vec();
        match msg {
            "date" => m.extend_from_slice(&date),
            "idx" => {
                m.extend_from_slice(&date);
                m.extend_from_slice(&(i as u32).to_be_bytes());
            }
            _ => {}
        }
        roots.push(hmac_sha256(&seal_key, &m));
    }
    let done = payload(&date, &roots, layout, count_v);
    file[at..at + done.len()].copy_from_slice(&done);
    std::fs::write(output, &file)?;
    eprintln!(
        "{n} segments, payload {} bytes, mask {mask_len}",
        done.len()
    );
    Ok(())
}
