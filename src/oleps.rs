//! Reading and building the OLE property sets (MS-OLEPS) of the metadata
//! stream.
//!
//! Three named properties are looked up there: `_ctlfile`, `_catalog` and,
//! since 2025, `_seals`.
//!
//! **Identifiers are resolved through the dictionary, never hard-coded.**
//! The 2017 reverse-engineered specification puts `_ctlfile` at index 3 and
//! `_catalog` at index 4; an archive produced by ZED! FREE 2025.1 places them
//! at 4 and 5, and adds `_seals` at 6. Reading by index therefore reads the
//! wrong property, which is what breaks `zedie.py` on recent
//! archives.

use std::collections::HashMap;

use crate::error::{Error, Result};

/// "Application blob" property type (`VT_BLOB`).
const VT_BLOB: u32 = 0x0041;
/// Code page meaning "strings are UTF-16LE".
const CP_WINUNICODE: u16 = 1200;

/// Identifier reserved for the name → identifier dictionary.
const PID_DICTIONARY: u32 = 0;
/// Identifier reserved for the code page.
const PID_CODEPAGE: u32 = 1;

/// Named blobs extracted from the metadata stream.
#[derive(Debug, Default)]
pub struct Properties {
    blobs: HashMap<String, Vec<u8>>,
}

impl Properties {
    /// The blob stored under `name`.
    ///
    /// # Errors
    ///
    /// [`Error::MissingProperty`] when the archive does not carry it.
    pub fn get(&self, name: &'static str) -> Result<&[u8]> {
        self.blobs
            .get(name)
            .map(Vec::as_slice)
            .ok_or(Error::MissingProperty(name))
    }

    /// Whether a property of that name is present.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.blobs.contains_key(name)
    }

    /// Names present, sorted, useful to report undocumented additions.
    pub fn names(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.blobs.keys().map(String::as_str).collect();
        v.sort_unstable();
        v
    }
}

fn u16_le(d: &[u8], off: usize) -> Result<u16> {
    d.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| Error::MalformedOleps(format!("u16 read out of bounds at {off}")))
}

fn u32_le(d: &[u8], off: usize) -> Result<u32> {
    d.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| Error::MalformedOleps(format!("u32 read out of bounds at {off}")))
}

/// Parses a `PropertySetStream` and extracts its named blobs.
pub fn parse(data: &[u8]) -> Result<Properties> {
    let byte_order = u16_le(data, 0)?;
    if byte_order != 0xFFFE {
        return Err(Error::MalformedOleps(format!(
            "byte order marker {byte_order:#06x}, expected 0xfffe"
        )));
    }

    let num_sets = u32_le(data, 24)? as usize;
    let mut out = Properties::default();

    for i in 0..num_sets {
        // Header: 28 bytes, then one 20-byte (FMTID, offset) pair per set.
        let off = u32_le(data, 28 + i * 20 + 16)? as usize;
        parse_property_set(data, off, &mut out)?;
    }

    Ok(out)
}

fn parse_property_set(data: &[u8], base: usize, out: &mut Properties) -> Result<()> {
    let num_props = u32_le(data, base + 4)? as usize;

    // Collect the (identifier, offset) pairs once: the dictionary may come
    // after the properties it names.
    // The count comes from the file: it sizes nothing before the reads below
    // have confirmed the entries are really there.
    let mut entries = Vec::new();
    for i in 0..num_props {
        let pid = u32_le(data, base + 8 + i * 8)?;
        let poff = u32_le(data, base + 8 + i * 8 + 4)? as usize;
        entries.push((pid, base + poff));
    }

    let mut codepage = CP_WINUNICODE;
    for &(pid, at) in &entries {
        if pid == PID_CODEPAGE {
            // VT_I2: the type takes 4 bytes, the value follows on 2.
            codepage = u16_le(data, at + 4)?;
        }
    }

    let mut names: HashMap<u32, String> = HashMap::new();
    for &(pid, at) in &entries {
        if pid == PID_DICTIONARY {
            names = parse_dictionary(data, at, codepage)?;
        }
    }

    for &(pid, at) in &entries {
        if pid == PID_DICTIONARY || pid == PID_CODEPAGE {
            continue;
        }
        if u32_le(data, at)? != VT_BLOB {
            continue;
        }
        let len = u32_le(data, at + 4)? as usize;
        let start = at + 8;
        let bytes = data
            .get(start..start + len)
            .ok_or_else(|| {
                Error::MalformedOleps(format!(
                    "VT_BLOB of {len} bytes truncated at offset {start}"
                ))
            })?
            .to_vec();

        // A property without a dictionary entry stays reachable under a
        // fallback name, so that a future addition is visible rather than lost.
        let name = names
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| format!("#{pid}"));
        out.blobs.insert(name, bytes);
    }

    Ok(())
}

fn parse_dictionary(data: &[u8], at: usize, codepage: u16) -> Result<HashMap<u32, String>> {
    // The dictionary has no type field: it starts with its entry count.
    let count = u32_le(data, at)? as usize;
    let mut pos = at + 4;
    // Same caution as for the property count: no allocation sized by the file.
    let mut map = HashMap::new();

    for _ in 0..count {
        let pid = u32_le(data, pos)?;
        let len = u32_le(data, pos + 4)? as usize;
        let name_at = pos + 8;

        // In UTF-16, the length counts characters; otherwise bytes.
        let byte_len = if codepage == CP_WINUNICODE {
            len * 2
        } else {
            len
        };
        let raw = data.get(name_at..name_at + byte_len).ok_or_else(|| {
            Error::MalformedOleps(format!("dictionary name truncated at offset {name_at}"))
        })?;

        let name = if codepage == CP_WINUNICODE {
            crate::tlv::as_utf16(raw)
        } else {
            String::from_utf8_lossy(raw)
                .trim_end_matches('\0')
                .to_string()
        };
        map.insert(pid, name);

        // Each entry is 4-byte aligned.
        let mut step = 8 + byte_len;
        step += (4 - step % 4) % 4;
        pos += step;
    }

    Ok(map)
}

/// Builds a `PropertySetStream` holding `_ctlfile` and `_catalog`.
///
/// The identifiers used (4 and 5) are those of 2025 archives, and the
/// dictionary names them explicitly: it is authoritative when reading, so the
/// choice of numbers only affects resemblance with the original.
pub fn build(ctlfile: &[u8], catalog: &[u8]) -> Result<Vec<u8>> {
    build_with_seals(ctlfile, catalog, None)
}

/// Variant that also emits the `_seals` property of 2025 archives.
///
/// The caller supplies its content already built, see [`crate::seals::build`].
pub fn build_with_seals(ctlfile: &[u8], catalog: &[u8], seals: Option<&[u8]>) -> Result<Vec<u8>> {
    const PID_CTLFILE: u32 = 4;
    const PID_CATALOG: u32 = 5;

    // FMTID observed on archives produced by ZED! FREE 2025.1.
    const FMTID: [u8; 16] = [
        0xff, 0x00, 0x00, 0x00, 0x04, 0x88, 0xa8, 0x4c, 0x88, 0x68, 0x36, 0xf5, 0x9d, 0xef, 0xd1,
        0x4d,
    ];

    const PID_SEALS: u32 = 6;

    let mut names: Vec<(u32, &str)> = vec![(PID_CTLFILE, "_ctlfile"), (PID_CATALOG, "_catalog")];
    if seals.is_some() {
        names.push((PID_SEALS, "_seals"));
    }

    let mut dict = Vec::new();
    dict.extend_from_slice(&(names.len() as u32).to_le_bytes());
    for (pid, name) in names.iter().copied() {
        let utf16: Vec<u8> = name
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        dict.extend_from_slice(&pid.to_le_bytes());
        dict.extend_from_slice(&((utf16.len() / 2) as u32).to_le_bytes());
        dict.extend_from_slice(&utf16);
        while dict.len() % 4 != 0 {
            dict.push(0);
        }
    }

    let mut codepage = Vec::new();
    codepage.extend_from_slice(&0x0002u32.to_le_bytes()); // VT_I2
    codepage.extend_from_slice(&CP_WINUNICODE.to_le_bytes());
    codepage.extend_from_slice(&[0, 0]); // alignment

    let blob = |b: &[u8]| {
        let mut v = Vec::with_capacity(8 + b.len());
        v.extend_from_slice(&VT_BLOB.to_le_bytes());
        v.extend_from_slice(&(b.len() as u32).to_le_bytes());
        v.extend_from_slice(b);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    };
    let ctl_blob = blob(ctlfile);
    let cat_blob = blob(catalog);
    let seal_blob = seals.map(&blob);

    let nprops = 2 + names.len();
    let table = 8 + nprops * 8;
    let off_cp = table;
    let off_dict = off_cp + codepage.len();
    let off_ctl = off_dict + dict.len();
    let off_cat = off_ctl + ctl_blob.len();
    let off_seal = off_cat + cat_blob.len();
    let set_size = off_seal + seal_blob.as_ref().map_or(0, Vec::len);

    let mut set = Vec::with_capacity(set_size);
    set.extend_from_slice(&(set_size as u32).to_le_bytes());
    set.extend_from_slice(&(nprops as u32).to_le_bytes());
    let mut table_entries = vec![
        (PID_CODEPAGE, off_cp),
        (PID_DICTIONARY, off_dict),
        (PID_CTLFILE, off_ctl),
        (PID_CATALOG, off_cat),
    ];
    if seal_blob.is_some() {
        table_entries.push((PID_SEALS, off_seal));
    }
    for (pid, off) in table_entries {
        set.extend_from_slice(&pid.to_le_bytes());
        set.extend_from_slice(&(off as u32).to_le_bytes());
    }
    set.extend_from_slice(&codepage);
    set.extend_from_slice(&dict);
    set.extend_from_slice(&ctl_blob);
    set.extend_from_slice(&cat_blob);
    if let Some(b) = &seal_blob {
        set.extend_from_slice(b);
    }

    let mut out = Vec::with_capacity(48 + set.len());
    out.extend_from_slice(&0xFFFEu16.to_le_bytes()); // byte order
    out.extend_from_slice(&0u16.to_le_bytes()); // version
    out.extend_from_slice(&0x0002_0005u32.to_le_bytes()); // system identifier
    out.extend_from_slice(&[0u8; 16]); // CLSID
    out.extend_from_slice(&1u32.to_le_bytes()); // a single property set
    out.extend_from_slice(&FMTID);
    out.extend_from_slice(&48u32.to_le_bytes());
    out.extend_from_slice(&set);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal OLEPS stream: a dictionary and one named `VT_BLOB`.
    fn build_stream(name: &str, pid: u32, payload: &[u8]) -> Vec<u8> {
        let mut set = Vec::new();
        // Size and NumProperties, filled in afterwards.
        set.extend_from_slice(&0u32.to_le_bytes());
        set.extend_from_slice(&3u32.to_le_bytes());

        let table_len = 8 + 3 * 8;
        let mut body = Vec::new();

        let cp_off = table_len;
        body.extend_from_slice(&0x0002u32.to_le_bytes()); // VT_I2
        body.extend_from_slice(&CP_WINUNICODE.to_le_bytes());
        body.extend_from_slice(&[0, 0]); // alignment

        let dict_off = table_len + body.len();
        let utf16: Vec<u8> = format!("{name}\0")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        body.extend_from_slice(&1u32.to_le_bytes()); // one entry
        body.extend_from_slice(&pid.to_le_bytes());
        body.extend_from_slice(&((utf16.len() / 2) as u32).to_le_bytes());
        body.extend_from_slice(&utf16);
        while body.len() % 4 != 0 {
            body.push(0);
        }

        let blob_off = table_len + body.len();
        body.extend_from_slice(&VT_BLOB.to_le_bytes());
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(payload);

        for (p, o) in [
            (PID_CODEPAGE, cp_off),
            (PID_DICTIONARY, dict_off),
            (pid, blob_off),
        ] {
            set.extend_from_slice(&p.to_le_bytes());
            set.extend_from_slice(&(o as u32).to_le_bytes());
        }
        set.extend_from_slice(&body);

        let mut out = Vec::new();
        out.extend_from_slice(&0xFFFEu16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 16]); // FMTID
        out.extend_from_slice(&48u32.to_le_bytes());
        out.extend_from_slice(&set);
        out
    }

    #[test]
    fn resolves_the_name_through_the_dictionary() {
        // Identifier 5 matches no index of the 2017 spec: that is the whole
        // point of going through the dictionary.
        let stream = build_stream("_catalog", 5, b"payload");
        let props = parse(&stream).expect("valid OLEPS stream");
        assert_eq!(props.get("_catalog").unwrap(), b"payload");
        assert_eq!(props.names(), vec!["_catalog"]);
    }

    #[test]
    fn wrong_byte_order_rejected() {
        let mut stream = build_stream("_ctlfile", 4, b"x");
        stream[0] = 0;
        stream[1] = 0;
        assert!(matches!(parse(&stream), Err(Error::MalformedOleps(_))));
    }
}
