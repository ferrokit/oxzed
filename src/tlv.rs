//! Parser and encoder for the ZED! TLV format.
//!
//! Each field is: Type (4 bytes) · Length (uint32be, 4 bytes) · Value.
//! The type is handled as four opaque bytes, never as an integer: the
//! specification refers to types by their hexadecimal spelling (`80110600`),
//! and some start with `00`, which makes any numeric conversion a source of
//! confusion.

use crate::error::{Error, Result};

/// Type of a TLV field, as the specification writes it (4 bytes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag(pub [u8; 4]);

impl Tag {
    /// A tag from its four bytes, in file order.
    #[must_use]
    pub const fn new(b: [u8; 4]) -> Self {
        Tag(b)
    }
}

impl std::fmt::Debug for Tag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl std::fmt::Display for Tag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

/// A raw TLV field: its type and its uninterpreted value.
#[derive(Debug, Clone)]
pub struct Field {
    /// The field's type.
    pub tag: Tag,
    /// The field's bytes, uninterpreted.
    pub value: Vec<u8>,
}

/// A sequence of TLV fields.
///
/// Fields are kept in file order and may repeat (`fileprops` and
/// `passworduser` form lists that way), so we keep a `Vec` rather than a map.
#[derive(Debug, Clone, Default)]
pub struct Tlv {
    /// The fields, in file order.
    pub fields: Vec<Field>,
}

impl Tlv {
    /// Splits a sequence of TLV fields.
    ///
    /// Any field whose declared length overruns the buffer is an error: better
    /// to reject the archive than to silently deliver truncated metadata.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut fields = Vec::new();
        let mut pos = 0usize;

        while pos < data.len() {
            // A remainder shorter than 8 bytes is not a field: some structures
            // are completed with zero padding.
            if data.len() - pos < 8 {
                if data[pos..].iter().all(|&b| b == 0) {
                    break;
                }
                return Err(Error::MalformedTlv(format!(
                    "{} non-zero trailing bytes at offset {pos}",
                    data.len() - pos
                )));
            }

            let mut tag = [0u8; 4];
            tag.copy_from_slice(&data[pos..pos + 4]);
            let len =
                u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                    as usize;
            pos += 8;

            let end = pos.checked_add(len).ok_or_else(|| {
                Error::MalformedTlv(format!("length {len} overflows at offset {pos}"))
            })?;
            if end > data.len() {
                return Err(Error::MalformedTlv(format!(
                    "field {} declares {len} bytes, only {} remain",
                    Tag(tag),
                    data.len() - pos
                )));
            }

            fields.push(Field {
                tag: Tag(tag),
                value: data[pos..end].to_vec(),
            });
            pos = end;
        }

        Ok(Tlv { fields })
    }

    /// Encodes the fields back, in order. The inverse of [`Tlv::parse`], up
    /// to the zero padding some structures end with, which is not kept.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for f in &self.fields {
            push_field(&mut out, f.tag, &f.value);
        }
        out
    }

    /// First value with this type, if any.
    #[must_use]
    pub fn get(&self, tag: Tag) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|f| f.tag == tag)
            .map(|f| f.value.as_slice())
    }

    /// All values with this type, in file order.
    pub fn get_all(&self, tag: Tag) -> impl Iterator<Item = &[u8]> {
        self.fields
            .iter()
            .filter(move |f| f.tag == tag)
            .map(|f| f.value.as_slice())
    }

    /// Nested TLV structure with this type.
    pub fn get_sub(&self, tag: Tag) -> Result<Option<Tlv>> {
        match self.get(tag) {
            Some(v) => Ok(Some(Tlv::parse(v)?)),
            None => Ok(None),
        }
    }

    /// All nested structures with this type.
    pub fn get_all_sub(&self, tag: Tag) -> Result<Vec<Tlv>> {
        self.get_all(tag).map(Tlv::parse).collect()
    }
}

/// Encodes one field: its type, its length, its value.
#[must_use]
pub fn field(tag: Tag, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + value.len());
    push_field(&mut out, tag, value);
    out
}

fn push_field(out: &mut Vec<u8>, tag: Tag, value: &[u8]) {
    out.extend_from_slice(&tag.0);
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

/// 4-byte big-endian integer.
pub fn as_u32(field: &'static str, v: &[u8]) -> Result<u32> {
    match v.len() {
        4 => Ok(u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
        n => Err(Error::BadFieldSize {
            field,
            len: n,
            expected: "4 (uint32be)",
        }),
    }
}

/// 8-byte little-endian integer.
///
/// The specification explicitly notes that `file_size` is little-endian,
/// unlike the 4-byte integers: this is not a copying mistake.
pub fn as_u64_le(field: &'static str, v: &[u8]) -> Result<u64> {
    match v.len() {
        8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(v);
            Ok(u64::from_le_bytes(b))
        }
        n => Err(Error::BadFieldSize {
            field,
            len: n,
            expected: "8 (uint64le)",
        }),
    }
}

/// UTF-16LE string, with trailing NULs removed.
///
/// Unpaired bytes or invalid surrogates are replaced rather than rejected: an
/// odd name must not prevent listing an archive.
pub fn as_utf16(v: &[u8]) -> String {
    let units: Vec<u16> = v
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

/// Windows FILETIME: hundreds of nanoseconds since January 1, 1601 (UTC).
///
/// Returned as Unix seconds to stay independent of any date library. Returns
/// `None` if the value is outside the representable range.
#[must_use]
pub fn filetime_to_unix(v: &[u8]) -> Option<i64> {
    // 11,644,473,600 s separate the FILETIME epoch (1601) from the Unix epoch (1970).
    const EPOCH_DELTA: i64 = 11_644_473_600;
    if v.len() != 8 {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(v);
    let ticks = u64::from_le_bytes(b);
    i64::try_from(ticks / 10_000_000)
        .ok()
        .map(|s| s - EPOCH_DELTA)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_two_fields() {
        // tag 80110600, len 4, value 00000002; then tag 00230400, len 2.
        let raw = hex_literal(&[
            "80110600", "00000004", "00000002", "00230400", "00000002", "4100",
        ]);
        let tlv = Tlv::parse(&raw).expect("well-formed TLV");
        assert_eq!(tlv.fields.len(), 2);
        assert_eq!(
            tlv.get(Tag::new([0x80, 0x11, 0x06, 0x00])),
            Some(&[0, 0, 0, 2][..])
        );
        assert_eq!(
            as_utf16(tlv.get(Tag::new([0x00, 0x23, 0x04, 0x00])).unwrap()),
            "A"
        );
    }

    #[test]
    fn overflowing_length_is_rejected() {
        let raw = hex_literal(&["80110600", "000000ff", "0011"]);
        assert!(matches!(Tlv::parse(&raw), Err(Error::MalformedTlv(_))));
    }

    #[test]
    fn zero_padding_tolerated() {
        let raw = hex_literal(&["80110600", "00000001", "07", "000000"]);
        let tlv = Tlv::parse(&raw).expect("zero padding must be accepted");
        assert_eq!(tlv.fields.len(), 1);
    }

    #[test]
    fn non_zero_remainder_rejected() {
        let raw = hex_literal(&["80110600", "00000001", "07", "0000ff"]);
        assert!(Tlv::parse(&raw).is_err());
    }

    #[test]
    fn known_filetime() {
        // 1601-01-01T00:00:00Z + 11644473600 s = Unix epoch.
        let ticks = 11_644_473_600u64 * 10_000_000;
        assert_eq!(filetime_to_unix(&ticks.to_le_bytes()), Some(0));
    }

    fn hex_literal(parts: &[&str]) -> Vec<u8> {
        let joined: String = parts.concat();
        hex::decode(joined).expect("valid hexadecimal test literal")
    }
}
