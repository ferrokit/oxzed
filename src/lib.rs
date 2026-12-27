//! Reading and writing encrypted `.zed` archives (Prim'X ZED!).

#![forbid(unsafe_code)]

pub mod cfb;
pub mod create;
pub mod crypto;
pub mod edit;
pub mod error;
pub mod extract;
pub mod meta;
pub mod oleps;
pub mod seals;
pub mod tlv;

use std::path::Path;

pub use error::{Error, Result};

/// OLEPS property names oxzed reads: the two of the 2017 specification and
/// `_seals`, which later clients added. Any other name is reported to the
/// user rather than ignored.
pub const KNOWN_PROPERTIES: [&str; 3] = ["_ctlfile", "_catalog", "_seals"];

/// Opens an archive and reads all the metadata available **without a
/// password**.
///
/// The `_ctlfile` is only protected by a published static key, and the
/// `_catalog` is not encrypted at all. Only the *real* file names are, with the
/// archive key: they require the password. The catalog does, however, expose
/// `filename_halfanon` in clear text.
pub fn read_metadata(path: &Path) -> Result<meta::Metadata> {
    let mut container = cfb::Container::open(path)?;
    let stream = container.metadata_stream()?;
    let props = oleps::parse(&stream)?;

    let ctlfile = meta::deobfuscate_ctlfile(props.get("_ctlfile")?)?;
    let catalog = props.get("_catalog")?.to_vec();
    let names = props.names().into_iter().map(str::to_string).collect();

    meta::parse(&ctlfile, &catalog, names)
}
