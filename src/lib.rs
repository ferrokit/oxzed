//! Read, create and modify `.zed` encrypted archives, the format of Prim'X
//! ZED!.
//!
//! An interoperability library: it does what the official client does with a
//! secret its user holds. It bypasses nothing: every content goes through the
//! password.
//!
//! # Reading
//!
//! [`Archive`] opens a file and shows what anyone can read; unlocking it with
//! a password gives the real names and the contents.
//!
//! ```
//! use oxzed::create::{create, Input};
//! use oxzed::Archive;
//!
//! # fn main() -> oxzed::Result<()> {
//! # let dir = std::env::temp_dir().join(format!("oxzed-doc-lib-{}", std::process::id()));
//! # std::fs::create_dir_all(&dir)?;
//! # let path = dir.join("secret.zed");
//! create(&path, "alice", "the password", &[Input::new("notes.txt", b"hello".to_vec())])?;
//!
//! let archive = Archive::open(&path)?;
//! assert_eq!(archive.accesses()[0].login, "alice");
//!
//! let mut unlocked = archive.unlock(Some("alice"), "the password")?;
//! for item in unlocked.items()? {
//!     assert_eq!(item.name(), "notes.txt");
//!     assert_eq!(unlocked.read(&item)?, b"hello");
//! }
//! # std::fs::remove_dir_all(&dir)?;
//! # Ok(())
//! # }
//! ```
//!
//! # Writing
//!
//! - [`create`] writes a new archive: [`create::create`] with the defaults,
//!   [`create::create_with`] to choose the key size and the password
//!   derivation.
//! - [`edit`] modifies an existing one: add and remove files, add and remove
//!   accesses, change a password. The new archive is written beside the
//!   original and checked before it replaces it.
//!
//! What is written is accepted by ZED! FREE 2025.1.14 and 2026.3.6 without
//! the alteration warning: the integrity seals are the ones the client
//! computes.
//!
//! # The format itself
//!
//! The other modules are the format, layer by layer, for programs that need
//! more than files: [`cfb`] and [`oleps`] for the container, [`tlv`] and
//! [`meta`] for the metadata, [`crypto`] and [`extract`] for the encryption,
//! [`seals`] for the integrity seals. The documentation site describes each
//! structure and how it was established.
//!
//! # Stability
//!
//! [`Archive`], [`create`], [`edit`] and [`Error`] are the interface the
//! version number speaks for: they change incompatibly only with a new major
//! version. The format modules follow what is known of the format, which is
//! still being established: a structure can gain a field, or a function a
//! parameter, in a minor version, and the changelog says so.
//!
//! # What is not supported
//!
//! Access by RSA certificate is listed but cannot open an archive, and
//! directories are read but not created. Everything is held in memory:
//! creating takes about four times the total size of the inputs, modifying
//! about three times the size of the archive.
//!
//! # Features
//!
//! `cli`, on by default, builds the `oxzed` command-line tool and brings its
//! dependencies. A program that only uses the library can depend on oxzed
//! with `default-features = false`.

pub mod archive;
mod atomic;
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

pub use archive::{Archive, Contents, Item, Unlocked};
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
///
/// # Errors
///
/// [`Error::Io`] when the file cannot be read, [`Error::NotCfb`] and
/// [`Error::MissingMetadataStream`] when it is not a `.zed` archive, and the
/// `Malformed` errors when its metadata are damaged.
pub fn read_metadata(path: impl AsRef<Path>) -> Result<meta::Metadata> {
    let mut container = cfb::Container::open(path.as_ref())?;
    let stream = container.metadata_stream()?;
    let props = oleps::parse(&stream)?;

    let ctlfile = meta::deobfuscate_ctlfile(props.get("_ctlfile")?)?;
    let catalog = props.get("_catalog")?.to_vec();
    let names = props.names().into_iter().map(str::to_string).collect();

    meta::parse(&ctlfile, &catalog, names)
}
