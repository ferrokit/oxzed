//! The error type of the library.

use std::io;

/// Everything reading, creating or modifying a `.zed` archive can fail on.
///
/// The variants deliberately separate "this is not the right format", "the
/// format is known but its version is not" and "the structure is corrupt",
/// because the user does not react the same way to each.
///
/// New variants may be added in a minor version: match with a wildcard arm.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The file could not be read or written.
    #[error(transparent)]
    Io(#[from] io::Error),

    /// The file is not an MS-CFB container, or is a damaged one.
    #[error("this file is not a valid MS-CFB container: {0}")]
    NotCfb(io::Error),

    /// The container holds no metadata stream: it is not a `.zed` archive.
    #[error("metadata stream missing: not a .zed archive (or the format has changed)")]
    MissingMetadataStream,

    /// The metadata lacks a property every archive carries.
    #[error("OLEPS property {0:?} missing from the metadata")]
    MissingProperty(&'static str),

    /// The OLEPS property set does not parse.
    #[error("malformed OLEPS metadata: {0}")]
    MalformedOleps(String),

    /// A TLV sequence does not parse.
    #[error("malformed TLV structure: {0}")]
    MalformedTlv(String),

    /// Data that is not what the format requires at that place: a ciphertext
    /// of the wrong length, a wrong padding, an identifier of the wrong size.
    #[error("damaged archive: {0}")]
    Damaged(String),

    /// The obfuscation envelope of the `_ctlfile` is not the expected one.
    #[error("invalid _ctlfile header: {0}")]
    MalformedCtlfile(String),

    /// The field exists but its size does not match the expected type.
    #[error("field {field} has an unexpected size: {len} bytes (expected {expected})")]
    BadFieldSize {
        /// The field's name.
        field: &'static str,
        /// The size found, in bytes.
        len: usize,
        /// The size or sizes the format allows.
        expected: &'static str,
    },

    /// A field holds a code oxzed does not know: most likely a newer format.
    #[error("unsupported value for {field}: {value}, unknown format version")]
    UnsupportedValue {
        /// The field's name.
        field: &'static str,
        /// The code found.
        value: u32,
    },

    /// A field the operation needs is absent.
    #[error("required field missing: {0}")]
    MissingField(&'static str),

    /// Kept distinct from an unsupported format: this is the most likely error
    /// and the user must be able to recognise it immediately.
    #[error("wrong password")]
    WrongPassword,

    /// No access entry carries this login.
    #[error("no access entry for user {0:?} in this archive")]
    NoSuchUser(String),

    /// Several password entries exist and no login was given. Holds every
    /// login of the archive.
    #[error("several password access entries ({}): one must be named", printable_list(.0))]
    AmbiguousUser(Vec<String>),

    /// The access exists but cannot be used, such as one by RSA certificate.
    #[error("unsupported access method: {0}")]
    UnsupportedAccess(String),

    /// A stream the catalog refers to is not in the container.
    #[error("stream {0} missing from the container")]
    MissingStream(String),

    /// The system gave no random bytes: nothing is written with weak keys.
    #[error("random number generator unavailable: {0}")]
    Rng(String),

    /// An entry name that would allow writing outside the target directory.
    #[error("dangerous file name in the archive ({reason}): {name:?}")]
    UnsafeFilename {
        /// The name as the archive stores it.
        name: String,
        /// What is wrong with it.
        reason: String,
    },

    /// An entry names a parent directory the catalog does not hold.
    #[error("orphan entry: its parent directory {0} does not exist")]
    OrphanEntry(String),

    /// Directories contain one another in a loop.
    #[error("cycle in the directory hierarchy")]
    HierarchyCycle,

    /// Two catalog entries share an identifier, or a directory carries the
    /// identifier reserved for the root: the hierarchy is ambiguous.
    #[error("invalid entry identifier in the catalog: {0}")]
    InvalidEntryId(String),

    /// A name `create` or `add` was given that no reader could extract.
    #[error("{name:?} cannot be stored in an archive: {reason}")]
    UnusableName {
        /// The name that was given.
        name: String,
        /// What is wrong with it.
        reason: String,
    },

    /// A login that is empty or holds a control character.
    #[error("invalid login {0:?}: {1}")]
    BadLogin(String, &'static str),

    /// Two entries would land on the same path.
    #[error("two entries are named {0:?} in the same directory")]
    DuplicateName(String),

    /// No file of the archive carries this name.
    #[error("no file named {0:?} in this archive")]
    NoSuchFile(String),

    /// A file was expected and the name is a directory's.
    #[error("{0:?} is a directory, not a file")]
    IsDirectory(String),

    /// An access entry already carries this login.
    #[error("an access entry named {0:?} already exists in this archive")]
    UserExists(String),

    /// An access cannot remove itself: the archive could be left with none.
    #[error("{0:?} is the access that opened the archive; open it with another one to remove it")]
    RemovingOwnAccess(String),

    /// The archive's policy marks this access as one that must stay.
    #[error("{0:?} is a mandatory access and cannot be removed")]
    MandatoryAccess(String),

    /// Another process is modifying the archive, or has just replaced it:
    /// the same call can succeed once that one is done.
    #[error("this archive is being modified by another process")]
    Locked,

    /// The destination exists and was not to be replaced.
    #[error("{} already exists", .0.display())]
    AlreadyExists(std::path::PathBuf),

    /// The destination is read-only: replacing it would get past the flag.
    #[error("{} is read-only", .0.display())]
    ReadOnly(std::path::PathBuf),

    /// Directories are nested deeper than any real archive: the catalog is
    /// hostile or damaged.
    #[error("directories nested more than {0} levels deep")]
    HierarchyTooDeep(usize),

    /// The archive cannot be modified without losing or breaking something.
    #[error("this archive cannot be modified: {0}")]
    NotEditable(String),

    /// A modified archive did not pass the check made before it replaces the
    /// original, which is therefore left as it was.
    #[error("the modified archive failed its own check ({0}); the original is untouched")]
    EditCheck(String),

    /// The decrypted stream is not valid zlib, or inflates past the size the
    /// catalog declares.
    #[error("zlib decompression: {0}")]
    Decompression(String),

    /// A file's stored stream was modified after the archive was sealed.
    #[error(
        "{0:?}: the stored stream does not match its seal; the archive was modified after its creation"
    )]
    SealMismatch(String),

    /// The archive is not as its last writer sealed it, and a change would
    /// seal it anew: it is left as it was.
    #[error("the archive was modified after it was last sealed ({0}); it is left as it was")]
    Altered(crate::seals::Defect),

    /// The archive has no seal key, so nothing in it can be checked: it is
    /// older than the seals, or the key was removed, which takes no password.
    #[error("the archive has no seal key: nothing tells it from one that was modified")]
    NoSealKey,

    /// A file did not decrypt to the size the catalog declares.
    #[error("{name:?}: {got} bytes decrypted, {declared} declared by the catalog")]
    SizeMismatch {
        /// The file's real name.
        name: String,
        /// The size obtained.
        got: u64,
        /// The size the catalog declares.
        declared: u64,
    },
}

/// The result of every fallible function of the library.
pub type Result<T> = std::result::Result<T, Error>;

/// Logins come from the archive: their control characters must not reach the
/// terminal through an error message.
fn printable_list(logins: &[String]) -> String {
    logins
        .iter()
        .map(|l| {
            l.chars()
                .map(|c| if c.is_control() { '\u{00b7}' } else { c })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(", ")
}
