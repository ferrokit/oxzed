use std::io;

/// Errors raised while reading a `.zed` archive.
///
/// The variants deliberately separate "this is not the right format", "the
/// format is known but its version is not" and "the structure is corrupt",
/// because the user does not react the same way to each.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),

    #[error("this file is not a valid MS-CFB container: {0}")]
    NotCfb(io::Error),

    #[error("metadata stream missing: not a .zed archive (or the format has changed)")]
    MissingMetadataStream,

    #[error("OLEPS property {0:?} missing from the metadata")]
    MissingProperty(&'static str),

    #[error("malformed OLEPS metadata: {0}")]
    MalformedOleps(String),

    #[error("malformed TLV structure: {0}")]
    MalformedTlv(String),

    #[error("invalid _ctlfile header: {0}")]
    MalformedCtlfile(String),

    /// The field exists but its size does not match the expected type.
    #[error("field {field} has an unexpected size: {len} bytes (expected {expected})")]
    BadFieldSize {
        field: &'static str,
        len: usize,
        expected: &'static str,
    },

    #[error("unsupported value for {field}: {value}, unknown format version")]
    UnsupportedValue { field: &'static str, value: u32 },

    #[error("required field missing: {0}")]
    MissingField(&'static str),

    /// Kept distinct from an unsupported format: this is the most likely error
    /// and the user must be able to recognise it immediately.
    #[error("wrong password")]
    WrongPassword,

    #[error("no access entry for user {0:?} in this archive")]
    NoSuchUser(String),

    #[error("several password access entries ({}); use --login", printable_list(.0))]
    AmbiguousUser(Vec<String>),

    #[error("unsupported access method: {0}")]
    UnsupportedAccess(String),

    #[error("stream {0} missing from the container")]
    MissingStream(String),

    #[error("random number generator unavailable: {0}")]
    Rng(String),

    /// An entry name that would allow writing outside the target directory.
    #[error("dangerous file name in the archive ({reason}): {name:?}")]
    UnsafeFilename { name: String, reason: String },

    #[error("orphan entry: its parent directory {0} does not exist")]
    OrphanEntry(String),

    #[error("cycle in the directory hierarchy")]
    HierarchyCycle,

    /// Two catalog entries share an identifier, or a directory carries the
    /// identifier reserved for the root: the hierarchy is ambiguous.
    #[error("invalid entry identifier in the catalog: {0}")]
    InvalidEntryId(String),

    /// A name `create` or `add` was given that no reader could extract.
    #[error("{name:?} cannot be stored in an archive: {reason}")]
    UnusableName { name: String, reason: String },

    #[error("invalid login {0:?}: {1}")]
    BadLogin(String, &'static str),

    #[error("two entries are named {0:?} in the same directory")]
    DuplicateName(String),

    #[error("no file named {0:?} in this archive")]
    NoSuchFile(String),

    #[error("{0:?} is a directory; only files can be removed")]
    IsDirectory(String),

    #[error("an access entry named {0:?} already exists in this archive")]
    UserExists(String),

    #[error("{0:?} is the access that opened the archive; open it with another one to remove it")]
    RemovingOwnAccess(String),

    #[error("{0:?} is a mandatory access and cannot be removed")]
    MandatoryAccess(String),

    /// The archive cannot be modified without losing or breaking something.
    #[error("this archive cannot be modified: {0}")]
    NotEditable(String),

    #[error("the modified archive failed its own check ({0}); the original is untouched")]
    EditCheck(String),

    #[error("zlib decompression: {0}")]
    Decompression(String),
}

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
