use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "oxzed",
    version,
    about = "Reading and writing encrypted .zed archives (Prim'X ZED!)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Shows an archive's metadata, without a password.
    ///
    /// Real file names are encrypted with the archive key and are therefore
    /// not shown (see --with-names); the format does, however, expose a
    /// half-anonymized name in clear.
    List {
        /// Path of the .zed archive to inspect.
        archive: PathBuf,

        /// Details the file identifiers and the MS-CFB streams.
        #[arg(short, long)]
        verbose: bool,

        /// Also decrypts the real file names, which require the secret.
        #[arg(long)]
        with_names: bool,

        /// Access entry to use with --with-names.
        #[arg(short, long)]
        login: Option<String>,

        #[command(flatten)]
        password: PasswordSource,
    },

    /// Decrypts an archive into a directory.
    Extract {
        /// Path of the .zed archive to decrypt.
        archive: PathBuf,

        /// Destination directory (created if needed).
        #[arg(short, long, default_value = ".")]
        output: PathBuf,

        /// Access entry to use, if the archive has several.
        #[arg(short, long)]
        login: Option<String>,

        #[command(flatten)]
        password: PasswordSource,

        /// Writes nothing: only checks that everything decrypts.
        #[arg(long)]
        dry_run: bool,

        /// Replaces files that already exist in the destination.
        ///
        /// Without it, extraction stops at the first file it would overwrite.
        #[arg(long)]
        overwrite: bool,

        /// Extracts files whose stored stream does not match its seal.
        ///
        /// Each file carries a keyed seal of its encrypted stream. A mismatch
        /// means the archive was modified by someone without the secret, and
        /// the official client refuses to extract such a file; so does oxzed
        /// unless this is given, in which case it only warns.
        #[arg(long)]
        no_verify: bool,
    },

    /// Creates an encrypted archive.
    ///
    /// The official client opens the archives produced **without reporting an
    /// alteration**: encryption reproduces its streams byte for byte, and the
    /// integrity seals: the six digests and the seal stream whose root covers
    /// the whole container, are the ones it would have written itself.
    ///
    /// Not covered: AES-256 is checked by round trip only, no official client
    /// producing it being available, and access by RSA certificate is not
    /// implemented. Established against one client version, ZED! FREE
    /// 2025.1.14. Keep another copy of anything that matters.
    Create {
        /// Files to put in the archive.
        #[arg(required = true)]
        files: Vec<PathBuf>,

        /// Path of the archive to produce.
        #[arg(short, long)]
        output: PathBuf,

        /// Name of the access entry to create.
        #[arg(short, long, default_value = "user")]
        login: String,

        /// AES key size. 256 is validated by round trip and by reading back in
        /// the official client, but no AES-256 archive produced by an official
        /// client could be compared.
        #[arg(long, value_enum, default_value_t = KeySizeArg::Aes128)]
        key_size: KeySizeArg,

        /// Password derivation of the access entry.
        ///
        /// `pkcs12-sha256` is what ZED! FREE 2025.1.14 writes, and 2026.3.6
        /// still reads it. `pbkdf2-sha512` is what 2026.3.6 writes itself; an
        /// older client is not expected to read it.
        #[arg(long, value_enum, default_value_t = KdfArg::Pkcs12Sha256)]
        kdf: KdfArg,

        /// Reference archive to copy the auxiliary property set from.
        ///
        /// 2025 archives carry a watermark property set (`CONTENTS` and
        /// `prop0005`) that cannot be built from scratch. Copying it from one of
        /// your own archives makes the third integrity seal pair computable, so
        /// all six digests are emitted rather than four.
        ///
        /// **Not needed for the client to accept the archive**: that was tested,
        /// and only the seal stream matters. The blob is specific to the
        /// installation that produced it, which is why oxzed ships none.
        #[arg(long, value_name = "ARCHIVE")]
        template: Option<PathBuf>,

        /// Omit the integrity seal stream.
        ///
        /// The seal is emitted by default: its root digest covers the finished
        /// container: an HMAC-SHA-256 under the archive's secondary key over
        /// the whole file, the stream's own payload masked, and without it the
        /// official client reports an alteration and opens the archive
        /// read-only. This flag exists to reproduce that older behaviour.
        #[arg(long)]
        no_seal_stream: bool,

        #[command(flatten)]
        password: PasswordSource,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum KdfArg {
    #[value(name = "pkcs12-sha256")]
    Pkcs12Sha256,
    #[value(name = "pbkdf2-sha512")]
    Pbkdf2Sha512,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum KeySizeArg {
    #[value(name = "128")]
    Aes128,
    #[value(name = "256")]
    Aes256,
}

/// Where the password comes from.
///
/// There is deliberately **no** option taking the password as an argument: the
/// command line is visible to other processes and ends up in the shell
/// history.
#[derive(Args)]
pub struct PasswordSource {
    /// Reads the password from standard input (first line).
    #[arg(long)]
    pub password_stdin: bool,
}
