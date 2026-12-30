use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "oxzed",
    version,
    about = "Reading and writing encrypted .zed archives (Prim'X ZED!)"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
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
        #[arg(short, long, requires = "with_names")]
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
        /// Without it, a file that exists stops the extraction before
        /// anything is written.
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

        /// Extracts an archive that has no seal key.
        ///
        /// Such an archive is older than the integrity seals, or its key was
        /// removed, which takes no password: nothing in it can be checked,
        /// and oxzed refuses it unless this is given, in which case it warns.
        #[arg(long)]
        allow_unsealed: bool,
    },

    /// Creates an encrypted archive.
    ///
    /// The official client opens the archives produced without reporting an
    /// alteration and extracts their files: encryption reproduces its streams
    /// byte for byte, and the integrity seals, the per-file ones included, are
    /// the ones it would have written itself.
    ///
    /// The archive gets one password access entry; `add-user` adds more.
    /// Access by RSA certificate is not implemented.
    /// Checked against ZED! FREE 2025.1.14 and 2026.3.6. Keep another copy of
    /// anything that matters.
    Create {
        /// Files to put in the archive.
        #[arg(required = true)]
        files: Vec<PathBuf>,

        /// Path of the archive to produce. An existing file is not
        /// replaced without --overwrite.
        #[arg(short, long)]
        output: PathBuf,

        /// Replaces the output file if it exists.
        #[arg(long)]
        overwrite: bool,

        /// Does not print the reminder to keep another copy.
        #[arg(short, long)]
        quiet: bool,

        /// Name of the access entry to create.
        #[arg(short, long, default_value = "user")]
        login: String,

        /// AES key size. The official client opens and extracts both, but the
        /// free edition only writes 128: no AES-256 archive produced by an
        /// official client could be compared.
        #[arg(long, value_enum, default_value_t = KeySizeArg::Aes128)]
        key_size: KeySizeArg,

        /// Password derivation of the access entry.
        ///
        /// `pkcs12-sha256` is what ZED! FREE 2025.1.14 writes, and 2026.3.6
        /// still reads it. `pbkdf2-sha512` is what 2026.3.6 writes itself; an
        /// older client is not expected to read it.
        #[arg(long, value_enum, default_value_t = KdfArg::Pkcs12Sha256)]
        kdf: KdfArg,

        /// Text of the "created with" field, which names the application an
        /// archive comes from.
        ///
        /// Not written by default: the official client then shows "Not
        /// available" as the creator. With a text it does not recognise, its
        /// Properties window leaves the creator, the date and the encryption
        /// blank. The archive opens either way.
        #[arg(long, value_name = "TEXT")]
        created_with: Option<String>,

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

        #[command(flatten)]
        password: PasswordSource,
    },

    /// Adds files to an existing archive.
    ///
    /// The files land at the archive's root under their base name; a name
    /// already used there is refused, nothing is replaced. The archive is
    /// rewritten beside the original, checked, then put in its place.
    Add {
        /// Path of the .zed archive to add to.
        archive: PathBuf,

        /// Files to add.
        #[arg(required = true)]
        files: Vec<PathBuf>,

        /// Access entry to use, if the archive has several.
        #[arg(short, long)]
        login: Option<String>,

        #[command(flatten)]
        password: PasswordSource,
    },

    /// Removes files from an existing archive.
    ///
    /// Each file is named by its path inside the archive, as `list
    /// --with-names` shows it: `notes.txt`, `folder/notes.txt`. Directories
    /// are not removed.
    Rm {
        /// Path of the .zed archive to remove from.
        archive: PathBuf,

        /// Paths, inside the archive, of the files to remove.
        #[arg(required = true)]
        names: Vec<String>,

        /// Access entry to use, if the archive has several.
        #[arg(short, long)]
        login: Option<String>,

        #[command(flatten)]
        password: PasswordSource,
    },

    /// Adds a password access to an existing archive.
    ///
    /// The archive's current password is asked first, then the new user's.
    /// With --password-stdin, they are the first and second lines of
    /// standard input.
    AddUser {
        /// Path of the .zed archive.
        archive: PathBuf,

        /// Login of the access entry to add.
        new_login: String,

        /// Existing access entry to open the archive with, if it has several.
        #[arg(short, long)]
        login: Option<String>,

        #[command(flatten)]
        password: PasswordSource,
    },

    /// Removes an access from an existing archive.
    ///
    /// The access used to open the archive cannot remove itself. The archive
    /// key does not change: the removed secret no longer opens this file, but
    /// still opens any copy made before.
    RmUser {
        /// Path of the .zed archive.
        archive: PathBuf,

        /// Login of the access entry to remove.
        login_to_remove: String,

        /// Access entry to open the archive with, if several remain usable.
        #[arg(short, long)]
        login: Option<String>,

        #[command(flatten)]
        password: PasswordSource,
    },

    /// Changes the password of an access.
    ///
    /// The current password is asked first, then the new one. With
    /// --password-stdin, they are the first and second lines of standard
    /// input. The archive key does not change: the old password no longer
    /// opens this file, but still opens any copy made before.
    Passwd {
        /// Path of the .zed archive.
        archive: PathBuf,

        /// Access entry whose password changes, if the archive has several.
        #[arg(short, long)]
        login: Option<String>,

        #[command(flatten)]
        password: PasswordSource,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum KdfArg {
    #[value(name = "pkcs12-sha256")]
    Pkcs12Sha256,
    #[value(name = "pbkdf2-sha512")]
    Pbkdf2Sha512,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum KeySizeArg {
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
pub(crate) struct PasswordSource {
    /// Reads the password from standard input instead of prompting: one line
    /// per password asked, in the order of the prompts.
    #[arg(long)]
    pub password_stdin: bool,
}
