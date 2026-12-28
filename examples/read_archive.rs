//! Lists what an archive holds, then prints the size of every file.
//!
//! ```sh
//! cargo run --example read_archive -- secret.zed alice 'the password'
//! ```
//!
//! A real program asks for the password instead of taking it as an argument,
//! where the shell history and the process list would keep it.

use oxzed::Archive;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(path), Some(login), Some(password)) = (args.next(), args.next(), args.next()) else {
        return Err("usage: read_archive <archive> <login> <password>".into());
    };

    // Readable by anyone: no secret is involved yet.
    let archive = Archive::open(&path)?;
    for access in archive.accesses() {
        println!("access: {}", access.login);
    }

    let mut unlocked = archive.unlock(Some(&login), &password)?;

    // What the official client would warn about when opening the archive.
    for defect in unlocked.defects()? {
        eprintln!("warning: {defect}");
    }

    for item in unlocked.items()? {
        if item.is_dir() {
            println!("{}/", item.path().display());
        } else {
            // Refused if the file was modified after the archive was sealed.
            let data = unlocked.read(&item)?;
            println!("{} ({} bytes)", item.path().display(), data.len());
        }
    }
    Ok(())
}
