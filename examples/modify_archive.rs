//! Adds a file and a second account to an existing archive.
//!
//! ```sh
//! cargo run --example modify_archive -- secret.zed alice 'the password'
//! ```
//!
//! Every function of `oxzed::edit` writes the new archive beside the
//! original, checks it, then puts it in its place: a failure leaves the
//! original untouched.

use std::path::Path;

use oxzed::create::Input;
use oxzed::edit;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(path), Some(login), Some(password)) = (args.next(), args.next(), args.next()) else {
        return Err("usage: modify_archive <archive> <login> <password>".into());
    };
    let path = Path::new(&path);
    let login = Some(login.as_str());

    edit::add_files(
        path,
        login,
        &password,
        &[Input::new("added.txt", b"added later".to_vec())],
    )?;

    // Bob opens the same archive with his own password.
    edit::add_password_access(path, login, &password, "bob", "bob's own password")?;

    println!("updated: {}", path.display());
    Ok(())
}
