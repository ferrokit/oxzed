//! Creates an archive holding two files built in memory.
//!
//! ```sh
//! cargo run --example create_archive -- secret.zed alice 'the password'
//! ```

use std::path::Path;

use oxzed::create::{create_with, Input, KeySize, Options};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(path), Some(login), Some(password)) = (args.next(), args.next(), args.next()) else {
        return Err("usage: create_archive <archive> <login> <password>".into());
    };

    let files = [
        Input::new("notes.txt", b"hello".to_vec()),
        // Dated 1 January 2024 rather than now.
        Input::new("report.csv", b"a;b\n1;2\n".to_vec()).modified(1_704_067_200),
    ];

    // AES-128 is what the free edition of the client writes itself; it reads
    // AES-256 too.
    let options = Options::new(login).key_size(KeySize::Aes128);
    create_with(Path::new(&path), &password, &files, &options)?;

    println!("written: {path}");
    Ok(())
}
