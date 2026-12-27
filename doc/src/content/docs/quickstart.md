---
title: Quickstart
description: Install oxzed with Cargo, encrypt a file into a .zed container, and decrypt it again.
---

Five minutes from nothing to an encrypted container the official ZED! client
opens. Every option left out here is in [Usage](/usage/).

## 1. Install

oxzed is installed with Cargo, which comes with Rust
([rustup.rs](https://rustup.rs), Rust 1.98 or later):

```sh
cargo install --git https://github.com/AYDEV-FR/oxzed --locked
```

Or, from a clone of the repository:

```sh
cargo install --path . --locked
```

Either puts the `oxzed` command in `~/.cargo/bin`. Check it:

```sh
oxzed --version
```

## 2. Encrypt

One command creates the container, the account that opens it, and puts the
file in:

```sh
oxzed create -o secret.zed -l alice report.pdf
```

| part | meaning |
|---|---|
| `-o secret.zed` | the container to create |
| `-l alice` | the account: the login the container will ask a password for |
| `report.pdf` | the file to encrypt; list as many as you need |

oxzed asks for the account's password, twice, reminds you to keep another
copy of anything that matters, then writes the container:

```
Password:
Confirm password:
Archive written: secret.zed (1 file, 2 seal pairs, seal stream emitted)
```

`report.pdf` itself is left untouched. `secret.zed` is the file to send: it
opens in ZED! and ZED! FREE with the login `alice` and that password.

Several files go in the same way:

```sh
oxzed create -o secret.zed -l alice report.pdf notes.txt photo.jpg
```

## 3. Look inside

```sh
oxzed list secret.zed --with-names
```

After the password, this prints the container's properties, then its accounts
and its files:

```
Access entries (1)
  password · alice [admin]
      PKCS#12 SHA-256 derivation · PBE 100000 iter. (8-byte salt) · PBA 200000 iter. (8-byte salt)
      added on 2026-12-27 12:08:30Z

Content (1 entry: 1 file, 0 directories)

  report.pdf                                 17  2026-12-27 12:08:30Z
```

## 4. Decrypt

```sh
oxzed extract secret.zed -o out/
```

oxzed asks for the password and writes the files into `out/`:

```
Password:
  file   out/report.pdf (17 bytes)
```

This works the same on a container received from someone using ZED!. If it
has several accounts, say which one is yours:

```sh
oxzed extract received.zed -o out/ -l alice
```

## Good to know

- The password is always typed at the prompt, never given on the command
  line.
- A wrong password is answered with `wrong password`, and nothing is written.
- `extract` never replaces a file that already exists in the destination.
- A container is written once: to add a file or a second account, create it
  again with oxzed, or open it in ZED!.

Next: [every command and option](/usage/).
