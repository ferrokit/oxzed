---
title: Quickstart
description: Install oxzed with Cargo, encrypt a file into a .zed container, add an account and a file, and decrypt it again.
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

## 5. Add an account

To let a second person open the container with a password of their own:

```sh
oxzed add-user secret.zed bob
```

oxzed asks for the container's current password, then for bob's, twice:

```
Password of the archive:
New password for bob:
Confirm new password:
Archive updated: secret.zed (access bob added)
```

The container now has two accounts, so the next commands say which one is
used, with `-l`.

## 6. Add a file, remove a file

```sh
oxzed add secret.zed notes.txt -l alice
oxzed rm secret.zed report.pdf -l alice
```

```
  added  notes.txt (6 bytes)
Archive updated: secret.zed (1 file added)

  removed  report.pdf
Archive updated: secret.zed (1 file removed)
```

Both work on a container created by ZED! as well, and ZED! opens the result
without a warning. `rm` names a file as `list --with-names` shows it, folder
included: `folder/notes.txt`.

## Good to know

- The password is always typed at the prompt, never given on the command
  line.
- A wrong password is answered with `wrong password`, and nothing is written.
- `extract` never replaces a file that already exists in the destination, and
  `add` never replaces a file that already exists in the container.
- `add`, `rm` and `add-user` write the new container beside the original,
  check it, then put it in its place: if anything fails, the original is
  untouched.

Next: [every command and option](/usage/).
