---
title: Quickstart
description: Install oxzed with Cargo, encrypt a file into a .zed container, add an account and a file, and decrypt it again.
---

From nothing to an encrypted container the official ZED! client opens, in a
handful of commands. Every option left out here is in [Usage](/usage/).

Two words used throughout: a **container** is the `.zed` file, and an
**account** is a login with its own password that opens it. The login is a
plain label, stored in clear in the container and case-sensitive; the
password is the secret. oxzed's own messages say *archive* for the container
and *access* for the account.

## 1. Install

oxzed is built from source with Cargo, the Rust build tool. You need:

- Rust 1.98 or later, installed with [rustup](https://rustup.rs). A
  distribution's own Rust package is often older.
- a C linker (`gcc` or `clang`; on Debian or Ubuntu, the `build-essential`
  package), and `git`.

```sh
cargo install --git https://github.com/AYDEV-FR/oxzed --locked
```

Or, from a clone of the repository:

```sh
cargo install --path . --locked
```

The build takes a minute or two. It puts the `oxzed` command in
`~/.cargo/bin`, which rustup adds to your `PATH`: open a new terminal if the
command is not found. Check it:

```sh
oxzed --version
```

The same `cargo install` command with `--force` updates oxzed, and
`cargo uninstall oxzed` removes it.

## 2. Encrypt

One command creates the container, the account that opens it, and puts the
file in:

```sh
oxzed create -o secret.zed -l alice report.pdf
```

| part | meaning |
|---|---|
| `-o secret.zed` | the container to create |
| `-l alice` | the account's login |
| `report.pdf` | the file to encrypt; list as many as you need |

oxzed reminds you to keep another copy of anything that matters (`-q` skips
the reminder), asks for the account's password, twice, then writes the
container:

```
WARNING: `create` is young. Encryption, integrity seals and the seal stream are
verified against the official ZED! client, which accepts these archives without
a warning, but keep another copy of anything that matters.
Password:
Confirm password:
Archive written: secret.zed (1 file, 2 seal pairs, seal stream emitted)
```

The last line says the container carries the integrity seals ZED! expects.
`report.pdf` itself is left untouched. `secret.zed` is the file to send: it
opens in ZED! FREE with the login `alice` and that password.

Several files go in the same way, as files: a folder is not accepted. To send
a folder, pack it first (with `tar` or `zip`) and encrypt that one file.

```sh
oxzed create -o team.zed -l alice report.pdf notes.txt photo.jpg
```

`create` refuses to replace a file that exists; `--overwrite` allows it.

## 3. Look inside

```sh
oxzed list secret.zed --with-names
```

After the password, this prints the container's properties, its accounts and
its files:

```
Archive
  ...

Access entries (1)
  password · alice [admin]
      PKCS#12 SHA-256 derivation · PBE 100000 iter. (8-byte salt) · PBA 200000 iter. (8-byte salt)
      added on 2026-12-27 12:08:30Z

Content (1 entry: 1 file, 0 directories)

  report.pdf                                 17  2026-12-27 12:08:30Z
```

`[admin]` marks the account the container was created with. The line under it
describes how the password is turned into a key; nothing to act on.

:::caution[What anyone can read without the password]
`oxzed list secret.zed`, without `--with-names`, needs no password. A
container shows to whoever holds it the logins of its accounts, the number of
files, their sizes, dates and extensions. Only the file names and contents are
encrypted. That is how the ZED format works, not a choice of oxzed.
:::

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

`extract` refuses to replace a file that exists in the destination, and stops
before writing anything; `--overwrite` allows it.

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

The container now has two accounts, so every command that needs a password
must say which account is used, with `-l`.

## 6. Add a file, remove a file

```sh
oxzed add secret.zed notes.txt -l alice
```

```
Password:
  added  notes.txt (6 bytes)
Archive updated: secret.zed (1 file added)
```

```sh
oxzed rm secret.zed report.pdf -l alice
```

```
Password:
  removed  report.pdf
Archive updated: secret.zed (1 file removed)
```

Both work on a container created by ZED! as well, and ZED! opens the result
without a warning. `add` puts the file at the top level of the container and
never replaces one already there. `rm` names a file exactly as
`list --with-names` shows it, folder included: `folder/notes.txt`.

## 7. Change a password, remove an account

```sh
oxzed passwd secret.zed -l alice
```

```
Current password:
New password:
Confirm new password:
Archive updated: secret.zed (password changed)
```

```sh
oxzed rm-user secret.zed bob -l alice
```

```
Password:
Archive updated: secret.zed (access bob removed)
```

An account cannot remove itself.

:::caution[What this protects]
The file as it is from now on. Someone who kept an older copy of the
container still opens that copy with the old password or the removed account.
To cut someone off for good, create a new container.
:::

## Good to know

- **Passwords are typed at a prompt**, never given on the command line. In a
  script, add `--password-stdin` and feed one line per password asked:

  ```sh
  printf '%s\n' "$PASSWORD" | oxzed extract secret.zed -o out/ --password-stdin
  printf '%s\n%s\n' "$PASSWORD" "$BOBS_PASSWORD" | oxzed add-user secret.zed bob --password-stdin
  ```

- **An empty password is refused** when creating a container or an account.
- **A lost password cannot be recovered**, by oxzed or by ZED!. Add a second
  account if that matters.
- **A file is read into memory whole**: count about four times the size of
  the largest file.
- **A wrong password** is answered with `wrong password`, and nothing is
  written.
- **The original is never patched.** `add`, `rm`, `add-user`, `rm-user` and
  `passwd` write the new container beside the original, check it, then put it
  in its place: if anything fails, the original is untouched.
- **Dates are kept**: a file goes in with its modification date and comes
  out with it.
- **Keep another copy** of anything that matters: these commands are young.
- **A command fails with a message and a non-zero exit status**; `0` means it
  did what was asked. Every message is explained in
  [Errors](/usage/#errors).
