---
title: Roadmap
description: What oxzed does not do yet, and what each addition needs.
---

Version 1.0.0 reads, creates and modifies archives protected by passwords.
Three additions are planned. None is started, and none has a date.

## 1. Access by RSA certificate

**Today**: an account that opens with a certificate is listed and cannot be
used. The password accounts of the same archive
work as usual.

**The goal**: open an archive with a private key, and add such an account
when writing. Existing ones are already kept by every modification, and
`rm-user` removes one.

**What is known**: the entry's layout, and how the archive key is wrapped,
RSA-OAEP with SHA-256 for the digest and for MGF1. It was checked on one
archive of ZED! FREE 2026.3.6 by decrypting the wrapped key with the
certificate's private key. See
[RSA certificate access](/format/access/#rsa-certificate-access).

**What it needs**:

- an RSA implementation among the dependencies, and reading a private key
  from a file (PEM, PKCS#12), which the library has no notion of today;
- the two 256-byte fields of the entry that are not identified, `00880500`
  and `00890500`: reading does not need them, writing an entry the client
  accepts probably does;
- an interface for a secret that is not a password, in the library
  (`Archive::unlock`) and in the tool (`--login` selects an account, nothing
  selects a key file).

Reading comes first: it needs no unidentified field.

## 2. Mounting a container

**Today**: the content of an archive is reached by extracting it.

**The goal**: browse an archive as a directory, open a file from it without
writing the rest to disk, and ideally save into it.

**What it needs**:

- a file-system layer, FUSE on Linux, behind a feature of its own, as the
  command-line tool is;
- reading a file by pieces. A file is one zlib stream encrypted in 512-byte
  chunks: the chunks can be decrypted independently, the zlib stream cannot
  be entered in the middle. A first version reads each file whole, on
  demand;
- for writing, creating directories and replacing a file, neither of which
  oxzed does: `add` puts files at the root and refuses a name already there.

A read-only mount comes first.

## 3. A graphical interface

**Today**: a command-line tool and a library.

**The goal**: open, create and modify an archive without a terminal, for the
people who receive a `.zed` file and have never used one.

**What it needs**: nothing from the format. It is a program on top of the
[library](/library/), which already exposes what the tool does. The choice of
a toolkit is open.

## Smaller items

Not planned as milestones, and noted so that their absence is not a surprise:

| | |
|---|---|
| Directories | read and extracted; not created, not removed |
| Renewing the archive key | not done: after `rm-user` or `passwd`, an older copy of the archive still opens with the old secret |
| Archives larger than memory | everything is held in memory: about four times the size of what is written |
| Other platforms | the tests run on Linux, macOS and Windows; the comparison with the official client was made on Linux only |
| Other client versions | checked against ZED! FREE 2025.1.14 and 2026.3.6; no older version and no paid edition was available |
