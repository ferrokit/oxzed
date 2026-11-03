---
title: Legal notice
description: Purpose, method and limits of this project.
---

## Purpose

oxzed exists for **interoperability**: reading and writing
`.zed` archives that **you own or are authorised to open**.

- Every operation on archive contents requires the **archive's password**. The
  tool reads what the legitimate holder of that password could already read
  with the official client.
- The project does not crack, brute-force or otherwise bypass access
  control, and provides no means to do so.
- The project does not circumvent the licensing of any software.

Use oxzed only on archives you are entitled to access.

## No affiliation

This project is **not affiliated with, endorsed by or supported by** Prim'X
Technologies. "ZED!", "ZEDFREE" and "Prim'X" are trademarks of their
respective owners. They are used here only to identify the file format and the
software this project interoperates with.

## How the information was obtained

The documentation rests on three kinds of sources:

1. the **publicly available specification** of the format written by Sylvain
   Beucler in 2017;
2. the **reference extractor** `zedie.py` by Loïc Dachary, published under the
   GPL;
3. **black-box observation** of the free client's behaviour during normal use:
   installing and running it, feeding it archives, and reading the messages it
   displays, on screen, or through the desktop's standard accessibility
   interface.

See [Validation method](/client/method/) for how each finding was established.

For context only: in the European Union, Directive 2009/24/EC on the legal
protection of computer programs provides, in article 5(3), that a person having
a right to use a copy of a program may observe, study or test its functioning
in order to determine the ideas and principles underlying it, while performing
acts they are entitled to perform; article 6 governs decompilation for
interoperability, under conditions. In France, these provisions correspond to
article L.122-6-1, III and IV, of the *Code de la propriété intellectuelle*.
Laws differ between countries. Users are responsible for complying with the law
that applies to them and with the licence terms of any software they use.

## Proprietary software

No proprietary software is redistributed with this project. The official client
must be obtained from its publisher.

## Security-relevant properties

Some pages describe properties of the format that matter for security, for
example that the password verifier can be read without the password and tested
offline, or that file sizes, dates and extensions are visible in clear. They are
documented so that users can make informed decisions about how they use the
format, not to facilitate unauthorised access.

## No warranty

oxzed is free software, distributed under the **MIT** licence, **without any
warranty**.

The `create` command is young. The official client accepts the archives it
produces without reporting an alteration, but AES-256 is checked by round trip
only, access by RSA certificate is not implemented, and everything here is
established against one client version. Do not use it as the only copy of any
data.

## Licences of the sources

- Sylvain Beucler's specification is distributed under a permissive notice:
  copying and distribution, with or without modification, are allowed provided
  the copyright notice is preserved.
- `zedie.py` by Loïc Dachary is distributed under the **GPL-3.0-or-later**. It
  is **not redistributed** in this repository. What was taken from it are facts
  about the format and test vectors, neither of which copyright covers; the
  Rust implementation is independent of its code.
