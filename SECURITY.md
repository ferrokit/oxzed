# Security policy

## Supported versions

Fixes go into the latest release. Older releases do not receive them.

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private reporting instead: on the
repository's **Security** tab, choose
[**Report a vulnerability**](https://github.com/ferrokit/oxzed/security/advisories/new).

A useful report says:

- the version of oxzed (`oxzed --version`) and the platform;
- what happens and what you expected;
- how to reproduce it, ideally with a small archive. Build that archive from
  test data: never send one that holds real content or a real password.

You get an answer within two weeks. Once a fix is released, the advisory is
published and credits you, unless you prefer otherwise.

## What counts

oxzed reads archives that often arrive by e-mail, so their content is
untrusted input. These are vulnerabilities:

- a panic, a hang, or unbounded memory or disk use caused by an archive;
- a file written outside the extraction directory, or an existing file
  replaced without `--overwrite`;
- a modified archive that is extracted without the alteration warning;
- a key or a password that leaks: in an error message, in a log, or in an
  archive oxzed writes;
- an archive oxzed writes that protects its content less than the format
  allows, for example through a weak or reused random value;
- text read from an archive that reaches the terminal with its control
  characters.

## What does not

- The design of the ZED! format and its cryptographic choices. oxzed
  implements the format as it is and cannot change it.
- A flaw in ZED! itself or in another Prim'X product: report it to the
  publisher.
- A weak password chosen by the user.

## No certification

oxzed is an independent project. It has not been audited, and no
certification or qualification covers it or the archives it produces. See the
[legal notice](https://ferrokit.github.io/oxzed/legal/).
