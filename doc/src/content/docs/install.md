---
title: Installation
description: Install oxzed from a pre-built binary, with Cargo, as a container image or from source, and verify what was downloaded.
---

oxzed is one program with no system dependency, and it needs no network
access. Take it in whichever form suits you: all of them are built from the
same tagged commit by the same
[workflow](https://github.com/ferrokit/oxzed/blob/main/.github/workflows/release.yml).

## A pre-built binary

Each [release](https://github.com/ferrokit/oxzed/releases) carries an archive
per platform, holding the `oxzed` binary, the README, the licence and the
changelog:

| Platform | Archive |
|---|---|
| Linux, x86-64 | `oxzed-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM 64 | `oxzed-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple silicon | `oxzed-<version>-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `oxzed-<version>-x86_64-apple-darwin.tar.gz` |
| Windows, x86-64 | `oxzed-<version>-x86_64-pc-windows-msvc.zip` |

The Linux binaries are statically linked: they run on any distribution.

```sh
tar -xzf oxzed-1.0.0-x86_64-unknown-linux-musl.tar.gz
install -m 755 oxzed-1.0.0-x86_64-unknown-linux-musl/oxzed ~/.local/bin/
oxzed --version
```

The test suite runs on Linux, macOS and Windows before a release is
published. The comparison with the official ZED! client was made on Linux.

## With Cargo

```sh
cargo install oxzed --locked
```

This builds the [crate published on crates.io](https://crates.io/crates/oxzed).
It needs Rust 1.98 or later, installed with [rustup](https://rustup.rs) (a
distribution's own Rust package is often older), and a C linker (`gcc` or
`clang`; on Debian or Ubuntu, the `build-essential` package). The build takes
a minute or two and puts the command in `~/.cargo/bin`, which rustup adds to
your `PATH`.

`--locked` uses the exact dependency versions the release was tested with.
The same command with `--force` updates oxzed, and `cargo uninstall oxzed`
removes it.

To use oxzed as a library in a program of yours, see
[The library](/library/).

## A container image

Two images are published on `ghcr.io`, each for x86-64 and ARM 64:

| Image | Holds | For |
|---|---|---|
| `ghcr.io/ferrokit/oxzed:<version>` | the binary and nothing else | running one command |
| `ghcr.io/ferrokit/oxzed:<version>-alpine` | the binary on Alpine Linux, with a shell | CI jobs that run a script in the image |

`<version>` is `1.0.0`, or `1.0` or `1` to follow the patch or minor
releases; `latest` and `alpine` name the latest release of each image.

The first image runs `oxzed` directly, in the `/work` directory. Mount your
files there, and run as yourself so that what oxzed writes belongs to you:

```sh
docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/work" \
    ghcr.io/ferrokit/oxzed:1 create -o secret.zed -l alice report.pdf
```

`-it` gives oxzed a terminal to ask the password on. Without a terminal, pass
`-i` and `--password-stdin`, as in a script.

The second image has no entrypoint, which is what GitLab CI expects:

```yaml
encrypt:
  image: ghcr.io/ferrokit/oxzed:1-alpine
  script:
    # ZED_PASSWORD is a masked CI/CD variable; create asks for it twice.
    - printf '%s\n%s\n' "$ZED_PASSWORD" "$ZED_PASSWORD" |
        oxzed create -o report.zed -l ci --password-stdin report.pdf
  artifacts:
    paths: [report.zed]
```

## From source

```sh
git clone https://github.com/ferrokit/oxzed
cd oxzed
cargo install --path . --locked
```

`cargo install --git https://github.com/ferrokit/oxzed --locked` does the
same without keeping the clone, and installs the latest state of `main`
rather than a release.

## Verifying a download

Every archive and every image is published with two signed attestations: its
build provenance, which says the file was built by the release workflow of
this repository from a given commit, and its bill of materials (SBOM, in
CycloneDX format), which lists the dependencies compiled into the binary.
The signatures are made with [Sigstore](https://www.sigstore.dev) through
GitHub's artifact attestations, and the
[GitHub CLI](https://cli.github.com) checks them:

```sh
# an archive: built by this repository's release workflow?
gh attestation verify oxzed-1.0.0-x86_64-unknown-linux-musl.tar.gz --repo ferrokit/oxzed

# its signed SBOM
gh attestation verify oxzed-1.0.0-x86_64-unknown-linux-musl.tar.gz --repo ferrokit/oxzed \
    --predicate-type https://cyclonedx.org/bom

# an image
gh attestation verify oci://ghcr.io/ferrokit/oxzed:1.0.0 --repo ferrokit/oxzed
```

The release also carries the SBOM of each binary as a file
(`oxzed-<version>-<platform>.cdx.json`) and a `SHA256SUMS` file:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```
