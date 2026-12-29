---
title: Installation
description: Installer oxzed depuis un binaire précompilé, avec Cargo, sous forme d'image de conteneur ou depuis les sources, et vérifier ce qui a été téléchargé.
---

oxzed est un seul programme, sans dépendance système, et il n'a besoin
d'aucun accès réseau. Prenez-le sous la forme qui vous convient : toutes sont
construites depuis le même commit étiqueté, par le même
[workflow](https://github.com/ferrokit/oxzed/blob/main/.github/workflows/release.yml).

## Un binaire précompilé

Chaque [version publiée](https://github.com/ferrokit/oxzed/releases) porte une
archive par plateforme, qui contient le binaire `oxzed`, le README, la licence
et le journal des modifications :

| Plateforme | Archive |
|---|---|
| Linux, x86-64 | `oxzed-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM 64 | `oxzed-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple silicon | `oxzed-<version>-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `oxzed-<version>-x86_64-apple-darwin.tar.gz` |
| Windows, x86-64 | `oxzed-<version>-x86_64-pc-windows-msvc.zip` |

Les binaires Linux sont liés statiquement : ils fonctionnent sur toute
distribution.

```sh
tar -xzf oxzed-1.0.0-x86_64-unknown-linux-musl.tar.gz
install -m 755 oxzed-1.0.0-x86_64-unknown-linux-musl/oxzed ~/.local/bin/
oxzed --version
```

La suite de tests tourne sous Linux, macOS et Windows avant qu'une version ne
soit publiée. La comparaison avec le client ZED! officiel a été faite sous
Linux.

## Avec Cargo

```sh
cargo install oxzed --locked
```

Cette commande compile le
[crate publié sur crates.io](https://crates.io/crates/oxzed). Il lui faut Rust
1.98 ou plus récent, installé avec [rustup](https://rustup.rs) (le paquet Rust
d'une distribution est souvent plus ancien), et un éditeur de liens C (`gcc`
ou `clang` ; sous Debian ou Ubuntu, le paquet `build-essential`). La
compilation prend une minute ou deux et place la commande dans
`~/.cargo/bin`, que rustup ajoute à votre `PATH`.

`--locked` utilise les versions exactes des dépendances avec lesquelles la
version a été testée. La même commande avec `--force` met oxzed à jour, et
`cargo uninstall oxzed` le désinstalle.

Pour utiliser oxzed comme bibliothèque dans un programme à vous, voyez
[La bibliothèque](/fr/library/).

## Une image de conteneur

Deux images sont publiées sur `ghcr.io`, chacune pour x86-64 et ARM 64 :

| Image | Contient | Pour |
|---|---|---|
| `ghcr.io/ferrokit/oxzed:<version>` | le binaire et rien d'autre | lancer une commande |
| `ghcr.io/ferrokit/oxzed:<version>-alpine` | le binaire sur Alpine Linux, avec un shell | les tâches de CI qui exécutent un script dans l'image |

`<version>` vaut `1.0.0`, ou `1.0` ou `1` pour suivre les versions
correctives ou mineures ; `latest` et `alpine` désignent la dernière version
de chaque image.

La première image lance `oxzed` directement, dans le répertoire `/work`.
Montez-y vos fichiers, et lancez-la sous votre identité pour que ce qu'oxzed
écrit vous appartienne :

```sh
docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/work" \
    ghcr.io/ferrokit/oxzed:1 create -o secret.zed -l alice report.pdf
```

`-it` donne à oxzed un terminal où demander le mot de passe. Sans terminal,
passez `-i` et `--password-stdin`, comme dans un script.

La seconde image n'a pas de point d'entrée, ce qu'attend GitLab CI :

```yaml
encrypt:
  image: ghcr.io/ferrokit/oxzed:1-alpine
  script:
    # ZED_PASSWORD est une variable CI/CD masquée ; create la demande deux fois.
    - printf '%s\n%s\n' "$ZED_PASSWORD" "$ZED_PASSWORD" |
        oxzed create -o report.zed -l ci --password-stdin report.pdf
  artifacts:
    paths: [report.zed]
```

## Depuis les sources

```sh
git clone https://github.com/ferrokit/oxzed
cd oxzed
cargo install --path . --locked
```

`cargo install --git https://github.com/ferrokit/oxzed --locked` fait la même
chose sans conserver le clone, et installe le dernier état de `main` plutôt
qu'une version publiée.

## Vérifier un téléchargement

Chaque archive et chaque image est publiée avec deux attestations signées : sa
provenance, qui dit que le fichier a été construit par le workflow de
publication de ce dépôt depuis un commit donné, et sa nomenclature logicielle
(SBOM, au format CycloneDX), qui liste les dépendances compilées dans le
binaire. Les signatures sont faites avec [Sigstore](https://www.sigstore.dev)
par les attestations d'artefacts de GitHub, et la
[CLI GitHub](https://cli.github.com) les vérifie :

```sh
# une archive : construite par le workflow de publication de ce dépôt ?
gh attestation verify oxzed-1.0.0-x86_64-unknown-linux-musl.tar.gz --repo ferrokit/oxzed

# son SBOM signé
gh attestation verify oxzed-1.0.0-x86_64-unknown-linux-musl.tar.gz --repo ferrokit/oxzed \
    --predicate-type https://cyclonedx.org/bom

# une image
gh attestation verify oci://ghcr.io/ferrokit/oxzed:1.0.0 --repo ferrokit/oxzed
```

La version publiée porte aussi le SBOM de chaque binaire sous forme de fichier
(`oxzed-<version>-<plateforme>.cdx.json`) et un fichier `SHA256SUMS` :

```sh
sha256sum --check --ignore-missing SHA256SUMS
```
