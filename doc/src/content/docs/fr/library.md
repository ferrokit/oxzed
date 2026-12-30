---
title: La bibliothèque
description: Utiliser oxzed depuis un programme Rust, pour lire, créer et modifier des archives .zed.
---

oxzed est une bibliothèque Rust autant qu'un outil en ligne de commande :
l'outil repose sur la bibliothèque et sur rien d'autre, si bien que tout ce
qu'il fait à une archive, un programme peut le faire.

Cette page présente l'interface. La référence, avec chaque type et chaque
fonction, est générée à partir du code source :

```sh
cargo doc --no-deps --open
```

## L'ajouter à un projet

La crate est sur [crates.io](https://crates.io/crates/oxzed) :

```toml
[dependencies]
oxzed = { version = "1", default-features = false }
```

`default-features = false` écarte la fonctionnalité `cli`, dont seul l'outil
en ligne de commande a besoin, et les trois dépendances qui l'accompagnent.

Il faut Rust 1.98 ou une version ultérieure. La bibliothèque ne contient aucun
code `unsafe` et ne panique pas sur ce qu'elle lit, archives hostiles
comprises : tout échec est une [`Error`](#erreurs).

## Lire une archive

La lecture se fait en deux étapes, qui sont deux types :

- `Archive` est le fichier ouvert **sans secret** : les paramètres de
  chiffrement, les comptes, le catalogue avec les tailles et les dates. Voir
  [ce qui se lit sans secret](/fr/format/overview/#ce-qui-se-lit-sans-secret).
- `Unlocked` est ce que donne un mot de passe : les vrais noms et les contenus.

```rust
use oxzed::Archive;

fn main() -> oxzed::Result<()> {
    let archive = Archive::open("secret.zed")?;
    for access in archive.accesses() {
        println!("account: {}", access.login);
    }

    let mut unlocked = archive.unlock(Some("alice"), "the password")?;
    for item in unlocked.items()? {
        if item.is_dir() {
            continue;
        }
        let data = unlocked.read(&item)?;
        println!("{}: {} bytes", item.path().display(), data.len());
    }
    Ok(())
}
```

`unlock` prend l'identifiant du compte, ou `None` quand l'archive n'a qu'un
seul compte par mot de passe. Un mauvais mot de passe donne
`Error::WrongPassword` et laisse l'`Archive` utilisable pour une autre
tentative. `Unlocked` possède ce dont il a besoin : il peut être renvoyé par
une fonction ou conservé dans une structure, sans l'`Archive` dont il provient.

### Ce qui est vérifié pour vous

| méthode | ce qu'elle garantit |
|---|---|
| `items()` | chaque chemin est relatif et peut être joint sans risque à un répertoire de destination : un nom contenant un séparateur, `..`, un caractère de contrôle ou un préfixe de lecteur est une erreur, tout comme deux entrées aboutissant au même chemin. Chaque répertoire précède ce qu'il contient. |
| `read()` | un fichier dont le flux stocké ne correspond plus à son [sceau](/fr/format/integrity/#une-paire-de-sceaux-par-fichier) est refusé avant tout déchiffrement, comme le fait le client officiel, de même que tout fichier d'une archive qui n'a pas de clé de sceau. Le contenu a la taille que déclare le catalogue, sinon c'est une erreur. |
| `defects()` | ce qui, dans l'archive entière, ne correspond pas à ses sceaux : la vérification derrière l'avertissement d'altération du client. Une liste de valeurs `Defect`, vide quand tout concorde ; un sceau qui a été retiré est lui aussi un défaut, tout comme une clé de sceau absente, `Defect::NoSealKey`. |

`read_contents()` renvoie en plus ce que dit chaque sceau, et
`read_unverified()` ne refuse rien au titre des sceaux, pour un programme qui
veut décider par lui-même, comme le fait `oxzed extract --no-verify`.

Une archive qui n'a pas de clé de sceau est refusée par `read()` et
`read_contents()`, avec `Error::NoSealKey`. La clé est stockée là où aucun
mot de passe ne la protège : une archive au format de 2017 n'en a pas, et une
archive à qui on l'a retirée non plus, si bien que rien ne distingue une
archive ancienne d'une archive modifiée. `read_unverified()` la lit, et rien
ne garantit alors ce qu'elle renvoie.

Dans une archive qui a sa clé de sceau, un fichier qui ne porte aucun sceau
est lu, et `read_contents()` signale `Verdict::Absent` : le sceau a été
retiré du catalogue, ce que `defects()` signale. Pour des données de
provenance inconnue, exigez que `defects()` soit vide, ou que
`stream_seal == Verdict::Valid`, avant de vous fier à ce qui a été lu.

La bibliothèque renvoie des octets et n'écrit aucun fichier extrait. Joindre
`item.path()` à un répertoire, créer les répertoires parents, décider du sort
des fichiers déjà présents et des liens symboliques, et restaurer
`item.modified()` reviennent à l'appelant ; `src/main.rs` montre comment
l'outil s'y prend.

## Créer une archive

```rust
use oxzed::create::{create_with, Input, KeySize, Options};
use oxzed::crypto::Derivation;

fn main() -> oxzed::Result<()> {
    let files = [
        Input::new("notes.txt", b"hello".to_vec()),
        Input::new("report.csv", b"a;b\n".to_vec()).modified(1_704_067_200),
    ];
    let options = Options::new("alice")
        .key_size(KeySize::Aes256)
        .derivation(Derivation::Pbkdf2Sha512);
    create_with("secret.zed", "the password", &files, &options)
}
```

`create(path, login, password, files)` fait la même chose avec les valeurs par
défaut : AES-128 et la dérivation du mot de passe que lisent les deux versions
du client. Les [options `create` de l'outil](/fr/usage/#créer) indiquent ce que
chaque choix implique pour la compatibilité.

Chaque fichier est placé à la racine de l'archive. L'archive est écrite à côté
de sa destination puis renommée à sa place une fois complète : une création
qui échoue ne laisse rien sous le nom demandé. Un fichier déjà présent est
remplacé, en conservant ses permissions, sauf s'il est en lecture seule
(`Error::ReadOnly`) ; avec `Options::overwrite(false)`, tout fichier existant
donne à la place une `Error::AlreadyExists`.

## Modifier une archive

Les fonctions de `oxzed::edit` sont les cinq commandes de l'outil :

| fonction | effet |
|---|---|
| `add_files` | ajoute des fichiers à la racine ; un nom déjà utilisé à cet endroit est refusé |
| `remove_files` | supprime des fichiers, désignés par leur chemin dans l'archive |
| `add_password_access` | ajoute un compte doté de son propre mot de passe |
| `remove_access` | supprime un compte, jamais celui qui est utilisé |
| `change_password` | change le mot de passe du compte utilisé |

```rust
use oxzed::create::Input;
use oxzed::edit;

fn main() -> oxzed::Result<()> {
    let path = "secret.zed";
    edit::add_files(path, Some("alice"), "the password", &[Input::new("more.txt", b"more".to_vec())])?;
    edit::add_password_access(path, Some("alice"), "the password", "bob", "bob's password")
}
```

Chacune vérifie d'abord les sceaux de l'originale, ceux de l'archive entière
et le sceau de flux de chaque fichier, et échoue avec `Error::Altered` ou
`Error::SealMismatch` si l'un d'eux ne tient pas : réécrire l'archive la
scelle à nouveau, ce qui cautionnerait une modification faite par quelqu'un
qui n'a pas le mot de passe. Elle écrit ensuite la nouvelle archive à côté de
l'originale, la rouvre et la vérifie, puis la met à sa place : un échec
laisse l'originale intacte. Les
[limites des commandes](/fr/usage/#modifier-une-archive) sont celles des
fonctions.

## Erreurs

Toute fonction faillible renvoie `oxzed::Result<T>`, dont l'erreur est
l'énumération `oxzed::Error`. Ses variantes distinguent ce à quoi un programme
réagit différemment :

| variante | signification |
|---|---|
| `WrongPassword` | le mot de passe n'est pas celui de ce compte |
| `NoSuchUser`, `AmbiguousUser` | l'identifiant est inconnu, ou plusieurs comptes existent et aucun n'a été nommé |
| `UnsupportedAccess` | le compte ne peut pas être utilisé, par exemple un compte par certificat RSA |
| `NotCfb`, `MissingMetadataStream` | le fichier n'est pas une archive `.zed` |
| `UnsupportedValue` | un code qu'oxzed ne connaît pas : très probablement un format plus récent |
| `SealMismatch` | un fichier a été modifié après le scellement de l'archive |
| `NoSealKey` | l'archive n'a pas de clé de sceau, donc rien n'y est vérifiable : elle est antérieure aux sceaux, ou la clé a été retirée |
| `UnsafeFilename`, `DuplicateName` | un nom hostile ou ambigu dans l'archive |
| `UnusableName`, `BadLogin`, `DuplicateName` | un nom ou un identifiant fourni par l'appelant ne peut pas être stocké |
| `NoSuchFile`, `IsDirectory`, `UserExists`, `RemovingOwnAccess`, `MandatoryAccess` | la modification demandée ne s'applique pas à cette archive |
| `Malformed…`, `Damaged`, `OrphanEntry`, `HierarchyCycle`, `HierarchyTooDeep`, `Decompression`, `SizeMismatch` | l'archive est endommagée |
| `Locked` | un autre processus modifie l'archive : réessayez |
| `AlreadyExists`, `ReadOnly` | la destination ne doit pas être remplacée |
| `Altered` | une fonction d'`edit` a reçu une archive qui n'est pas telle que son dernier rédacteur l'a scellée ; elle est laissée telle quelle |
| `NotEditable`, `EditCheck` | l'archive ne peut pas être modifiée sans risque ; elle est laissée telle quelle |
| `Io` | le fichier n'a pas pu être lu ou écrit |

L'énumération est marquée `#[non_exhaustive]` : traitez-la avec un bras
générique dans vos `match`, car des versions ultérieures peuvent ajouter des
variantes. `Display` donne le message qu'affiche l'outil, répertorié dans
[Erreurs](/fr/usage/#erreurs), où l'outil ajoute parfois une indication.
Renvoyer l'erreur depuis `main`, comme le font les exemples de cette page pour
rester courts, affiche à la place sa forme `Debug`.

## Sous les fichiers

Les autres modules sont le format lui-même, couche par couche, pour un
programme qui a besoin de plus que des fichiers. Chacun correspond à une page
de cette documentation :

| module | ce qu'il contient | décrit dans |
|---|---|---|
| `cfb`, `oleps` | le conteneur et son jeu de propriétés | [Métadonnées OLEPS](/fr/format/metadata/) |
| `meta` | les métadonnées analysées : paramètres, comptes, catalogue | [Le `_ctlfile`](/fr/format/ctlfile/) |
| `tlv` | l'encodage étiquette-longueur-valeur | [Structures TLV](/fr/format/tlv/) |
| `crypto`, `extract` | la dérivation de clé et le chiffrement du contenu | [Chiffrement du contenu](/fr/format/encryption/), [Accès et clés](/fr/format/access/) |
| `seals` | les sceaux d'intégrité | [Sceaux d'intégrité](/fr/format/integrity/) |

`oxzed::read_metadata(path)` renvoie directement la structure `Metadata`, pour
un programme qui ne fait qu'inspecter des archives.

`Archive`, `create`, `edit` et `Error` sont ce dont répond le numéro de
version. Ces modules suivent ce que l'on sait du format : une structure peut
gagner un champ dans une version mineure, et le
[journal des modifications](https://github.com/ferrokit/oxzed/blob/main/CHANGELOG.md)
le signale.

## Ce qu'il faut garder à l'esprit

- **Les mots de passe sont des `&str`** qui appartiennent à l'appelant. Les
  clés qui en sont dérivées sont effacées de la mémoire à leur libération ;
  effacer le mot de passe lui-même est l'affaire de l'appelant, par exemple
  avec la crate `zeroize`.
- **Tout est conservé en mémoire** : créer demande environ quatre fois la
  taille totale des entrées, modifier environ trois fois la taille de
  l'archive. Lire une archive de provenance inconnue peut demander bien plus
  que sa taille sur disque : un fichier se décompresse jusqu'à la taille que
  déclare son entrée de catalogue, choisie par celui qui a fabriqué l'archive,
  et sans limite si l'entrée n'en déclare aucune. `Item::size()` permet à
  l'appelant de refuser au préalable.
- **Les mots de passe ne sont pas jugés** : un mot de passe vide est accepté.
  L'outil le refuse ; un programme devrait en faire autant.
- **Bloquant et synchrone** : la dérivation de clé est lente par conception,
  un dixième de seconde dans une compilation en mode release et plusieurs
  secondes en mode debug. Appelez-la depuis un thread de travail dans un
  programme interactif.
- **Un seul écrivain à la fois** : une seconde modification de la même
  archive, lancée pendant qu'une autre est en cours, est refusée.
- **Non pris en charge** : ouvrir une archive par certificat RSA, créer des
  répertoires, renouveler la clé d'archive. Voir la
  [feuille de route](/fr/roadmap/).

## Exemples dans le dépôt

Trois programmes sous `examples/`, à exécuter et à prendre comme point de
départ :

```sh
cargo run --example create_archive -- secret.zed alice 'the password'
cargo run --example read_archive   -- secret.zed alice 'the password'
cargo run --example modify_archive -- secret.zed alice 'the password'
```

Ils prennent le mot de passe en argument pour rester courts. Un vrai programme
le demande plutôt : un argument est visible des autres processus et conservé
dans l'historique du shell.
