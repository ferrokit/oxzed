---
title: Démarrage rapide
description: "Installer oxzed avec Cargo, chiffrer un fichier dans un conteneur .zed, ajouter un compte et un fichier, puis le déchiffrer."
---

De rien à un conteneur chiffré que le client officiel ZED! ouvre, en quelques
commandes. Toutes les options laissées de côté ici sont dans
[Utilisation](/fr/usage/).

Deux mots reviennent partout : un **conteneur** est le fichier `.zed`, et un
**compte** est un identifiant, avec son propre mot de passe, qui l'ouvre.
L'identifiant est une simple étiquette, stockée en clair dans le conteneur et
sensible à la casse ; le mot de passe est le secret. Les messages d'oxzed
disent *archive* pour le conteneur et *access* pour le compte.

## 1. Installer

oxzed se compile depuis les sources avec Cargo, l'outil de construction de
Rust. Il vous faut :

- Rust 1.98 ou plus récent, installé avec [rustup](https://rustup.rs). Le
  paquet Rust d'une distribution est souvent plus ancien.
- un éditeur de liens C (`gcc` ou `clang` ; sous Debian ou Ubuntu, le paquet
  `build-essential`), et `git`.

```sh
cargo install --git https://github.com/AYDEV-FR/oxzed --locked
```

Ou, depuis un clone du dépôt :

```sh
cargo install --path . --locked
```

La compilation prend une minute ou deux. Elle place la commande `oxzed` dans
`~/.cargo/bin`, que rustup ajoute à votre `PATH` : ouvrez un nouveau terminal
si la commande est introuvable. Vérifiez-la :

```sh
oxzed --version
```

La même commande `cargo install` avec `--force` met oxzed à jour, et
`cargo uninstall oxzed` le désinstalle.

## 2. Chiffrer

Une seule commande crée le conteneur, le compte qui l'ouvre, et y place le
fichier :

```sh
oxzed create -o secret.zed -l alice report.pdf
```

| élément | signification |
|---|---|
| `-o secret.zed` | le conteneur à créer |
| `-l alice` | l'identifiant du compte |
| `report.pdf` | le fichier à chiffrer ; indiquez-en autant que nécessaire |

oxzed vous rappelle de garder une autre copie de tout ce qui compte (`-q`
supprime ce rappel), demande le mot de passe du compte, deux fois, puis écrit
le conteneur :

```
Reminder: keep another copy of anything that matters. What oxzed writes is
checked against the official ZED! client, which opens it without a warning,
but oxzed is not that client.
Password:
Confirm password:
Archive written: secret.zed (1 file, 2 seal pairs)
```

La dernière ligne dit que le conteneur porte les sceaux d'intégrité que ZED!
attend. `report.pdf` lui-même n'est pas modifié. `secret.zed` est le fichier à
envoyer : il s'ouvre dans ZED! FREE avec l'identifiant `alice` et ce mot de
passe.

Plusieurs fichiers s'ajoutent de la même façon, en tant que fichiers : un
dossier n'est pas accepté. Pour envoyer un dossier, empaquetez-le d'abord
(avec `tar` ou `zip`) et chiffrez ce fichier unique.

```sh
oxzed create -o team.zed -l alice report.pdf notes.txt photo.jpg
```

`create` refuse de remplacer un fichier existant ; `--overwrite` l'autorise.

## 3. Regarder à l'intérieur

```sh
oxzed list secret.zed --with-names
```

Après le mot de passe, la commande affiche les propriétés du conteneur, ses
comptes et ses fichiers :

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

`[admin]` marque le compte avec lequel le conteneur a été créé. La ligne
située dessous décrit comment le mot de passe est transformé en clé ; elle
n'appelle aucune action.

:::caution[Ce que chacun peut lire sans le mot de passe]
`oxzed list secret.zed`, sans `--with-names`, ne demande aucun mot de passe.
Un conteneur montre à quiconque le détient les identifiants de ses comptes, le
nombre de fichiers, leurs tailles, leurs dates et leurs extensions. Seuls les
noms et le contenu des fichiers sont chiffrés. C'est ainsi que fonctionne le
format ZED, ce n'est pas un choix d'oxzed.
:::

## 4. Déchiffrer

```sh
oxzed extract secret.zed -o out/
```

oxzed demande le mot de passe et écrit les fichiers dans `out/` :

```
Password:
  file   out/report.pdf (17 bytes)
```

Il en va de même pour un conteneur reçu de quelqu'un qui utilise ZED!. S'il
a plusieurs comptes, indiquez lequel est le vôtre :

```sh
oxzed extract received.zed -o out/ -l alice
```

`extract` refuse de remplacer un fichier qui existe dans la destination, et
s'arrête avant d'écrire quoi que ce soit ; `--overwrite` l'autorise.

## 5. Ajouter un compte

Pour qu'une deuxième personne puisse ouvrir le conteneur avec son propre mot
de passe :

```sh
oxzed add-user secret.zed bob
```

oxzed demande le mot de passe actuel du conteneur, puis celui de bob, deux
fois :

```
Password of the archive:
New password for bob:
Confirm new password:
Archive updated: secret.zed (access bob added)
```

Le conteneur a désormais deux comptes : toute commande qui demande un mot de
passe doit donc dire quel compte est utilisé, avec `-l`.

## 6. Ajouter un fichier, retirer un fichier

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

Les deux commandes fonctionnent aussi sur un conteneur créé par ZED!, et ZED!
ouvre le résultat sans avertissement. `add` place le fichier à la racine du
conteneur et ne remplace jamais un fichier qui s'y trouve déjà. `rm` désigne
un fichier exactement comme `list --with-names` l'affiche, dossier compris :
`folder/notes.txt`.

## 7. Changer un mot de passe, retirer un compte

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

Un compte ne peut pas se retirer lui-même.

:::caution[Ce que cela protège]
Le fichier tel qu'il est à partir de maintenant. Quelqu'un qui a conservé une
copie plus ancienne du conteneur ouvre toujours cette copie avec l'ancien mot
de passe ou le compte retiré. Pour écarter quelqu'un définitivement, créez un
nouveau conteneur.
:::

## Bon à savoir

- **Les mots de passe se saisissent à une invite**, jamais sur la ligne de
  commande. Dans un script, ajoutez `--password-stdin` et fournissez une ligne
  par mot de passe demandé :

  ```sh
  printf '%s\n' "$PASSWORD" | oxzed extract secret.zed -o out/ --password-stdin
  printf '%s\n%s\n' "$PASSWORD" "$BOBS_PASSWORD" | oxzed add-user secret.zed bob --password-stdin
  ```

- **Un mot de passe vide est refusé** à la création d'un conteneur ou d'un
  compte.
- **Un mot de passe perdu ne peut pas être retrouvé**, ni par oxzed ni par
  ZED!. Ajoutez un second compte si cela compte pour vous.
- **Tout est gardé en mémoire** : créer un conteneur demande environ quatre
  fois la taille totale de ses fichiers.
- **Un mot de passe erroné** reçoit la réponse `wrong password`, et rien n'est
  écrit.
- **L'original n'est jamais modifié sur place.** `add`, `rm`, `add-user`,
  `rm-user` et `passwd` écrivent le nouveau conteneur à côté de l'original, le
  vérifient, puis le mettent à sa place : si quoi que ce soit échoue,
  l'original est intact.
- **Les dates sont conservées** : un fichier entre avec sa date de
  modification et ressort avec elle.
- **Gardez une autre copie** de tout ce qui compte : ces commandes sont
  jeunes.
- **Une commande échoue avec un message et un code de retour non nul** ; `0`
  signifie qu'elle a fait ce qui était demandé. Chaque message est expliqué
  dans [Erreurs](/fr/usage/#erreurs).
