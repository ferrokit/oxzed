---
title: Utilisation
description: "Toutes les commandes et options d'oxzed, de l'installation à l'inspection, l'extraction et la création d'archives .zed."
---

Vous découvrez oxzed ? Le [démarrage rapide](/fr/quickstart/) l'installe,
chiffre un premier fichier et le déchiffre. Cette page est la référence.

Les mots employés ici : une **archive** est le fichier `.zed`, que le client
appelle un conteneur ; un **accès**, ou entrée d'accès, est ce qui l'ouvre, un
identifiant avec un mot de passe ou un certificat. Le démarrage rapide dit
*compte* pour un accès par mot de passe. Un **identifiant** est une étiquette
stockée en clair dans l'archive, sensible à la casse, visible de quiconque
détient le fichier.

## Installation

oxzed existe sous forme de binaire précompilé pour Linux, macOS et Windows, de
crate compilé par `cargo install oxzed --locked`, et d'image de conteneur :
[Installation](/fr/install/) détaille chacune. Une fois installé, oxzed n'a
aucune dépendance système et n'a besoin d'aucun accès réseau.

Pour compiler depuis un clone du dépôt sans installer :

```sh
cargo build --release               # binaire : target/release/oxzed
cargo run --release -- list archive.zed
```

## Commandes

```
oxzed <COMMAND>

  list     Shows an archive's metadata, without a password
  extract  Decrypts an archive into a directory
  create   Creates an encrypted archive
  add      Adds files to an existing archive
  rm       Removes files from an existing archive
  add-user Adds a password access to an existing archive
  rm-user  Removes an access from an existing archive
  passwd   Changes the password of an access
```

| quoi | pris en charge |
|---|---|
| accès par mot de passe, écrit par ZED! FREE 2025.1.14 ou 2026.3.6 | lu et écrit |
| archives à plusieurs accès par mot de passe | lues et écrites : `add-user` en ajoute un, `--login` en choisit un |
| AES-128 et AES-256 | lus et écrits |
| accès par certificat RSA | listé, inutilisable pour ouvrir l'archive |
| ajout et retrait de fichiers dans une archive existante | oui, sur les archives d'oxzed et du client |
| ajout et retrait d'un accès, changement d'un mot de passe | oui ; la clé d'archive elle-même n'est jamais renouvelée |
| répertoires | lus ; `create` et `add` placent chaque fichier à la racine, et `rm` ne retire pas un répertoire |

`oxzed <command> --help` décrit toutes les options.

## Mots de passe

Le mot de passe n'est jamais un argument de la ligne de commande : celle-ci
est visible des autres processus et conservée dans l'historique du shell. Il
est soit demandé interactivement, soit lu sur l'entrée standard avec
`--password-stdin`, une ligne par mot de passe que la commande demande, dans
l'ordre de ses invites :

```sh
oxzed extract archive.zed -o out/                       # demande le mot de passe
pass show zed/archive | oxzed extract archive.zed -o out/ --password-stdin
printf '%s\n%s\n' "$ARCHIVE_PW" "$BOB_PW" | oxzed add-user archive.zed bob --password-stdin
printf '%s\n%s\n' "$OLD_PW" "$NEW_PW" | oxzed passwd archive.zed --password-stdin
```

Sans terminal et sans `--password-stdin`, la commande échoue plutôt que
d'attendre. Un mot de passe est pris tel qu'il est saisi, espaces de début et
de fin compris ; seule la fin de ligne est retirée.

Quand un mot de passe est **défini**, par `create`, `add-user` ou `passwd`, il
est demandé deux fois à l'invite, et un mot de passe vide est refusé. Avec
`--password-stdin`, une ligne manquante est une erreur, jamais un mot de passe
vide : un pipeline qui n'a rien affiché ne peut pas produire une archive non
protégée.

## Sortie et code de retour

Les résultats vont sur la sortie standard, les avertissements et les erreurs
sur la sortie d'erreur standard. Le code de retour est `0` en cas de succès,
`1` quand la commande a échoué, `2` quand la ligne de commande elle-même est
incorrecte (cette erreur-là s'affiche sous la forme `error:`, avec l'usage).
Toute autre erreur s'affiche sous la forme `Error:`, souvent suivie de
`Caused by:` et de la raison ; les raisons sont listées [plus bas](#erreurs).

Lancé seul, `oxzed` affiche un cadenas, sa version et la liste des commandes
sur la sortie d'erreur standard, et se termine avec le code `2`. `oxzed --help`
affiche cette liste sur la sortie standard et se termine avec `0` ; pour une
commande, `-h` donne un texte plus court que `--help`.

Une sortie coupée par son lecteur, comme dans `oxzed list archive.zed | head`,
n'est pas une erreur : la commande continue et ce qu'elle faisait est mené à
terme.

Les clés et les mots de passe sont effacés de la mémoire une fois utilisés.

## Inspecter une archive

```sh
oxzed list archive.zed                 # métadonnées, sans mot de passe
oxzed list archive.zed --with-names    # déchiffre aussi les vrais noms de fichiers
oxzed list archive.zed -v              # ajoute les identifiants de fichiers et les flux MS-CFB
```

| option | effet |
|---|---|
| `--with-names` | déchiffre les vrais noms de fichiers ; exige le mot de passe |
| `-l`, `--login <LOGIN>` | accès à utiliser avec `--with-names` |
| `--password-stdin` | lit le mot de passe sur l'entrée standard |
| `-v`, `--verbose` | affiche l'identifiant et le nom de flux de chaque entrée, et liste les flux du conteneur |

Sans mot de passe, `list` montre déjà l'application créatrice, le mode de
chiffrement et la taille de clé, les accès, et la hiérarchie complète avec
tailles et dates, sous des [noms semi-anonymisés](/fr/format/overview/#ce-qui-se-lit-sans-secret)
tels que `File1.txt`.

Exemple, sur une archive aux répertoires imbriqués :

```
Archive
  original name       : (none)
  created with        : {00000014-A810-3CA8-8868-36F59DEFD14D} (ZEDFREE 2025.1)
  created on          : 2026-10-06 18:53:31Z
  encryption          : AES-CBC-CTS / AES-128 bits
  global IV           : 672ce9dcbfdaa45270e4950653694341

Access entries (1)
  password · oxidezed [admin]
      PKCS#12 SHA-256 derivation · PBE 100000 iter. (8-byte salt) · PBA 200000 iter. (8-byte salt)
      added on 2026-10-06 18:53:48Z

Content (5 entries: 2 files, 3 directories)

  New folder/
    New folder/
      accentue.txt                               24  2026-10-06 18:40:43Z
  dossier_vide/
  accentue.txt                               24  2026-10-06 18:40:43Z
```

Ce que signifient les lignes les moins évidentes :

| ligne | signification |
|---|---|
| `original name` | le nom sous lequel l'archive a été créée ; le client actuel écrit `(none)` |
| `created with` | l'identifiant de l'application qui a créé l'archive, suivi du nom que le client officiel affiche pour lui dans sa fenêtre Propriétés quand il le connaît ; `(not recorded)` sur une archive qui n'en porte pas, ce qu'écrit oxzed sauf si `create` reçoit `--created-with`. La [page du format](/fr/format/tlv/#lidentifiant-de-lapplication) liste les identifiants |
| `global IV` | une valeur aléatoire de l'archive, dont est dérivé l'[IV](/fr/format/encryption/) propre à chaque fichier ; ce n'est pas un secret |
| `[admin]` | le compte avec lequel l'archive a été créée. Un compte ajouté plus tard ne le porte pas |
| `[mandatory]` | un compte que la politique de l'archive interdit de retirer |
| `PKCS#12 SHA-256 derivation`, ou `PBKDF2 HMAC-SHA-512` | comment la clé est [dérivée du mot de passe](/fr/format/access/) |
| `PBE … iter.` | itérations de la dérivation qui donne la clé protégeant la clé d'archive |
| `PBA … iter.` | itérations de celle qui donne la valeur avec laquelle un mot de passe est vérifié |
| `File1.txt` | un nom semi-anonymisé, numéroté par extension ; affiché à la place du vrai nom sans `--with-names` |

Si l'archive contient une propriété de métadonnées qu'oxzed ne connaît pas,
une note finale la nomme : c'est le signe d'un ajout au format, et une telle
archive n'est pas modifiée.

## Extraire

```sh
oxzed extract archive.zed -o out/            # écrit les fichiers dans out/
oxzed extract archive.zed --dry-run          # déchiffre tout, n'écrit rien
oxzed extract archive.zed -o out/ -l alice   # choisit l'accès
```

| option | effet |
|---|---|
| `-o`, `--output <DIR>` | répertoire de destination, créé au besoin ; par défaut `.` |
| `-l`, `--login <LOGIN>` | accès à utiliser, quand l'archive en a plusieurs |
| `--password-stdin` | lit le mot de passe sur l'entrée standard |
| `--dry-run` | déchiffre et vérifie tout sans rien écrire |
| `--overwrite` | remplace les fichiers qui existent déjà dans la destination |
| `--no-verify` | extrait un fichier même quand son flux stocké ne correspond pas à son sceau |
| `--allow-unsealed` | extrait une archive qui n'a pas de clé de sceau, avec un avertissement |

Chaque fichier porte un [sceau](/fr/format/integrity/#une-paire-de-sceaux-par-fichier)
à clé de son flux chiffré. L'extraction le vérifie avant de déchiffrer chaque
fichier et s'arrête au premier écart, comme le fait le client officiel : les
fichiers qui le précèdent dans l'archive sont déjà écrits, les autres non. Un
écart signifie que l'archive a été modifiée après sa création par quelqu'un qui n'a pas le secret. `--no-verify` en fait un
avertissement ; ce qui a été endommagé peut alors tout de même échouer au déchiffrement ou à la décompression.

L'archive dans son ensemble est vérifiée elle aussi, comme le fait le client
quand il en ouvre une : si le fichier n'est pas tel que son dernier rédacteur
l'a scellé, `extract` affiche un avertissement et continue, puisque le sceau
propre à chaque fichier dit si ce fichier est digne de confiance. Le client
ouvrirait une telle archive en lecture seule. Un flux de sceau qui a été
retiré est signalé comme un flux qui ne correspond pas. Une chose échappe à
cette vérification par construction : les quelques octets où le flux de sceau
stocke son propre condensé. Après un tel avertissement, les fichiers extraits
ne sont pas garantis : un fichier dont le sceau a été retiré du catalogue est
extrait comme un fichier qui n'en a jamais eu.

Une archive qui n'a **pas de clé de sceau** est refusée avant toute écriture.
La clé des sceaux est stockée dans une partie de l'archive qu'aucun mot de
passe ne protège : n'importe qui peut la retirer, et aucune des vérifications
ci-dessus n'est alors possible. Une telle archive est soit au format de 2017,
antérieur aux sceaux, soit une archive privée de sa clé pour qu'une
modification passe inaperçue, et rien dans le fichier ne distingue les deux.
`--allow-unsealed` l'extrait avec un avertissement, pour une archive ancienne
dont la provenance est sûre ; `--no-verify` n'en tient pas lieu.

L'extraction recrée la hiérarchie des répertoires, refuse les noms d'entrée
qui écriraient hors du répertoire cible, et vérifie chaque fichier déchiffré
avec la taille enregistrée dans le catalogue. Elle refuse de remplacer un
fichier qui existe déjà, sauf si `--overwrite` est donné : toutes les
destinations sont examinées d'abord, si bien qu'un fichier qui gêne arrête
l'extraction avant que quoi que ce soit ne soit écrit. Avec `--overwrite`, un
lien symbolique qui gêne est remplacé, pas suivi.

Chaque fichier extrait reçoit la date de modification que l'archive a
enregistrée pour lui, celle que `list` affiche, comme le fait le client. Les
répertoires sont datés de l'extraction.

## Créer

:::caution[Gardez une copie]
Le client officiel ouvre les archives produites par `create` sans signaler
d'altération : les [sceaux d'intégrité](/fr/format/integrity/), ceux de chaque
fichier compris, sont ceux qu'il aurait écrits. C'est vérifié avec deux
versions du client gratuit, 2025.1.14 et 2026.3.6, et aucune autre ; le fait
que le client extrait leurs fichiers octet pour octet, les archives de plus de
1 Mio et la dérivation PBKDF2 n'ont été vérifiés que sur 2026.3.6.
Gardez une autre copie de tout ce qui compte.
:::

```sh
oxzed create -o archive.zed report.pdf notes.txt -l me
oxzed create -o archive.zed data.bin --key-size 256
```

| option | effet |
|---|---|
| `-o`, `--output <PATH>` | archive à produire ; un fichier existant est refusé |
| `--overwrite` | remplace le fichier de sortie s'il existe |
| `-q`, `--quiet` | n'affiche pas le rappel de garder une autre copie |
| `-l`, `--login <LOGIN>` | nom de l'accès par mot de passe ; par défaut `user` |
| `--key-size <128\|256>` | taille de la clé AES ; par défaut 128 |
| `--kdf <pkcs12-sha256\|pbkdf2-sha512>` | dérivation du mot de passe ; la valeur par défaut, `pkcs12-sha256`, est ce que le client 2025 écrit et que celui de 2026 lit encore, `pbkdf2-sha512` est ce que le client 2026 écrit |
| `--created-with <TEXTE>` | texte du champ qui nomme l'application d'où vient une archive. Non écrit par défaut : le client officiel affiche alors « Not available » comme créateur. Avec un texte qu'il ne reconnaît pas, sa fenêtre Propriétés laisse vides le créateur, la date et le chiffrement ; l'archive s'ouvre dans les deux cas |
| `--template <ARCHIVE>` | copie le jeu de propriétés auxiliaire d'une archive **écrite par le client officiel** (celles d'oxzed n'en ont pas, sauf si elles ont été faites avec `--template`), afin que les six [condensés de sceau](/fr/format/integrity/) soient émis plutôt que quatre ; inutile pour que le client accepte l'archive |
| `--password-stdin` | lit le mot de passe sur l'entrée standard |

Chaque fichier arrive à la racine de l'archive sous son nom de base : deux
fichiers de même nom sont donc refusés. Un répertoire est refusé : donnez les
fichiers eux-mêmes. Il en va de même d'un nom qui ne pourrait pas être extrait
ensuite : un nom contenant `/`, `\` ou un caractère de contrôle, `.` ou `..`,
ou un nom commençant comme un lecteur Windows (`C:`).
Chaque fichier est enregistré avec sa propre date de modification, comme le fait le client.
L'archive est écrite à côté de sa destination et renommée à sa place une fois
complète : un `create` interrompu ne laisse aucun fichier à moitié écrit sous ce nom.
Tout est gardé en mémoire : `create` demande environ quatre fois la taille
totale de ses entrées, une commande qui modifie une archive environ trois fois
la taille de l'archive, même pour ajouter un petit fichier ou changer un mot
de passe, et `extract` environ deux fois l'archive plus son plus gros fichier.

L'archive reçoit un seul accès par mot de passe,
nommé d'après `--login`. Quand le mot de passe est saisi plutôt que transmis
par un tube, il est demandé deux fois.

Les archives de plus de 1 Mio sont scellées [par segments de 1 Mio](/fr/format/integrity/),
ce qui reproduit ce que ZED! FREE 2026.3.6 écrit ; aucun client 2025 n'était
disponible pour le vérifier sur cette version.

La valeur par défaut, AES-128, est la seule taille de clé que le client
officiel gratuit produit. Ce client ouvre les archives AES-256 écrites par
oxzed et en extrait les fichiers, mais aucune archive AES-256 produite par un
client officiel n'a été disponible pour comparaison.

## Modifier une archive

Cinq commandes modifient une archive existante, qu'elle ait été créée par
oxzed ou par le client officiel. Chacune prend le mot de passe de l'archive,
et `--login` quand elle a plusieurs accès.

```sh
oxzed add archive.zed notes.txt photo.jpg     # ajoute des fichiers à la racine
oxzed rm archive.zed notes.txt folder/old.txt # retire des fichiers
oxzed add-user archive.zed bob                # ajoute un accès par mot de passe
oxzed rm-user archive.zed bob -l alice        # retire un accès
oxzed passwd archive.zed -l alice             # change le mot de passe d'alice
```

| commande | option | effet |
|---|---|---|
| les cinq | `-l`, `--login <LOGIN>` | accès avec lequel ouvrir l'archive, quand elle en a plusieurs |
| les cinq | `--password-stdin` | lit le mot de passe sur l'entrée standard |

- **`add`** place chaque fichier à la racine de l'archive sous son nom de
  base. Un nom déjà utilisé à cet endroit est refusé : rien n'est remplacé.
  Pour remplacer un fichier, retirez-le d'abord avec `rm`.
- **`rm`** désigne chaque fichier par son chemin exact dans l'archive, tel que
  `list --with-names` l'affiche ; la casse compte. Les répertoires ne sont pas retirés. Si un nom ne correspond à rien, rien n'est
  retiré. Le dernier fichier peut être retiré ; l'archive est alors vide.
- **`add-user`** demande le mot de passe de l'archive, puis le nouveau, deux
  fois. Avec `--password-stdin`, ce sont la première et la deuxième ligne de
  l'entrée standard. Le nouvel accès ouvre les mêmes fichiers ; rien n'est
  rechiffré. C'est un utilisateur ordinaire, pas un administrateur, comme les
  utilisateurs que le client ajoute, et il utilise la dérivation de mot de
  passe de l'accès qui a ouvert l'archive.

- **`rm-user`** retire un accès désigné par son identifiant, qu'il soit par
  mot de passe ou par certificat. L'accès qui ouvre l'archive ne peut pas se
  retirer lui-même, si bien qu'il reste toujours un secret fonctionnel ; un
  accès obligatoire est refusé. N'importe quel accès peut retirer n'importe
  quel autre, celui du créateur compris : oxzed n'applique pas le rôle
  d'administrateur du client, et une archive laissée sans administrateur
  s'ouvre toujours dans le client.
- **`passwd`** change le mot de passe de l'accès qui ouvre l'archive : le seul
  quand il n'y en a qu'un, celui de `--login` sinon. Il demande le mot de
  passe actuel, puis le nouveau, deux fois ; avec `--password-stdin`, ce sont
  la première et la deuxième ligne. L'entrée garde son identifiant, son rang,
  sa date et sa dérivation ; seuls les champs qui dépendent du mot de passe
  sont réécrits.

:::caution[Ce que protège le retrait d'un accès ou le changement d'un mot de passe]
Le fichier tel qu'il est à partir de ce moment. La clé d'archive n'est pas
renouvelée et les fichiers ne sont pas rechiffrés : l'ancien secret ouvre donc
toujours toute copie du conteneur faite auparavant, et quelqu'un qui l'a
ouvert une fois peut avoir gardé la clé. Pour écarter quelqu'un définitivement,
créez une nouvelle archive.
:::

L'archive n'est jamais modifiée sur place. oxzed écrit le nouveau conteneur à
côté de l'original, recalcule ses [sceaux](/fr/format/integrity/), le rouvre
et vérifie que chaque fichier se lit toujours et que chaque sceau tient, et
alors seulement le met à la place de l'original. Un échec à n'importe quelle
étape laisse l'original intact.

Avant tout cela, les sceaux de l'original sont vérifiés, ceux de l'archive
entière et le sceau de flux de chaque fichier, et la commande s'arrête sans
rien écrire si l'un d'eux ne tient pas. Le nouveau conteneur est scellé par
oxzed, avec la clé qu'ouvre votre mot de passe : modifier une archive que
quelqu'un a altérée sans le mot de passe ferait passer cette altération pour
la vôtre, et le client officiel l'ouvrirait ensuite sans avertissement. Une
archive dont le flux de sceau manque est refusée pour la même raison.
`oxzed extract --dry-run` montre ce que disent les sceaux d'une archive.

Ce qui en découle :

- le répertoire de l'archive doit être accessible en écriture, et avoir la
  place pour une seconde copie ;
- le nouveau fichier est écrit sous le nom `<archive>.oxzed-<pid>-<n>.tmp`. Un
  échec le supprime ; un processus tué le laisse derrière lui, et sous Linux
  la modification suivante de cette archive le nettoie ;
- une archive en lecture seule est refusée, et un lien symbolique est suivi :
  c'est le fichier vers lequel il pointe qui est remplacé ;
- l'archive est verrouillée pendant sa modification : une seconde modification
  lancée entre-temps est refusée avec `this archive is being modified by another
  process`, et peut simplement être relancée ;
- la vérification lit toute l'archive, si bien qu'un fichier déjà endommagé
  avant le changement la fait échouer : retirez d'abord ce fichier avec `rm`.

Tout ce qu'oxzed ne change pas est repris octet pour octet : les autres
accès, ceux par RSA compris, et le filigrane du client. Les données chiffrées
d'un fichier retiré ne restent pas dans le conteneur.

:::note[Vérifié avec le client]
ZED! FREE 2026.3.6 ouvre le résultat sans avertissement d'altération et
l'extrait octet pour octet, après chacune des cinq commandes sur une archive
qu'il a créée lui-même, et après leur combinaison sur une archive créée par
oxzed ; l'utilisateur ajouté l'y ouvre aussi, et le nouveau mot de passe est
celui qu'il accepte. Non vérifié sur 2025.1.14.
:::

## Erreurs

Chaque échec a son propre message, afin qu'un mot de passe erroné ne soit
jamais confondu avec une archive endommagée :

| message | signification |
|---|---|
| `wrong password` | le vérificateur de mot de passe ne correspondait pas |
| `no access entry for user "..." in this archive` | `--login` nomme un accès que l'archive n'a pas |
| `several password access entries (...): one must be named` | l'archive en a plusieurs ; choisissez-en un avec `--login`. Signalé avant toute demande de mot de passe |
| `the two passwords differ; nothing was written` | la confirmation saisie à l'invite n'était pas identique |
| `no password on standard input: one line is expected per password` | `--password-stdin` a rencontré la fin de son entrée |
| `an empty password is refused; nothing was written` | `create`, `add-user` ou `passwd` a reçu un nouveau mot de passe vide |
| `reading the password at the terminal (without one, use --password-stdin)` | il n'y a pas de terminal où afficher l'invite |
| `this file is not a valid MS-CFB container` | ce n'est pas une archive `.zed` |
| `metadata stream missing: not a .zed archive ...` | un fichier MS-CFB qui n'est pas une archive `.zed` |
| `unsupported value for ..., unknown format version` | une variante du format que cet outil ne connaît pas |
| `dangerous file name in the archive ...` | un nom d'entrée qui sortirait du répertoire cible |
| `orphan entry ...` / `cycle in the directory hierarchy` / `invalid entry identifier ...` | une hiérarchie mal formée |
| `... already exists; use --overwrite to replace it` | `extract` remplacerait un fichier, ou `create` sa sortie |
| `... is one of the files to encrypt ...` / `... cannot be added to itself` | l'archive a été nommée parmi ses propres entrées |
| `failed to fill whole buffer` | l'archive est tronquée |
| `damaged archive: an access has no ...` | un accès du `_ctlfile` a perdu l'un de ses champs : toutes les commandes refusent l'archive, `list` comprise, avant de demander un mot de passe, comme le client officiel |
| `malformed TLV structure`, `damaged archive: ...`, `stream ... missing from the container`, `zlib decompression: ...`, `N bytes decrypted, M declared by the catalog` | l'archive est endommagée ; `list` peut encore montrer ce qu'elle contenait |
| `the command completed, but its output could not be written` | la sortie standard a échoué, un disque plein par exemple ; le travail lui-même a été fait |
| `"..." cannot be stored in an archive: ...` | `create` ou `add` a reçu un fichier dont le nom ne pourrait pas être extrait ensuite |
| `... is a directory: give the files themselves ...` | `create` ou `add` a reçu un répertoire |
| `invalid login "...": ...` | `create --login` ou `add-user` a reçu un identifiant vide, ou contenant des caractères de contrôle |
| `warning: ...: the archive was modified after it was last sealed ...` | `extract` : le fichier n'est pas tel que son dernier rédacteur l'a laissé ; ce n'est pas une erreur |
| `the archive has no seal key: ...` | `extract` : rien dans l'archive ne peut être vérifié, parce qu'elle est antérieure aux sceaux ou parce que sa clé de sceau a été retirée ; `--allow-unsealed` l'extrait quand même |
| `...: the stored stream does not match its seal ...` | les données chiffrées du fichier ont été modifiées après la création de l'archive |
| `unsupported access method: this access entry uses an RSA key ...` | `--login` nomme un accès par certificat ; utilisez un accès par mot de passe de la même archive |
| `no file named "..." in this archive` | `rm` a reçu un chemin que l'archive ne contient pas |
| `"..." is a directory, not a file` | `rm` a reçu un répertoire ; il ne retire que des fichiers |
| `this archive is being modified by another process` | un autre oxzed est en train de la modifier ; relancez la commande une fois qu'il a terminé |
| `... is read-only` | `create --overwrite` a reçu un fichier en lecture seule à remplacer |
| `directories nested more than 255 levels deep` | un catalogue hostile ou endommagé |
| `an access entry named "..." already exists in this archive` | `add-user` a reçu un identifiant déjà utilisé |
| `"..." is the access that opened the archive; open it with another one to remove it` | `rm-user` a été chargé de retirer l'accès qu'il utilise |
| `"..." is a mandatory access and cannot be removed` | `rm-user` a reçu un accès de recouvrement |
| `this archive cannot be modified: ...` | le fichier est en lecture seule, ou il n'a pas de propriété `_seals` ou pas de clé de sceau (archives antérieures aux sceaux), ou l'un de ses fichiers ne porte pas de sceau, ou il contient des métadonnées qu'oxzed perdrait |
| `the archive was modified after it was last sealed (...); it is left as it was` | `add`, `rm`, `add-user`, `rm-user`, `passwd` : les sceaux de l'archive ne tiennent pas, et la commande l'aurait scellée à nouveau ; rien n'a été écrit |
| `the modified archive failed its own check (...)` | l'archive réécrite ne s'est pas relue correctement, l'original est intact |
| `two entries are named "..." in the same directory` | un nom utilisé deux fois, dans l'archive ou parmi les fichiers donnés à `create` ou `add` |
