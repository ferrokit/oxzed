---
title: Structures TLV
description: Le format Type-Length-Value et la référence de tous les champs observés.
---

Le `_ctlfile` déchiffré, le `_catalog` et `_seals` sont des suites de champs
**TLV** (*Type-Length-Value*) :

| partie | taille | encodage |
|---|---|---|
| type | 4 octets | opaque, écrit en hexadécimal |
| longueur | 4 octets | entier **big-endian** |
| valeur | *longueur* octets | dépend du type |

Une valeur peut elle-même être une suite de champs TLV : c'est ainsi que se
construisent les structures imbriquées. Un même type peut se répéter dans une
structure pour former une liste : c'est le cas de `fileprops` dans le
`_catalog`.

Les types sont des **identifiants de 4 octets**, pas des entiers : la notation
`80110600` désigne les octets `80 11 06 00`. Plusieurs commencent par `00`, ce
qui fait de toute conversion numérique une source de confusion.

## La convention du troisième octet

Sur tous les champs observés, le troisième octet du type annonce l'encodage de
la valeur :

| 3e octet | encodage | exemples |
|---|---|---|
| `01` | un octet | `priv1`, `is_dir` |
| `02` | entier big-endian de 4 octets | `encryption_mode`, `pbe_iter` |
| `03` | 16 octets bruts, condensé ou identifiant | `login_md5`, `00220300` |
| `04` | chaîne UTF-16LE | `login`, `archive_pathname` |
| `05` | suite d'octets de longueur quelconque | `files_iv`, `file_size`, dates, condensés |
| `06` | structure TLV imbriquée | `fileprops`, `accesslist` |

:::note[Une convention observée, non documentée]
Cette règle ne figure nulle part dans la spécification de 2017. Elle vaut pour
tous les champs rencontrés, et elle a révélé une erreur de la spécification :
`is_dir`, de type `80320100`, y est donné sur 4 octets, alors que son `01`
désigne un seul octet, ce que confirment les archives de 2025.
:::

## Légende

Dans les tableaux ci-dessous :

- **spec** : documenté par la spécification de 2017 ;
- **2025** : absent de la spécification, observé sur les archives de 2025 ;
- **constante** : même valeur sur toutes les archives observées, quel que soit
  le contenu.

## `_ctlfile`

### Premier niveau

| type | nom | valeur | origine |
|---|---|---|---|
| `80100200` | | 2 | 2025, constante |
| `80110600` | `fileprops` | structure | spec |
| `80140600` | `accesslist` | structure | spec |
| `001b0600` | `archive_extraprops` | structure, facultative | spec |
| `801c0600` | | structure : clé secondaire | 2025 |
| `001d0600` | | structure : constantes | 2025 |

### `fileprops`, propriétés globales

| type | nom | valeur | origine |
|---|---|---|---|
| `00220300` | | 16 octets, aléatoires par archive | 2025 |
| `00230400` | `archive_pathname` | nom initial ; `(none)` dans les archives de 2025 et 2026. Des versions antérieures y stockaient le chemin d'origine complet, en clair (CVE-2023-50439, [SSTIC 2024](/fr/sources/#autres-travaux-publiés)) | spec |
| `80250300` | | 16 octets, aléatoires par archive | 2025 |
| `80270200` | `encryption_mode` | **103** STREAM, **104** CTS | spec |
| `80260200` | `encryption_strength` | taille de clé **en octets** : 16 ou 32 | spec |
| `80280500` | `files_iv` | IV global, 16 octets | spec |
| `80290200` | | 6 | 2025, constante |

Le client de 2025 produit par défaut des archives en mode **104** (CTS). L'ordre
des champs place `encryption_mode` avant `encryption_strength`.

### `archive_extraprops`

| type | nom | valeur | origine |
|---|---|---|---|
| `00c00400` | `archive_createdwith` | identifiant de l'application, voir ci-dessous | spec |
| `00c40500` | `archive_creationtime` | FILETIME | spec |
| `00c80200` | | `d687e9dc` en 2025.1.14, `148a446c` en 2026.3.6 | constante par version du client |
| `00c90200` | | `0x678` (1656) en 2025.1.14, `0xc09` (3081) en 2026.3.6 | constante par version du client |

#### L'identifiant de l'application

`archive_createdwith` est un texte en forme de GUID. Le client affiche ce qu'il
y lit sur la ligne « Created by » de sa fenêtre Propriétés, sous la forme d'un
nom de produit et d'une version. La structure ci-dessous vient des identifiants
publiés et d'archives qui ne diffèrent que par ce champ, ouvertes dans
ZED! FREE 2026.3.6.

| groupe | exemple | contenu |
|---|---|---|
| 1 | `00000014` | le numéro de build, écrit en chiffres décimaux |
| 2, sauf le dernier chiffre | `A81` | la version, selon l'un de deux codages, voir ci-dessous |
| 2, dernier chiffre | `0` | l'édition |
| 3 | `3CA8` | le produit |
| 4 | `8868` | non lu par le client ; `8868` dans tous les identifiants publiés |
| 5 | `36F59DEFD14D` | constant ; toute autre valeur n'est pas reconnue |

**Version.** Quand les cinq premiers bits du groupe 2 valent 16 ou plus, ils
donnent une année comptée depuis 2004, et les sept bits suivants le numéro de
la version dans l'année : `A81` se lit 2025.1, `B03` se lit 2026.3. Le build
n'est alors pas affiché. En dessous de 16, le premier chiffre hexadécimal est
la version majeure et les deux suivants la mineure, puis vient le build : `100`
avec le build `188` se lit 1.0.188.

**Édition**, dernier chiffre du groupe 2 :

| chiffre | affiché après le nom du produit |
|---|---|
| `0`, `1` | rien |
| `2`, `3` | `PRO` |
| `4`, `5` | `SERVER EDITION` |
| `6`, `7` | `GUEST` |
| `8` à `B` | non reconnu |
| `C`, `E` | `TRIAL` |
| `D`, `F` | `LIMITED EDITION` |

**Produit**, groupe 3 :

| groupe 3 | nom affiché |
|---|---|
| `2CA8` | ZEDPRO |
| `3CA8` | ZEDFREE |
| `4CA8` | ZONECENTRAL |
| `5CA8` | ZED! LIMITED EDITION |
| `6CA8` | ZoneExpress! |
| `7CA8` | ZED! |
| `8CA8` | ZEDMAIL |
| `ECA8` | ORIZON |
| `FCA8` | ZONEPOINT |
| `4DA8` | CRYHOD |
| `5DA8` | CRYHOD TO GO |
| `5EA8` | ZedMail Reader Plugin for OWA |

Aucune autre valeur des deux premiers chiffres n'est reconnue : les 256 ont
été essayées. Les deux derniers, `A8` dans tous les identifiants publiés,
n'ont été modifiés que trois fois, sans qu'aucune valeur soit reconnue.

**Identifiants vus dans des archives ou publiés comme tels :**

| identifiant | écrit par | source |
|---|---|---|
| `{00000188-1000-3CA8-8868-36F59DEFD14D}` | Zed! Free 1.0.188 | la spécification de 2017 |
| `{00000018-A040-3CA8-8868-36F59DEFD14D}` | ZED! Free 2024.4 | [go-fde/zed](/fr/sources/#autres-travaux-publiés) |
| `{00000014-A810-3CA8-8868-36F59DEFD14D}` | ZED! FREE 2025.1.14 | ses archives |
| `{00000006-B030-3CA8-8868-36F59DEFD14D}` | ZED! FREE 2026.3.6 | ses archives, et go-fde/zed |

**Ce que le client en fait.** Aucune valeur ne change l'ouverture de
l'archive : toutes celles essayées ont été acceptées sans message. Seule la
fenêtre Propriétés diffère.

| valeur | « Created by » | date de création et chiffrement |
|---|---|---|
| un identifiant reconnu | produit, édition et version | affichés |
| vide, ou champ absent | `Not available` | affichés |
| toute autre valeur | vide | vides |

Le client conserve le champ tel qu'il l'a trouvé quand il modifie une archive.

oxzed n'écrit pas ce champ, sauf si `create` reçoit `--created-with` : il n'est
aucun de ces produits. `oxzed list` affiche le champ avec le nom ci-dessus
quand l'identifiant est de ceux que le client connaît.

### `accesslist`

Une liste d'entrées `passworduser` (`80610600`) et `rsauser` (`80620600`). Voir
[Accès et clés](/fr/format/access/) pour leur usage.

**Champs communs**

| type | nom | valeur | origine |
|---|---|---|---|
| `80710400` | `login` | nom d'utilisateur | spec |
| `80720300` | `login_md5` | MD5 de l'identifiant en UTF-16LE, **obligatoire** | spec |
| `807e0100` | `priv1` | 1 si administrateur | spec |
| `00830200` | `priv2` | 2 administrateur, 5 obligatoire | spec |
| `80740500` | `files_key_ciphertext` | clé d'archive chiffrée | spec |
| `00840500` | `user_creationtime` | FILETIME | spec |

**Propres à `passworduser`**

| type | nom | valeur | origine |
|---|---|---|---|
| `80750200` | | 12 à côté de `pkcs12_hashfunc` 22, 43 à côté de 43 | 2025 et 2026 |
| `80760500` | `pbe_salt` | 8 octets | spec |
| `80770200` | `pbe_iter` | 100 000 | spec |
| `80780200` | `pkcs12_hashfunc` | **21** PKCS#12 SHA-1, **22** PKCS#12 SHA-256, **43** [PBKDF2 HMAC-SHA-512](/fr/format/access/#dérivation-pbkdf2) | spec, 2026 pour 43 |
| `80790500` | `pba_checksum` | 8 octets | spec |
| `807a0500` | `pba_salt` | 8 octets | spec |
| `807b0200` | `pba_iter` | 200 000 | spec |
| `807c0200` | | 102 | 2025, constante |

**Propres à `rsauser`**

| type | nom | valeur | origine |
|---|---|---|---|
| `807d0500` | `certificate` | certificat X.509 en DER | spec |

### `801c0600`, clé secondaire

| type | valeur |
|---|---|
| `00e00500` | clé enveloppée : 16 octets + 16 octets de bourrage PKCS#7, soit 32 |
| `00e10200` | 102 : même code que dans `807c0200` |
| `00e20500` | IV de l'enveloppe, 16 octets |
| `00e30300` | 16 octets, opaques, voir ci-dessous |
| `00e40200` | taille de la clé enveloppée : 16 |

La clé que ce bloc enveloppe est ce qui [scelle l'archive](/fr/format/integrity/) ;
c'est son seul usage identifié, et c'est pourquoi retirer le bloc rend l'archive
impossible à ouvrir.

`00e30300` reste opaque, et cela n'a pas d'importance : il se trouve dans le
`_ctlfile`, que couvre la paire de sceaux `80120500`/`80130500`, si bien que le
client n'a aucun contrôle distinct sur lui. oxzed y écrit des octets aléatoires
et le client accepte l'archive. Une analyse antérieure avait conclu le
contraire, à partir d'une archive modifiée sans recalcul des sceaux :
l'avertissement venait du sceau, pas du champ.

Voir [la clé secondaire](/fr/format/access/#la-clé-secondaire).

### `001d0600`, constantes

| type | valeur |
|---|---|
| `00f00200` | 3 |
| `00f10200` | 3 |
| `00f20200` | 52 |

:::caution[Pas des compteurs]
`00f00200` et `00f10200` valent 3 sur une archive de trois fichiers. Ils valent
aussi 3 sur une archive d'un seul fichier. Ce sont des constantes : y écrire le
nombre de fichiers fait rejeter l'archive par le client, juste après le mot de
passe, avec « *Invalid data* ».
:::

## `_catalog`

### L'en-tête de 2025

La spécification décrit le `_catalog` comme une simple suite de `fileprops`.
En 2025, il commence par **cinq champs d'en-tête**, tous constants :

| type | valeur |
|---|---|
| `80100200` | 2 |
| `00120100` | 1 |
| `00130100` | 0 |
| `00140200` | 3 |
| `00150100` | 1 |

:::danger[Obligatoire]
Sans cet en-tête, le client accepte le mot de passe, signale une altération,
puis échoue à la lecture du catalogue : « *Data encoding error (code 5)* ». La
valeur 3 de `00140200` est identique sur des archives de trois fichiers et d'un
seul : ce n'est pas un compteur non plus.
:::

### `fileprops` : une entrée par fichier ou répertoire

| type | nom | valeur | origine |
|---|---|---|---|
| `80300500` | `file_id` | 16 octets ; dernier octet nul | spec |
| `00370500` | `parent_directory_id` | `file_id` du parent ; 16 zéros à la racine | spec |
| `80310400` | `filename_halfanon` | nom semi-anonymisé, **en clair** | spec |
| `80330500` | `file_size` | taille du clair, **little-endian**, 8 octets | spec |
| `80340500` | `file_creationtime` | FILETIME | spec |
| `80350500` | `file_lastwritetime` | FILETIME | spec |
| `80360500` | `file_lastaccesstime` | FILETIME | spec |
| `00380500` | `filename_ciphertext` | nom réel chiffré | spec |
| `80320100` | `is_dir` | **1 octet**, 1 si répertoire | spec, taille corrigée |
| `00390500` | | 1 octet, 0 | 2025 |
| `00400500` | | [sceau](/fr/format/integrity/#une-paire-de-sceaux-par-fichier) du contenu, 32 octets | 2025 |
| `00410500` | | sceau du flux tel qu'il est stocké, 32 octets | 2025 |

Les entiers de 4 octets sont big-endian, mais `file_size` est
**little-endian** : ce n'est pas une erreur de la spécification, c'est le
format.

Les dates sont des valeurs **FILETIME** de Windows : des intervalles de
100 nanosecondes depuis le 1er janvier 1601, sur 8 octets little-endian.

`00400500` et `00410500` sont les deux **sceaux** du fichier, des condensés à
clé de son contenu et de son flux stocké : voir
[l'intégrité](/fr/format/integrity/#une-paire-de-sceaux-par-fichier). Ils sont
absents des entrées de répertoire.

### Reconstruire la hiérarchie

Une entrée est à la racine si son `parent_directory_id` est nul ; sinon, elle
est dans le répertoire dont le `file_id` correspond.

:::caution[Les entrées ne sont pas dans l'ordre]
Le catalogue ne garantit pas qu'un répertoire précède ses enfants. Un
sous-répertoire peut apparaître avant son parent. L'extraction exige un **tri
topologique**, trier « les répertoires d'abord » ne suffit plus dès qu'il y a
deux niveaux.

Un lecteur robuste doit aussi détecter les entrées orphelines (parent
inexistant) et les cycles, qu'une archive mal formée peut contenir.
:::

## `_seals`

| type | valeur |
|---|---|
| `80100200` | 1 |
| `80110200` | 3, identifiant d'algorithme |
| `80120500` | SHA-256 du blob `_ctlfile` |
| `80130500` | HMAC-SHA-256(clé secondaire, `80120500`) |
| `80140500` | SHA-256 du blob `_catalog` |
| `80150500` | HMAC-SHA-256(clé secondaire, `80140500`) |
| `00160500` | SHA-256 du flux `prop0005` |
| `00170500` | HMAC-SHA-256(clé secondaire, `00160500`) |

Les trois paires scellent les trois objets de métadonnées. Ce qui scelle le
**conteneur** est un flux distinct, ci-dessous.

## `~zedCFSTG_PGI_SEAL_STREAM`

Ce n'est pas une propriété OLEPS mais un flux à la racine du conteneur, de
8 192 octets dont **148 sont utilisés** ; le reste est un bourrage de zéros.
C'est la seule structure du format précédée d'un en-tête, et la seule dont les
entiers sont **little-endian** :

| décalage | taille | valeur |
|---|---|---|
| 0 | 4 | 1, nombre d'enregistrements, little-endian |
| 4 | 4 | 140, longueur du TLV qui suit, little-endian |

Puis du TLV big-endian ordinaire :

| type | valeur |
|---|---|
| `80100200` | 1, version |
| `80110500` | FILETIME, 8 octets, date de création |
| `80120600` | paramètres : `80210200` = 1, `80220200` = `0x00100000` (1 Mio), `80230200` = 2 |
| `80130600` | enregistrements : `80100200` = 1, puis `80120600` { `80300500` = condensé racine de 32 octets } |

`80220200` est une **taille de segment** : le conteneur est haché par segments
de 1 Mio, dont les empreintes alimentent l'unique condensé racine. Le flux en
porte exactement un, quelle que soit la taille du conteneur.

Le condensé racine couvre tout le fichier, sa propre charge utile masquée, voir
[le condensé racine](/fr/format/integrity/#le-condensé-racine). Notez que
`80300500` est aussi le type de `file_id` dans le `_catalog` : la portée des
types est celle de leur bloc parent, elle n'est pas globale.

Voir [Sceaux d'intégrité](/fr/format/integrity/).
