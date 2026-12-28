---
title: Métadonnées OLEPS
description: Le flux de métadonnées, ses propriétés nommées et le piège des indices.
---

Les métadonnées d'une archive tiennent dans un seul flux, nommé :

```
\x05 5haaaaqaIekzeecnWj31zxh0Nc
```

c'est-à-dire l'octet `0x05` suivi de 26 caractères ASCII. Ce nom est inchangé
entre 2017 et 2025.

Le flux suit le format **MS-OLEPS** (*OLE Property Set*), celui-là même qui
sert aux propriétés des documents Office : un jeu de propriétés typées,
désignées par un identifiant numérique, avec un dictionnaire qui associe des
noms à certains identifiants.

## Structure du flux

```
PropertySetStream
├── byte order           FE FF          (little-endian)
├── version              0
├── system identifier    0x00020005
├── CLSID                fa000000 0488a84c 886836f5 9defd14d
├── number of sets       1
└── FMTID + offset       ff000000 0488a84c 886836f5 9defd14d
        │
        └── PropertySet
            ├── size, number of properties
            ├── table (identifier, offset) × n
            ├── id 1    code page         VT_I2  = 1200 (UTF-16)
            ├── id 0x80000000  locale     VT_UI4 = 1033 (en-US)
            ├── id 0    dictionary        names → identifiers
            ├── id 4    _ctlfile          VT_BLOB
            ├── id 5    _catalog          VT_BLOB
            └── id 6    _seals            VT_BLOB   (2025)
```

Les trois propriétés utiles sont des `VT_BLOB` (type `0x0041`) : un entier de
4 octets donnant la longueur, puis les octets. Leur contenu est
[structuré en TLV](/fr/format/tlv/).

Le CLSID n'est pas nul, contrairement à ce que cette page a dit pendant un
temps : c'est le FMTID dont le premier octet passe de `ff` à `fa`, identique
sur toutes les archives observées. oxzed y écrit seize octets nuls et omet
complètement la propriété de paramètres régionaux, émettant cinq propriétés au
lieu de six, et le client l'accepte. Ni l'un ni l'autre n'est requis ; ce sont
deux différences entre notre écriture et celle du client, consignées ici plutôt
que gommées.

## Le dictionnaire

La propriété d'identifiant **0** n'a pas de champ de type : elle commence
directement par son nombre d'entrées. Chaque entrée associe un identifiant à un
nom :

| champ | taille |
|---|---|
| identifiant | 4 octets |
| longueur | 4 octets |
| nom | *longueur* caractères |

Avec la page de codes 1200, les noms sont en **UTF-16LE** et la longueur compte
des **caractères** (NUL final compris), non des octets. Chaque entrée est
alignée sur 4 octets.

Dictionnaire d'une archive de 2025 :

| identifiant | nom |
|---|---|
| 4 | `_ctlfile` |
| 5 | `_catalog` |
| 6 | `_seals` |

## Le piège des indices

:::danger[Ne lisez jamais ces propriétés par indice]
La spécification de 2017 place `_ctlfile` à l'indice **3** et `_catalog` à
l'indice **4**. Dans les archives de 2025, ils sont en **4** et **5**, et
`_seals` occupe le **6**.

Un lecteur qui code ces indices en dur lit donc les mauvaises propriétés. C'est
le cas de l'extracteur de référence `zedie.py` : `_CTLFILE_IDX = 3`,
`_CATALOG_IDX = 4`.

**Les noms doivent être résolus par le dictionnaire.** C'est à cela qu'il sert.
:::

Une propriété présente mais absente du dictionnaire ne doit pas être ignorée en
silence : c'est le signe d'un ajout au format.

## Les trois blocs

| propriété | contenu | protection |
|---|---|---|
| [`_ctlfile`](/fr/format/ctlfile/) | propriétés globales, liste des accès, clé secondaire | obfuscation avec une clé statique |
| `_catalog` | liste des fichiers et des répertoires | **aucune** |
| [`_seals`](/fr/format/integrity/) | condensés d'intégrité | aucune, mais trois des six sont calculés avec une clé |

Le `_catalog` est stocké en clair : seuls les vrais noms qu'il contient sont
chiffrés, avec la clé d'archive. C'est pourquoi la hiérarchie, les tailles et
les dates d'une archive se lisent sans mot de passe.

## Le jeu de propriétés auxiliaire

Une archive de 2025 porte un **second** jeu de propriétés, dans son propre
stockage dont le nom diffère de celui du flux de métadonnées par trois
caractères, `Ryd` au lieu de `5ha` :

| flux | taille | contenu |
|---|---|---|
| `\x05Ryd...` / `CONTENTS` | 244 o | l'index propre au jeu |
| `\x05Ryd...` / `prop0005` | 6 464 o | le filigrane |

Les deux sont **identiques octet pour octet dans toutes les archives de test**,
et `prop0005` a une entropie de 7,93 bits par octet. Invariant et
incompressible : un blob que l'installation a produit une fois, non quelque
chose de dérivé pour chaque archive. Il ne peut pas être construit de toutes
pièces, et c'est pourquoi `oxzed create --template` le copie depuis une archive
qui vous appartient au lieu qu'oxzed en livre un : ce serait celui d'une autre
installation, et redistribuer un filigrane n'est pas de notre ressort.

Sa présence rend calculable la troisième [paire de sceaux](/fr/format/integrity/).
Le client ne l'exige pas : les archives qui en sont dépourvues sont acceptées.
