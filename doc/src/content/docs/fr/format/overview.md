---
title: "Vue d'ensemble"
description: "Structure générale d'une archive .zed, du conteneur aux flux chiffrés."
---

Une archive `.zed` est un fichier **MS-CFB** (*Compound File Binary*), le
format de conteneur des anciens documents Office. On la reconnaît à sa
signature :

```
D0 CF 11 E0 A1 B1 1A E1
```

Un conteneur MS-CFB est un petit système de fichiers : il contient des **flux**
(l'équivalent des fichiers) et des **stockages** (l'équivalent des
répertoires). Une archive `.zed` y stocke ses métadonnées et le contenu de
chaque fichier archivé.

## Les flux d'une archive

Inventaire d'une archive produite par ZED! FREE 2025.1.14, contenant trois
fichiers :

| flux | taille | rôle |
|---|---|---|
| `\x05` `5haaaaqaIekzeecnWj31zxh0Nc` | 2 100 o | **métadonnées** : propriétés OLEPS |
| `2E656D59706F4A111E8C4B643060A0` | 35 o | contenu chiffré d'un fichier |
| `C5262E7CF3D810278E4E38F7FF8C1A` | 4 107 o | contenu chiffré d'un fichier |
| `E1782BE1A8D178B02F045B9B810595` | 25 o | contenu chiffré d'un fichier |
| `\x05` `RydaaaqaIekzeecnWj31zxh0Nc` / `CONTENTS` | 244 o | propriétés auxiliaires |
| `\x05` `RydaaaqaIekzeecnWj31zxh0Nc` / `prop0005` | 6 464 o | filigrane |
| `~zedCFSTG_PGI_SEAL_STREAM` | 8 192 o | sceau |

Le caractère `\x05` au début d'un nom est la convention MS-OLEPS pour un flux
de propriétés.

- **Le flux de métadonnées** porte trois blocs : le
  [`_ctlfile`](/fr/format/ctlfile/) (propriétés globales et liste des accès,
  obfusqué), le `_catalog` (liste des fichiers, en clair) et, absent de la
  spécification de 2017,
  [`_seals`](/fr/format/integrity/) (condensés d'intégrité). Voir
  [Métadonnées OLEPS](/fr/format/metadata/).
- **Chaque fichier archivé** occupe son propre flux, dont le
  [nom dérive de son identifiant](/fr/format/encryption/#nom-du-flux-dun-fichier).
  Les répertoires n'ont pas de flux.
- **Le stockage `Ryd...`** est un *second* jeu de propriétés OLEPS, qui
  contient le filigrane que le client affiche en arrière-plan. La spécification
  de 2017 le dit facultatif, et il l'est en effet : le client accepte les
  archives qui en sont dépourvues. oxzed ne l'émet qu'avec `--template`, qui le
  copie depuis une archive de référence : il ne peut pas être construit de
  toutes pièces. Voir [le jeu de propriétés
  auxiliaire](/fr/format/metadata/#le-jeu-de-propriétés-auxiliaire).
- **Le flux `~zedCFSTG_PGI_SEAL_STREAM`** est absent de la spécification de
  2017, et c'est la seule pièce qui compte à l'écriture : son condensé racine
  couvre le **conteneur entier**, si bien que sans lui le client signale une
  altération et ouvre l'archive en lecture seule. oxzed l'écrit toujours. Voir
  [Sceaux d'intégrité](/fr/format/integrity/).

## Le modèle de clés

![Un mot de passe ou un certificat RSA ouvre la clé d'archive, qui chiffre les noms et le contenu des fichiers](../../../../assets/diagrams/key-model.fr.svg)

1. Une unique **clé d'archive**, de 16 ou 32 octets, chiffre tous les noms et
   tous les contenus. Une **clé secondaire**, enveloppée avec elle, fournit la
   clé des [sceaux d'intégrité](/fr/format/integrity/) et rien d'autre.
2. Cette clé est stockée **une fois par accès**, chiffrée avec une clé propre
   à cet accès. Ajouter un destinataire revient à ajouter une copie de la clé
   d'archive chiffrée pour lui ; le contenu n'est pas rechiffré.
3. Pour un accès par mot de passe, la clé utilisateur est **dérivée** du mot
   de passe : avec la méthode PKCS#12 jusqu'au client 2025, avec PBKDF2 dans
   celui de 2026. Voir [Accès et clés](/fr/format/access/).

## Ce qui se lit sans secret

Une archive révèle beaucoup sans mot de passe :

- l'application qui l'a créée et sa date de création ;
- le mode de chiffrement et la taille de clé ;
- la liste des accès : noms d'utilisateur, type d'accès, privilèges,
  paramètres de dérivation ;
- la **hiérarchie complète** des fichiers et des répertoires, avec les tailles
  et les dates ;
- un **nom semi-anonymisé** pour chaque fichier, qui conserve l'extension :
  `File1.txt`, `File2.bin`.

L'[article du SSTIC 2024](/fr/sources/#autres-travaux-publiés), qui a étudié
les versions de 2023, en liste davantage : les clés publiques des destinataires,
le chemin d'origine complet de l'archive (CVE-2023-50439 ; les clients de 2025
et 2026 y écrivent `(none)`), et, dans les archives produites par les éditions
entreprise, le fichier de clés de leur créateur, dont la clé privée n'est
protégée que par un mot de passe. Aucune des archives de ZED! FREE examinées
ici ne contient un tel fichier de clés.

:::caution[L'extension fuit]
Le nom semi-anonymisé est stocké **en clair** dans le `_catalog`. Il révèle
l'extension de chaque fichier, sa taille exacte avant compression et ses dates.
Seul le vrai nom est chiffré.
:::

## Limites de l'édition gratuite

L'éditeur décrit ZED! FREE comme un simple lecteur. Les builds 2025.1.14 et
2026.3.6 créent néanmoins des archives, avec ces restrictions : AES-128
uniquement, 200 fichiers au plus, deux accès. Voir
[ZED! FREE](/fr/client/zed-free/).
