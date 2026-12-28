---
title: Écarts avec la spécification de 2017
description: "Ce qui a changé entre la rétro-ingénierie de 2017 et les archives produites en 2025, et comment chaque écart a été établi."
---

[La spécification de Sylvain Beucler](/fr/sources/) reste fiable sur
l'essentiel : conteneur MS-CFB, flux de métadonnées, obfuscation du `_ctlfile`
avec une clé statique, dérivation PKCS#12, modes STREAM et CTS, blocs de
512 octets. Toutes ces constantes sont **inchangées** en 2025.

Elle diverge sur sept points. Aucun n'a été supposé : chacun a été établi
avec le client officiel, ZED! FREE 2025.1.14 d'abord, puis 2026.3.6. La colonne
« 2025 » ci-dessous vaut pour les deux.

## 1. IV diversifié par fichier

| 2017 | 2025 |
|---|---|
| tous les noms et contenus utilisent `files_iv` | chaque entrée utilise `files_iv ⊕ file_id` |

**Conséquence** : un lecteur fidèle à la spécification déchiffre la fin de
chaque nom et produit du bruit sur le premier bloc. L'extracteur `zedie.py` ne
déchiffre aucune archive de 2025.

**Établi en** résolvant l'IV sur un clair connu : le XOR de l'IV requis avec
`files_iv` a reproduit exactement le `file_id` de chaque fichier. Puis validé
par une extraction identique octet pour octet. [Détails](/fr/format/encryption/#noms-de-fichiers)

## 2. Index des propriétés OLEPS

| 2017 | 2025 |
|---|---|
| `_ctlfile` = 3, `_catalog` = 4 | `_ctlfile` = 4, `_catalog` = 5, `_seals` = 6 |

**Conséquence** : un lecteur qui code les index en dur lit les mauvaises
propriétés. C'est le cas de `zedie.py`.

**Établi en** lisant le dictionnaire OLEPS d'archives produites par le client.
[Détails](/fr/format/metadata/#le-piège-des-indices)

## 3. Version du `_ctlfile`

| 2017 | 2025 |
|---|---|
| délimiteur suivi de `0100` | délimiteur suivi de `0200` |

**Conséquence** : aucun effet en lecture. En écriture, le client **rejette** une
archive marquée `0100`.

**Établi en** réobfusquant un `_ctlfile` réel sans autre changement : l'archive
est devenue illisible ; le client l'accepte de nouveau avec `0200`.
[Détails](/fr/format/ctlfile/#le-champ-de-version)

## 4. Taille de `is_dir`

| 2017 | 2025 |
|---|---|
| `uint32be`, 4 octets | **1 octet** |

**Conséquence** : un lecteur strict rejette toute archive contenant un
répertoire.

**Établi par** une archive de test contenant un sous-répertoire. Cohérent avec
la [convention du troisième octet](/fr/format/tlv/#la-convention-du-troisième-octet) :
le type `80320100` se termine par `01`, comme `priv1`, que la spécification
décrit correctement comme un octet.

## 5. `login_md5` obligatoire

| 2017 | 2025 |
|---|---|
| présenté comme un index de recherche | **requis** |

**Conséquence** : un outil d'écriture qui l'omet produit une archive rejetée
avant même que le mot de passe soit demandé.

**Établi en** comparant deux archives ne différant que par ce champ. Sa valeur
(MD5 de l'identifiant en UTF-16LE) a été trouvée en comparant les encodages
possibles avec celui produit par le client. [Détails](/fr/format/access/#login_md5)

## 6. En-tête du `_catalog`

| 2017 | 2025 |
|---|---|
| suite de `fileprops` | **cinq champs d'en-tête constants**, puis les `fileprops` |

**Conséquence** : aucun effet en lecture. En écriture, un en-tête manquant fait
échouer l'ouverture avec « *Data encoding error (code 5)* ».

**Établi par** une comparaison structurelle, champ par champ, d'une archive
produite par le client et d'une archive produite par oxzed, puis en retirant
l'en-tête d'une archive réelle. [Détails](/fr/format/tlv/#len-tête-de-2025)

## 7. Champs et blocs non documentés

La spécification note que des types non identifiés peuvent exister. En 2025, ils
sont nombreux, et plusieurs sont **requis** :

| élément | statut |
|---|---|
| bloc `801c0600`, clé secondaire enveloppée | **requis** : sans lui l'archive ne s'ouvre pas |
| constantes `00f00200`, `00f10200` = 3 | **requises** : sinon « *Invalid data* » |
| propriété `_seals` | [reproductible](/fr/format/integrity/) : chaque objet scellé par un SHA-256 et un HMAC-SHA-256 |
| flux de sceau | [entièrement reproduit](/fr/format/integrity/#le-condensé-racine), condensé racine compris |
| jeu de propriétés auxiliaire (`CONTENTS`, `prop0005`) | constant par installation, copié depuis une archive de référence |
| `80100200`, `80290200`, `807c0200`, `00f20200` | constantes, émises à l'identique |
| `80750200` | suit la dérivation du mot de passe : 12 pour PKCS#12 SHA-256, 43 pour PBKDF2 |
| `00c80200`, `00c90200` | constantes par version du client ; oxzed émet les valeurs de 2025.1.14, que 2026.3.6 accepte |
| `00220300`, `80250300` | aléatoires par archive |
| `00400500`, `00410500` par entrée | [reproduits](/fr/format/integrity/#une-paire-de-sceaux-par-fichier) : sceaux à clé du contenu du fichier et de son flux stocké ; le client vérifie le second avant d'extraire |

**Établi en** comparant deux archives produites indépendamment par le client :
tout ce qui ne varie pas entre elles est une constante. Une archive de trois
fichiers et une archive d'un seul fichier ont révélé que plusieurs valeurs
prises pour des compteurs n'en sont pas. [Référence complète](/fr/format/tlv/)

## Ce qui n'est pas un écart

Deux points pourraient passer pour des écarts et n'en sont pas :

- **Les noms des flux de fichiers** font 30 caractères hexadécimaux, pas 32 : le
  texte de la spécification omet que seuls les quinze premiers octets du
  `file_id` sont encodés. La description est incomplète ; le format n'a pas
  changé. `zedie.py` comble le manque en supprimant tous les octets nuls de fin,
  ce qui est [faux pour un identifiant sur 256](/fr/format/encryption/#nom-du-flux-dun-fichier).
- **CTS comme mode par défaut** : la spécification décrit les deux modes ; le
  client de 2025 utilise simplement CTS (104) plutôt que STREAM (103).
