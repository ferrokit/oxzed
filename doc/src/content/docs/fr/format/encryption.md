---
title: Chiffrement du contenu
description: "AES-CBC sans bourrage, les traitements de fin de flux STREAM et CTS, les blocs de 512 octets et la dérivation des IV."
---

Les noms et les contenus des fichiers sont chiffrés avec la **clé d'archive**
en AES-CBC, **sans bourrage** : le chiffré a toujours exactement la taille du
clair. Quand le clair ne se termine pas sur une frontière de 16 octets, un
**traitement de fin de flux** prend en charge le dernier bloc partiel.

Il existe deux traitements, désignés par `encryption_mode` :

| code | mode | usage |
|---|---|---|
| **103** | AES-CBC-STREAM | ancien mode par défaut ; toujours utilisé pour le `_ctlfile` |
| **104** | AES-CBC-CTS | **mode par défaut du client de 2025** |

## STREAM

Propre au format ZED!. Le dernier bloc partiel est masqué par le **chiffrement
ECB** du dernier bloc chiffré complet :

```
full blocks   :  C₁ ... Cₖ = AES-CBC(key, IV, P₁ ... Pₖ)
partial block :  Cₖ₊₁    = Pₖ₊₁ ⊕ AES-ECB(key, Cₖ)      (truncated)
```

Si le chiffré entier est plus court qu'un bloc, c'est l'**IV** qui tient lieu
de `Cₖ`.

Le masque ne dépend que de données déjà chiffrées : **chiffrement et
déchiffrement sont la même opération** sur ce dernier bloc. Seule la partie CBC
change de sens.

L'[article du SSTIC 2024](/fr/sources/#autres-travaux-publiés) décrit le même
mode sous le nom « AES-CBC-ZED » : du CBC pour les premiers blocs, puis quelque
chose de proche de CFB pour le dernier.

## CTS

Le *ciphertext stealing*, dans la variante **CBC-CS3** de l'addendum à la
NIST SP 800-38A. Les deux derniers blocs sont permutés et le
dernier est tronqué, de sorte que le chiffré garde la taille du clair.

:::caution[CTS exige au moins 17 octets]
En dessous, CTS est impossible : il lui faut au moins un bloc complet plus un
octet. Le format se rabat alors sur **STREAM**, y compris pour **exactement
16 octets**, la frontière est donc `≤ 16 → STREAM`, `> 16 → CTS`.

Ce repli s'applique quel que soit le mode déclaré, aux noms comme à chaque bloc
de 512 octets du contenu.
:::

## Noms de fichiers

Le nom réel est encodé en **UTF-16LE**, puis chiffré avec la clé d'archive et un
**IV propre à chaque entrée** :

```
IV_entry = files_iv ⊕ file_id
```

:::danger[La spécification de 2017 se trompe sur ce point]
Elle affirme que tous les noms et tous les contenus partagent le même IV,
`files_iv`. Sur les archives de 2025, l'IV est **diversifié par fichier**. Un
lecteur qui utilise `files_iv` tel quel déchiffre correctement la **fin** de
chaque nom et produit du bruit sur le premier bloc : la signature exacte d'une
bonne clé avec un mauvais IV.

C'est ce qui rend l'extracteur de référence `zedie.py` inopérant sur les
archives récentes.
:::

L'IV a été établi en le résolvant : en CBC, `P₁ = AES-dec(key, C₁) ⊕ IV`, donc
un clair et un chiffré connus donnent l'IV. Le XOR du résultat avec `files_iv`
a reproduit le `file_id`, octet pour octet, pour chacun des fichiers.

## Contenu des fichiers

1. Le clair est **compressé avec zlib** (RFC 1950), en un seul flux.
2. Le flux compressé est découpé en **blocs de 512 octets** ; le dernier peut
   être plus court.
3. Chaque bloc de 512 octets `n` est chiffré **indépendamment**, avec son propre
   IV :

```
IV_chunk(n) = AES-ECB(key, IV_entry ⊕ (n as little-endian uint64 ‖ 8 zero bytes))
```

4. Chaque bloc de 512 octets applique le traitement de fin de flux, avec le
   repli sur STREAM pour ceux de 16 octets ou moins.

Le flux zlib traverse les frontières de ces blocs : **tout déchiffrer, puis
décompresser en continu**, jamais bloc par bloc.

:::note[Un fichier vide produit quand même un flux]
Le plus petit flux zlib fait 8 octets. Un fichier de 0 octet donne donc un flux
chiffré de 8 octets, traité par STREAM.
:::

## Nom du flux d'un fichier

Le flux MS-CFB qui contient un fichier tire son nom du `file_id` :

1. **réordonner** les 16 octets selon `3 2 1 0 5 4 7 6 8 9 10 11 12 13 14 15` ;
2. garder les **quinze premiers** ;
3. encoder en **hexadécimal majuscule**.

```
file_id      F7 14 C0 93 27 64 26 47 99 1F F5 0D 45 52 FB 00
reordered    93 C0 14 F7 64 27 47 26 99 1F F5 0D 45 52 FB 00
stream name  93C014F764274726991FF50D4552FB
```

Le nom fait toujours **30 caractères**, un de moins que la limite de
31 caractères des noms d'entrée MS-CFB. Le seizième octet d'un `file_id` est nul
dans toutes les archives observées, et n'intervient pas.

:::danger[Quinze octets, pas « zéros de fin supprimés »]
Le texte de la spécification ne donne aucune règle ; `zedie.py` supprime
**tous** les octets nuls de fin. Les deux concordent sauf si le quinzième octet
est nul lui aussi, soit un identifiant sur 256, et là ils divergent :

```
file_id      72 3E 38 1B AF CA F0 95 A7 94 AA B4 EC C7 00 00
client       1B383E72CAAF95F0A794AAB4ECC700      30 characters
zedie.py     1B383E72CAAF95F0A794AAB4ECC7        28 characters
```

ZED! FREE 2026.3.6 ne cherche que le nom de 30 caractères. Face au nom plus
court, il ouvre l'archive sans un mot et **n'affiche pas le fichier**. Établi
sur deux archives ne différant que par ce nom : le fichier est listé et extrait
avec le premier, absent avec le second.

oxzed écrivait d'abord le nom le plus court, si bien qu'environ un fichier sur
256 des archives qu'il créait était invisible pour le client. Il écrit désormais
trente caractères, et lit toujours le nom plus court en repli.
:::

## Ce que le format ne protège pas

- **Les tailles** : `file_size` est en clair dans le catalogue, et la taille du
  flux chiffré trahit celle du flux compressé.
- **L'identité des contenus d'une archive à l'autre** n'est pas révélée : deux
  fichiers identiques ont des `file_id` différents, donc des IV différents, donc
  des chiffrés différents, y compris au sein d'une même archive.
- **L'intégrité** : CBC n'authentifie pas. C'est le rôle des
  [sceaux](/fr/format/integrity/), qui sont un mécanisme distinct.
- **Un flux court en mode STREAM est malléable** : sous 16 octets, le flux
  entier est le clair combiné par XOR à un masque qui ne dépend que de la clé
  et de l'IV. Inverser un bit du chiffré inverse le même bit du contenu
  compressé, comme le relève
  l'[article du SSTIC 2024](/fr/sources/#autres-travaux-publiés). Le
  [sceau par fichier](/fr/format/integrity/#une-paire-de-sceaux-par-fichier)
  est ce que le client y oppose.
