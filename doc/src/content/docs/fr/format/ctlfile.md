---
title: Le _ctlfile
description: "L'enveloppe obfusquée des propriétés globales et de la liste des accès."
---

Le `_ctlfile` porte les propriétés globales de l'archive et la liste de ses
accès. Il est **obfusqué** avec une clé AES statique, identique pour toutes les
archives : ce n'est pas une protection, seulement une façon de ne pas exposer la
liste des accès en clair. Il se lit **sans mot de passe**.

## Structure

```
┌──────────────────────────────────────────────┐
│ delimiter         16 B  0765921A2A0774534752073361719300
│ version            2 B  0200
│ IV                16 B  random
│ ciphertext         n B
│ declared length    4 B  big-endian uint32 = 18 + 16 + n
│ delimiter         16 B  0765921A2A0774534752073361719300
│ marker            16 B  "ZoneCentral (R)" + NUL
└──────────────────────────────────────────────┘
```

La longueur déclarée couvre l'en-tête (délimiteur + version), l'IV et le
chiffré. Elle situe la fin du chiffré sans parcourir le blob.

## Déchiffrement

| paramètre | valeur |
|---|---|
| algorithme | AES-128 en mode CBC |
| clé | `37F13CF81C780AF26B6A52654F794AEF` |
| IV | les 16 octets qui suivent la version |
| fin de flux | traitement [STREAM](/fr/format/encryption/#stream) |

La clé statique est publiée dans la spécification de 2017 ; elle est **toujours
valide** sur les archives de 2025. Le clair obtenu est une suite de
[structures TLV](/fr/format/tlv/).

:::tip[Un contrôle d'intégrité gratuit]
Si la clé statique avait changé, le déchiffrement donnerait des octets
aléatoires, et le premier champ TLV déclarerait une longueur absurde. Un
`_ctlfile` qui se découpe proprement en TLV valide donc la clé du même coup.
:::

## Le champ de version

:::caution[`0200`, pas `0100`]
La spécification de 2017 décrit le délimiteur d'ouverture comme « suivi de
`0100` ». Les archives produites par le client de 2025 portent **`0200`**.

Un lecteur peut ignorer ces deux octets. Un outil qui **écrit** ne le peut pas :
le client de 2025 **rejette** une archive marquée `0100`, avec le message
« *Invalid or unsupported encrypted data* ».
:::

Ce défaut est apparu en réobfusquant un `_ctlfile` sans rien changer d'autre :
l'archive est devenue illisible pour le client, qui a vidé le contenu et désigné
l'enveloppe.

## Contenu, une fois déchiffré

Le `_ctlfile` déchiffré est une suite de champs TLV de premier niveau :

| type | nom | rôle |
|---|---|---|
| `80100200` | | version de la structure, vaut 2 |
| `80110600` | `fileprops` | propriétés globales : mode, taille de clé, IV global |
| `80140600` | `accesslist` | accès : mots de passe, certificats |
| `001b0600` | `archive_extraprops` | application créatrice, date de création |
| `801c0600` | | [clé secondaire](/fr/format/access/#la-clé-secondaire) enveloppée, qui sert de clé aux [sceaux](/fr/format/integrity/) |
| `001d0600` | | trois constantes |

Chaque champ est détaillé dans [Structures TLV](/fr/format/tlv/).
