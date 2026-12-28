---
title: ZED! FREE
description: "Le client gratuit utilisé comme référence, ses deux versions, ses limites et ce qu'il sait lire."
---

Prim'X distribue le client ZED! pour Windows, macOS et Linux, ainsi que sur
mobile. Les observations de cette documentation proviennent de deux versions de
l'édition gratuite pour Linux :

| version | paquet | dérivation du mot de passe qu'elle écrit |
|---|---|---|
| **ZED! FREE 2025.1.14** | `.deb` Ubuntu 22.04 | PKCS#12 sur SHA-256 |
| **ZED! FREE 2026.3.6** | `.rpm` Rocky Linux 9 | PBKDF2 avec HMAC-SHA-512 |

La version 2026 lit ce qu'écrit celle de 2025. Hormis la
[dérivation du mot de passe](/fr/format/access/#accès-par-mot-de-passe) et deux
[constantes propres à chaque version](/fr/format/tlv/), leurs archives ont la
même structure. Aucune version plus ancienne ni aucune édition payante n'a pu
être observée.

## Ses limites

D'après les messages affichés par le client lui-même :

| limite | message |
|---|---|
| **AES-128 uniquement** | "*Encrypted containers created with ZEDFREE use encryption key AES with a 128 bits length.*" |
| **200 fichiers** par conteneur | "*ZEDFREE does not allow you to add more than 200 files to your encrypted container.*" |
| **deux accès** par conteneur | "*Maximum access number reached*", à l'ajout d'un troisième dans 2026.3.6 |

Ces limites portent sur ce que le client gratuit **écrit**, pas sur ce qu'il
lit : il ouvre une archive AES-256, il liste et extrait une archive de
250 fichiers créée par oxzed, et il ouvre une archive à trois accès, sous le troisième.

Un accès est un mot de passe ou un certificat RSA. Le client refuse un
certificat qui est sa propre autorité ("*Certificate is an Authority
Certificate*") ; un certificat émis par une autorité est accepté.

:::note[Un lecteur qui écrit]
L'éditeur présente ZED! FREE comme un lecteur, "to open received .ZED files".
Les deux versions créent pourtant des conteneurs, dans les limites ci-dessus.
Une archive produite par le client, ou par `oxzed create`, s'ouvre alors en
**lecture-écriture** : dans 2026.3.6, l'ajout d'un fichier, l'ajout d'un
utilisateur, la suppression et le renommage fonctionnent tous sur une archive
oxzed, et oxzed relit le résultat.
:::

## La taille de clé n'est pas un réglage

Aucun panneau d'options ne propose de taille de clé, de mode de chiffrement ou
de fonction de hachage. L'onglet *Advanced* ne contient que le filigrane, le
collage du mot de passe, la vérification des mises à jour, le fichier de
travail, le délai d'inactivité et le suivi de fichiers. Le chiffrement
n'apparaît qu'en **lecture seule**, dans la page de propriétés d'un conteneur.

Le mode, la fonction de hachage et les nombres d'itérations des archives
observées sont donc ceux que le client choisit de lui-même : AES-CBC-CTS,
100 000 et 200 000 itérations, SHA-256 en 2025 et SHA-512 en 2026.

## Il lit l'AES-256

Le client n'écrit que de l'AES-128, mais il doit ouvrir les archives qu'il
reçoit, quelle que soit leur taille de clé. Vérifié sur 2026.3.6 : une archive
**AES-256** produite par oxzed, sous l'une ou l'autre dérivation du mot de
passe, est ouverte sans avertissement et ses fichiers sont **extraits octet pour
octet**, sur toutes les tailles où le format change de comportement.

Cela valide avec le client officiel la dérivation à 32 octets, l'enveloppement
d'une clé d'archive de 32 octets, et le chiffrement des noms et des contenus en
AES-256.

:::caution[Ce qui reste non vérifié pour l'AES-256]
La forme exacte d'une archive AES-256 **produite** par un client officiel,
notamment la taille de la clé secondaire dans le bloc `801c0600` : aucune n'a pu
être observée.
:::

## Hors ligne

Le client fonctionne entièrement sans réseau : dans le bac à sable, coupé de
toute connexion, il ouvre et déchiffre les archives normalement.
