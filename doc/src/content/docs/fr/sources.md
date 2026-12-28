---
title: Sources
description: Les références sur lesquelles repose cette documentation, et ce que chacune a apporté.
---

## Rétro-ingénierie de 2017

### Spécification du format, Sylvain Beucler

**« .zed archive file format »**, Sylvain Beucler, 2017.
[beuc.net/zed](https://www.beuc.net/zed/), copie dans le dépôt :
`references/zed.md`.

Licence permissive : copie et distribution autorisées, avec ou sans
modification, à condition de conserver la mention de droit d'auteur.

Le socle de tout ce travail. Elle décrit le conteneur, le flux de métadonnées,
l'obfuscation du `_ctlfile`, le format TLV, la dérivation PKCS#12, les modes
STREAM et CTS, le découpage en blocs de 512 octets et le nommage des flux.
Toutes ses constantes cryptographiques sont **toujours valides** en 2025. Elle
diverge sur [sept points](/fr/format/divergences/).

### Extracteur de référence, Loïc Dachary

**zedie**, *« .zed independent extractor »*, Loïc Dachary, 2017, écrit à partir
de la spécification ci-dessus. Licence **GPL v3 ou ultérieure**. Il n'est **pas
redistribué ici** : oxzed est sous licence MIT, et livrer un fichier GPL à ses
côtés poserait une question de licence à chaque lecteur, sans aucun bénéfice.
Le fichier est référencé depuis la page de Beucler, dont le lien figure
ci-dessus.

Ses **vecteurs de test** (PKCS#12, STREAM, CTS, IV de bloc de 512 octets) ont
servi à valider chaque primitive indépendamment. Il raccourcit aussi les noms
de flux là où le texte de la spécification ne dit rien, en retirant les octets
nuls de fin ; cela s'est révélé
[trop zélé d'un octet](/fr/format/encryption/#nom-du-flux-dun-fichier).

:::caution[Inopérant sur les archives de 2025]
`zedie.py` code en dur les indices OLEPS (3 et 4, au lieu de 4 et 5) et utilise
`files_iv` sans le diversifier par fichier. Il ne déchiffre aucune archive
produite par le client 2025 ou 2026. Ses vecteurs de test, en revanche, restent
corrects.
:::

## Normes

| référence | sujet |
|---|---|
| [**RFC 7292**, annexe B](https://tools.ietf.org/html/rfc7292#appendix-B) | dérivation de clé PKCS#12 à partir d'un mot de passe |
| [**NIST SP 800-38A**](http://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf) | mode CBC |
| [**NIST SP 800-38A, addendum**](http://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a-add.pdf) | vol de texte chiffré (*ciphertext stealing*), variante CBC-CS3 |
| [**RFC 2104**](https://tools.ietf.org/html/rfc2104) | HMAC, qui fournit la clé des sceaux d'intégrité |
| [**RFC 4231**](https://tools.ietf.org/html/rfc4231) | vecteurs de test HMAC-SHA-256 |
| [**RFC 5652**, §6.3](https://tools.ietf.org/html/rfc5652#section-6.3) | bourrage PKCS#7 |
| [**RFC 1950**](https://www.ietf.org/rfc/rfc1950.txt) | format zlib |
| [**MS-CFB**](https://msdn.microsoft.com/en-us/library/dd942138.aspx) | conteneur *Compound File Binary* |
| [**MS-OLEPS**](https://msdn.microsoft.com/en-us/library/dd942421.aspx) | *OLE Property Set*, propriétés et dictionnaire |
| [**FILETIME**](https://msdn.microsoft.com/en-us/library/windows/desktop/ms724284%28v%3Dvs.85%29.aspx) | représentation des dates sous Windows |

## Le client officiel

Les observations de cette documentation proviennent de deux versions du client
gratuit :

| édition | version | paquet |
|---|---|---|
| ZED! FREE | 2025.1, build 14 | `ZEDFREE-2025.1.14.Ubuntu22.04.amd64.deb` |
| ZED! FREE | 2026.3, build 6 | `ZEDFREE-2026.3.6.RockyLinux9.amd64.rpm` |

Éditeur : Prim'X Technologies,
[zedencrypt.com](https://www.zedencrypt.com) ·
[primx.eu](https://www.primx.eu/en/encryption-software/zed-en/).

Le paquet est propriétaire et n'est pas redistribué avec ce projet.

## Autres travaux publiés

Le format a été étudié et implémenté par d'autres, indépendamment d'oxzed.
Aucun code de leur part n'est utilisé ici ; ils sont cités parce que ce qu'ils
publient et ce qu'oxzed implémente concordent.

- **« Zed-Files : aux frontières du réel »**, Camille Mougey (ANSSI),
  [SSTIC 2024](https://www.sstic.org/media/SSTIC2024/SSTIC-actes/zed-files__aux_frontires_du_rel/SSTIC2024-Article-zed-files__aux_frontires_du_rel-mougey_GIwCgVf.pdf). Une étude de ZED! et de ZoneCentral par analyse
  statique et dynamique du logiciel. Sa figure 11 résume un fichier `.zed` :
  la propriété `_seals` avec un SHA-256 et un HMAC-SHA-256 pour le `_ctlfile`
  et le `_catalog`, la clé HMAC conservée dans le `_ctlfile`, et un
  HMAC-SHA-256 pour chaque fichier.
  L'article rapporte aussi les vulnérabilités trouvées et leur correction par
  l'éditeur.
- [go-fde/zed](https://github.com/go-fde/zed), en Go, sous licence
  BSD-3-Clause : lit et écrit des archives. Son README décrit le calcul des
  sceaux d'intégrité, le condensé racine et les deux valeurs que porte chaque
  fichier, tels qu'oxzed les implémente.
- [stefanopradella/dezed](https://github.com/stefanopradella/dezed), en C++,
  sous licence GPL-3.0-or-later : lit et extrait des archives.

## Les outils de diagnostic

Programmes de recherche et outils du dépôt, conservés parce qu'ils sont la
façon dont plusieurs résultats ont été obtenus et le moyen de les obtenir à
nouveau ou de les étendre :

| outil | rôle |
|---|---|
| `research/seal_check.rs` | recalcule le condensé racine d'une archive et le compare à celui qui est stocké |
| `research/reseal.rs` | modifie des octets d'une archive et la rescelle, pour que la réaction du client puisse être attribuée à la modification et non à un sceau rompu |
| `research/tlv_tree.rs` | affiche l'arbre TLV du `_ctlfile` et du `_catalog` |
| `research/rebuild.rs` | reconstruit une archive en appliquant **une seule** mutation à la fois, pour que la réaction du client puisse être attribuée à ce seul changement |
| `research/seal_search.rs` | énumère un espace de clés, de messages et de constructions sur les archives de test ; c'est ce qui a établi la [dérivation du sceau](/fr/format/integrity/), et il documente l'espace qui borne ses résultats négatifs |

## Bibliothèques

L'outil `oxzed` s'appuie sur des implémentations de référence plutôt que de
réécrire les primitives :

| crate | rôle |
|---|---|
| `cfb` | lecture et écriture MS-CFB |
| `aes`, `cbc` | AES et CBC (RustCrypto) |
| `sha1`, `sha2`, `md-5` | fonctions de hachage (RustCrypto) |
| `flate2` | zlib |
| `zeroize` | effacement des secrets de la mémoire |
| `getrandom` | octets aléatoires fournis par le système, pour les clés, les sels et les IV |
| `hex`, `thiserror` | noms hexadécimaux, messages d'erreur |

Seuls les traitements de fin de flux STREAM et CTS, les dérivations PKCS#12 et
PBKDF2, HMAC et le format OLEPS sont implémentés dans le projet.
