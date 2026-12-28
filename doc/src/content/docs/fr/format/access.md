---
title: Accès et clés
description: "Comment un mot de passe ou un certificat donne accès à la clé d'archive."
---

Chaque entrée de la liste des accès détient une copie de la **clé d'archive**,
chiffrée pour cette entrée dans `files_key_ciphertext`. Ouvrir l'archive, c'est
retrouver la clé qui déchiffre cette copie.

## Accès par mot de passe

Il existe deux dérivations, PKCS#12 et PBKDF2, sous trois codes de
`pkcs12_hashfunc` :

| code | dérivation | écrit par |
|---|---|---|
| **21** | PKCS#12 sur SHA-1 | la spécification de 2017 |
| **22** | PKCS#12 sur SHA-256 | ZED! FREE 2025.1.14 |
| **43** | PBKDF2 avec HMAC-SHA-512 | ZED! FREE 2026.3.6 |

Le client de 2026 lit toujours le code 22. Les codes 22 et 43 utilisent les
mêmes sels et les mêmes nombres d'itérations.

### Dérivation PKCS#12

Trois valeurs sont dérivées du mot de passe par la méthode de la
**RFC 7292, annexe B** (PKCS#12). Elles diffèrent par un octet identifiant,
`ID` :

| ID | usage | taille | sel | itérations |
|---|---|---|---|---|
| **3** | vérificateur (PBA) | 8 octets | `pba_salt` | `pba_iter` : 200 000 |
| **2** | IV | 16 octets | `pbe_salt` | `pbe_iter` : 100 000 |
| **1** | clé utilisateur | 32 octets | `pbe_salt` | `pbe_iter` : 100 000 |

La fonction de hachage est donnée par `pkcs12_hashfunc` : **21** pour SHA-1,
**22** pour SHA-256. Le client de 2025 utilise SHA-256 ; `oxzed create` aussi
par défaut, et le client de 2026 le lit toujours.

:::caution[Ce n'est pas PBKDF2]
La méthode de l'annexe B de PKCS#12 est **incompatible** avec PKCS#5 / PBKDF2,
et n'utilise pas HMAC.
:::

:::caution[Le mot de passe est en UTF-16BE]
La RFC impose que le mot de passe soit encodé en **UTF-16 big-endian**, suivi
d'un caractère nul. Le reste du format est en UTF-16LE : c'est une erreur
classique.
:::

### Dérivation PBKDF2

Le code **43** est un simple **PBKDF2 (RFC 8018) avec HMAC-SHA-512**, et tout ce
que disent les deux mises en garde ci-dessus s'inverse : il utilise bien HMAC,
et le mot de passe y entre en **UTF-8**, sans terminateur.

PBKDF2 n'a pas d'octet identifiant. Le vérificateur se distingue de la clé par
son sel, et l'IV suit la clé dans la même sortie :

| usage | dérivation | octets retenus |
|---|---|---|
| vérificateur (PBA) | `PBKDF2(password, pba_salt, pba_iter)` | les 8 premiers |
| clé utilisateur | `PBKDF2(password, pbe_salt, pbe_iter)` | les 16 premiers (AES-128) ou 32 (AES-256) |
| IV | la même sortie | les 16 qui suivent la clé |

Dans l'entrée d'accès, le champ `80750200` vaut 43 lui aussi, là où il vaut 12 à
côté du code 22.

:::note[Comment cela a été trouvé]
Une archive créée dans ZED! FREE 2026.3.6 ne pouvait pas être ouverte : le code
43 était inconnu. Le mot de passe étant connu, le vérificateur de 8 octets a été
confronté à la méthode PKCS#12 et à PBKDF2 sur une douzaine de fonctions de
hachage et six encodages du mot de passe : seul PBKDF2-HMAC-SHA-512 sur UTF-8 le
produit. La clé a ensuite été localisée grâce au bourrage PKCS#7 de la clé
d'archive déchiffrée, et l'IV en essayant chaque fenêtre de 16 octets de la
sortie jusqu'à ce que la clé d'archive déchiffre les noms de fichiers :
décalage 16 sur une archive AES-128, et nulle part ailleurs.

Que l'IV suive la clé, plutôt que de se trouver au décalage 16, a été tranché en
AES-256, que le client gratuit ne sait pas écrire mais sait lire : il ouvre une
archive oxzed construite avec l'IV au décalage 32.
:::

### Ouvrir l'archive

1. **Vérifier le mot de passe.** Dériver 8 octets avec `ID = 3` et les comparer
   à `pba_checksum`. Ce vérificateur distingue un mauvais mot de passe d'une
   archive corrompue, au lieu de laisser le déchiffrement produire des octets
   incohérents.
2. **Dériver l'IV et la clé utilisateur** avec `ID = 2` et `ID = 1`.
3. **Tronquer** la clé utilisateur de 32 octets à `encryption_strength` : 16
   pour AES-128, 32 pour AES-256.
4. **Déchiffrer** `files_key_ciphertext` en AES-CBC avec cette clé et cet IV.
5. **Retirer le bourrage PKCS#7.** C'est le seul endroit du format où un
   bourrage est utilisé. Le résultat est la clé d'archive.

Un bourrage invalide à l'étape 5 signale une mauvaise clé ; en pratique, le
vérificateur de l'étape 1 l'aura détectée avant.

### `login_md5`

Chaque entrée d'accès porte `login_md5`, le **MD5 du nom d'utilisateur encodé en
UTF-16LE**, sans caractère nul final. Établi en comparant les encodages
possibles avec la valeur produite par le client.

:::danger[Obligatoire]
La spécification le présente comme un index servant à rechercher un nom
d'utilisateur. Il est en réalité **requis** : sans lui, le client rejette
l'archive avant même de demander le mot de passe.
:::

### Privilèges

| champ | valeur |
|---|---|
| `priv1` | 1 : administrateur |
| `priv2` | 2 : administrateur ; 5 : accès **obligatoire** |

Un accès obligatoire ne peut pas être supprimé. C'est le mécanisme derrière les
**clés de recouvrement** d'entreprise : une clé RSA ajoutée automatiquement à
chaque archive, capable de les ouvrir toutes.

## Accès par certificat RSA

Une entrée `rsauser` (`80620600`) porte le certificat X.509 du destinataire
(`certificate`, `807d0500`, en DER). L'utilisateur est identifié en comparant
son certificat à celui-ci, puis `files_key_ciphertext` (`80740500`) est
déchiffré avec la clé privée correspondante.

La spécification de 2017 indique **RSA PKCS#1 v1.5**. ZED! FREE 2026.3.6 écrit
du **RSA-OAEP avec SHA-256**, pour le condensé comme pour MGF1 : sur une archive
à laquelle ce client a donné à la fois un accès par mot de passe et un accès par
certificat, déchiffrer `80740500` de cette façon avec la clé privée du
certificat donne exactement la clé d'archive qu'ouvre le mot de passe. PKCS#1
v1.5 et OAEP avec SHA-1 ne la donnent pas.

```sh
openssl pkeyutl -decrypt -inkey recipient.key -in files_key_ciphertext.bin \
    -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256
```

L'entrée telle que ce client l'écrit, pour un certificat RSA-2048 :

| tag | contenu |
|---|---|
| `80710400` | identifiant, tiré du nom commun du certificat |
| `80720300` | 16 octets, comme dans une entrée par mot de passe |
| `80740500` | la clé d'archive sous RSA-OAEP, 256 octets |
| `807c0200` | 3 |
| `00870200` | `0xa0` |
| `00890500` | une valeur aléatoire de 16 octets, répétée jusqu'à la taille du module RSA |
| `00880500` | autant d'octets, dérivés de `00890500`, voir plus bas |
| `807d0500` | le certificat |
| `00840500` | date d'ajout de l'accès |

Le client n'accepte qu'un certificat d'entité finale : celui qui est sa propre
autorité est refusé (« Certificate is an Authority Certificate »). L'édition
gratuite autorise **deux accès** par conteneur, de l'un ou l'autre type.

### Les deux blocs à côté du certificat

L'[article du SSTIC 2024](/fr/sources/#autres-travaux-publiés) décrit comment
le client construit `00880500` et `00890500`, qu'il appelle « champs
inexpliqués » :

1. un bloc aléatoire de 16 octets est tiré, puis répété jusqu'à la taille du
   module RSA : c'est `00890500` ;
2. il est chiffré en AES-CBC, sous la clé d'archive et un IV nul ;
3. le résultat est chiffré avec la clé publique RSA du destinataire, en
   PKCS#1 v1.5 ;
4. ce résultat est chiffré à nouveau en AES-CBC, sous la clé d'archive et un
   IV nul : c'est `00880500`.

Seul qui détient la clé d'archive peut dériver le second bloc du premier ; la
clé privée RSA n'intervient pas. L'auteur de l'article suppose une vérification
de la connaissance du secret lors du rechiffrement d'une archive, sans
conclure.

Ce qu'oxzed en a vérifié, sur une archive de ZED! FREE 2026.3.6 avec un
certificat RSA-2048 : `00890500` est une même valeur de 16 octets répétée seize
fois. La chaîne elle-même n'est **pas reproduite** : avec un bourrage
déterministe elle ne donne pas `00880500`, et un bourrage aléatoire ne peut pas
être vérifié sans la clé privée. oxzed n'écrit pas ces champs, n'ayant pas
d'accès par certificat à écrire.

:::note
oxzed liste les accès par certificat et n'ouvre pas une archive par leur
intermédiaire : il n'a pas d'implémentation de RSA. Les accès par mot de passe
de la même archive fonctionnent comme d'habitude.
:::

## La clé secondaire

Le bloc `801c0600`, absent de la spécification de 2017, contient une **seconde
clé de 16 octets enveloppée avec la clé d'archive** :

| champ | contenu |
|---|---|
| `00e00500` | la clé enveloppée, 32 octets |
| `00e10200` | 102 |
| `00e20500` | IV de l'enveloppe |
| `00e30300` | 16 octets opaques |
| `00e40200` | 16, taille de la clé enveloppée |

Déchiffrer `00e00500` en AES-CBC avec la clé d'archive et l'IV `00e20500` donne
un bourrage PKCS#7 parfait (16 octets à `0x10`) sur deux archives distinctes. Le
code **102** désigne donc très probablement AES-CBC avec bourrage, à côté des
codes 103 et 104 des modes sans bourrage. Il apparaît aussi dans chaque entrée
d'accès par mot de passe (`807c0200`), où le même schéma enveloppe la clé
d'archive.

Ce qui est établi, chaque point testé isolément :

- **retiré** d'une archive réelle, le bloc la rend **impossible à ouvrir** : le
  client revient à son écran d'accueil, sans message ;
- **rendre aléatoire** `00e30300` ne déclenche que l'avertissement
  d'altération ;
- le **rôle** de cette clé secondaire est de servir de clé aux
  [sceaux](/fr/format/integrity/) : chaque objet scellé porte un HMAC-SHA-256
  calculé avec elle. C'est le seul usage identifié de la clé, et il explique
  pourquoi le bloc est requis, sans lui le client ne peut pas vérifier les
  sceaux du tout.

:::note[Un échec de peu qui mérite d'être consigné]
Cette page concluait auparavant le contraire : « aucun des condensés non
identifiés n'est un HMAC-SHA1 ou un HMAC-SHA256 calculé avec elle ». C'était
vrai tel qu'écrit : le MAC avait été essayé sur les **objets**. Il couvre en
fait leur SHA-256. L'hypothèse était juste et le test trop court d'une
indirection : quand une construction est presque certaine, faites varier son
cadrage avant de l'abandonner.

Connaître le rôle de la clé ne suffisait pas, à lui seul, à rendre une archive
acceptable pour le client : le contrôle d'altération couvre aussi
[le fichier physique](/fr/format/integrity/#ce-que-couvre-la-vérification), par
le condensé racine du flux de sceau. Ce condensé est reproduit lui aussi, et le
client accepte désormais les archives d'oxzed sans avertissement.
:::

## Ce qui reste visible

La liste des accès est obfusquée, pas chiffrée : sans mot de passe, on peut lire
les noms d'utilisateur, les types d'accès, les privilèges, les sels et les
nombres d'itérations. Un attaquant hors ligne dispose donc de tout ce qu'il faut
pour tester des mots de passe contre `pba_checksum`, au coût de 200 000
itérations de la dérivation par essai.
