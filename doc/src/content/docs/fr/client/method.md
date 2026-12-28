---
title: Méthode de validation
description: Comment chaque affirmation de cette documentation a été établie avec le client officiel.
---

La spécification de 2017 était une base solide, mais des années séparent ses
archives de celles des clients de 2025 et 2026. La règle suivie ici : **aucune
constante n'est inventée**. Chacune provient d'une source citée ou d'une
observation du client officiel, utilisé comme **oracle**.

## L'oracle

Le client officiel est utilisé comme oracle :

- il **produit** des archives à partir de fichiers témoins connus ;
- il **ouvre** les archives qu'on lui soumet, et ses réactions (accepter,
  avertir, refuser, et avec quel message) nous renseignent sur leur validité.

## Les fichiers témoins

Les archives de test contiennent des fichiers choisis aux **limites** du format :

| fichier témoin | ce qu'il exerce |
|---|---|
| 0 octet | un texte clair vide donne un flux de 8 octets, le minimum de zlib |
| 1 octet | plus petit contenu non vide |
| 15, 16, 17 octets | bascule CTS → STREAM, 16 étant la limite |
| 511, 512, 513 octets | frontière des blocs de 512 octets |
| 100 Ko de données aléatoires | nombreux blocs, compression qui fait grossir |
| 100 Ko de zéros | compression extrême |
| nom avec des espaces | nom non trivial |
| fichier dans un sous-répertoire | `is_dir` et hiérarchie |
| deux répertoires imbriqués de même nom | tri topologique |

Chaque fichier témoin est conservé avec son condensé SHA-256 : le test réussit
si l'extraction restitue exactement les mêmes octets.

## Sept techniques

### Différentiel octet pour octet

Extraire une archive produite par le client, comparer avec le texte clair
d'origine. C'est le critère de base : toute erreur de chiffrement, de dérivation
ou de décompression le fait échouer.

### Rechiffrement au niveau compressé

Rechiffrer le flux déchiffré et comparer avec le flux du client. La comparaison
est faite **avant la décompression** : deux implémentations de zlib produisent
rarement les mêmes octets, ce qui masquerait une erreur de chiffrement. Notre
rechiffrement reproduit le client **octet pour octet**.

### Résolution sur un texte clair connu

Quand un déchiffrement échoue en partie, la forme de l'échec est instructive. Un
nom dont seule la **fin** est correcte est la signature d'une bonne clé avec un
mauvais IV. En CBC, un texte clair et un texte chiffré connus donnent alors l'IV :

```
P₁ = AES-dec(key, C₁) ⊕ IV    ⟹    IV = AES-dec(key, C₁) ⊕ P₁
```

C'est ainsi que l'[IV par fichier](/fr/format/encryption/#noms-de-fichiers) a été établi.

### Mutation d'une archive réelle

Plutôt que de construire à partir de rien et de deviner, **changer un seul
élément** d'une archive produite par le client et observer la réaction. Si
l'archive est toujours acceptée, l'élément remplacé était correct ou facultatif.

C'est ce qui a établi que notre liste d'accès est correcte, en la substituant à
celle du client, avec un nouveau mot de passe, le client accepte ce mot de
passe, et que retirer le bloc `801c0600` rend l'archive impossible à ouvrir.

### Énumération d'un espace d'hypothèses

Quand une valeur est un condensé et que toutes ses entrées sont en main, la
recette peut être recherchée plutôt que devinée. `research/seal_search.rs` croise
des clés candidates (les secrets de l'archive, bruts et dérivés par PKCS#12 sous
chaque identifiant, sel et nombre d'itérations que l'archive déclare) avec des
messages et des constructions candidats, et ne garde que ce qui reproduit les
octets du client **exactement, sur chaque archive de test**.

Une correspondance sur 32 octets n'est pas une coïncidence, ce qui fait de cette
technique la seule ici dont les résultats positifs n'appellent aucune autre
confirmation. Ses résultats négatifs sont plus faibles : ils disent qu'une
valeur est hors de l'espace exploré, rien de plus, et l'outil documente donc cet
espace.

C'est ce qui a tranché la [dérivation des sceaux](/fr/format/integrity/). Elle ne
demande que des archives que le client a produites.

### Aller jusqu'au bout par l'interface

Ouvrir une archive n'est pas l'utiliser. Le critère avait été « le client
l'ouvre sans avertissement », et deux défauts se cachaient derrière :

- les sceaux par fichier étaient aléatoires, si bien que le client ouvrait les
  archives d'oxzed et **refusait d'extraire** leurs fichiers ;
- un fichier sur 256 avait un [nom de flux](/fr/format/encryption/#nom-du-flux-dun-fichier)
  trop court de deux caractères, si bien que le client **ne l'affichait pas**.

Les deux ont été trouvés de la même façon : faire tout extraire au client, et
comparer avec les originaux, fichier par fichier. Le nombre de fichiers fait
partie de la comparaison.

### Comparaison de deux archives de l'oracle

Faire produire au client deux archives qui diffèrent par un seul paramètre. Tout
ce qui ne varie pas entre elles est une **constante**. Une archive de trois
fichiers et une archive d'un fichier ont ainsi révélé que plusieurs valeurs
prises pour des compteurs n'en sont pas.

## Isoler une variable à la fois

:::danger[La leçon la plus coûteuse]
Par deux fois, une conclusion a été tirée d'un test où deux défauts
coexistaient, et l'effet de l'un a été attribué à l'autre. Une troisième fois,
une archive a été déclarée « ouverte » alors que seule la boîte de dialogue du
mot de passe avait été vue.

À chaque fois, la correction est venue en refaisant le test avec **une seule
variable** et en allant **jusqu'au bout** de l'ouverture.
:::

## Niveau de preuve de chaque résultat

| résultat | niveau |
|---|---|
| extraction des archives du client | identique octet pour octet, sur quatre archives de 2025.1.14 et cinq de 2026.3.6, dont une arborescence de 37 entrées avec des noms Unicode |
| rechiffrement | identique octet pour octet aux flux du client |
| AES-128 | validé dans les deux sens |
| AES-256 | écrit par oxzed, ouvert et **extrait octet pour octet** par 2026.3.6 ; aucune archive AES-256 issue d'un client officiel |
| PKCS#12 SHA-256 et PBKDF2 HMAC-SHA-512 | tous deux lus dans les archives du client, tous deux écrits et acceptés par 2026.3.6 |
| archives créées par oxzed | **acceptées par le client sans avertissement d'altération**, reproduit, avec une archive du client intacte comme contrôle dans la même session |
| fichiers des archives créées par oxzed | **extraits par 2026.3.6, octet pour octet** : 27 fichiers aux limites dans quatre combinaisons de clé et de dérivation, 250 fichiers, un fichier de 20 Mo |
| dérivation de `_seals` | reproduit les condensés du client sur quatre archives |
| structure du flux de sceau | reproduite octet pour octet, condensé racine excepté |
| condensé racine du flux de sceau | reproduit, et vérifié sur quatre archives de 2025.1.14 et, en segments de 1 Mio, sur celles de 2026.3.6 |
| sceaux par fichier | reproduisent les deux valeurs sur 38 fichiers de cinq archives de 2026.3.6 ; non revérifiés sur 2025.1.14 |
| noms de flux | trente caractères quel que soit l'identifiant : montré par 2026.3.6 sur deux archives ne différant que par le nom |
| portée de la vérification d'altération | le **fichier physique** : des modifications d'un seul octet dans l'espace mort la déclenchent |
| lecture-écriture | exercée dans 2026.3.6 sur une archive oxzed : ajouter un fichier, ajouter un utilisateur, supprimer, renommer, puis relecture par oxzed sous les deux accès |
| plusieurs accès par mot de passe | deux, écrits par 2026.3.6, chacun ouvre dans oxzed |
| archives modifiées par oxzed | `add`, `rm`, `add-user` : **acceptées par 2026.3.6 sans avertissement d'altération** et extraites octet pour octet, chacune seule sur une archive de ce client, les trois sur une archive d'oxzed ; l'utilisateur ajouté l'ouvre dans le client, comme deuxième et comme troisième accès. `rm-user` et `passwd` : acceptées de la même façon, avec le nouveau mot de passe, y compris une archive laissée à un utilisateur non administrateur. Non vérifié sur 2025.1.14 |
| accès par certificat RSA | enveloppement identifié sur une archive de 2026.3.6, RSA-OAEP avec SHA-256 ; non implémenté dans oxzed |
| mode STREAM (103) | vecteurs de test de 2017 ; jamais observé sur une archive réelle |
| SHA-1 (`pkcs12_hashfunc` = 21) | vecteurs de test de 2017 ; jamais observé sur une archive réelle |
