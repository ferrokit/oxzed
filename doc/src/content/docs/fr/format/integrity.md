---
title: "Sceaux d'intégrité"
description: "La propriété _seals, le flux de sceau et les condensés qui font accepter au client officiel une archive qu'il n'a pas écrite."
---

Les archives de 2025 portent une troisième propriété OLEPS, `_seals`, absente de
la spécification de 2017, et un flux `~zedCFSTG_PGI_SEAL_STREAM` de 8 192 octets.
Ensemble, ils permettent au client de détecter qu'une archive a été modifiée
après avoir été scellée. Leur clé est portée par l'archive et ouverte par le mot
de passe : qui détient le mot de passe les calcule comme n'importe quel autre
champ du format.

Chaque entrée de fichier du catalogue porte aussi
[deux sceaux qui lui sont propres](#une-paire-de-sceaux-par-fichier), que le
client vérifie avant d'extraire le fichier.

Tout cela est reproduit. Une archive produite par `oxzed create` est ouverte par
ZED! FREE 2025.1.14 et 2026.3.6 sans aucun avertissement d'altération, et ce
dernier en extrait les fichiers.

## `_seals` : une paire par objet

Une séquence TLV : deux entiers, puis six condensés de 32 octets qui vont **par
paires**. Chaque paire scelle un objet avec un condensé simple et un condensé à clé.

| type | valeur |
|---|---|
| `80100200` | 1 |
| `80110200` | 3, identifiant d'algorithme, pas un compteur |
| `80120500` | **SHA-256** du blob `_ctlfile`, tel que stocké (obfusqué) |
| `80130500` | **HMAC-SHA-256**(clé secondaire, `80120500`) |
| `80140500` | **SHA-256** du blob `_catalog` |
| `80150500` | **HMAC-SHA-256**(clé secondaire, `80140500`) |
| `00160500` | **SHA-256** du flux `prop0005` (filigrane) |
| `00170500` | **HMAC-SHA-256**(clé secondaire, `00160500`) |

La clé est la [clé secondaire](/fr/format/access/#la-clé-secondaire) enveloppée
dans le bloc `801c0600`, utilisée directement : ni dérivation, ni sel. Le MAC
couvre le condensé de 32 octets, pas l'objet lui-même. Cette seule indirection
explique que la recette soit restée cachée si longtemps : le HMAC sous la clé
secondaire *avait* été essayé, sur les objets.

Cela explique aussi pourquoi `801c0600` est obligatoire : il porte la seule clé
que les sceaux utilisent, et sans lui le client ne peut pas les vérifier et
abandonne sans message.

:::note[Comment cela a été établi]
Par énumération sur les quatre archives de test, avec `research/seal_search.rs` :
les secrets de l'archive, bruts et dérivés par PKCS#12 sous chaque identifiant,
sel et nombre d'itérations que l'archive déclare, croisés avec des messages et
des constructions candidats. Une seule recette reproduit les trois condensés à
clé sur **les quatre** archives, et les trois SHA-256 connus sortent de la même
exécution, à titre de contrôle.

Ce qui a mis sur la voie : `prop0005` est identique à l'octet près dans les
quatre archives de test, et pourtant son condensé apparié `00170500` diffère dans
chacune. Même message, résultats différents : la clé est donc propre à chaque
archive, portée par l'archive plutôt qu'embarquée dans le client, ce qui a
refermé la recherche sur du matériel que nous détenons déjà.
:::

## Le flux de sceau

`~zedCFSTG_PGI_SEAL_STREAM` fait 8 192 octets, dont **148 sont utilisés** ; le
reste est un bourrage de zéros. Un en-tête de 8 octets en little-endian : un
compteur et la longueur de la charge utile, puis du TLV ordinaire :

```text
80100200 = 1                 version
80110500 = FILETIME          creation date
80120600 { 80210200 = 1, 80220200 = 0x00100000, 80230200 = 2 }
80130600 { 80100200 = 1, 80120600 { 80300500 = 32-byte root digest } }
```

`oxzed::seals::build_stream` reproduit ce flux octet pour octet, condensé racine
compris. Tous les champs sauf la date et le condensé sont des constantes.

### Le condensé racine

```
root = HMAC-SHA-256(seal key, SHA-256(container, payload masked) || date)
```

- le **conteneur** est haché comme un fichier, octet après octet, en entier ;
- sa propre charge utile de 148 octets est d'abord écrasée par des **`0xa5`**,
  pour que le condensé ne se couvre pas lui-même ;
- `date` est la valeur `80110500` du flux lui-même, 8 octets tels que stockés,
  ajoutée après le condensé : un message de 40 octets en tout ;
- la clé est la clé secondaire, celle-là même qui sert de clé aux paires de `_seals`.

Vérifié sur les quatre archives de test par `tests/seals.rs`.

Comme le condensé couvre le fichier terminé, une archive est **scellée après
avoir été écrite** : le flux part avec un emplacement réservé rempli de zéros,
puis `seals::finalize_container` calcule le condensé et l'y inscrit. Cette
inscription ne change rien à ce que voit le condensé (ces octets se trouvent
dans la zone masquée) : le schéma est donc cohérent avec lui-même plutôt que
circulaire.

:::note[Le masque]
Ni zéro, ni `0xff` : `0xa5`. La même construction, masque compris, est aussi
décrite par le projet [go-fde/zed](https://github.com/go-fde/zed), voir
[Sources](/fr/sources/#autres-travaux-publiés).
:::

### Conteneurs de plus de 1 Mio

`80220200` = 0x00100000 = 1 Mio est une **taille de segment**. Le conteneur est
découpé en segments de 1 Mio, le dernier étant plus court, chacun haché
séparément, et les hachés sont concaténés dans le message du HMAC :

```text
root = HMAC-SHA-256(seal key, SHA-256(segment 0) || SHA-256(segment 1) || ... || date)
```

Il n'y a toujours qu'un seul condensé stocké : le flux ne grandit pas. En dessous
de 1 Mio, il y a un seul segment et c'est la formule ci-dessus. Un conteneur
d'exactement 1 Mio ou 2 Mio a un ou deux segments, sans segment vide ajouté.

:::note[Comment cela a été trouvé]
Avec ZED! FREE 2026.3.6 comme oracle, sur des archives écrites par oxzed
(`research/segment_probe.rs`). Une archive d'un peu moins de 1 Mio scellée avec
le haché unique est acceptée ; un peu au-dessus, le client signale une
altération. À partir de là, sur une archive de deux segments :

| hypothèse | client |
|---|---|
| plusieurs condensés `80300500` dans l'enregistrement, ou plusieurs enregistrements | refusée, "Data encoding error (code 2)" |
| HMAC sur le SHA-256 des hachés de segments concaténés | altération |
| HMAC sur des HMAC par segment, avec ou sans la date | altération |
| premier segment seul, ou dernier segment seul | altération |
| **HMAC sur les hachés de segments concaténés, puis la date** | **acceptée sans message** |

Confirmé sur trois segments, à exactement 1 Mio et 2 Mio, et en AES-256.

C'était ce que le client accepte. Ce qu'il **écrit** est venu ensuite : une
archive de 3 Mo créée dans le client lui-même, par son interface, porte
exactement le condensé que donne cette formule. `tests/client_2026.rs` le vérifie.
:::

## Une paire de sceaux par fichier

Chaque entrée de fichier du `_catalog` porte deux autres valeurs de 32 octets,
sous la même clé secondaire :

| champ | couvre |
|---|---|
| `00400500` | le **contenu** du fichier, avant compression |
| `00410500` | le **flux du fichier tel que stocké** : compressé, puis chiffré |

Les deux utilisent une même construction, sur des blocs de 512 octets des données :

```text
h(i)  = SHA-256(i on 8 bytes, little-endian || file_id || block i)
seal  = HMAC-SHA-256(secondary key, file_id || h(0) xor h(1) xor ...)
```

Les condensés de blocs sont combinés par **XOR**, ce qui permet de mettre à jour
un sceau quand un bloc d'un gros fichier est réécrit, sans rehacher le reste.
L'indice et le `file_id` hachés avec chaque bloc sont ce qui empêche que ce soit
une faiblesse : les blocs ne peuvent être ni réordonnés au sein d'un fichier, ni
déplacés vers un autre. Des données vides n'ont aucun bloc ; le XOR vaut alors
32 octets nuls, et le sceau dépend toujours du `file_id`. Le dernier bloc est
haché à sa propre longueur, sans bourrage.

**Le client vérifie `00410500` avant d'extraire un fichier.** Quand il ne
correspond pas, l'ouverture et le listage ne sont pas affectés, aucun
avertissement d'altération n'est affiché, et l'extraction échoue avec :

> Cannot extract file
> [Warning: corrupted encrypted container. Modification unauthorized by the
> creator was performed.]

`00400500` n'est pas vérifié à ce moment-là : avec une valeur fausse et des
sceaux corrects partout ailleurs, le fichier s'extrait normalement.

La mutation d'une archive du client, les autres sceaux étant recalculés
(`research/reseal.rs`), montre laquelle des deux valeurs compte et qu'elle
couvre le texte chiffré. La construction est celle que publie le projet
[go-fde/zed](https://github.com/go-fde/zed), voir
[Sources](/fr/sources/#autres-travaux-publiés) ; elle reproduit les deux
valeurs sur chaque fichier de cinq archives écrites par ce client, 38 fichiers de 0 octet à 3 Mo, ce que vérifie
`tests/client_2026.rs`. Le fait que le client 2026 applique la même vérification
aux archives déclarant les marqueurs de 2025.1.14 est la raison de croire que
cette version utilise la même construction ; cela n'a pas été revérifié avec une
installation de 2025.1.14.

`oxzed extract` effectue la même vérification et refuse un fichier dont le sceau
de flux est faux, sauf si `--no-verify` est donné. Un sceau de contenu faux est
signalé par un avertissement.

## Ce que couvre la vérification

Le **fichier physique** tout entier. Trois modifications en place d'une archive
du client par ailleurs intacte, même taille, un octet chacune :

| modification | résultat |
|---|---|
| les 144 octets d'horodatages des entrées de répertoire CFB mis à zéro | avertissement |
| un octet inversé à l'offset 2000 (bourrage réservé de l'en-tête : tout à zéro, n'appartenant à rien) | avertissement |
| un octet inversé au-delà des 6 464 octets déclarés de `prop0005`, espace alloué inutilisé, à zéro | avertissement |

Aucun de ces octets n'appartient à un objet scellé, à la FAT ou à un champ utile
du répertoire. C'est aussi pourquoi un conteneur **reconstruit** est rejeté,
aussi fidèlement que ses blobs soient copiés : la disposition des secteurs
diffère, donc les octets diffèrent (1 420 sur 45 056 pour une reconstruction par
ailleurs à l'identique), et un condensé racine copié ne correspond plus au
fichier qu'il est censé couvrir.

## L'avertissement d'altération

:::tip[Les archives d'oxzed ne le déclenchent pas]
Une archive écrite par `oxzed create`, ou modifiée par `oxzed add`, `rm`,
`add-user`, `rm-user` ou `passwd`, est ouverte par le client officiel **sans cet avertissement** et
en lecture-écriture. Cette section décrit ce que fait le client quand les sceaux
sont faux, et les expériences qui ont montré quels sceaux comptent ; les lignes
d'avertissement du tableau ci-dessous sont ces expériences, pas la sortie
normale d'oxzed.
:::

Quand les sceaux ne correspondent pas, le client affiche, après le mot de passe :

> *An alteration of the encrypted container was detected: a modification
> unauthorized by the creator of the container was performed. [...] Do you still
> want to continue to use this encrypted container? In this case the container
> will be set as read only.*

Si l'on accepte, l'archive s'ouvre en **lecture seule** : les fichiers sont
listés et leurs noms déchiffrés, mais les actions sont restreintes.

Observations sur ZED! FREE 2025.1.14, chaque exécution étant faite avec
[`tools/zed-open.sh`](/fr/client/sandbox/), qui pilote le client par
l'accessibilité et lit son verdict plutôt que de se fier à une capture d'écran :

| archive | verdict |
|---|---|
| produite par le client, intacte, renommée (contrôle) | **acceptée sans message** |
| écrite sans le flux de sceau, quatre condensés de sceau | avertissement d'altération |
| `create`, quatre condensés et le flux | **acceptée sans message** |
| `create --template`, six condensés et le flux | **acceptée sans message**, deux fois |
| reconstruite, chaque blob à l'identique, sceaux valides, racine non recalculée | avertissement d'altération |
| ...plus les horodatages du répertoire CFB restaurés | avertissement d'altération |
| ...plus le flux de métadonnées copié à l'identique lui aussi | avertissement d'altération |

Le jeu de propriétés auxiliaire n'est donc **pas requis** : `--template` rend la
troisième paire de sceaux calculable, et le client ne la demande pas. Seul le
flux de sceau comptait, c'est pourquoi oxzed l'écrit toujours. La deuxième ligne
ne peut pas être reproduite avec la ligne de commande actuelle : l'option qui
omettait le flux a été retirée.

:::note[Sur quoi repose « acceptée »]
Sur 2025.1.14, l'**absence de l'avertissement d'altération** : le déclencheur de
la lecture seule que le client énonce lui-même, avec une archive de contrôle
dans la même session et le différentiel reproduit sur deux archives distinctes.

Sur 2026.3.6, la même chose, et des écritures exercées par l'interface : sur une
archive créée par oxzed, le client extrait chaque fichier, ajoute un fichier,
ajoute un utilisateur, supprime et renomme, et oxzed relit le résultat.
:::

## Erratum

Cette page expliquait autrefois qu'un `_seals` copié à l'identique échoue parce
que la reconstruction ré-obfusque le `_ctlfile` avec un nouvel IV, et concluait
que « rien de structurel n'est en jeu ».

**Cette conclusion était fausse.** Une reconstruction
copiant *chaque* blob octet pour octet, sceaux compris, laisse tous les
condensés valides et déclenche quand même l'avertissement. L'explication était
plausible, elle rendait compte de l'observation, et ce n'était pas la cause : la
vérification couvre le fichier, structure et espace mort compris.

## Ce qui reste non identifié

| élément | statut |
|---|---|
| `00e30300` | 16 octets opaques dans `801c0600` |

Il ne bloque rien : il se trouve dans le `_ctlfile`, donc la paire qui scelle cet
objet est la seule vérification que le client effectue sur lui. oxzed le remplit
d'octets aléatoires et le client accepte le résultat.

:::caution[Erratum : les valeurs par fichier n'étaient pas inertes]
`00400500` et `00410500` ont longtemps été listés ici comme non identifiés et
inoffensifs, et oxzed y écrivait des octets aléatoires. Le test derrière cette
conclusion ne faisait qu'**ouvrir** l'archive dans le client, qui la liste sans
se plaindre. Le client vérifie `00410500` quand il **extrait**, et refusait
chaque fichier de chaque archive qu'oxzed avait écrite. Ce sont les
[sceaux par fichier](#une-paire-de-sceaux-par-fichier), désormais calculés.

L'énumération qui avait échoué sur eux avait les bons ingrédients, clé,
`file_id`, flux, mais pas la forme : un condensé par bloc de 512 octets, combinés par XOR.
:::

## Ce que rapporte l'article du SSTIC 2024

L'[article](/fr/sources/#autres-travaux-publiés) a étudié les clients de 2023.
Sur l'intégrité il concorde avec cette page, et ajoute un peu d'histoire :

- le flux de sceau est apparu vers 2021, et les clients de l'époque
  acceptaient une archive **sans** lui, sans avertissement à l'ouverture. Ceux
  de 2025 et 2026 non : sans lui ils signalent une altération, voir
  [plus haut](#lavertissement-daltération) ;
- retirer le condensé à clé de `_seals` désactivait la protection des fichiers
  et de leurs noms, le client se bornant à avertir à l'ouverture. Cela a été
  signalé à l'éditeur et corrigé (CVE-2023-50442) ;
- sa figure 11 montre la valeur par fichier comme un HMAC-SHA-256 sur des
  condensés SHA-256 de blocs numérotés combinés par XOR, ce qui est la
  construction des
  [sceaux par fichier](#une-paire-de-sceaux-par-fichier) décrite ici.

## Ce que cela implique

- **Les sceaux ne protègent pas la confidentialité.** Leur absence ou leur
  invalidité ne bloque pas l'ouverture : le client avertit, passe en lecture
  seule et déchiffre les noms. Un [sceau par fichier](#une-paire-de-sceaux-par-fichier)
  faux bloque en revanche l'extraction de ce fichier.
- **Ils signalent une modification**, comme garde-fou contre une falsification
  en transit, pas comme contrôle d'accès. Un détenteur du mot de passe peut les
  recalculer, et c'est exactement ce qui les rend reproductibles ici.
- **Ils sont vérifiables à la lecture.** `oxzed::seals::verify` distingue une
  archive intacte d'une archive modifiée, étant donné le mot de passe ;
  `seals::root_digest` fait de même pour le conteneur dans son ensemble.
- **Qui réécrit une archive s'en porte garant.** Un détenteur du mot de passe
  qui modifie une archive recalcule chaque sceau sur ce qui s'y trouve. Si
  quelqu'un qui n'a pas le mot de passe l'a altérée auparavant, les nouveaux
  sceaux couvrent l'altération, et le lecteur suivant voit une archive en
  ordre. oxzed vérifie les sceaux de l'originale avant `add`, `rm`,
  `add-user`, `rm-user` et `passwd`, et refuse de modifier une archive pour
  laquelle ils ne tiennent pas.
- **Ils ne valent que tant que leur clé est là.** La clé de sceau est
  enveloppée dans le bloc `801c0600` de `_ctlfile`, et `_ctlfile` est protégé
  par une clé commune à toutes les archives : retirer le bloc ne demande aucun
  mot de passe, et ne laisse rien pour vérifier un sceau. Un lecteur qui
  prendrait la clé absente pour « une archive antérieure aux sceaux »
  accepterait toute modification faite ensuite. oxzed en fait un défaut,
  `Defect::NoSealKey` : `oxzed extract` refuse une telle archive sauf si
  `--allow-unsealed` est donné, et les lectures vérifiées de la bibliothèque
  la refusent aussi. ZED! FREE 2026.3.6 la refuse également, avant de demander
  un mot de passe : « Cannot open encrypted container [Invalid or unsupported
  encrypted data.] », là où la même archive réécrite avec son bloc en place ne
  reçoit que l'avertissement d'altération.

## L'ordre de traitement du client

Le moment où chaque défaut fait échouer l'ouverture nous indique l'ordre dans
lequel le client traite une archive :

| étape | défaut observé | message |
|---|---|---|
| 1. enveloppe du `_ctlfile`, liste d'accès | version `0100`, `login_md5` manquant, un accès dont les champs ne se lisent plus (un bit du `_ctlfile` stocké modifié), bloc `801c0600` retiré | "*Invalid or unsupported encrypted data*", **avant** même que le mot de passe soit demandé |
| 2. vérification du mot de passe | mot de passe faux | accès refusé |
| 3. contenu du `_ctlfile` | constantes `00f00200`/`00f10200` fausses | "*Invalid data*", juste **après** le mot de passe |
| 4. **vérification des sceaux** | archive non originale | avertissement d'altération |
| 5. analyse du catalogue | en-tête manquant | "*Data encoding error (code 5)*", **après** l'avertissement |

Pour chaque ligne, l'effet a été isolé en ne faisant varier que ce défaut entre
deux archives.
