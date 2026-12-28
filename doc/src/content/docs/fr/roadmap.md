---
title: Feuille de route
description: "Ce qu'oxzed ne fait pas encore, et ce que demande chaque ajout."
---

La version 1.0.0 lit, crée et modifie des archives protégées par mot de passe.
Trois ajouts sont prévus. Aucun n'est commencé, et aucun n'a de date.

## 1. Accès par certificat RSA

**Aujourd'hui** : un compte qui s'ouvre avec un certificat est listé et ne
peut pas être utilisé. Les comptes par mot de passe de la même archive
fonctionnent comme d'habitude.

**L'objectif** : ouvrir une archive avec une clé privée, et ajouter un tel
compte à l'écriture. Les comptes existants sont déjà conservés par chaque
modification, et `rm-user` en supprime un.

**Ce qui est connu** : la disposition de l'entrée, et la façon dont la clé
d'archive est enveloppée, RSA-OAEP avec SHA-256 pour le condensé et pour MGF1.
Cela a été vérifié sur une archive de ZED! FREE 2026.3.6 en déchiffrant la clé
enveloppée avec la clé privée du certificat. Voir
[Accès par certificat RSA](/fr/format/access/#accès-par-certificat-rsa).

**Ce que cela demande** :

- une implémentation de RSA parmi les dépendances, et la lecture d'une clé
  privée depuis un fichier (PEM, PKCS#12), dont la bibliothèque n'a aucune
  notion aujourd'hui ;
- les deux champs de 256 octets de l'entrée qui ne sont pas identifiés,
  `00880500` et `00890500` : la lecture n'en a pas besoin, l'écriture d'une
  entrée que le client accepte en a probablement besoin ;
- une interface pour un secret qui n'est pas un mot de passe, dans la
  bibliothèque (`Archive::unlock`) et dans l'outil (`--login` sélectionne un
  compte, rien ne sélectionne un fichier de clé).

La lecture vient en premier : elle ne demande aucun champ non identifié.

## 2. Monter un conteneur

**Aujourd'hui** : on accède au contenu d'une archive en l'extrayant.

**L'objectif** : parcourir une archive comme un répertoire, en ouvrir un
fichier sans écrire le reste sur le disque, et idéalement y enregistrer.

**Ce que cela demande** :

- une couche de système de fichiers, FUSE sous Linux, derrière une
  fonctionnalité qui lui est propre, comme l'est l'outil en ligne de
  commande ;
- la lecture d'un fichier par morceaux. Un fichier est un seul flux zlib
  chiffré par blocs de 512 octets : les blocs peuvent être déchiffrés
  indépendamment, mais on ne peut pas entrer dans le flux zlib par le milieu.
  Une première version lit chaque fichier en entier, à la demande ;
- pour l'écriture, la création de répertoires et le remplacement d'un
  fichier, ce qu'oxzed ne fait ni l'un ni l'autre : `add` place les fichiers à
  la racine et refuse un nom qui s'y trouve déjà.

Un montage en lecture seule vient en premier.

## 3. Une interface graphique

**Aujourd'hui** : un outil en ligne de commande et une bibliothèque.

**L'objectif** : ouvrir, créer et modifier une archive sans terminal, pour
les personnes qui reçoivent un fichier `.zed` et n'en ont jamais utilisé.

**Ce que cela demande** : rien du côté du format. C'est un programme construit
sur la [bibliothèque](/fr/library/), qui expose déjà ce que fait l'outil. Le
choix d'une boîte à outils graphique reste ouvert.

## Éléments de moindre ampleur

Ils ne sont pas prévus comme jalons, et sont notés pour que leur absence ne
soit pas une surprise :

| | |
|---|---|
| Répertoires | lus et extraits ; ni créés, ni supprimés |
| Renouvellement de la clé d'archive | non réalisé : après `rm-user` ou `passwd`, une copie plus ancienne de l'archive s'ouvre toujours avec l'ancien secret |
| Archives plus grandes que la mémoire | tout est conservé en mémoire : environ quatre fois la taille de ce qui est écrit |
| Autres plateformes | les tests tournent sous Linux, macOS et Windows ; la comparaison avec le client officiel n'a été faite que sous Linux |
| Autres versions du client | vérifié avec ZED! FREE 2025.1.14 et 2026.3.6 ; aucune version plus ancienne ni aucune édition payante n'était disponible |
