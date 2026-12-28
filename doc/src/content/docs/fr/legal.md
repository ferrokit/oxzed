---
title: Mentions légales
description: "Objet, méthode et limites de ce projet."
---

## Objet

oxzed existe pour l'**interopérabilité** : lire et écrire des archives `.zed`
**qui vous appartiennent ou que vous êtes autorisé à ouvrir**.

- Toute opération sur le contenu d'une archive exige le **mot de passe de
  l'archive**. L'outil lit ce que le détenteur légitime de ce mot de passe
  pouvait déjà lire avec le client officiel.
- Le projet ne casse pas le contrôle d'accès, ne l'attaque pas par force brute
  et ne le contourne d'aucune autre manière, et ne fournit aucun moyen de le
  faire.
- Le projet ne contourne le système de licence d'aucun logiciel.

N'utilisez oxzed que sur des archives auxquelles vous avez le droit d'accéder.

## Absence d'affiliation

Ce projet n'est **ni affilié à Prim'X Technologies, ni approuvé ou soutenu
par elle**. « ZED! », « ZEDFREE » et « Prim'X » sont des marques de leurs
propriétaires respectifs. Elles ne sont utilisées ici que pour identifier le
format de fichier et le logiciel avec lesquels ce projet interopère.

## Implémentation en salle blanche

oxzed applique une politique stricte d'implémentation en salle blanche
(*clean room*). Tout ce qui touche à la lecture du conteneur et au
comportement cryptographique est développé strictement à partir de standards
techniques publics, de travaux publiés, de spécifications et d'implémentations
open source indépendantes, et d'une vérification en boîte noire face au client
officiel et aux archives de test, sans décompiler ni copier le logiciel
propriétaire de Prim'X.

## Comment les informations ont été obtenues

La documentation s'appuie sur :

1. la **spécification publiquement disponible** du format, rédigée par Sylvain
   Beucler en 2017 ;
2. l'**extracteur de référence** `zedie.py` de Loïc Dachary, publié sous
   GPL ;
3. l'**observation** du comportement du client gratuit : l'installer et
   l'exécuter, lui soumettre des archives, comparer celles qu'il produit, et
   lire les messages qu'il affiche, à l'écran ou par l'interface
   d'accessibilité standard du bureau ;
4. ce que demande l'installation du paquet : la liste de ses fichiers et ses
   dépendances déclarées, dont le [bac à sable](/fr/client/sandbox/) a besoin
   pour exécuter le client ;
5. les **travaux publiés** sur le format, cités dans les
   [Sources](/fr/sources/#autres-travaux-publiés).

Le but est d'un bout à l'autre l'interopérabilité : écrire un conteneur que le
client officiel traite comme l'un des siens, et lire ceux qu'il écrit. Le
travail a été mené sur un client distribué gratuitement, avec des archives
dont nous détenons le mot de passe.

Le format a été décrit publiquement avant et depuis : par un article présenté
au SSTIC 2024, et par d'autres implémentations indépendantes. Ce qu'oxzed
implémente des sceaux d'intégrité concorde avec eux, voir
[Sources](/fr/sources/#autres-travaux-publiés).

Voir [Méthode de validation](/fr/client/method/) pour la façon dont chaque
résultat est vérifié.

À titre de contexte uniquement : dans l'Union européenne, la directive
2009/24/CE concernant la protection juridique des programmes d'ordinateur
prévoit, à l'article 5, paragraphe 3, qu'une personne ayant le droit d'utiliser
une copie d'un programme peut en observer, en étudier ou en tester le
fonctionnement afin de déterminer les idées et les principes qui en sont à la
base, lorsqu'elle effectue des opérations qu'elle est en droit d'effectuer ;
l'article 6 encadre la décompilation à des fins d'interopérabilité, sous
conditions. En France, ces dispositions correspondent à l'article L.122-6-1,
III et IV, du *Code de la propriété intellectuelle*. Les lois diffèrent d'un
pays à l'autre. Il appartient aux utilisateurs de respecter la loi qui leur est
applicable et les termes de licence de tout logiciel qu'ils utilisent.

## Logiciel propriétaire

Aucun logiciel propriétaire n'est redistribué avec ce projet. Le client
officiel doit être obtenu auprès de son éditeur.

## Propriétés touchant à la sécurité

Certaines pages décrivent des propriétés du format qui comptent pour la
sécurité, par exemple le fait que le vérificateur de mot de passe peut être lu
sans le mot de passe et testé hors ligne, ou que les tailles, les dates et les
extensions des fichiers sont visibles en clair. Elles sont documentées pour que
les utilisateurs puissent décider en connaissance de cause de l'usage qu'ils
font du format, et non pour faciliter un accès non autorisé.

## Absence de certification

La valeur de ZED! tient à ses tampons officiels : une évaluation Critères
Communs EAL3+ et l'agrément pour les informations portant la mention
*Diffusion Restreinte*, étendu à « Restreint UE » et « Restreint OTAN », comme
le rappelle l'[article du SSTIC 2024](/fr/sources/#autres-travaux-publiés).
Ils couvrent le logiciel de Prim'X, pas le format de fichier.

**Aucun ne couvre oxzed ni les archives qu'il écrit.** Une archive créée ou
modifiée par oxzed s'ouvre dans le client officiel, et n'a pas pour autant été
produite par un produit agréé. Là où une règle en exige un, pour des
informations portant la mention *Diffusion Restreinte* par exemple, utilisez
celui de l'éditeur.

## Absence de garantie

oxzed est un logiciel libre, distribué sous licence **MIT**, **sans aucune
garantie**.

Le client officiel accepte les archives que produit oxzed sans signaler
d'altération et en extrait les fichiers, mais l'accès par certificat RSA n'est
pas implémenté, et tout ce qui figure ici est établi avec deux versions du
client gratuit. Ne vous en servez pas comme unique copie de quelque donnée que
ce soit.

## Licences des sources

- La spécification de Sylvain Beucler est distribuée sous une notice
  permissive : la copie et la distribution, avec ou sans modification, sont
  autorisées à condition de conserver la mention de droit d'auteur.
- `zedie.py` de Loïc Dachary est distribué sous **GPL-3.0-or-later**. Il
  n'est **pas redistribué** dans ce dépôt. Ce qui en a été tiré, ce sont des
  faits sur le format et des vecteurs de test, que le droit d'auteur ne couvre
  ni les uns ni les autres ; l'implémentation en Rust est indépendante de son
  code.
