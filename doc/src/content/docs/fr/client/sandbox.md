---
title: Le bac à sable
description: Exécuter et piloter le client Linux officiel dans un conteneur isolé, coupé du réseau.
---

Le client est un binaire **Linux x86-64**. Il s'exécute dans un conteneur,
**coupé du réseau** : nativement sur un hôte Linux x86-64, sous émulation sur un
Mac Apple Silicon. Rien ne s'exécute sur l'hôte.

La mise en place est entièrement scriptée dans le dossier `tools/` du dépôt,
pour `podman` ou `docker` :

```sh
tools/sandbox-setup.sh
```

Le script prend le paquet du client dans `sandbox/`, qui n'est pas versionné, et
la distribution du conteneur en découle : Ubuntu 22.04 pour le `.deb`, Rocky
Linux 9 pour le `.rpm`. Il crée le conteneur `zedrecon`, installe Qt, la pile
graphique, l'accessibilité et le client, puis reconstruit le conteneur à partir
de son propre instantané avec `--network none`, et affiche un état final.

Des scripts pilotent ensuite le client ; `tools/README.md` les décrit :

| script | rôle |
|---|---|
| `tools/zed-open.sh` | ouvre une archive dans le client et affiche son verdict : acceptée sans message, avertissement d'altération, ou refusée |
| `tools/zed-create.sh` | crée une archive par l'interface du client |
| `tools/zed-add.sh`, `zed-rm.sh`, `zed-extract.sh`, `zed-info.sh`, `zed-add-user.sh`, `zed-rm-user.sh`, `zed-passwd.sh` | font dans le client ce que fait la commande oxzed du même nom : un script par commande |
| `tools/zed-campaign.sh` | joue un ensemble de cas qui confrontent oxzed au client, en appelant ces scripts |
| `tools/zed_drive.py` | lit et clique les widgets du client, voir [le pilote](#le-pilote) |

## La pile

| composant | rôle |
|---|---|
| **Xvfb** | serveur X virtuel |
| **openbox** | gestionnaire de fenêtres |
| **xcompmgr** | compositeur |
| **AT-SPI** | accessibilité : lire les widgets sans rendu |
| **xdotool** | clics et saisie à des coordonnées |

Chaque composant répond à une défaillance précise, décrite ci-dessous.

## Quatre pièges silencieux

### Installer le paquet, ne pas se contenter de l'extraire

Lancé depuis une arborescence extraite avec `dpkg-deb -x`, le binaire cherche
ses ressources par **chemin absolu** sous `/usr/share/primx/`, ne les trouve
pas, et **se termine avec le code 0**, sans message ni journal. Cela ressemble à
un argument ignoré. Le paquet doit réellement être installé.

### Un vrai serveur X

`QT_QPA_PLATFORM=offscreen` ne suffit pas. Sans affichage, Qt s'interrompt sur
le signal 6. Il faut Xvfb.

### Un gestionnaire de fenêtres et un compositeur

Sans gestionnaire de fenêtres, la propriété `_NET_ACTIVE_WINDOW` n'existe pas :
le focus et les clics ne fonctionnent pas. Sans compositeur, les fenêtres
translucides s'affichent en noir.

### Les boîtes de dialogue ne se dessinent pas

Même avec tout ce qui précède, **les boîtes de dialogue restent vides** : noires
sans compositeur, transparentes avec, sous émulation. Écartés : gestionnaire de
fenêtres manquant, compositeur manquant, rendu hors écran, OpenGL logiciel et
chemins de code SIMD de Qt. La cause probable est le rendu des widgets Qt sous
émulation qemu ; sur un hôte x86-64 natif, elles se dessinent normalement.

:::tip[La solution : l'accessibilité]
Lancé avec `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, le client expose son arbre de
widgets par **AT-SPI**. On peut lire le texte de chaque libellé, l'état de
chaque bouton, le contenu et la position de chaque champ, sans dépendre d'un
seul pixel.
:::

La fenêtre principale, en revanche, se dessine correctement : captures d'écran
pour elle, AT-SPI pour les boîtes de dialogue. Les boutons de la barre d'outils
sont dessinés à la main et absents de l'arbre d'accessibilité : pour eux,
coordonnées et `xdotool`.

Deux habitudes de l'interface de 2026.3.6 comptent quand on la scripte : la
liste des fichiers se charge **100 entrées à la fois**, il faut donc la faire
défiler jusqu'au bout avant que « tout sélectionner » signifie tout ; et une
modification n'est validée dans l'archive que lorsque son **onglet est fermé**.

## Le pilote

`tools/zed_drive.py` encapsule l'accès à AT-SPI :

| commande | effet |
|---|---|
| `zed_drive.py dump` | arbre des widgets visibles |
| `zed_drive.py fields` | champs de saisie, contenu et coordonnées |
| `zed_drive.py click <role> <name>` | clic par rôle et par nom |
| `zed_drive.py geom <role> [name]` | position des éléments |

Les champs de mot de passe se déclarent toujours vides : AT-SPI masque leur
contenu. Ce n'est pas le signe d'une saisie ratée.

## Confinement

Le conteneur n'a **aucun réseau** : ni résolution DNS, ni connexion sortante. Il
est reconstruit avec `--network none` plutôt que déconnecté, parce qu'un
conteneur podman sans privilèges root n'a aucun réseau nommé à quitter et restait
en ligne. Le client fonctionne parfaitement ainsi ; il ouvre et déchiffre les
archives hors ligne.

## Après un redémarrage

Seul le système de fichiers d'un conteneur persiste ; ses processus d'arrière-plan
meurent. Relancez la pile graphique :

```sh
podman start zedrecon && podman exec -d zedrecon /usr/local/bin/xstart
```

Sur macOS avec podman, la machine virtuelle qui héberge les conteneurs s'arrête
elle aussi avec l'hôte : `podman machine start`.
