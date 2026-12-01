# TP 4 – Module Podman : conteneurs rootless et vrais pods

Ce module complète le lab Docker sur deux points que Docker Desktop ne montre pas :

1. **Rootless** : avec Docker (mode classique), le démon `dockerd` tourne en root, et
   quiconque accède à son socket est root sur la machine. Podman n'a pas de démon et tourne
   sous **votre utilisateur** : le « root » d'un conteneur n'est qu'un simple utilisateur sur
   la machine (user namespace). Une évasion de conteneur ne donne donc pas root.
2. **Pods** : un pod regroupe plusieurs conteneurs qui partagent la même pile réseau
   (même IP, `localhost` commun), exactement comme un Pod Kubernetes. Le lab Docker imite
   cela avec `network_mode: service:...` ; ici ce sont de vrais pods (`podman pod create`).

Le module recrée en petit la partie « montée en charge » du lab : un pod répartiteur
(HAProxy sans root) et des pods web (nginx + sonde de santé en sidecar), avec un autoscaler
qui ajoute et supprime des pods selon la charge. Il est indépendant du lab Docker : les deux
peuvent tourner en même temps (le site Podman est sur le port 8081).

## Installer Podman (Windows)

**Option A : Podman Desktop (recommandé)**

1. Installer Podman Desktop : https://podman-desktop.io (ou `winget install RedHat.Podman-Desktop`).
2. Au premier lancement, accepter la création de la « Podman machine » (une petite VM
   Linux dans WSL2). Par défaut elle est **rootless** : ne cochez pas « Machine with root
   privileges ».
3. Ouvrir un terminal dans la machine Podman (PowerShell) :

   ```powershell
   podman machine ssh
   ```

4. Dans ce terminal Linux, les disques Windows sont visibles sous `/mnt/c`, `/mnt/d`... :

   ```bash
   cd "/mnt/d/chemin/vers/tp4-lab/podman"     # le dossier du lab, D:\chemin\vers\tp4-lab
   whoami          # « user » : pas root
   ```

**Option B : dans une distribution WSL Ubuntu existante**

```bash
sudo apt update && sudo apt install -y podman      # seule étape en sudo : l'installation
cd "/mnt/d/chemin/vers/tp4-lab/podman"
```

Dans les deux cas, toutes les commandes du module se lancent **sans sudo**.

## Utilisation

```bash
bash tp4-podman.sh preuves          # 1. les preuves du mode rootless (2 minutes)
bash tp4-podman.sh demarrer         # 2. réseau, répartiteur, pod web n°1, autoscaler
bash tp4-podman.sh charge 150 60    # 3. 150 requêtes/s pendant 60 s : des pods s'ajoutent
bash tp4-podman.sh etat             #    pods, conteneurs (dont les « infra »), décisions
bash tp4-podman.sh kube             # 4. le pod web traduit en manifeste Kubernetes
bash tp4-podman.sh arreter          # 5. tout supprimer
```

Le premier `preuves` / `demarrer` télécharge les images (alpine, nginx, haproxy, python).
Site : http://localhost:8081 depuis Windows (Podman Desktop transfère le port).

## Ce que montrent les preuves

| Preuve | Commande | Résultat attendu |
|--------|----------|------------------|
| Podman sans root | `podman info --format '{{.Host.Security.Rootless}}'` | `true` |
| root dans le conteneur | `podman exec tp4p-preuve id` | `uid=0(root)` |
| … simple utilisateur sur la machine | `podman top tp4p-preuve user huser` | USER `root`, HUSER `1000` (vous) |
| Correspondance des identifiants | `podman unshare cat /proc/self/uid_map` | `0 1000 1` puis `1 100000 65536` |
| Fichier créé par « root » | `touch` dans un volume, puis `ls -ln` sur la machine | propriétaire = votre uid, pas 0 |

## Ce que montrent les pods

- `podman pod ps` : chaque pod web (`tp4p-web-1`, `tp4p-web-2`...) contient 3 conteneurs :
  `infra` (il porte la pile réseau), `nginx` et `sonde`.
- `podman logs tp4p-web-1-sonde` : la sonde joint nginx sur `127.0.0.1` : les deux conteneurs
  partagent la même pile réseau, c'est la définition d'un pod.
- Le répartiteur trouve les pods par le nom DNS `web-pool` (DNS du réseau Podman,
  aardvark-dns), comme le lab Docker.
- `bash tp4-podman.sh kube` : le même pod en YAML Kubernetes (`kind: Pod`), rejouable avec
  `podman kube play`.

## Correspondance

| Notion | Lab Docker | Module Podman | Kubernetes |
|--------|-----------|---------------|------------|
| Pod (conteneurs partageant le réseau) | `network_mode: service:web` | `podman pod create` | Pod |
| Sidecar | `sg-web` (Security Group) | `sonde` (santé) | conteneur sidecar |
| Découverte des pods | alias DNS `web-pool` | `--network-alias web-pool` | Service |
| Autoscaling | conteneur `autoscaler` | `tp4-podman.sh autoscaler` | HorizontalPodAutoscaler |
| Exécution | démon Docker en root | sans démon, utilisateur normal | kubelet + runtime (rootless possible) |

## Limites

- Sans root, Podman ne peut pas créer de vraies interfaces réseau sur la machine : le
  réseau passe par une pile en espace utilisateur (pasta ou slirp4netns), un peu plus lente.
  Pour la même raison, le module ne recrée pas le routeur, les NACL ni l'IPS du lab Docker.
- L'autoscaler tourne en tâche de fond dans votre session (`~/.tp4-podman/autoscaler.log`) ;
  `arreter` le stoppe.
