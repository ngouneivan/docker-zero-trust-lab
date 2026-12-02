# Lab Zero Trust : réseau cloud simulé avec Docker

![Docker Compose](https://img.shields.io/badge/Docker%20Compose-2496ED?logo=docker&logoColor=white)
![Suricata](https://img.shields.io/badge/IDS%2FIPS-Suricata%207-EF3B2D)
![HAProxy](https://img.shields.io/badge/Load%20balancer-HAProxy%203-106DA9)
![Podman](https://img.shields.io/badge/Rootless-Podman-892CA0?logo=podman&logoColor=white)
![Licence MIT](https://img.shields.io/badge/licence-MIT-green)

**VPC à quatre zones, Security Groups, Network ACL, Flow Logs, IDS/IPS Suricata, autoscaling et console web, sur un seul PC.**

*A Docker lab that reproduces a cloud VPC (AWS/Azure concepts) with network segmentation, Zero Trust filtering, an inline IPS, automatic banning, load-based autoscaling and a web console. Documentation in French.*

![Console du lab](docs/captures/console-accueil.png)

Projet réalisé pour le TP 4 « Réseau cloud, segmentation et Zero Trust » (Master, CESI). Les
notions d'un réseau cloud (VPC, sous-réseaux, Internet Gateway, NAT Gateway, Security Groups,
NACL, Flow Logs, load balancer, auto scaling group) sont reconstruites avec des conteneurs Linux
et `iptables`, pour les voir fonctionner, les casser et les dépanner sans compte cloud.

## Ce que montre le lab

| Thème | Ce qui est en place | Comment le vérifier |
|-------|---------------------|---------------------|
| Segmentation | 4 zones (publique, applicative, données, administration), un routeur par lequel tout passe | 39 tests automatiques de flux autorisés et interdits |
| Zero Trust | Deux couches de filtrage : NACL stateless par zone, Security Group stateful par machine ; accès admin uniquement par un bastion | Chaque refus est prouvé par une ligne de Flow Log |
| Détection et réaction | Suricata en IPS dans le routeur (règles du TP + Emerging Threats), Fail2ban qui bannit selon la gravité, EveBox | 5 attaques rejouables : scan, injection SQL, SSH, accès à la base, mouvement latéral |
| Élasticité | Répartiteur HAProxy, pods web créés et supprimés par un autoscaler selon les requêtes/s | Montée en charge réglable, graphique en direct |
| Moindre privilège | `no-new-privileges`, capacités Linux retirées, processus plafonnés, services sans root | Tests R1 à R7 ; module Podman rootless |
| Exploitation | Console web, diagnostic, pannes à résoudre, parcours complet, surveillance périodique | Rapports Markdown générés dans `rapport/` |

![Schéma de l'infrastructure](docs/schema-infrastructure.png)

## Démarrage rapide

```bash
git clone https://github.com/ngouneivan/docker-zero-trust-lab.git
cd docker-zero-trust-lab
docker compose up -d --build
```

Puis ouvrir **http://localhost:8000** (la console). Prérequis, correspondance avec AWS et Azure, et détails ci-dessous ; le guide
pas à pas complet (49 pages, captures réelles) est dans [`docs/Guide-TP4-lab-Docker.pdf`](docs/Guide-TP4-lab-Docker.pdf).

| Montée en charge et autoscaling | Attaque bloquée par l'IPS |
|---|---|
| ![Montée en charge](docs/captures/console-charge-cycle.png) | ![Attaques](docs/captures/console-attaques.png) |
| **Dépannage guidé** | **Surveillance continue** |
| ![Dépannage](docs/captures/console-depannage.png) | ![Automatisation](docs/captures/console-auto.png) |

## Schémas

| Schéma | Contenu | Fichiers |
|---|---|---|
| Infrastructure | Les flux numérotés de bout en bout, le routeur et ses couches de contrôle, l'attaquant bloqué | [PNG](docs/schema-infrastructure.png) · [PDF](docs/schemas/schema-infrastructure.pdf) |
| Architecture réseau | Équipements, interfaces, NAT et pare-feu ; plan d'adressage, tables de routage, fonctionnement (3 pages) | [PNG](docs/schemas/architecture-reseau.png) · [PDF](docs/schemas/architecture-reseau.pdf) |
| Connexion des équipements | Chaque interface, son adresse et son commutateur ; plan de câblage et modes réseau Docker (2 pages) | [PNG](docs/schemas/connexion-equipements.png) · [PDF](docs/schemas/connexion-equipements.pdf) |

## Technologies

Docker Compose · iptables (filter, nat, mangle, raw) · NFLOG / NFQUEUE · Suricata 7 · Fail2ban ·
EveBox · HAProxy 3 · nginx · PostgreSQL · OpenSSH · Bash · Python (bibliothèque standard) · Podman

---

## Prérequis

- Docker Desktop récent (Docker Engine 28 ou plus : `docker version`)
- Environ 3 Go d'espace disque, 3 Go de mémoire pour Docker, les ports 8000, 8080 et 5636
  libres (sinon : copier `.env.example` en `.env` et changer `CONSOLE_PORT`, `WEB_PORT`,
  `EVEBOX_PORT`)
- Aucun réseau existant en `10.0.1.0/24` à `10.0.4.0/24` ni en `203.0.113.0/24`
  (à vérifier avec `ipconfig` sous Windows ou `ip addr` sous Linux)

## Démarrer

```bash
docker compose up -d --build
```

Le premier lancement télécharge les images de base (alpine, nginx, postgres, ubuntu,
haproxy, evebox, docker), construit les images du lab et télécharge les règles Emerging
Threats Open pour Suricata (quelques minutes). Ensuite :

- http://localhost:8000 : **la console du lab** (le point d'entrée, tout est en boutons)
- http://localhost:8080 : le site, comme un visiteur Internet (conteneur `acces-pc`) ; la page
  affiche des commandes lues par l'API dans PostgreSQL (chaîne répartiteur → web → API → BDD)
- http://localhost:5636 : EveBox, les alertes de l'IDS/IPS

**Mise à jour depuis une version précédente du lab** : dans l'ANCIEN dossier, lancer
`docker compose down -v` avant d'utiliser le nouveau (le plan d'adressage de la zone
publique a changé : répartiteur en 10.0.1.5, pods ajoutés en 10.0.1.64 à .127).

## La console web (http://localhost:8000)

| Rubrique          | Ce qu'on y fait                                                                 |
|-------------------|---------------------------------------------------------------------------------|
| Tableau de bord   | carte du lab (chaque conteneur, son Security Group, les pods), dernières alertes |
| Tests et scénarios| lancer les 39 tests, tableau des résultats filtrable, 4 scénarios de risques     |
| Attaques          | menu des 5 attaques, alertes et bannissements en direct, levée des bannissements |
| Montée en charge  | curseur de débit, graphique en direct (requêtes, 503, capacité, pods), pods      |
| Dépannage         | 6 pannes à provoquer, diagnostic complet, indices, solution, réparation          |
| Automatisation    | parcours complet en un clic, surveillance périodique avec historique             |
| Configuration     | chaque fichier de configuration du lab avec son rôle (lecture seule)             |
| Rapports          | tous les rapports Markdown de `rapport/`, mis en forme                           |

Sous chaque action, le terminal en bas de page affiche la sortie de la commande `labctl`
lancée (la même qu'en ligne de commande). Une seule action à la fois. La console pilote
Docker (son socket est monté) : elle n'écoute que sur 127.0.0.1 et ne lance que des actions
prévues à l'avance, jamais une commande saisie.

## Lancer les tests (rapport de tests)

```bash
docker compose run --rm labctl test
```

39 tests (flux autorisés, flux interdits, compromission du serveur web, durcissement des
conteneurs, IDS/IPS). Le rapport
est écrit dans `rapport/resultats-tests.md` avec, pour chaque test, la règle qui a bloqué le
flux, les lignes de Flow Logs et les alertes de l'IDS/IPS correspondantes.

## Flow Logs

```bash
docker compose run --rm labctl flowlogs 30            # 30 dernières lignes
docker compose run --rm labctl flowlogs 30 REJECT     # uniquement les rejets
```

Format : `date  source  ACTION  proto  src:port -> dst:port  règle`
(source = `router` pour les NACL, `sg-web`, `sg-db`… pour les Security Groups).

## Scénarios de risques (analyse des risques)

```bash
docker compose run --rm labctl scenario permissif    # règle trop permissive
docker compose run --rm labctl scenario routage      # routage incorrect
docker compose run --rm labctl scenario visibilite   # absence de Flow Logs
docker compose run --rm labctl scenario stateless    # NACL sans ports éphémères
docker compose run --rm labctl scenario tous
```

Chaque scénario modifie la configuration en direct, montre l'effet avec les Flow Logs,
puis réapplique la configuration d'origine. Un résumé est écrit dans `rapport/`.

## IDS / IPS et réaction automatique

Suricata tourne dans la pile réseau du routeur : le routeur lui confie chaque paquet qui
change de zone (NFQUEUE). Il lit le contenu des requêtes (couche 7), ce que ni les NACL ni
les SG ne savent faire, et coupe les attaques (injection SQL, traversée de répertoires,
outils d'attaque...). Fail2ban lit ses alertes et bannit l'IP source sur le routeur.

```bash
# Terminal 1 : alertes et bannissements en direct
docker compose run --rm labctl ids

# Terminal 2 : rejouer une attaque
docker compose run --rm labctl attaque scan      # scan nmap : détecté, banni à la 3e alerte
docker compose run --rm labctl attaque web       # injection SQL : coupée par l'IPS, IP bannie
docker compose run --rm labctl attaque bastion   # SSH depuis Internet : banni à la 3e tentative
docker compose run --rm labctl attaque bdd       # accès direct à PostgreSQL : banni tout de suite
docker compose run --rm labctl attaque lateral   # web compromis -> API : coupé, alerte, pas de ban
docker compose run --rm labctl attaque tout

docker compose run --rm labctl alertes 20        # 20 dernières alertes
docker compose run --rm labctl bans              # IP bannies
docker compose run --rm labctl debannir          # lever tous les bannissements
```

Interface web des alertes : http://localhost:5636 (EveBox, sans mot de passe : lab local).
Dans le navigateur, http://localhost:8080/?id=1%20UNION%20SELECT%201 est coupé par l'IPS
(page « Requête interrompue ») ; l'accès du PC n'est jamais banni.

| Réaction                    | Déclencheur (priorité de la règle)          | Effet                                |
|-----------------------------|---------------------------------------------|--------------------------------------|
| Blocage par l'IPS           | règle `reject` (attaques web)               | connexion coupée (RST)               |
| Bannissement immédiat       | 1 alerte de priorité 1                      | IP jetée 120 s dès l'entrée routeur  |
| Bannissement après répétition | 3 alertes de priorité 2 en 60 s (scan, SSH) | idem                                |
| Alerte seule                | IP interne au VPC (serveur compromis)       | analyste prévenu, pas de coupure     |

Mode : `IPS_MODE=auto` (défaut) passe en IPS si le noyau le permet, sinon en IDS (alertes
seules, Fail2ban réagit quand même). Si Suricata ne peut pas ouvrir la file NFQUEUE au
démarrage, il bascule seul en IDS, et réessaie l'IPS au prochain `labctl reset`. Le mode réel s'affiche avec `labctl status`. Pour le
forcer : `IPS_MODE=ids` dans `.env`, puis `docker compose up -d` (tous les services, pour que
`ips` et `fail2ban` suivent le routeur).

## Répartiteur de charge et autoscaling

Les visiteurs n'atteignent plus le serveur web directement : l'IP publique 203.0.113.10 mène
au répartiteur HAProxy (`lb`, 10.0.1.5, sans root), qui distribue les requêtes entre les
**pods web**. Un pod = un conteneur web + son sidecar Security Group (même pile réseau).
Le répartiteur trouve les pods par le nom DNS `web-pool`, porté par chacun.

L'autoscaler (`config/autoscaling.conf`) mesure le débit toutes les 5 s et vise 30 requêtes/s
par pod (un pod en accepte 40, au-delà il répond 503) : il crée les pods manquants à partir
du pod d'origine (le « modèle de lancement ») et en retire un après 20 s de charge basse,
entre 1 et 5 pods.

```bash
docker compose run --rm labctl charge 150 60    # 150 requêtes/s pendant 60 s
docker compose run --rm labctl pods             # pods et leur état dans le répartiteur
docker logs -f tp4-autoscaler                   # décisions de l'autoscaler
```

Rapport : `rapport/charge-autoscaling.md`. Les pods ajoutés apparaissent aussi dans Docker
Desktop (`tp4-web-2`, `tp4-sg-web-2`...) puis disparaissent.

## Dépannage (pannes à diagnostiquer)

```bash
docker compose run --rm labctl panne              # liste des pannes et leurs symptômes
docker compose run --rm labctl panne bdd          # provoque la panne « bdd »
docker compose run --rm labctl diagnostic         # vérifie chaque maillon, donne des pistes
docker compose run --rm labctl reparer            # réapplique config/ et donne la cause
```

Pannes : `api` (règle de SG supprimée), `bastion` (règle NACL), `bdd` (NACL stateless sans
retour), `site` (répartiteur coupé des pods), `nat` (NAT Gateway, panne silencieuse), `ips`
(IPS débranché). Le diagnostic compare aussi les règles actives aux fichiers de `config/`.

## Automatisation

```bash
docker compose run --rm labctl parcours    # diagnostic, tests, attaques, scénarios, charge (7 min)
```

Synthèse : `rapport/parcours-complet.md`. La console propose aussi une surveillance
périodique (tests ou diagnostic toutes les 5 à 60 min, historique dans
`rapport/surveillance.json`) : une régression apparaît en rouge.

## Durcissement des conteneurs et rootless

- Tous les conteneurs : `no-new-privileges` (aucune élévation par setuid/sudo) ;
  serveurs et sidecars : 256 processus au plus (pas de « fork bomb »).
- Serveurs : capacités Linux inutiles retirées (`NET_RAW`, `MKNOD`, `SETFCAP`, `SETPCAP`,
  `FSETID`) ; le répartiteur n'en a aucune (`cap_drop: ALL`) et tourne en utilisateur
  `haproxy` ; l'API tourne en `app`, PostgreSQL en `postgres`, nginx sert avec `nginx`.
- Seuls trois composants ont le socket Docker (autoscaler, console, labctl) : c'est
  l'équivalent de root sur la machine, ils n'exposent rien sur Internet.
- Tests R1 à R7 dans `labctl test`.

Docker Desktop fait tourner son démon en root (dans sa machine virtuelle). Pour des
conteneurs réellement sans root et de vrais pods, voir le module **`podman/README.md`**.

## Manipulations à la main (pour la démo)

```bash
# Se mettre « dans la peau » de l'attaquant qui contrôle le serveur web
docker exec -it tp4-web sh
nc -zv -w 3 10.0.3.10 5432        # refusé (Security Group du web en sortie)
nc -zv -w 3 10.0.2.10 8080        # autorisé (flux légitime web -> API)

# Administration : SSH uniquement via le bastion (ProxyJump)
docker exec -it tp4-poste-admin ssh bastion
docker exec -it tp4-poste-admin ssh db          # rebond automatique par le bastion

# Voir les règles et les compteurs
docker exec tp4-router /opt/netctl/router.sh status
docker exec tp4-sg-db iptables -L -v -n
```

## Modifier les règles

Les fichiers de `config/` sont la source de vérité (comme du code Terraform) :

| Fichier            | Contenu                                                    |
|--------------------|------------------------------------------------------------|
| `zones.conf`       | plan d'adressage et sortie Internet de chaque zone         |
| `eip.conf`         | IP publiques (Elastic IP) traduites par l'Internet Gateway |
| `nacl.rules`       | Network ACL : numérotées, ALLOW et DENY, stateless          |
| `sg.rules`         | Security Groups : ALLOW uniquement, stateful                |
| `ids/tp4.rules`    | règles Suricata du TP (alert / reject, priorités)          |
| `ids/suricata-tp4.yaml` | réglages Suricata : réseau protégé, catégories ET Open, modes |
| `fail2ban/jail.local` | seuils de bannissement, durée, IP jamais bannies       |
| `fail2ban/filter-tp4-ips.conf` | lecture des alertes (fast.log)                |
| `fail2ban/action-tp4-ban.conf` | pose du bannissement sur le routeur           |
| `autoscaling.conf` | autoscaler : pods min/max, cible par pod, délais (relu à chaud) |
| `../images/lb/haproxy.cfg` | répartiteur : découverte des pods, contrôles de santé |
| `../images/web/nginx.conf` | serveur web d'un pod : capacité de 40 requêtes/s     |

Après modification : `docker compose run --rm labctl reset` (réseau),
`docker compose restart ips` (règles Suricata), `docker compose restart fail2ban`,
`docker compose up -d --force-recreate lb sg-lb` (répartiteur).

**Où se trouve la configuration des images ?** `docker-compose.yml` dit quelle image
utilise chaque conteneur : `image:` = image officielle téléchargée (haproxy, nginx,
evebox), `build:` = image construite à partir d'un `Dockerfile` du dossier `images/`
(ou `netctl/`, `labctl/`, `autoscaler/`, `console/`). La configuration réseau et sécurité
n'est pas dans les images : elle est dans `config/`, montée en lecture seule.

## Correspondance avec le cloud

| Élément du TP          | Dans le lab                                   | AWS                    | Azure                          |
|------------------------|-----------------------------------------------|------------------------|--------------------------------|
| Réseau virtuel         | réseaux Docker 10.0.1-4.0/24                  | VPC + subnets          | VNet + subnets                 |
| Internet Gateway       | routeur : NAT 1:1 des IP publiques            | Internet Gateway + EIP | routage système + IP publique  |
| NAT Gateway            | routeur : SNAT de la zone applicative         | NAT Gateway            | NAT Gateway                    |
| Tables de routage      | `ip rule` + une table par zone                | Route tables           | Route tables (UDR)             |
| Security Group         | iptables stateful dans un sidecar             | Security Group         | NSG (stateful, Allow + Deny)   |
| Network ACL            | iptables stateless sur le routeur             | Network ACL            | pas d'équivalent stateless     |
| Flow Logs              | NFLOG → `flowlogs/`                           | VPC Flow Logs          | VNet Flow Logs                 |
| Bastion                | conteneur OpenSSH + ProxyJump                 | EC2 bastion / SSM      | VM jump box / Azure Bastion    |
| IDS / IPS              | Suricata en ligne sur le routeur (NFQUEUE)    | Network Firewall (moteur Suricata), GuardDuty | Azure Firewall Premium (IDPS) |
| Réaction automatique   | Fail2ban -> chaîne TP4-BAN du routeur         | GuardDuty + Lambda / WAF | Sentinel playbook (Logic App) |
| Répartiteur de charge  | HAProxy `lb` + contrôles de santé             | Application Load Balancer | Application Gateway / Load Balancer |
| Autoscaling            | `autoscaler` + pods créés depuis le modèle    | Auto Scaling Group + launch template | VM Scale Set (ou HPA sur AKS) |

## Limites de la simulation

- L'hôte Docker joue le rôle de l'hyperviseur : il voit tous les réseaux.
- Les machines (et les pods ajoutés) démarrent quelques instants avant leur Security Group
  (pas le cas dans le cloud).
- Redémarrer seul `lb` ou `web` (`docker restart`) laisse leur sidecar SG sur l'ancienne pile
  réseau : utiliser `docker compose up -d` (il redémarre le couple), ou `labctl diagnostic`.
- Les postes « Internet » sont dans un réseau local `203.0.113.0/24` (plage de documentation).
- L'IPS ne voit que le trafic qui traverse le routeur : un flux bloqué à la source par le SG
  d'une machine n'arrive jamais jusqu'à lui (les Flow Logs des SG restent indispensables).

## Arrêter et tout supprimer

```bash
docker compose down -v
```

L'autoscaler supprime ses pods en s'arrêtant. Si `down` signale un réseau encore utilisé :
`docker rm -f $(docker ps -aq --filter label=tp4.autoscaling=1)` puis relancer `down -v`.

## Licence

Code publié sous licence [MIT](LICENSE) : vous pouvez le réutiliser, le modifier et le
redistribuer, en gardant la mention de l'auteur. Les règles Emerging Threats Open téléchargées
au premier démarrage restent soumises à leur propre licence.
