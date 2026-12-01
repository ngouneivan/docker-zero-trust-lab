#!/usr/bin/env bash
# =============================================================================
# TP 4 - Module Podman : conteneurs ROOTLESS et vrais PODS avec autoscaling
#
#   bash tp4-podman.sh preuves          prouve que rien ne tourne en root sur la machine
#   bash tp4-podman.sh demarrer         réseau + répartiteur + 1 pod web + autoscaler
#   bash tp4-podman.sh charge [r/s] [s] montée en charge : des pods s'ajoutent puis disparaissent
#   bash tp4-podman.sh etat             pods, conteneurs, décisions de l'autoscaler
#   bash tp4-podman.sh kube             le pod web traduit en manifeste Kubernetes
#   bash tp4-podman.sh arreter          supprime tout ce que le module a créé
#
# À lancer en utilisateur NORMAL (jamais sudo) : c'est tout l'intérêt du rootless.
# Site : http://localhost:8081 (répartiteur). Réglages : variables ci-dessous.
# =============================================================================
set -uo pipefail

IMG_LB=${IMG_LB:-docker.io/library/haproxy:3.0-alpine}
IMG_WEB=${IMG_WEB:-docker.io/library/nginx:1.27-alpine}
IMG_PY=${IMG_PY:-docker.io/library/python:3.12-alpine}
IMG_SONDE=${IMG_SONDE:-docker.io/library/alpine:3.20}
PORT=${PORT:-8081}                  # port de la machine pour le site
MIN=${MIN:-1}; MAX=${MAX:-5}; CIBLE=${CIBLE:-30}; INTERVALLE=${INTERVALLE:-5}; DELAI_REDUCTION=${DELAI_REDUCTION:-20}
NET=tp4p                            # réseau Podman du module
ICI=$(cd "$(dirname "$0")" && pwd)
TRAVAIL=${TRAVAIL:-$HOME/.tp4-podman}   # copie des fichiers dans le système Linux (pas sur /mnt/c ou /mnt/d)
JOURNAL="$TRAVAIL/autoscaler.log"

if [ -t 1 ]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; C=$'\e[36m'; B=$'\e[1m'; D=$'\e[2m'; N=$'\e[0m'
else G=""; R=""; Y=""; C=""; B=""; D=""; N=""; fi
titre() { echo; echo "${B}$*${N}"; }

verifier() {
    command -v podman >/dev/null || { echo "${R}Podman n'est pas installé (voir podman/README.md).${N}"; exit 1; }
    if [ "$(id -u)" = 0 ]; then
        echo "${R}Lancé en root : ce module sert justement à montrer le mode SANS root.${N}"
        echo "Relancez-le avec votre utilisateur normal (sans sudo)."; exit 1
    fi
}

# Copie les fichiers de configuration dans le système de fichiers Linux
# (fins de ligne Windows retirées ; :z = étiquette SELinux partagée si SELinux est actif)
preparer() {
    mkdir -p "$TRAVAIL/site"
    for f in haproxy.cfg nginx.conf site/index.html; do tr -d '\r' < "$ICI/$f" > "$TRAVAIL/$f"; done
    tr -d '\r' < "$ICI/../images/client/charge.py" > "$TRAVAIL/charge.py"
    chmod -R a+rX "$TRAVAIL"
}

# --------------------------------------------------------------------------
cmd_preuves() {
    verifier; preparer
    titre "1. Podman tourne-t-il sans root ?"
    echo "   Utilisateur : $(id -un) (uid $(id -u))   -   rootless : ${G}${B}$(podman info --format '{{.Host.Security.Rootless}}')${N}"

    titre "2. « root » dans le conteneur, simple utilisateur sur la machine"
    podman rm -f tp4p-preuve >/dev/null 2>&1
    podman run -d --name tp4p-preuve "$IMG_SONDE" sleep 300 >/dev/null
    echo "   Dans le conteneur : $(podman exec tp4p-preuve id)"
    echo "   Vu par Podman (USER = dans le conteneur, HUSER = sur la machine) :"
    podman top tp4p-preuve user huser args | sed 's/^/     /'
    echo "   Vu par la machine (ps) :"
    ps -eo user:14,pid,args | awk 'NR == 1 || /sleep 300$/ && !/awk/' | sed 's/^/     /'

    titre "3. La correspondance des identifiants (user namespace)"
    echo "   uid dans le conteneur -> uid sur la machine (nombre) :"
    podman unshare cat /proc/self/uid_map | sed 's/^/     /'
    echo "   ${D}Le root du conteneur (0) est votre utilisateur ; les autres uid tombent dans une plage${N}"
    echo "   ${D}réservée sans aucun droit (/etc/subuid).${N}"

    titre "4. Un fichier créé par « root » dans le conteneur"
    rm -rf "$TRAVAIL/preuve"; mkdir -p "$TRAVAIL/preuve"
    podman run --rm -v "$TRAVAIL/preuve:/preuve:z" "$IMG_SONDE" sh -c 'touch /preuve/cree-par-root; ls -ln /preuve | tail -n 1' |
        sed 's/^/   Dans le conteneur : /'
    echo "   Sur la machine    : $(ls -ln "$TRAVAIL/preuve" | tail -n 1)"
    echo "   ${D}Même fichier : propriétaire 0 (root) dans le conteneur, $(id -u) ($(id -un)) sur la machine.${N}"
    podman rm -f tp4p-preuve >/dev/null 2>&1

    titre "Conclusion"
    echo "   Si un attaquant s'échappe d'un conteneur rootless, il n'est que ${B}$(id -un)${N}, pas root :"
    echo "   il ne peut ni lire les fichiers des autres utilisateurs, ni charger un module noyau, ni"
    echo "   prendre le contrôle des autres conteneurs. Avec Docker en mode classique, le démon tourne"
    echo "   en root et l'accès à son socket équivaut à être root sur la machine."
}

# --------------------------------------------------------------------------
creer_pod_web() {
    local n=$1 p="tp4p-web-$1"
    podman pod create --name "$p" --hostname "web-$n" --network "$NET" --network-alias web-pool \
        --label tp4p.pod=web --label "tp4p.num=$n" >/dev/null || return 1
    podman run -d --pod "$p" --name "$p-nginx" --security-opt no-new-privileges \
        -v "$TRAVAIL/nginx.conf:/etc/nginx/conf.d/default.conf:ro,z" \
        -v "$TRAVAIL/site:/usr/share/nginx/html:ro,z" "$IMG_WEB" >/dev/null || return 1
    # Sidecar : sonde de santé. Elle joint nginx par 127.0.0.1 : même pile réseau = même pod.
    podman run -d --pod "$p" --name "$p-sonde" --init --security-opt no-new-privileges "$IMG_SONDE" sh -c \
        'while true; do if wget -qO- -T 2 http://127.0.0.1/sante >/dev/null 2>&1; then echo "$(date +%T) nginx répond (127.0.0.1)";
         else echo "$(date +%T) PROBLÈME : nginx ne répond pas"; fi; sleep 10; done' >/dev/null
}
pods_web() { podman pod ps --filter label=tp4p.pod=web --format '{{.Labels}}' | grep -o 'tp4p.num:[0-9]*' | cut -d: -f2 | sort -n; }

cmd_demarrer() {
    verifier; preparer
    titre "Démarrage du module Podman (rootless)"
    podman network exists "$NET" || podman network create "$NET" >/dev/null
    echo "   Réseau $NET : $(podman network inspect "$NET" --format '{{range .Subnets}}{{.Subnet}}{{end}}'), DNS interne actif"
    if ! podman pod exists tp4p-lb; then
        podman pod create --name tp4p-lb --hostname lb --network "$NET" --network-alias lb -p "$PORT:8080" >/dev/null
        podman run -d --pod tp4p-lb --name tp4p-lb-haproxy --security-opt no-new-privileges --cap-drop ALL \
            -v "$TRAVAIL/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro,z" "$IMG_LB" >/dev/null
    fi
    echo "   Pod répartiteur tp4p-lb : http://localhost:$PORT"
    pods_web | grep -qx 1 || creer_pod_web 1
    echo "   Pod web n°1 : tp4p-web-1 (nginx + sonde de santé)"
    if [ -f "$TRAVAIL/autoscaler.pid" ] && kill -0 "$(cat "$TRAVAIL/autoscaler.pid")" 2>/dev/null; then
        echo "   Autoscaler déjà actif"
    else
        nohup bash "$0" autoscaler > "$JOURNAL" 2>&1 &      # nouveau journal à chaque démarrage
        echo $! > "$TRAVAIL/autoscaler.pid"
        echo "   Autoscaler démarré (processus $!, utilisateur $(id -un)) : journal $JOURNAL"
    fi
    sleep 3
    cmd_etat
}

lb_compteur() {
    podman exec tp4p-lb-haproxy wget -qO- 'http://127.0.0.1:8404/stats;csv' 2>/dev/null | awk -F, '
        NR == 1 { for (i = 1; i <= NF; i++) { h = $i; sub(/^# /, "", h); c[h] = i } }
        $1 == "web" && $2 == "FRONTEND" { print $c["req_tot"] }'
}

# Boucle de l'autoscaler (lancée en arrière-plan par « demarrer »)
cmd_autoscaler() {
    local precedent="" t_prec total maintenant dt rps n voulu bas=0 num
    ms() { local t=${EPOCHREALTIME/[.,]/}; echo $(( t / 1000 )); }
    log() { echo "[asg] $(date +%H:%M:%S) $*"; }
    trap 'log "arrêt"; exit 0' TERM INT
    log "démarrage : $MIN à $MAX pods, cible $CIBLE requêtes/s par pod"
    t_prec=$(ms)
    while true; do
        sleep "$INTERVALLE" & wait $!
        total=$(lb_compteur); maintenant=$(ms)
        [ -n "$total" ] || continue
        if [ -z "$precedent" ] || [ "$total" -lt "$precedent" ]; then precedent=$total; t_prec=$maintenant; continue; fi
        dt=$(( maintenant - t_prec )); [ "$dt" -ge 100 ] || dt=100
        rps=$(( ((total - precedent) * 1000 + dt / 2) / dt )); precedent=$total; t_prec=$maintenant
        n=$(pods_web | grep -c .)
        voulu=$(( (rps + CIBLE - 1) / CIBLE )); [ "$voulu" -lt "$MIN" ] && voulu=$MIN; [ "$voulu" -gt "$MAX" ] && voulu=$MAX
        { [ "$rps" -gt 0 ] || [ "$n" -gt "$MIN" ]; } && log "mesure : $rps requêtes/s pour $n pod(s), il en faudrait $voulu"
        if [ "$voulu" -gt "$n" ]; then
            bas=0; local ajoutes=""
            while [ "$(pods_web | grep -c .)" -lt "$voulu" ]; do
                num=1; while pods_web | grep -qx "$num"; do num=$((num + 1)); done
                creer_pod_web "$num" && ajoutes="$ajoutes tp4p-web-$num" || { log "ERREUR : création de tp4p-web-$num"; break; }
            done
            [ -n "$ajoutes" ] && log "MONTÉE EN CHARGE : ajout de${ajoutes} -> $(pods_web | grep -c .) pod(s)"
        elif [ "$voulu" -lt "$n" ]; then
            bas=$(( bas + (dt + 500) / 1000 ))
            if [ "$bas" -ge "$DELAI_REDUCTION" ]; then
                num=$(pods_web | tail -n 1)
                podman pod rm -f -t 3 "tp4p-web-$num" >/dev/null 2>&1
                log "RÉDUCTION : charge basse depuis ${bas} s, suppression de tp4p-web-$num -> $(pods_web | grep -c .) pod(s)"
                bas=0
            fi
        else bas=0; fi
    done
}

cmd_charge() {
    verifier; preparer
    local rps=${1:-120} duree=${2:-60} i n
    podman pod exists tp4p-lb || { echo "Lancez d'abord : bash tp4-podman.sh demarrer"; exit 1; }
    titre "Montée en charge : $rps requêtes/s pendant $duree s (pods attendus : $(( (rps + CIBLE - 1) / CIBLE > MAX ? MAX : (rps + CIBLE - 1) / CIBLE )))"
    ( tail -n 0 -F "$JOURNAL" 2>/dev/null | grep --line-buffered -E "MONTÉE|RÉDUCTION|ERREUR" |
        sed -u "s/^\[asg\] /   ${C}${B}autoscaler${N} /" ) &
    local suivi=$!
    trap 'kill $suivi 2>/dev/null; pkill -P $suivi 2>/dev/null; exit 130' INT TERM
    podman run --rm --network "$NET" -v "$TRAVAIL/charge.py:/charge.py:ro,z" "$IMG_PY" \
        python3 /charge.py --hote lb --port 8080 --rps "$rps" --duree "$duree" | sed -u 's/^/   /'
    titre "Fin de la charge : l'autoscaler retire les pods en trop (un toutes les $DELAI_REDUCTION s environ)"
    for i in $(seq 5 5 $(( (MAX - MIN) * (DELAI_REDUCTION + INTERVALLE) + 30 ))); do
        sleep 5; n=$(pods_web | grep -c .)
        echo "   ${D}+$i s : $n pod(s)${N}"
        [ "$n" -le "$MIN" ] && break
    done
    sleep 1; pkill -P "$suivi" 2>/dev/null; kill "$suivi" 2>/dev/null
}

cmd_etat() {
    titre "Pods (podman pod ps)"
    podman pod ps --filter name=tp4p --format 'table {{.Name}}\t{{.Status}}\t{{.NumberOfContainers}}' | sed 's/^/   /'
    titre "Conteneurs de chaque pod (le conteneur « infra » porte la pile réseau partagée)"
    podman ps -a --pod --format 'table {{.Names}}\t{{.PodName}}\t{{.Status}}' | awk 'NR == 1 || $2 ~ /^tp4p-/' | sed 's/^/   /'
    titre "Décisions de l'autoscaler"
    grep -E "MONTÉE|RÉDUCTION|ERREUR|démarrage" "$JOURNAL" 2>/dev/null | tail -n 6 | sed 's/^/   /'
    echo; echo "   Site : http://localhost:$PORT   (en-tête X-Serveur = pod qui a répondu)"
}

cmd_kube() {
    titre "Le pod web n°1 en manifeste Kubernetes (podman kube generate)"
    echo "   ${D}C'est le même objet « Pod » que Kubernetes : podman kube play <fichier> le recrée.${N}"
    podman kube generate tp4p-web-1 2>/dev/null | grep -v '^#' | sed 's/^/   /'
}

cmd_arreter() {
    titre "Arrêt du module Podman"
    if [ -f "$TRAVAIL/autoscaler.pid" ]; then kill "$(cat "$TRAVAIL/autoscaler.pid")" 2>/dev/null; rm -f "$TRAVAIL/autoscaler.pid"; fi
    local p; for p in $(podman pod ps -q --filter name=tp4p); do podman pod rm -f -t 3 "$p" >/dev/null; done
    podman rm -f tp4p-preuve >/dev/null 2>&1
    podman network rm "$NET" >/dev/null 2>&1
    echo "   Pods, autoscaler et réseau supprimés."
}

case "${1:-aide}" in
    preuves)    cmd_preuves ;;
    demarrer)   cmd_demarrer ;;
    charge)     shift; cmd_charge "$@" ;;
    etat)       cmd_etat ;;
    kube)       cmd_kube ;;
    arreter)    cmd_arreter ;;
    autoscaler) cmd_autoscaler ;;
    *) awk 'NR > 2 && /^# =====/ { exit } NR > 2 { sub(/^# ?/, ""); print }' "$0" ;;
esac
