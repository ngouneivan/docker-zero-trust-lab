#!/usr/bin/env bash
# =============================================================================
# Autoscaler du TP 4 : ajoute ou retire des pods web selon la charge mesurée
# par le répartiteur (lb). Réglages : config/autoscaling.conf
#
# Un pod = conteneur web (tp4-web-N) + son sidecar SG (tp4-sg-web-N), créés à
# partir du « modèle de lancement » : le pod d'origine tp4-web / tp4-sg-web.
# Attention : l'autoscaler pilote Docker par son socket, il a donc les droits
# root sur l'hôte. C'est, avec labctl, le composant le plus sensible du lab.
# =============================================================================
set -uo pipefail
CONF=${CONF:-/config/autoscaling.conf}
P=${TP4_PREFIX:-tp4}
log() { echo "[asg] $(date +%H:%M:%S) $*"; }

# Réglages (relus à chaque mesure : modifiables à chaud)
MIN=1; MAX=5; CIBLE=30; INTERVALLE=5; DELAI_REDUCTION=20
charger_conf() {
    local l k v
    [ -f "$CONF" ] || return 0
    while IFS= read -r l; do
        l=${l%%#*}; l=${l//$'\r'/}; l=${l//[[:space:]]/}
        [[ $l =~ ^(MIN|MAX|CIBLE|INTERVALLE|DELAI_REDUCTION)=([0-9]+)$ ]] || continue
        k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
        printf -v "$k" '%s' "$v"
    done < "$CONF"
    [ "$MIN" -ge 1 ] || MIN=1; [ "$MAX" -ge "$MIN" ] || MAX=$MIN
    [ "$CIBLE" -ge 1 ] || CIBLE=1; [ "$INTERVALLE" -ge 1 ] || INTERVALLE=5
}

# Modèle de lancement : copié sur le pod d'origine (image, réseau, volumes)
modele() {
    WEB_IMAGE=$(docker inspect -f '{{.Config.Image}}' "$P-web" 2>/dev/null) || return 1
    SG_IMAGE=$(docker inspect -f '{{.Config.Image}}' "$P-sg-web" 2>/dev/null) || return 1
    NET=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$P-web")
    GW=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$P-sg-web" | sed -n 's/^GATEWAY=//p')
    [ -n "$NET" ] && [ -n "$GW" ]
}

# Pods ajoutés par l'autoscaler (numéros 2, 3...) ; le pod d'origine est le n°1
pods_ajoutes() {
    docker ps -a --filter label=tp4.autoscaling=1 --filter label=tp4.role=web \
        --format '{{.Label "tp4.pod.num"}}' | sort -n
}
nb_pods() { echo $(( 1 + $(pods_ajoutes | grep -c .) )); }

# Un pod = le conteneur web + son sidecar Security Group (même pile réseau).
# --volumes-from reprend les volumes du pod d'origine : clé SSH publique pour le
# web ; configuration (lecture seule) et Flow Logs pour le Security Group.
creer_pod() {
    local n=$1 w="$P-web-$1" s="$P-sg-web-$1"
    docker run -d --name "$w" --hostname "web-$n" --restart no \
        --label tp4.pod=web --label tp4.role=web --label "tp4.pod.num=$n" --label tp4.autoscaling=1 \
        --network "$NET" --network-alias web-pool \
        --cap-drop NET_RAW --cap-drop MKNOD --cap-drop SETFCAP --cap-drop SETPCAP --cap-drop FSETID \
        --security-opt no-new-privileges:true --pids-limit 256 \
        --volumes-from "$P-web" \
        "$WEB_IMAGE" >/dev/null || return 1
    docker run -d --name "$s" --init --restart no \
        --label tp4.pod=web --label tp4.role=sg --label "tp4.pod.num=$n" --label tp4.autoscaling=1 \
        --network "container:$w" --cap-add NET_ADMIN \
        --security-opt no-new-privileges:true --pids-limit 256 \
        -e "GATEWAY=$GW" -e "SG_INSTANCE=web-$n" \
        --volumes-from "$P-sg-web" \
        "$SG_IMAGE" /opt/netctl/sg.sh web start >/dev/null || { docker rm -f "$w" >/dev/null; return 1; }
}
supprimer_pod() { docker rm -f "$P-sg-web-$1" "$P-web-$1" >/dev/null 2>&1; }

supprimer_tous() {
    local n
    for n in $(pods_ajoutes); do supprimer_pod "$n"; done
}

# Requêtes reçues par le répartiteur depuis son démarrage (compteur req_tot)
compteur() {
    docker exec "$P-lb" wget -qO- 'http://127.0.0.1:8404/stats;csv' 2>/dev/null | awk -F, '
        NR == 1 { for (i = 1; i <= NF; i++) { h = $i; sub(/^# /, "", h); c[h] = i } }
        $1 == "web" && $2 == "FRONTEND" { print $c["req_tot"] }'
}

arret() {
    log "arrêt : suppression des pods ajoutés"
    supprimer_tous
    exit 0
}
trap arret TERM INT

# --------------------------------------------------------------------------
charger_conf
until modele; do log "en attente du pod d'origine (tp4-web, tp4-sg-web)..."; sleep 3; done
supprimer_tous      # restes d'une exécution précédente
log "démarrage : $MIN à $MAX pods, cible $CIBLE requêtes/s par pod, mesure toutes les ${INTERVALLE} s"

# Horloge en millisecondes (une mesure à la seconde près fausserait le débit de 25 %)
ms() { local t=${EPOCHREALTIME/[.,]/}; echo $(( t / 1000 )); }
precedent=""; t_prec=$(ms); bas=0
while true; do
    sleep "$INTERVALLE" & wait $!
    charger_conf
    total=$(compteur)
    maintenant=$(ms)
    if [ -z "$total" ]; then
        log "répartiteur injoignable, mesure ignorée"; continue
    fi
    if [ -z "$precedent" ] || [ "$total" -lt "$precedent" ]; then
        precedent=$total; t_prec=$maintenant; continue
    fi
    dt=$(( maintenant - t_prec )); [ "$dt" -ge 100 ] || dt=100
    rps=$(( ((total - precedent) * 1000 + dt / 2) / dt ))
    precedent=$total; t_prec=$maintenant

    n=$(nb_pods)
    voulu=$(( (rps + CIBLE - 1) / CIBLE ))
    [ "$voulu" -lt "$MIN" ] && voulu=$MIN
    [ "$voulu" -gt "$MAX" ] && voulu=$MAX
    [ "$rps" -gt 0 ] || [ "$n" -gt "$MIN" ] && log "mesure : $rps requêtes/s pour $n pod(s), il en faudrait $voulu"

    if [ "$voulu" -gt "$n" ]; then
        bas=0; ajoutes=""
        while [ "$(nb_pods)" -lt "$voulu" ]; do
            num=2
            while pods_ajoutes | grep -qx "$num"; do num=$((num + 1)); done
            if creer_pod "$num"; then ajoutes="$ajoutes web-$num"; else log "ERREUR : création du pod web-$num impossible"; break; fi
        done
        [ -n "$ajoutes" ] && log "MONTÉE EN CHARGE : ajout de${ajoutes} -> $(nb_pods) pod(s)"
    elif [ "$voulu" -lt "$n" ]; then
        bas=$(( bas + (dt + 500) / 1000 ))
        if [ "$bas" -ge "$DELAI_REDUCTION" ]; then
            num=$(pods_ajoutes | tail -n 1)
            supprimer_pod "$num"
            log "RÉDUCTION : charge basse depuis ${bas} s, suppression de web-$num -> $(nb_pods) pod(s)"
            bas=0
        fi
    else
        bas=0
    fi
done
