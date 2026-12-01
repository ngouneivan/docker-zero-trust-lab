#!/bin/sh
# =============================================================================
# Démarrage de Suricata dans la pile réseau du routeur (network_mode: service:router)
#   mode IPS : le routeur lui confie chaque paquet (NFQUEUE), Suricata le laisse
#              passer ou le jette (règles drop / reject)
#   mode IDS : le routeur lui envoie une copie (NFLOG), Suricata alerte seulement
# Le mode est choisi par router.sh (variable IPS_MODE) : on lit la chaîne
# iptables TP4-IPS du routeur pour savoir comment le trafic arrive.
# =============================================================================
set -eu
CONF=/config/ids
RULES=/var/lib/suricata/rules
log() { echo "[ips] $*" >&2; }

# Configuration et règles du TP (fins de ligne Windows tolérées)
tr -d '\r' < "$CONF/suricata-tp4.yaml" > /etc/suricata/suricata-tp4.yaml
tr -d '\r' < "$CONF/tp4.rules"         > "$RULES/tp4.rules"
touch /var/log/suricata/fast.log /var/log/suricata/eve.json

# Attente de la chaîne TP4-IPS posée par le routeur
mode=""; vide=0; i=0
while [ -z "$mode" ]; do
    regles=$(iptables -t mangle -S TP4-IPS 2>/dev/null || true)
    case "$regles" in
        *NFQUEUE*) mode=ips ;;
        *NFLOG*)   mode=ids ;;
        *TP4-IPS*) vide=$((vide + 1)); [ "$vide" -ge 5 ] && mode=off ;;
    esac
    i=$((i + 1))
    if [ -z "$mode" ] && [ "$i" -ge 90 ]; then
        log "chaîne TP4-IPS introuvable sur le routeur (routeur démarré ?)"; mode=off
    fi
    [ -z "$mode" ] && sleep 1
done

set -- -c /etc/suricata/suricata.yaml --include /etc/suricata/suricata-tp4.yaml -k none

# Repli : le routeur envoie une copie (NFLOG) au lieu de la file NFQUEUE
basculer_ids() {
    iptables -t mangle -F TP4-IPS
    iptables -t mangle -A TP4-IPS -m comment --comment ids -j NFLOG --nflog-group 3
}
# En IDS, si le routeur repropose NFQUEUE (labctl reset), on arrête Suricata :
# le conteneur redémarre (restart: unless-stopped) et réessaie le mode IPS.
surveiller_nfqueue() {
    ( while sleep 15; do
          if iptables -t mangle -S TP4-IPS 2>/dev/null | grep -q NFQUEUE; then
              log "le routeur propose de nouveau NFQUEUE : redémarrage pour réessayer le mode IPS"
              kill -TERM $$; exit 0
          fi
      done ) &
}
lancer_ids() {
    log "mode IDS (copie NFLOG, groupe 3) : alertes seulement, aucun blocage"
    surveiller_nfqueue
    exec suricata "$@" --nflog
}

case "$mode" in
    ips)
        log "mode IPS (en ligne, NFQUEUE 0) : les règles reject / drop bloquent le trafic"
        debut=$(wc -l < /var/log/suricata/suricata.log 2>/dev/null || echo 0)
        arret=""
        suricata "$@" -q 0 &
        pid=$!
        trap 'arret=1; kill -TERM "$pid" 2>/dev/null' TERM INT
        rc=0
        wait "$pid" || rc=$?
        while kill -0 "$pid" 2>/dev/null; do wait "$pid" || rc=$?; done
        [ -n "$arret" ] && exit 0
        # Arrêt pendant le démarrage = file NFQUEUE impossible à ouvrir (module
        # absent, file déjà prise...) : on continue en IDS plutôt que sans rien
        if ! tail -n +"$((debut + 1))" /var/log/suricata/suricata.log 2>/dev/null | grep -q "Engine started"; then
            log "ATTENTION : Suricata n'a pas pu ouvrir la file NFQUEUE (code $rc) : passage en IDS"
            basculer_ids
            lancer_ids "$@"
        fi
        exit "$rc" ;;
    ids) lancer_ids "$@" ;;
    *)   log "IDS/IPS désactivé (IPS_MODE=off sur le routeur)"
         exec sleep infinity ;;
esac
