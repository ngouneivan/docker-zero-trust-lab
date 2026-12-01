#!/bin/sh
# Fonctions communes au routeur et aux Security Groups.

CONF_DIR=${CONF_DIR:-/config}
FLOWLOG_DIR=${FLOWLOG_DIR:-/flowlogs}

log() { printf '[%s] %s\n' "${COMPONENT:-netctl}" "$*" >&2; }

# Lignes utiles d'un fichier de configuration (sans commentaires ni lignes vides)
# (tr -d '\r' : tolère les fichiers enregistrés avec des fins de ligne Windows)
conf_lines() { tr -d '\r' < "$1" | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$'; }

# Nom de l'interface qui porte une adresse IP donnée
iface_of_ip() {
    ip -o -4 addr show | awk -v ip="$1" '{ split($4, a, "/"); if (a[1] == ip) { print $2; exit } }'
}

# Attend qu'une adresse IP soit présente sur une interface (Docker attache les
# réseaux un par un au démarrage du conteneur)
wait_for_ip() {
    i=0
    while [ -z "$(iface_of_ip "$1")" ]; do
        i=$((i + 1))
        [ "$i" -gt 60 ] && { log "ERREUR : l'adresse $1 n'apparaît sur aucune interface"; return 1; }
        sleep 0.5
    done
}

# "1024-65535" -> "1024:65535" ; "-" -> vide
port_match() {
    case "$1" in
        -|""|all) echo "" ;;
        *) echo "--dport $(echo "$1" | tr '-' ':')" ;;
    esac
}

# Vérifie que le noyau sait journaliser via NFLOG (Flow Logs)
FLOWLOG_ENABLED=""
check_nflog() {
    iptables -N TP4-NFLOG-TEST 2>/dev/null || iptables -F TP4-NFLOG-TEST
    if iptables -A TP4-NFLOG-TEST -j NFLOG --nflog-group 9 2>/dev/null; then
        FLOWLOG_ENABLED=1
    else
        FLOWLOG_ENABLED=""
        log "ATTENTION : la cible NFLOG n'est pas disponible dans ce noyau, Flow Logs désactivés"
    fi
    iptables -F TP4-NFLOG-TEST
    iptables -X TP4-NFLOG-TEST
}

# Ajoute une règle de journalisation (si NFLOG est disponible)
#   nflog <chaîne> <groupe> <préfixe> [critères iptables...]
nflog() {
    chain=$1; group=$2; prefix=$3; shift 3
    [ -n "$FLOWLOG_ENABLED" ] || return 0
    iptables -A "$chain" "$@" -m comment --comment flowlog \
        -j NFLOG --nflog-group "$group" --nflog-prefix "$prefix" --nflog-threshold 1
}
