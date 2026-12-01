#!/bin/sh
# =============================================================================
# Security Group d'une machine : filtrage STATEFUL, règles ALLOW uniquement.
#
# Ce script tourne dans un conteneur « sidecar » qui partage la pile réseau de
# la machine protégée (network_mode: service:<machine>). La machine elle-même
# n'a pas le droit de modifier son pare-feu (pas de CAP_NET_ADMIN) : même
# compromise, elle ne peut pas retirer son Security Group. C'est le même
# principe que dans le cloud, où le SG est géré par la plateforme, hors de la VM.
#
# Usage : sg.sh <nom> start|apply|status     (nom = lb, web, api, db, bastion)
# Variable GATEWAY : IP du routeur dans la zone de la machine
# =============================================================================
set -eu
NAME=${1:?nom du security group}
# Plusieurs pods peuvent partager le même SG (pods web ajoutés par l'autoscaler) :
# SG_INSTANCE donne à chacun son propre journal (sg-web-2.log...)
INSTANCE=${SG_INSTANCE:-$NAME}
COMPONENT="sg-$INSTANCE"
. /opt/netctl/lib.sh

apply() {
    check_nflog
    # Toute la circulation passe par le routeur du VPC
    ip route replace default via "$GATEWAY"

    iptables -P INPUT DROP
    iptables -P OUTPUT DROP
    iptables -P FORWARD DROP
    iptables -F INPUT; iptables -F OUTPUT; iptables -F FORWARD
    for c in SG-in SG-out; do
        iptables -N "$c" 2>/dev/null || iptables -F "$c"
    done

    # STATEFUL : le retour d'une connexion autorisée passe automatiquement
    iptables -A INPUT  -i lo -j ACCEPT
    iptables -A INPUT  -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT  -j SG-in
    nflog INPUT 1 "REJECT SG-$NAME-in"

    iptables -A OUTPUT -o lo -j ACCEPT
    iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A OUTPUT -j SG-out
    nflog OUTPUT 1 "REJECT SG-$NAME-out"

    conf_lines "$CONF_DIR/sg.rules" | awk -v n="$NAME" '$1 == n' |
    while read -r sg sens proto cidr ports desc; do
        if [ "$sens" = in ]; then addr="-s $cidr"; else addr="-d $cidr"; fi
        # shellcheck disable=SC2086
        iptables -A "SG-$sens" -p "$proto" $addr $(port_match "$ports") \
            -m comment --comment "sg-$NAME-$sens" -j ACCEPT
    done
    log "Security Group appliqué ($(conf_lines "$CONF_DIR/sg.rules" | awk -v n="$NAME" '$1 == n' | wc -l) règles), passerelle $GATEWAY"
}

case "${2:-start}" in
    start)
        apply
        mkdir -p "$FLOWLOG_DIR"
        if [ -n "$FLOWLOG_ENABLED" ]; then
            exec python3 /opt/netctl/flowlog.py --name "sg-$INSTANCE" --group 1 --out "$FLOWLOG_DIR/sg-$INSTANCE.log"
        else
            exec sleep infinity
        fi ;;
    apply)  apply ;;
    status) iptables -L -v -n ;;
    *) echo "usage : $0 <nom> start|apply|status" >&2; exit 2 ;;
esac
