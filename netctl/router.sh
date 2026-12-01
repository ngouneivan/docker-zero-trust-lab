#!/bin/sh
# =============================================================================
# Routeur du VPC simulé. Il joue à lui seul le rôle du « tissu réseau » cloud :
#   - Internet Gateway  : NAT 1:1 entre IP publiques et IP privées (eip.conf)
#   - NAT Gateway       : sortie Internet de la zone applicative (masquerade)
#   - Tables de routage : une table par zone (zones.conf), sélectionnée par source
#   - Network ACL       : filtrage STATELESS à la frontière des zones (nacl.rules)
#   - Flow Logs         : journal des flux acceptés / rejetés (/flowlogs/router.log)
#   - IDS / IPS         : confie le trafic transité à Suricata (conteneur ips)
#   - Bannissements     : chaîne TP4-BAN remplie par Fail2ban (conteneur fail2ban)
#
# Usage : router.sh start | all | routes | nat | nacl | ips | status
# =============================================================================
set -eu
COMPONENT=router
. /opt/netctl/lib.sh

WAN_IP=${WAN_IP:-203.0.113.254}
WAN_GW=${WAN_GW:-203.0.113.1}
WAN_CIDR=${WAN_CIDR:-203.0.113.0/24}
# Port 80 du routeur redirigé vers le répartiteur de charge du site
PUBLISHED_WEB=${PUBLISHED_WEB:-10.0.1.5:80}
# IDS/IPS : auto (IPS si le noyau le permet, sinon IDS) | ips | ids | off
IPS_MODE=${IPS_MODE:-auto}

wan_if() { iface_of_ip "$WAN_IP"; }

# -----------------------------------------------------------------------------
# Tables de routage (une par zone, comme les route tables AWS / Azure)
# -----------------------------------------------------------------------------
setup_routes() {
    WAN_IF=$(wan_if)
    # Route par défaut du routeur lui-même : toujours vers « Internet »
    ip route replace default via "$WAN_GW" dev "$WAN_IF"

    # IP publiques portées par l'Internet Gateway
    conf_lines "$CONF_DIR/eip.conf" | while read -r pub priv name; do
        ip addr replace "$pub/32" dev "$WAN_IF"
    done

    conf_lines "$CONF_DIR/zones.conf" | while read -r zone cidr rtip table exit; do
        ip route flush table "$table" 2>/dev/null || true
        # Route « local » du VPC : toutes les zones se voient au niveau routage,
        # le filtrage est fait par les NACL et les SG
        conf_lines "$CONF_DIR/zones.conf" | while read -r z2 c2 ip2 t2 e2; do
            ip route add "$c2" dev "$(iface_of_ip "$ip2")" table "$table"
        done
        case "$exit" in
            igw|nat)
                ip route add "$WAN_CIDR" dev "$WAN_IF" table "$table"
                ip route add default via "$WAN_GW" dev "$WAN_IF" table "$table" ;;
            none)
                ip route add blackhole default table "$table" ;;
        esac
        prio=$((1000 + table))
        while ip rule del priority "$prio" 2>/dev/null; do :; done
        ip rule add from "$cidr" lookup "$table" priority "$prio"
        log "table $table ($zone $cidr) : sortie Internet = $exit"
    done
}

# -----------------------------------------------------------------------------
# Internet Gateway (NAT 1:1) et NAT Gateway
# Chaînes dédiées pour ne pas toucher aux règles DNS internes de Docker.
# -----------------------------------------------------------------------------
setup_nat() {
    WAN_IF=$(wan_if)
    for c in TP4-PRE TP4-POST; do
        iptables -t nat -N "$c" 2>/dev/null || iptables -t nat -F "$c"
    done
    iptables -t nat -C PREROUTING -j TP4-PRE 2>/dev/null || iptables -t nat -I PREROUTING 1 -j TP4-PRE
    iptables -t nat -C POSTROUTING -j TP4-POST 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j TP4-POST

    # Internet Gateway : traduction 1:1 IP publique <-> IP privée
    conf_lines "$CONF_DIR/eip.conf" | while read -r pub priv name; do
        iptables -t nat -A TP4-PRE  -d "$pub"  -j DNAT --to-destination "$priv"
        iptables -t nat -A TP4-POST -s "$priv" -o "$WAN_IF" -j SNAT --to-source "$pub"
        log "IGW : $pub <-> $priv ($name)"
    done
    # Port publié sur l'hôte Docker (pour ouvrir le site dans un navigateur)
    iptables -t nat -A TP4-PRE -d "$WAN_IP" -p tcp --dport 80 -j DNAT --to-destination "$PUBLISHED_WEB"

    # NAT Gateway : les zones « nat » sortent avec l'IP du routeur
    conf_lines "$CONF_DIR/zones.conf" | while read -r zone cidr rtip table exit; do
        if [ "$exit" = nat ]; then
            iptables -t nat -A TP4-POST -s "$cidr" -o "$WAN_IF" -j SNAT --to-source "$WAN_IP"
            log "NAT Gateway : $cidr -> $WAN_IP"
        fi
    done
}

# -----------------------------------------------------------------------------
# Network ACL : STATELESS (aucune règle ne regarde l'état de connexion)
# -----------------------------------------------------------------------------
setup_nacl() {
    check_nflog

    iptables -P FORWARD DROP
    iptables -F FORWARD
    # Supprime les anciennes chaînes NACL
    for c in $(iptables -S | awk '$1 == "-N" && $2 ~ /^NACL-/ { print $2 }'); do
        iptables -F "$c"; iptables -X "$c"
    done

    zones=$(conf_lines "$CONF_DIR/zones.conf" | awk '{ print $1 }')
    for z in $zones; do
        iptables -N "NACL-$z-in"
        iptables -N "NACL-$z-out"
    done

    # Règles dans l'ordre des numéros (comme AWS : la première qui correspond gagne)
    conf_lines "$CONF_DIR/nacl.rules" | sort -b -k3,3n |
    while read -r zone sens num action proto cidr ports desc; do
        chain="NACL-$zone-$sens"
        if [ "$sens" = in ]; then addr="-s $cidr"; else addr="-d $cidr"; fi
        if [ "$proto" = all ]; then pm="-p all"; else pm="-p $proto $(port_match "$ports")"; fi
        id="nacl-$zone-$sens-$num"
        if [ "$action" = allow ]; then
            # shellcheck disable=SC2086
            iptables -A "$chain" $addr $pm -m comment --comment "$id" -j RETURN
        else
            # shellcheck disable=SC2086
            nflog "$chain" 1 "REJECT NACL-$zone-$sens-$num" $addr $pm
            # shellcheck disable=SC2086
            iptables -A "$chain" $addr $pm -m comment --comment "$id" -j DROP
        fi
    done

    # Règle finale implicite « * DENY » de chaque NACL
    for z in $zones; do
        for s in in out; do
            nflog "NACL-$z-$s" 1 "REJECT NACL-$z-$s-*"
            iptables -A "NACL-$z-$s" -m comment --comment "nacl-$z-$s-default" -j DROP
        done
    done

    # Un paquet qui change de zone passe par la NACL de sortie de sa zone
    # puis par la NACL d'entrée de la zone de destination
    conf_lines "$CONF_DIR/zones.conf" | while read -r zone cidr rtip table exit; do
        iptables -A FORWARD -s "$cidr" ! -d "$cidr" -j "NACL-$zone-out"
    done
    conf_lines "$CONF_DIR/zones.conf" | while read -r zone cidr rtip table exit; do
        iptables -A FORWARD -d "$cidr" ! -s "$cidr" -j "NACL-$zone-in"
    done
    # Journal des nouveaux flux acceptés (le suivi d'état sert UNIQUEMENT à la
    # journalisation, pas au filtrage)
    nflog FORWARD 2 "ACCEPT FORWARD" -m conntrack --ctstate NEW
    iptables -A FORWARD -j ACCEPT
    log "NACL appliquées ($(conf_lines "$CONF_DIR/nacl.rules" | wc -l) règles)"
}

# Le routeur lui-même n'est joignable par personne
setup_input() {
    iptables -P INPUT DROP
    iptables -F INPUT
    iptables -A INPUT -i lo -j ACCEPT
    iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT -p icmp -j ACCEPT
}

# -----------------------------------------------------------------------------
# IDS / IPS : le routeur confie à Suricata (conteneur ips, même pile réseau)
# tout le trafic qu'il fait transiter entre Internet et les zones.
#   ips : NFQUEUE (en ligne) -> Suricata rend un verdict pour chaque paquet
#         et peut le jeter (règles drop / reject)
#   ids : NFLOG (copie)      -> Suricata alerte mais ne peut pas bloquer
# Table mangle : passe AVANT le filtrage (NACL), donc l'IDS voit aussi les
# tentatives que les NACL vont refuser.
# --queue-bypass : si Suricata est arrêté, le trafic passe (pas de coupure).
# -----------------------------------------------------------------------------
setup_ips() {
    iptables -t mangle -N TP4-IPS 2>/dev/null || iptables -t mangle -F TP4-IPS
    iptables -t mangle -C FORWARD -j TP4-IPS 2>/dev/null || iptables -t mangle -A FORWARD -j TP4-IPS
    mode=$IPS_MODE
    case "$mode" in
        auto|ips)
            # Sous WSL 2, NFQUEUE est un module chargé à la demande : on essaie
            # directement la règle. Si Suricata ne peut pas ouvrir la file
            # ensuite, le conteneur ips repasse lui-même la chaîne en IDS.
            if iptables -t mangle -A TP4-IPS -m comment --comment ips \
                   -j NFQUEUE --queue-num 0 --queue-bypass 2>/dev/null; then
                mode=ips
            else
                log "ATTENTION : NFQUEUE indisponible dans ce noyau, passage en IDS (détection seule)"
                mode=ids
            fi ;;
        ids|off) ;;
        *) log "IPS_MODE inconnu ($mode), IDS utilisé"; mode=ids ;;
    esac
    if [ "$mode" = ids ]; then
        iptables -t mangle -A TP4-IPS -m comment --comment ids -j NFLOG --nflog-group 3
    fi
    log "IDS/IPS : mode $mode"
}

# Bannissements de Fail2ban : chaîne TP4-BAN de la table raw, en tête de
# PREROUTING (avant le NAT, l'IPS et les NACL). Le routeur la crée et la
# branche mais ne la vide jamais : c'est Fail2ban qui la remplit.
setup_ban() {
    iptables -t raw -N TP4-BAN 2>/dev/null || true
    iptables -t raw -C PREROUTING -j TP4-BAN 2>/dev/null || iptables -t raw -I PREROUTING 1 -j TP4-BAN
}

status() {
    echo "== Interfaces";        ip -br -4 addr
    echo "== Règles de routage"; ip rule
    conf_lines "$CONF_DIR/zones.conf" | while read -r zone cidr rtip table exit; do
        echo "== Table $table ($zone)"; ip route show table "$table"
    done
    echo "== NAT";               iptables -t nat -S TP4-PRE; iptables -t nat -S TP4-POST
    echo "== NACL (compteurs)";  iptables -L FORWARD -v -n
    echo "== IDS/IPS (paquets confiés à Suricata)"; iptables -t mangle -L TP4-IPS -v -n
    echo "== Bannissements (Fail2ban)"
    iptables -t raw -S | grep -E -- '-A f2b-.* -j DROP' || echo "(aucune IP bannie)"
}

case "${1:-start}" in
    start)
        wait_for_ip "$WAN_IP"
        conf_lines "$CONF_DIR/zones.conf" | while read -r zone cidr rtip table exit; do wait_for_ip "$rtip"; done
        setup_input; setup_routes; setup_nat; setup_nacl; setup_ips; setup_ban
        mkdir -p "$FLOWLOG_DIR"
        log "routeur prêt"
        if [ -n "$FLOWLOG_ENABLED" ]; then
            exec python3 /opt/netctl/flowlog.py --name router --group 1 --group 2 --out "$FLOWLOG_DIR/router.log"
        else
            exec sleep infinity
        fi ;;
    all)    setup_input; setup_routes; setup_nat; setup_nacl; setup_ips; setup_ban ;;
    routes) setup_routes ;;
    nat)    setup_nat ;;
    nacl)   setup_nacl ;;
    ips)    setup_ips; setup_ban ;;
    status) status ;;
    *) echo "usage : $0 start|all|routes|nat|nacl|ips|status" >&2; exit 2 ;;
esac
