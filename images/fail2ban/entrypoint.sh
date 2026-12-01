#!/bin/sh
# =============================================================================
# Fail2ban dans la pile réseau du routeur : il lit les alertes de Suricata
# (fast.log) et pose les bannissements dans la chaîne TP4-BAN du routeur.
# La configuration vient de config/fail2ban/ (fins de ligne Windows tolérées).
# =============================================================================
set -eu
C=/config/fail2ban
D=/etc/fail2ban
tr -d '\r' < "$C/fail2ban.local"      > "$D/fail2ban.local"
tr -d '\r' < "$C/jail.local"          > "$D/jail.local"
tr -d '\r' < "$C/filter-tp4-ips.conf" > "$D/filter.d/tp4-ips.conf"
tr -d '\r' < "$C/action-tp4-ban.conf" > "$D/action.d/tp4-ban.conf"
mkdir -p /run/fail2ban
touch /var/log/suricata/fast.log
echo "[fail2ban] surveillance de /var/log/suricata/fast.log" >&2
exec fail2ban-server -f -x start
