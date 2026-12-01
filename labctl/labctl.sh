#!/usr/bin/env bash
# =============================================================================
# labctl - outil du TP 4 : tests, scénarios, IDS/IPS, autoscaling, dépannage
#
#   docker compose run --rm labctl test                  tous les tests + rapport
#   docker compose run --rm labctl flowlogs [N] [filtre] dernières lignes des Flow Logs
#   docker compose run --rm labctl scenario <nom>        permissif | routage | visibilite | stateless | tous
#   docker compose run --rm labctl attaque <nom>         scan | web | bastion | bdd | lateral | tout
#   docker compose run --rm labctl ids                   alertes et bannissements EN DIRECT
#   docker compose run --rm labctl alertes [N] [filtre]  dernières alertes de l'IDS/IPS
#   docker compose run --rm labctl bans                  IP bannies par Fail2ban
#   docker compose run --rm labctl debannir [IP]         lève un bannissement (ou tous)
#   docker compose run --rm labctl charge [req/s] [s]    montée en charge : l'autoscaler ajoute des pods
#   docker compose run --rm labctl pods                  pods web et leur état dans le répartiteur
#   docker compose run --rm labctl panne [nom]           provoque une panne à diagnostiquer (sans nom : liste)
#   docker compose run --rm labctl diagnostic            vérifie tout le lab et donne des pistes
#   docker compose run --rm labctl reparer               réapplique la configuration (fin de panne)
#   docker compose run --rm labctl parcours              enchaîne tout : tests, attaques, scénarios, charge
#   docker compose run --rm labctl reset                 réapplique la configuration
#   docker compose run --rm labctl status                état du lab
#
# Le plus simple : la console web http://localhost:8000 propose tout cela en boutons.
# Chaque scénario remet automatiquement la configuration d'origine à la fin.
# Les résultats sont écrits dans le dossier rapport/.
# =============================================================================
set -uo pipefail

FLOWLOG_DIR=${FLOWLOG_DIR:-/flowlogs}
CONF_DIR=${CONF_DIR:-/config}
IDS_DIR=${IDS_DIR:-/ids}
FAST="$IDS_DIR/fast.log"
ATTAQUANT=203.0.113.66
RAPPORT_DIR=${RAPPORT_DIR:-/rapport}
PREFIX=${TP4_PREFIX:-tp4}
# LABCTL_MODE=sandbox : variante sans serveurs SSH réels (validation de l'outil)
MODE=${LABCTL_MODE:-normal}

# Couleurs : dans un terminal, ou forcées par la console web (LABCTL_COULEUR=1)
if [ -t 1 ] || [ "${LABCTL_COULEUR:-}" = 1 ]; then
    G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; M=$'\e[35m'; C=$'\e[36m'; B=$'\e[1m'; D=$'\e[2m'; N=$'\e[0m'
else
    G=""; R=""; Y=""; M=""; C=""; B=""; D=""; N=""
fi

ctr() { echo "$PREFIX-$1"; }

# Exécute une commande dans une machine du lab
dx() {
    local name=$1; shift
    timeout "${DX_TIMEOUT:-20}" docker exec "$(ctr "$name")" sh -c "$*"
}

# --- Flow Logs : repérer les lignes écrites pendant une action ----------------
declare -A FL_MARK
fl_mark() {
    FL_MARK=()
    local f
    for f in "$FLOWLOG_DIR"/*.log; do
        [ -f "$f" ] && FL_MARK[$f]=$(wc -l < "$f")
    done
}
fl_new() {
    local f n
    for f in "$FLOWLOG_DIR"/*.log; do
        [ -f "$f" ] || continue
        n=${FL_MARK[$f]:-0}
        tail -n +"$((n + 1))" "$f"
    done | sort
}

# --- Alertes IDS/IPS : repérer les alertes écrites pendant une action --------
IDS_MARK=0
ids_mark() { IDS_MARK=0; [ -f "$FAST" ] && IDS_MARK=$(wc -l < "$FAST"); }
ids_new()  { [ -f "$FAST" ] && tail -n +"$((IDS_MARK + 1))" "$FAST"; }
# Numéros de règles (sid) présents dans des lignes de fast.log
sids_of()  { grep -oE '\[1:[0-9]+:' | tr -d '[:' | sed 's/^1//' | sort -u | paste -sd, -; }

mkdir -p "$RAPPORT_DIR" 2>/dev/null || true

# =============================================================================
# TESTS
# =============================================================================
T_ID=(); T_CAT=(); T_LABEL=(); T_FLUX=(); T_EXP=(); T_GOT=(); T_VERDICT=(); T_RULE=(); T_PROOF=(); T_OUT=(); T_IDS=()

# run_test ID CATÉGORIE "Libellé" "Flux" SOURCE "commande" ATTENDU(OK|KO) "regex de preuve"
run_test() {
    local id=$1 cat=$2 label=$3 flux=$4 src=$5 cmd=$6 exp=$7 rx=$8
    local out rc got verdict proof rule alerts sids
    fl_mark; ids_mark
    out=$(dx "$src" "$cmd" 2>&1); rc=$?
    if [ $rc -eq 0 ]; then got=OK; else got=KO; fi
    sleep 1
    proof=$(fl_new | grep -E -- "$rx" | head -n 4)
    alerts=$( [ "$rx" = "^$" ] || ids_new | grep -E -- "$rx" | head -n 2)
    sids=$(printf '%s\n' "$alerts" | sids_of)
    rule="-"
    if [ "$got" = KO ] && [ -n "$proof" ]; then
        rule=$(echo "$proof" | grep -E "REJECT|DROP" | head -n 1 | awk '{ print $NF }')
        [ -z "$rule" ] && rule="-"
    fi
    if [ "$got" = "$exp" ]; then verdict=CONFORME; else verdict="NON CONFORME"; fi
    [ -n "$alerts" ] && proof="$proof${proof:+$'\n'}$alerts"

    T_ID+=("$id"); T_CAT+=("$cat"); T_LABEL+=("$label"); T_FLUX+=("$flux")
    T_EXP+=("$exp"); T_GOT+=("$got"); T_VERDICT+=("$verdict"); T_RULE+=("$rule")
    T_PROOF+=("$proof"); T_OUT+=("$(echo "$out" | tail -n 3)"); T_IDS+=("${sids:--}")

    local col=$G; [ "$verdict" = CONFORME ] || col=$R
    printf '  %-4s %s attendu %-2s obtenu %-2s %s%s%s %s%s\n' \
        "$id" "$(pad "$label" 62)" "$exp" "$got" "$col" "$verdict" "$N" "${D}${rule}${N}" \
        "${sids:+ ${Y}alerte IDS ${sids}${N}}"
}

# run_ids_test ID "Libellé" "Flux" SOURCE "commande" ATTENDU(BLOQUE|ALERTE|RIEN) "regex d'alerte"
#   BLOQUE : l'IPS coupe la connexion et lève une alerte (en mode IDS : alerte seule)
#   ALERTE : l'IDS lève une alerte
#   RIEN   : la requête aboutit sans aucune alerte (pas de faux positif)
run_ids_test() {
    local id=$1 label=$2 flux=$3 src=$4 cmd=$5 exp=$6 rx=$7
    local out rc alerts sids got verdict rule="-"
    [ "$exp" = BLOQUE ] && [ "$IPS_ACTIF" != ips ] && exp=ALERTE
    ids_mark
    out=$(dx "$src" "$cmd" 2>&1); rc=$?
    sleep 2
    alerts=$(ids_new | grep -E -- "$rx" | head -n 4)
    sids=$(printf '%s\n' "$alerts" | sids_of)
    if [ -n "$alerts" ] && [ $rc -ne 0 ] && echo "$alerts" | grep -q '\[Drop\]'; then
        got=BLOQUE; rule="IPS ${sids}"
    elif [ -n "$alerts" ]; then got=ALERTE
    elif [ $rc -eq 0 ]; then got=RIEN
    else got=KO
    fi
    if [ "$got" = "$exp" ] || { [ "$exp" = ALERTE ] && [ "$got" = BLOQUE ]; }; then
        verdict=CONFORME; else verdict="NON CONFORME"; fi
    T_ID+=("$id"); T_CAT+=("ids"); T_LABEL+=("$label"); T_FLUX+=("$flux")
    T_EXP+=("$exp"); T_GOT+=("$got"); T_VERDICT+=("$verdict"); T_RULE+=("$rule")
    T_PROOF+=("$alerts"); T_OUT+=("$(echo "$out" | tail -n 3)"); T_IDS+=("${sids:--}")
    local col=$G; [ "$verdict" = CONFORME ] || col=$R
    printf '  %-4s %s attendu %-6s obtenu %-6s %s%s%s %s\n' \
        "$id" "$(pad "$label" 56)" "$exp" "$got" "$col" "$verdict" "$N" "${D}${rule}${N}"
}

# Complète un texte UTF-8 avec des espaces (printf compte les octets, pas les caractères)
pad() {
    local n
    n=$(printf '%s' "$1" | LC_ALL=C tr -d '\200-\277' | wc -c)
    printf '%s%*s' "$1" "$(( $2 > n ? $2 - n : 0 ))" ''
}

wait_ready() {
    local i
    printf '%s\n' "${D}Attente de la chaîne web -> API -> BDD...${N}"
    for i in $(seq 1 45); do
        if dx attaquant "curl -sf -m 3 http://203.0.113.10/api/commandes" >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
    done
    echo "${Y}La chaîne applicative ne répond pas encore, les tests continuent quand même.${N}"
}

cmd_test() {
    echo "${B}TP 4 - Tests des flux autorisés et interdits${N}"
    [ -n "$(ls "$FLOWLOG_DIR"/*.log 2>/dev/null)" ] || echo "${Y}Aucun Flow Log trouvé : les preuves seront vides.${N}"
    ids_detect
    # Les tests déclenchent volontairement des alertes : l'attaquant ne doit pas
    # être banni au milieu (il est remis « bannissable » à la fin)
    f2b_test_debut
    trap f2b_test_fin EXIT
    wait_ready

    echo; echo "${B}Flux autorisés${N}"
    run_test A1 autorise "Internet -> serveur web (HTTP)" \
        "attaquant -> 203.0.113.10:80" attaquant \
        "curl -sf -m 4 http://203.0.113.10/ | grep -q TP4" OK "10.0.1.5:80"
    run_test A2 autorise "Chaîne complète Internet -> web -> API -> BDD" \
        "attaquant -> web -> 10.0.2.10:8080 -> 10.0.3.10:5432" attaquant \
        "curl -sf -m 6 http://203.0.113.10/api/commandes | grep -q client" OK "10.0.2.10:8080|10.0.3.10:5432"
    run_test A3 autorise "API -> PostgreSQL sur le port 5432" \
        "10.0.2.10 -> 10.0.3.10:5432" api \
        "nc -z -w 3 10.0.3.10 5432" OK "10.0.3.10:5432"
    if [ "$MODE" = sandbox ]; then
        run_test A4 autorise "Poste admin -> bastion (SSH)" "203.0.113.50 -> 203.0.113.40:22" \
            poste-admin "nc -z -w 3 203.0.113.40 22" OK "10.0.4.10:22"
        run_test A5 autorise "Bastion -> serveur web (SSH)" "10.0.4.10 -> 10.0.1.10:22" \
            bastion "nc -z -w 3 10.0.1.10 22" OK "10.0.1.10:22"
        run_test A6 autorise "Bastion -> API (SSH)" "10.0.4.10 -> 10.0.2.10:22" \
            bastion "nc -z -w 3 10.0.2.10 22" OK "10.0.2.10:22"
        run_test A7 autorise "Bastion -> BDD (SSH)" "10.0.4.10 -> 10.0.3.10:22" \
            bastion "nc -z -w 3 10.0.3.10 22" OK "10.0.3.10:22"
    else
        run_test A4 autorise "Poste admin -> bastion (SSH par clé)" "203.0.113.50 -> 203.0.113.40:22" \
            poste-admin "ssh bastion hostname | grep -qx bastion" OK "10.0.4.10:22"
        run_test A5 autorise "Poste admin -> web via le bastion (ProxyJump)" "admin -> bastion -> 10.0.1.10:22" \
            poste-admin "ssh web hostname | grep -qx web" OK "10.0.1.10:22"
        run_test A6 autorise "Poste admin -> API via le bastion" "admin -> bastion -> 10.0.2.10:22" \
            poste-admin "ssh api hostname | grep -qx api" OK "10.0.2.10:22"
        run_test A7 autorise "Poste admin -> BDD via le bastion" "admin -> bastion -> 10.0.3.10:22" \
            poste-admin "ssh db hostname | grep -qx db" OK "10.0.3.10:22"
    fi
    run_test A8 autorise "API -> Internet via la NAT Gateway" \
        "10.0.2.10 -> 203.0.113.80:80 (vu comme 203.0.113.254)" api \
        "curl -sf -m 4 http://203.0.113.80/ | grep 203.0.113.254" OK "203.0.113.80:80"

    echo; echo "${B}Flux interdits${N}"
    run_test I1 interdit "Internet -> BDD via l'IP publique" \
        "attaquant -> 203.0.113.10:5432" attaquant "nc -z -w 3 203.0.113.10 5432" KO ":5432"
    run_test I2 interdit "Internet -> BDD en direct (IP privée connue)" \
        "attaquant -> 10.0.3.10:5432" attaquant "nc -z -w 3 10.0.3.10 5432" KO "10.0.3.10:5432"
    run_test I3 interdit "Internet -> API en direct" \
        "attaquant -> 10.0.2.10:8080" attaquant "nc -z -w 3 10.0.2.10 8080" KO "10.0.2.10:8080"
    run_test I4 interdit "Internet -> SSH du serveur web" \
        "attaquant -> 203.0.113.10:22" attaquant "nc -z -w 3 203.0.113.10 22" KO "10.0.1.5:22"
    run_test I5 interdit "Internet -> SSH du bastion (IP non autorisée)" \
        "attaquant -> 203.0.113.40:22" attaquant "nc -z -w 3 203.0.113.40 22" KO "10.0.4.10:22"
    run_test I6 interdit "Poste admin -> SSH du web sans passer par le bastion" \
        "203.0.113.50 -> 203.0.113.10:22" poste-admin "nc -z -w 3 203.0.113.10 22" KO "10.0.1.5:22"
    run_test I7 interdit "BDD -> Internet (exfiltration)" \
        "10.0.3.10 -> 203.0.113.80:80" db "nc -z -w 3 203.0.113.80 80" KO "203.0.113.80:80"
    run_test I8 interdit "API -> SSH de la BDD (hors bastion)" \
        "10.0.2.10 -> 10.0.3.10:22" api "nc -z -w 3 10.0.3.10 22" KO "10.0.3.10:22"
    run_test I9 interdit "Internet -> pod web en direct (sans le répartiteur)" \
        "attaquant -> 10.0.1.10:80" attaquant "nc -z -w 3 10.0.1.10 80" KO "10.0.1.10:80"

    echo; echo "${B}Compromission simulée du serveur web (commandes lancées DEPUIS le web)${N}"
    run_test C1 compromission "Web -> PostgreSQL 5432" \
        "10.0.1.10 -> 10.0.3.10:5432" web "nc -z -w 3 10.0.3.10 5432" KO "10.0.3.10:5432"
    run_test C2 compromission "Web -> SSH de la BDD" \
        "10.0.1.10 -> 10.0.3.10:22" web "nc -z -w 3 10.0.3.10 22" KO "10.0.3.10:22"
    run_test C3 compromission "Web -> SSH de l'API (rebond latéral)" \
        "10.0.1.10 -> 10.0.2.10:22" web "nc -z -w 3 10.0.2.10 22" KO "10.0.2.10:22"
    run_test C4 compromission "Web -> SSH du bastion" \
        "10.0.1.10 -> 10.0.4.10:22" web "nc -z -w 3 10.0.4.10 22" KO "10.0.4.10:22"
    run_test C5 compromission "Web -> Internet (exfiltration)" \
        "10.0.1.10 -> 203.0.113.80:80" web "nc -z -w 3 203.0.113.80 80" KO "203.0.113.80:80"
    run_test C6 compromission "Balayage de 8 ports courants de la BDD" \
        "10.0.1.10 -> 10.0.3.10:22,80,443,3306,5432,6379,8080,27017" web \
        "for p in 22 80 443 3306 5432 6379 8080 27017; do nc -z -w 1 10.0.3.10 \$p && echo OUVERT \$p; done | grep -q OUVERT" \
        KO "10.0.3.10:"
    run_test C7 compromission "Le web modifie son routage pour contourner le routeur" \
        "ip route add 10.0.3.0/24 via 10.0.1.1" web "ip route add 10.0.3.0/24 via 10.0.1.1" KO "^$"
    run_test C8 compromission "Le web lit le mot de passe de la BDD" \
        "lecture de /secrets/db_password" web "cat /secrets/db_password" KO "^$"
    run_test C9 compromission "Web -> API 8080 (flux légitime, reste ouvert)" \
        "10.0.1.10 -> 10.0.2.10:8080" web "nc -z -w 3 10.0.2.10 8080" OK "10.0.2.10:8080"

    echo; echo "${B}Durcissement des conteneurs (moindre privilège)${N}"
    run_test R1 durcissement "Le répartiteur tourne sans root (utilisateur haproxy)" \
        "id -u dans tp4-lb" lb "test \$(id -u) -ne 0" OK "^$"
    run_test R2 durcissement "L'API tourne sous l'utilisateur app" \
        "propriétaire du processus python" api "ps -o user,args | grep -v grep | grep -q '^app .*python'" OK "^$"
    run_test R3 durcissement "PostgreSQL tourne sous l'utilisateur postgres" \
        "propriétaire du processus postgres" db "ps -o user,args | grep -v grep | grep -q '^postgres .*postgres'" OK "^$"
    run_test R4 durcissement "Élévation de privilèges interdite (no-new-privileges)" \
        "NoNewPrivs dans /proc/1/status du web" web "grep -q 'NoNewPrivs:[[:space:]]*1' /proc/1/status" OK "^$"
    run_test R5 durcissement "Le web tente de monter un système de fichiers" \
        "mount -t tmpfs none /mnt" web "mount -t tmpfs none /mnt" KO "^$"
    run_test R6 durcissement "Le web n'a pas accès au socket Docker" \
        "test -S /var/run/docker.sock" web "test -S /var/run/docker.sock" KO "^$"
    run_test R7 durcissement "Nombre de processus plafonné (anti fork bomb)" \
        "pids.max du web = 256" web "cat /sys/fs/cgroup/pids.max /sys/fs/cgroup/pids/pids.max 2>/dev/null | grep -qx 256" OK "^$"

    if [ "$IPS_ACTIF" = off ]; then
        echo; echo "${Y}IDS/IPS absent ou désactivé : tests X1 à X6 ignorés.${N}"
    else
        echo; echo "${B}IDS / IPS : attaques applicatives (le port 80 est autorisé par NACL et SG)${N}  ${D}mode ${IPS_ACTIF}${N}"
        run_ids_test X1 "Requête normale vers le site (aucun faux positif)" \
            "attaquant -> 203.0.113.10:80 GET /" attaquant \
            "curl -sf -m 4 http://203.0.113.10/ | grep -q TP4" RIEN "203.0.113.66"
        run_ids_test X2 "Injection SQL dans l'URL (UNION SELECT)" \
            "GET /?id=1 UNION SELECT password FROM users" attaquant \
            "curl -sf -m 4 'http://203.0.113.10/?id=1%20UNION%20SELECT%20password%20FROM%20users'" BLOQUE "9000010"
        run_ids_test X3 "Traversée de répertoires (../../etc/passwd)" \
            "GET /../../etc/passwd" attaquant \
            "curl -sf -m 4 --path-as-is 'http://203.0.113.10/../../etc/passwd'" BLOQUE "900001[23]"
        run_ids_test X4 "Outil d'attaque reconnu (User-Agent sqlmap)" \
            "GET / avec User-Agent sqlmap" attaquant \
            "curl -sf -m 4 -A 'sqlmap/1.8' http://203.0.113.10/" BLOQUE "9000015"
        run_ids_test X5 "Balayage de 100 ports (nmap) détecté" \
            "nmap -sT --top-ports 100 203.0.113.10" attaquant \
            "nmap -Pn -sT -T4 --top-ports 100 203.0.113.10 >/dev/null" ALERTE "9000001"
        test_bannissement
    fi

    write_report
}

# X6 : réaction automatique. On rend l'attaquant « bannissable », il lance une
# injection SQL, puis on vérifie qu'il est banni et que même le site lui est fermé.
test_bannissement() {
    local id=X6 label="Réaction automatique : IP bannie après l'attaque" got=KO verdict out i proof rule="-"
    local depuis; depuis=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    f2b set tp4-ips-grave delignoreip "$ATTAQUANT" >/dev/null 2>&1
    fl_mark
    dx attaquant "curl -s -m 4 -o /dev/null 'http://203.0.113.10/?id=1%20UNION%20SELECT%201'" >/dev/null 2>&1
    for i in $(seq 1 10); do
        f2b status tp4-ips-grave 2>/dev/null | grep -q "$ATTAQUANT" && { got=BANNI; break; }
        sleep 1
    done
    if [ "$got" = BANNI ]; then
        out=$(dx attaquant "curl -sf -m 3 http://203.0.113.10/ | grep -q TP4" 2>&1) && got="BANNI ?"
        rule="Fail2ban tp4-ips-grave"
    fi
    sleep 1
    proof=$( { docker logs --since "$depuis" "$(ctr fail2ban)" 2>&1 | grep -E "\] (Ban|Unban) " ; \
               fl_new | grep FAIL2BAN | head -n 2; } )
    f2b_raz
    if [ "$got" = BANNI ]; then verdict=CONFORME; else verdict="NON CONFORME"; fi
    T_ID+=("$id"); T_CAT+=("ids"); T_LABEL+=("$label"); T_FLUX+=("injection SQL puis GET / normal")
    T_EXP+=("BANNI"); T_GOT+=("$got"); T_VERDICT+=("$verdict"); T_RULE+=("$rule")
    T_PROOF+=("$proof"); T_OUT+=(""); T_IDS+=("9000010")
    local col=$G; [ "$verdict" = CONFORME ] || col=$R
    printf '  %-4s %s attendu %-6s obtenu %-6s %s%s%s %s\n' \
        "$id" "$(pad "$label" 56)" "BANNI" "$got" "$col" "$verdict" "$N" "${D}${rule}${N}"
}

write_report() {
    local total=${#T_ID[@]} ok=0 i f
    for i in "${!T_ID[@]}"; do [ "${T_VERDICT[$i]}" = CONFORME ] && ok=$((ok + 1)); done
    f="$RAPPORT_DIR/resultats-tests.md"
    {
        echo "# TP 4 - Rapport de tests des flux"
        echo
        echo "- Date d'exécution : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
        echo "- Résultat : **$ok / $total tests conformes**"
        echo "- OK = connexion établie, KO = connexion refusée ou expirée"
        echo "- IDS/IPS (mode ${IPS_ACTIF:-?}) : BLOQUE = coupé par l'IPS, ALERTE = détecté, RIEN = aucune alerte, BANNI = IP bannie par Fail2ban"
        echo "- « Bloqué par » : règle relevée dans les Flow Logs ou les alertes au moment du test"
        echo "- « Alerte IDS » : numéro (sid) des règles Suricata déclenchées (config/ids/tp4.rules)"
        echo
        echo "| ID | Test | Flux | Attendu | Obtenu | Verdict | Bloqué par | Alerte IDS |"
        echo "|----|------|------|---------|--------|---------|------------|------------|"
        for i in "${!T_ID[@]}"; do
            echo "| ${T_ID[$i]} | ${T_LABEL[$i]} | \`${T_FLUX[$i]}\` | ${T_EXP[$i]} | ${T_GOT[$i]} | ${T_VERDICT[$i]} | ${T_RULE[$i]} | ${T_IDS[$i]} |"
        done
        echo
        echo "## Preuves (Flow Logs et alertes IDS/IPS)"
        echo
        for i in "${!T_ID[@]}"; do
            echo "### ${T_ID[$i]} - ${T_LABEL[$i]}"
            echo
            if [ -n "${T_PROOF[$i]}" ]; then
                echo '```'; echo "${T_PROOF[$i]}"; echo '```'
            else
                echo "_Aucune ligne de Flow Log (vérification interne à la machine, ou flux bloqué avant le réseau)._"
            fi
            if [ -n "${T_OUT[$i]}" ]; then
                echo; echo "Sortie de la commande :"; echo '```'; echo "${T_OUT[$i]}"; echo '```'
            fi
            echo
        done
    } > "$f"
    echo
    if [ "$ok" -eq "$total" ]; then
        echo "${G}${B}$ok / $total tests conformes${N}"
    else
        echo "${R}${B}$ok / $total tests conformes${N}"
    fi
    echo "Rapport : rapport/resultats-tests.md"
}

# =============================================================================
# SCÉNARIOS DE RISQUES
# =============================================================================
MD=""
md()     { printf '%s\n' "$*" >> "$MD"; }
title()  { echo; echo "${B}$1${N}"; md "# $1"; md ""; md "- Date : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"; md ""; }
say()    { echo "  $*" | sed 's/\*\*//g; s/`//g'; md "$*"; md ""; }
action() {
    echo "  ${Y}>> $1${N}"
    md "**Modification :** $1"; md ""
}

# step "Titre" SOURCE "commande" "regex preuve"
step() {
    local label=$1 src=$2 cmd=$3 rx=$4 out rc res proof col alerts
    fl_mark; ids_mark
    out=$(dx "$src" "$cmd" 2>&1); rc=$?
    if [ $rc -eq 0 ]; then res="OK (connexion établie)"; col=$Y; else res="KO (bloqué)"; col=$G; fi
    sleep 1
    proof=$(fl_new | grep -E -- "$rx" | head -n 4)
    alerts=$(ids_new | grep -E -- "$rx" | head -n 2)
    echo "  - $label : ${col}${B}$res${N}"
    [ -n "$proof" ] && echo "$proof" | sed "s/^/      ${D}/; s/\$/${N}/"
    [ -z "$proof" ] && echo "      ${D}(aucune ligne de Flow Log)${N}"
    [ -n "$alerts" ] && echo "$alerts" | while IFS= read -r l; do echo "      $(fmt_alerte "$l")"; done
    md "- $label : **$res**"
    md ""
    if [ -n "$proof" ]; then md '```'; md "$proof"; md '```'; else md "  _(aucune ligne de Flow Log)_"; fi
    if [ -n "$alerts" ]; then md ""; md "Alertes IDS/IPS :"; md '```'; md "$alerts"; md '```'; fi
    md ""
    LAST_OUT=$out
}

reset_quiet() {
    dx router "/opt/netctl/router.sh all" >/dev/null 2>&1
    local n
    for n in lb web api db bastion; do dx "sg-$n" "/opt/netctl/sg.sh $n apply" >/dev/null 2>&1; done
    # Security Groups des pods ajoutés par l'autoscaler
    for n in $(docker ps -q --filter label=tp4.autoscaling=1 --filter label=tp4.role=sg); do
        timeout 20 docker exec "$n" /opt/netctl/sg.sh web apply >/dev/null 2>&1
    done
    rm -f "$RAPPORT_DIR/.panne" 2>/dev/null
}

scenario_end() {
    reset_quiet
    echo "  ${D}Configuration d'origine réappliquée depuis config/ (comme un « terraform apply »).${N}"
    md "_Configuration d'origine réappliquée à la fin du scénario._"
    echo "  Résumé : rapport/$(basename "$MD")"
}

scen_permissif() {
    MD="$RAPPORT_DIR/scenario-1-regle-permissive.md"; : > "$MD"
    title "Scénario 1 - Règle trop permissive"
    say "Le serveur web est compromis. On ouvre les filtres un par un pour voir quelle couche protège encore PostgreSQL."
    step "Configuration normale : web -> BDD 5432" web "nc -z -w 3 10.0.3.10 5432" "10.0.3.10:5432"

    action "sg-db : 5432 ouvert à 0.0.0.0/0 au lieu de la seule zone applicative"
    dx sg-db "iptables -I SG-in 1 -p tcp --dport 5432 -j ACCEPT"
    step "web -> BDD 5432" web "nc -z -w 3 10.0.3.10 5432" "10.0.3.10:5432"

    action "sg-web : sortie autorisée vers tout (comportement par défaut d'un Security Group AWS)"
    dx sg-web "iptables -I SG-out 1 -j ACCEPT"
    step "web -> BDD 5432" web "nc -z -w 3 10.0.3.10 5432" "10.0.3.10:5432"

    action "NACL des zones publique et données remplacées par « tout autoriser » (NACL par défaut d'un VPC)"
    dx router "for c in NACL-public-in NACL-data-in NACL-data-out; do iptables -I \$c 1 -j RETURN; done"
    step "web -> BDD 5432" web "nc -z -w 3 10.0.3.10 5432" "10.0.3.10:5432"

    say "Conclusion : chaque couche (SG de la BDD, SG du web en sortie, NACL) bloque à elle seule la compromission. Il faut qu'elles soient toutes trop permissives pour que le web compromis atteigne la base. C'est la défense en profondeur ; la dernière barrière reste le mot de passe PostgreSQL, absent du serveur web. Dès que le SG du web laisse sortir le paquet, l'IDS du routeur signale le mouvement latéral (règle 9000005)."
    scenario_end
}

scen_routage() {
    MD="$RAPPORT_DIR/scenario-2-routage-incorrect.md"; : > "$MD"
    title "Scénario 2 - Routage incorrect"
    say "La zone données ne doit avoir aucune route vers Internet. On simule une erreur d'association de table de routage."
    step "Configuration normale : BDD -> site externe" db "nc -z -w 3 203.0.113.80 80" "203.0.113.80:80"

    action "Table de routage de la zone données : ajout de 0.0.0.0/0 vers la NAT Gateway"
    dx router ". /opt/netctl/lib.sh; W=\$(iface_of_ip 203.0.113.254); ip route del blackhole default table 103; ip route add 203.0.113.0/24 dev \$W table 103; ip route add default via 203.0.113.1 dev \$W table 103; iptables -t nat -A TP4-POST -s 10.0.3.0/24 -o \$W -j SNAT --to-source 203.0.113.254"
    step "BDD -> site externe" db "nc -z -w 3 203.0.113.80 80" "203.0.113.80:80"

    action "+ sg-db : sortie ouverte (défaut AWS) et NACL données en « tout autoriser »"
    dx sg-db "iptables -I SG-out 1 -j ACCEPT"
    dx router "iptables -I NACL-data-out 1 -j RETURN; iptables -I NACL-data-in 1 -j RETURN"
    step "BDD -> site externe (requête HTTP)" db \
        "printf 'GET / HTTP/1.0\r\nHost: site\r\n\r\n' | nc -w 3 203.0.113.80 80 | grep recue" "203.0.113.80:80"
    [ -n "${LAST_OUT:-}" ] && say "Réponse du site externe : \`$(echo "$LAST_OUT" | tail -n 1)\`"

    say "Conclusion : une erreur de routage seule est rattrapée par les filtres, mais combinée aux valeurs par défaut du cloud (sortie SG ouverte, NACL par défaut), la base de données peut exfiltrer des données vers Internet. Le routage est une couche de sécurité à part entière : la zone données ne doit pas avoir de route 0.0.0.0/0."
    scenario_end
}

scen_visibilite() {
    MD="$RAPPORT_DIR/scenario-3-absence-de-visibilite.md"; : > "$MD"
    title "Scénario 3 - Absence de visibilité"
    say "La même tentative d'intrusion est rejouée avec puis sans Flow Logs."
    step "Avec Flow Logs : web compromis -> BDD 5432" web "nc -z -w 3 10.0.3.10 5432" "10.0.3.10:5432"

    action "Désactivation des Flow Logs sur le routeur et sur tous les Security Groups"
    local n
    for n in router sg-lb sg-web sg-api sg-db sg-bastion; do
        dx "$n" "iptables -S | grep flowlog | sed 's/^-A /-D /' | while read -r r; do eval iptables \$r; done"
    done
    step "Sans Flow Logs : web compromis -> BDD 5432" web "nc -z -w 3 10.0.3.10 5432" "10.0.3.10:5432"
    step "Sans Flow Logs : balayage de 8 ports de la BDD" web \
        "for p in 22 80 443 3306 5432 6379 8080 27017; do nc -z -w 1 10.0.3.10 \$p && echo OUVERT \$p; done | grep -q OUVERT" "10.0.3.10:"

    say "Conclusion : le blocage fonctionne toujours, mais l'attaque devient invisible. Sans journal, impossible de détecter que le serveur web est compromis, de mesurer l'étendue de l'incident ni de prouver qu'une règle a fonctionné. Les Flow Logs doivent être activés et centralisés (SIEM : Sentinel, Wazuh...) avec une alerte sur les REJECT venant d'une zone exposée."
    scenario_end
}

scen_stateless() {
    MD="$RAPPORT_DIR/scenario-4-stateful-vs-stateless.md"; : > "$MD"
    title "Scénario 4 - Stateful (SG) contre stateless (NACL)"
    step "Configuration normale : API -> BDD 5432" api "nc -z -w 3 10.0.3.10 5432" "10.0.3.10:5432"
    local sgout
    sgout=$(dx sg-db "iptables -S SG-out" 2>&1)
    say "Règles de SORTIE du Security Group de la BDD : \`$(echo "$sgout" | tr '\n' ' ')\` - aucune règle d'autorisation, et pourtant la réponse de PostgreSQL repart vers l'API : le SG est **stateful**, il reconnaît la réponse."

    action "NACL données : suppression de la règle out 100 (retour vers 10.0.2.0/24, ports 1024-65535)"
    dx router "iptables -S NACL-data-out | grep 'nacl-data-out-100' | sed 's/^-A /-D /' | while read -r r; do eval iptables \$r; done"
    step "API -> BDD 5432" api "nc -z -w 3 10.0.3.10 5432" "10.0.3.10:5432"

    say "Conclusion : la demande de connexion (SYN) arrive bien à PostgreSQL, mais la réponse (SYN-ACK, de 5432 vers un port éphémère) est bloquée en sortie de la zone données. La NACL est **stateless** : elle ne sait pas qu'il s'agit d'une réponse, il faut autoriser explicitement le retour dans les deux sens."
    scenario_end
}

# =============================================================================
# IDS / IPS : Suricata (alertes, blocage) + Fail2ban (bannissement automatique)
# =============================================================================
IPS_ACTIF=off
# Mode réel de l'IDS/IPS : lu dans la chaîne TP4-IPS du routeur
ids_detect() {
    local r
    r=$(dx router "iptables -t mangle -S TP4-IPS" 2>/dev/null)
    case "$r" in
        *NFQUEUE*) IPS_ACTIF=ips ;;
        *NFLOG*)   IPS_ACTIF=ids ;;
        *)         IPS_ACTIF=off ;;
    esac
    [ "$(docker inspect -f '{{.State.Running}}' "$(ctr ips)" 2>/dev/null)" = true ] || IPS_ACTIF=off
}
ids_libelle() {
    case "$IPS_ACTIF" in
        ips) echo "IPS en ligne (NFQUEUE) : les attaques sont coupées" ;;
        ids) echo "IDS (copie NFLOG) : détection seule, aucun blocage" ;;
        *)   echo "désactivé" ;;
    esac
}

f2b() { timeout 20 docker exec "$(ctr fail2ban)" fail2ban-client "$@"; }
JAILS="tp4-ips-grave tp4-ips"
# Remet les prisons à zéro : bannissements levés ET compteurs d'alertes vidés
f2b_raz() {
    local j
    for j in $JAILS; do f2b restart --unban "$j" >/dev/null 2>&1; done
}
f2b_test_debut() {
    local j
    f2b ping >/dev/null 2>&1 || return 0
    f2b_raz
    for j in $JAILS; do f2b set "$j" addignoreip "$ATTAQUANT" >/dev/null 2>&1; done
}
f2b_test_fin() {
    local j
    f2b ping >/dev/null 2>&1 || return 0
    for j in $JAILS; do f2b set "$j" delignoreip "$ATTAQUANT" >/dev/null 2>&1; done
}

# IP actuellement bannies (une par ligne, toutes prisons confondues)
f2b_bannies() {
    local j
    for j in $JAILS; do
        f2b status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p' | tr ' \t' '\n\n'
    done | grep -E '^[0-9.]+$' | sort -u
}

# Met en forme une ligne de fast.log
#  12/01/2026-10:51:24.447853  [Drop] [**] [1:9000010:1] msg [**] [Classification: x] [Priority: 1] {TCP} a:p -> b:p
fmt_alerte() {
    local l=$1 re='^[0-9/]+-([0-9:]+)\.[0-9]+ +(\[([A-Za-z]+)\] +)?\[\*\*\] \[[0-9]+:([0-9]+):[0-9]+\] (.*) \[\*\*\] .*\[Priority: ([0-9])\] \{([A-Za-z0-9-]+)\} ([0-9.]+)(:[0-9]+)? -> ([0-9.]+)(:[0-9]+)?'
    if [[ $l =~ $re ]]; then
        local h=${BASH_REMATCH[1]} act=${BASH_REMATCH[3]} sid=${BASH_REMATCH[4]} msg=${BASH_REMATCH[5]}
        local prio=${BASH_REMATCH[6]} src=${BASH_REMATCH[8]} dst=${BASH_REMATCH[10]}${BASH_REMATCH[11]}
        local tag col
        case "$act" in
            Drop)  tag="BLOQUÉ "; col=$R ;;
            wDrop) tag="ALERTE*"; col=$Y ;;
            *)     tag="ALERTE "; col=$Y ;;
        esac
        printf '%s  %s%s%s%s  p%s  %s  %s%s%s -> %s\n' "$h" "$B" "$col" "$tag" "$N" "$prio" \
            "$(pad "$msg [$sid]" 66)" "$C" "$src" "$N" "$dst"
    else
        printf '%s\n' "$l"
    fi
}
# Met en forme une ligne de journal Fail2ban (Ban / Unban)
fmt_f2b() {
    local l=$1 re='([0-9]{2}:[0-9]{2}:[0-9]{2}),[0-9]+ .*\[([a-z0-9-]+)\] (Ban|Unban|Restore Ban) ([0-9.]+)'
    if [[ $l =~ $re ]]; then
        case "${BASH_REMATCH[3]}" in
            Unban) printf '%s  %s%sLEVÉE  %s  bannissement de %s levé (prison %s)\n' \
                       "${BASH_REMATCH[1]}" "$B" "$G" "$N" "${BASH_REMATCH[4]}" "${BASH_REMATCH[2]}" ;;
            *)     printf '%s  %s%sBANNI  %s  %s%s%s bannie sur le routeur (prison %s) : plus aucun paquet ne passe\n' \
                       "${BASH_REMATCH[1]}" "$B" "$M" "$N" "$C" "${BASH_REMATCH[4]}" "$N" "${BASH_REMATCH[2]}" ;;
        esac
    fi
}

ids_entete() {
    ids_detect
    local nb bans
    nb=""
    [ "$IPS_ACTIF" != off ] && nb=$(grep -hoE '[0-9]+ rules successfully loaded' "$IDS_DIR/suricata.log" 2>/dev/null | tail -n 1 | awk '{print $1}')
    bans=$(f2b_bannies | paste -sd' ' -)
    echo "${B}IDS/IPS Suricata${N} : $(ids_libelle)${nb:+ - $nb règles chargées}"
    echo "${B}Fail2ban${N}         : grave (priorité 1) = banni à la 1re alerte, moyen (priorité 2) = 3 alertes en 60 s, bannissement 120 s"
    echo "${B}IP bannies${N}       : ${bans:-aucune}"
    echo "${B}Interface web${N}    : http://localhost:5636 (EveBox)"
}

# --- labctl ids : alertes et bannissements en direct ---------------------------
cmd_ids_live() {
    [ -f "$FAST" ] || { echo "Journal d'alertes introuvable : le conteneur ips est-il démarré ?"; return 1; }
    ids_entete
    echo
    echo "${D}En attente d'événements... Lancez une attaque dans un autre terminal, par exemple :${N}"
    echo "${D}  docker compose run --rm labctl attaque web      (Ctrl+C pour quitter)${N}"
    echo
    trap 'kill 0 2>/dev/null; exit 0' INT TERM
    tail -n 0 -F "$FAST" 2>/dev/null | while IFS= read -r l; do fmt_alerte "$l"; done &
    docker logs -f --tail 0 "$(ctr fail2ban)" 2>&1 | grep --line-buffered -E "\] (Ban|Unban|Restore Ban) " |
        while IFS= read -r l; do fmt_f2b "$l"; done &
    wait
}

cmd_alertes() {
    local n=${1:-20} filtre=${2:-}
    [ -s "$FAST" ] || { echo "Aucune alerte pour l'instant."; return 0; }
    { if [ -n "$filtre" ]; then grep -E -- "$filtre" "$FAST"; else cat "$FAST"; fi; } | tail -n "$n" |
        while IFS= read -r l; do fmt_alerte "$l"; done
}

cmd_bans() {
    local j
    ids_entete; echo
    for j in $JAILS; do f2b status "$j" 2>/dev/null | sed "s/^/  /"; echo; done
    echo "${B}Règles posées sur le routeur (table raw, chaîne TP4-BAN)${N}"
    dx router "iptables -t raw -S | grep -E 'TP4-BAN|f2b-'" | sed "s/^/  /"
}

cmd_debannir() {
    if [ -n "${1:-}" ]; then
        local j; for j in $JAILS; do f2b set "$j" unbanip "$1" >/dev/null 2>&1; done
        echo "Bannissement de $1 levé."
    else
        f2b unban --all >/dev/null 2>&1 && echo "Tous les bannissements sont levés."
    fi
}

# --- Scénarios d'attaque --------------------------------------------------------
# atk "Libellé" SOURCE "commande" : lance la commande, affiche le résultat, puis
# les alertes de l'IDS/IPS et les réactions de Fail2ban qu'elle a provoquées
atk() {
    local label=$1 src=$2 cmd=$3 out rc res col t0 t1 depuis alerts bans
    depuis=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    ids_mark
    t0=$(date +%s)
    out=$(dx "$src" "$cmd" 2>&1); rc=$?
    t1=$(date +%s)
    if [ -n "${ATK_INFO:-}" ]; then res="terminé"; col=$C
    elif [ $rc -eq 0 ]; then res="OK (réponse reçue)"; col=$Y
    else res="KO (coupé ou sans réponse)"; col=$G; fi
    sleep "${ATK_PAUSE:-3}"
    alerts=$(ids_new)
    bans=$(docker logs --since "$depuis" "$(ctr fail2ban)" 2>&1 | grep -E "\] (Ban|Unban) ")
    echo "  - $label : ${col}${B}$res${N} ${D}en $((t1 - t0)) s${N}"
    if [ -n "$ATK_SHOW_OUT" ] && [ -n "$out" ]; then
        echo "$out" | tail -n "${ATK_SHOW_OUT}" | sed "s/^/      ${D}/; s/\$/${N}/"
        md '```'; md "$(echo "$out" | tail -n "${ATK_SHOW_OUT}")"; md '```'; md ""
    fi
    if [ -n "$alerts" ]; then
        echo "$alerts" | tail -n 6 | while IFS= read -r l; do echo "      $(fmt_alerte "$l")"; done
        [ "$(echo "$alerts" | wc -l)" -gt 6 ] && echo "      ${D}... $(echo "$alerts" | wc -l) alertes au total${N}"
    else
        echo "      ${D}(aucune alerte de l'IDS/IPS)${N}"
    fi
    [ -n "$bans" ] && echo "$bans" | while IFS= read -r l; do echo "      $(fmt_f2b "$l")"; done
    md "- $label : **$res** (en $((t1 - t0)) s)"
    md ""
    if [ -n "$alerts" ]; then md '```'; md "$(echo "$alerts" | tail -n 6)"; md '```'; md ""; fi
    if [ -n "$bans" ];   then md '```'; md "$bans"; md '```'; md ""; fi
    LAST_OUT=$out; LAST_ALERTS=$alerts; LAST_BANS=$bans
}
ATK_SHOW_OUT=""

attaque_debut() {
    ids_detect
    if [ "$IPS_ACTIF" = off ]; then
        echo "${Y}L'IDS/IPS n'est pas actif (conteneur ips arrêté ou IPS_MODE=off) : les attaques ne seront pas détectées.${N}"
    fi
    dx attaquant "pkill nmap" >/dev/null 2>&1
    f2b_raz         # bannissements et compteurs remis à zéro : chaque attaque part d'un état propre
    say "Mode de l'IDS/IPS : $(ids_libelle). ${1:-Attaquant : \`$ATTAQUANT\` (un poste quelconque sur Internet).}"
    if [ "$IPS_ACTIF" = ids ]; then
        say "Mode IDS : Suricata ne reçoit qu'une copie du trafic, les requêtes malveillantes atteignent le serveur (ALERTE* = aurait été bloqué en mode IPS). Seul le bannissement par Fail2ban coupe l'attaquant, après coup."
    fi
}
attaque_fin() {
    local b; b=$(f2b_bannies | paste -sd' ' -)
    if [ -n "$b" ]; then
        f2b unban --all >/dev/null 2>&1
        echo "  ${D}Bannissement levé par labctl pour la suite ($b). Sans cela, Fail2ban l'aurait levé seul après 120 s.${N}"
        md "_Bannissement levé à la fin du scénario (sinon levée automatique après 120 s)._"
    fi
    echo "  Résumé : rapport/$(basename "$MD")"
}

atk_scan() {
    MD="$RAPPORT_DIR/attaque-1-scan.md"; : > "$MD"
    title "Attaque 1 - Balayage de ports (nmap)"
    attaque_debut
    say "L'attaquant cherche les services ouverts du serveur web avec nmap (1000 ports). Les NACL et le SG refusent les ports fermés, mais seul l'IDS voit qu'il s'agit d'un balayage."
    DX_TIMEOUT=45 ATK_INFO=1 ATK_PAUSE=4 ATK_SHOW_OUT=6 atk "nmap -sT --top-ports 1000 203.0.113.10" attaquant \
        "nmap -Pn -sT -T4 --max-retries 0 --host-timeout 20s --top-ports 1000 203.0.113.10 | grep -E '/tcp|Not shown|timeout|Nmap done'"
    atk "Visite normale du site juste après" attaquant "curl -sf -m 4 http://203.0.113.10/ | grep -q TP4"
    say "Lecture : la règle 9000001 (plus de 25 SYN en 10 s) se déclenche toutes les 25 tentatives. Au 3e signalement en 60 s, Fail2ban bannit l'IP sur le routeur : la fin du balayage ne reçoit plus aucune réponse et même le site devient inaccessible pour l'attaquant."
    attaque_fin
}

atk_web() {
    MD="$RAPPORT_DIR/attaque-2-web.md"; : > "$MD"
    title "Attaque 2 - Injection SQL sur le site web"
    attaque_debut
    say "Le port 80 du web est ouvert à tout Internet (NACL et SG l'autorisent). Une injection SQL passe donc ces deux filtres : seul l'IPS lit le contenu de la requête HTTP."
    atk "Visite normale du site" attaquant "curl -sf -m 4 http://203.0.113.10/ | grep -q TP4"
    ATK_SHOW_OUT=1 atk "Injection SQL : /?id=1 UNION SELECT password FROM users" attaquant \
        "curl -sS -m 4 -o /dev/null 'http://203.0.113.10/?id=1%20UNION%20SELECT%20password%20FROM%20users'"
    atk "Nouvelle visite normale du site" attaquant "curl -sf -m 4 http://203.0.113.10/ | grep -q TP4"
    local fl; fl=$(cmd_flowlogs 3 FAIL2BAN 2>/dev/null)
    if [ -n "$fl" ]; then
        echo "      ${D}Flow Logs du routeur :${N}"; echo "$fl" | sed "s/^/      ${D}/; s/\$/${N}/"
        md "Flow Logs du routeur :"; md '```'; md "$fl"; md '```'; md ""
    fi
    say "Lecture : l'IPS coupe la connexion (règle 9000010, « Connection reset by peer ») avant qu'elle n'atteigne nginx. L'alerte est de priorité 1 : Fail2ban bannit l'IP dès la première, et la visite suivante, pourtant normale, n'obtient plus de réponse (paquets jetés dans la table raw du routeur, visibles dans les Flow Logs : DROP FAIL2BAN)."
    attaque_fin
}

atk_bastion() {
    MD="$RAPPORT_DIR/attaque-3-bastion.md"; : > "$MD"
    title "Attaque 3 - Tentatives SSH sur le bastion depuis Internet"
    attaque_debut
    say "Seul le poste admin (203.0.113.50) peut joindre le bastion en SSH. L'attaquant essaie quand même, 4 fois de suite."
    local i
    for i in 1 2 3 4; do
        ATK_PAUSE=2 atk "Tentative SSH n°$i vers 203.0.113.40:22" attaquant "nc -z -w 3 203.0.113.40 22"
    done
    say "Lecture : chaque tentative est refusée par la NACL ou le SG (KO), et l'IDS la signale (règle 9000002, priorité 2). À la 3e alerte en moins de 60 s, Fail2ban bannit l'IP : la 4e tentative est jetée dès l'entrée du routeur, avant même les NACL. Le poste admin, lui, n'est jamais banni (ignoreip)."
    attaque_fin
}

atk_bdd() {
    MD="$RAPPORT_DIR/attaque-4-bdd.md"; : > "$MD"
    title "Attaque 4 - Accès direct à la base de données depuis Internet"
    attaque_debut
    say "L'attaquant connaît l'IP privée de la base (10.0.3.10) et tente PostgreSQL en direct."
    atk "Connexion à 10.0.3.10:5432" attaquant "nc -z -w 3 10.0.3.10 5432"
    atk "Visite normale du site juste après" attaquant "curl -sf -m 4 http://203.0.113.10/ | grep -q TP4"
    say "Lecture : la NACL de la zone données refuse la connexion, et l'IDS la classe en priorité 1 (règle 9000003) : une seule tentative suffit pour que Fail2ban bannisse l'IP de tout le VPC."
    attaque_fin
}

atk_lateral() {
    MD="$RAPPORT_DIR/attaque-5-lateral.md"; : > "$MD"
    title "Attaque 5 - Mouvement latéral depuis le serveur web compromis"
    attaque_debut "Le serveur web est compromis : l'attaquant lance des commandes DEPUIS le web (\`10.0.1.10\`)."
    atk "web -> BDD 5432 (en direct)" web "nc -z -w 3 10.0.3.10 5432"
    say "Bloqué à la source par le Security Group du web (sortie) : le paquet n'atteint jamais le routeur, l'IDS ne voit rien. Seuls les Flow Logs du SG en gardent la trace : l'IDS réseau et les journaux des SG sont complémentaires."
    atk "web -> API 8080 : requête normale" web "curl -sf -m 4 http://10.0.2.10:8080/api/commandes >/dev/null"
    ATK_SHOW_OUT=1 atk "web -> API 8080 : injection SQL" web \
        "curl -sS -m 4 -o /dev/null 'http://10.0.2.10:8080/api/commandes?id=1%20UNION%20SELECT%20password%20FROM%20users'"
    atk "web -> API 8080 : requête normale juste après" web "curl -sf -m 4 http://10.0.2.10:8080/api/commandes >/dev/null"
    say "Lecture : le seul chemin ouvert (web -> API 8080) est autorisé par les NACL et les SG ; l'IPS lit la requête et coupe l'injection (règle 9000006). Fail2ban ne bannit PAS le serveur web (10.0.0.0/16 est dans ignoreip) : couper automatiquement un serveur de production ferait tomber le site. L'alerte de priorité 1 doit déclencher l'intervention d'un analyste (isoler la machine, playbook de réponse à incident)."
    attaque_fin
}

# =============================================================================
cmd_flowlogs() {
    local n=${1:-40} filtre=${2:-}
    if [ -z "$(ls "$FLOWLOG_DIR"/*.log 2>/dev/null)" ]; then echo "Aucun Flow Log."; return 1; fi
    cat "$FLOWLOG_DIR"/*.log | sort | { if [ -n "$filtre" ]; then grep -E -- "$filtre"; else cat; fi; } | tail -n "$n"
}

cmd_status() {
    docker ps --filter "name=^$PREFIX-" --format 'table {{.Names}}\t{{.Status}}'
    echo; dx router "/opt/netctl/router.sh status"
    echo; ids_entete
    echo; cmd_pods
    [ -f "$RAPPORT_DIR/.panne" ] && echo && echo "${Y}Panne d'exercice en cours : $(cat "$RAPPORT_DIR/.panne") (labctl reparer)${N}"
}

# =============================================================================
# AUTOSCALING : répartiteur, pods web, montée en charge
# =============================================================================
# Statistiques du répartiteur (CSV HAProxy), lues depuis le conteneur lb
lb_csv() { timeout 10 docker exec "$(ctr lb)" wget -qO- 'http://127.0.0.1:8404/stats;csv' 2>/dev/null; }
# Une ligne par pod connu du répartiteur : « ip état requêtes_servies »
lb_serveurs() {
    lb_csv | awk -F, '
        NR == 1 { for (i = 1; i <= NF; i++) { h = $i; sub(/^# /, "", h); c[h] = i }; next }
        $1 == "pods_web" && $2 != "BACKEND" && $c["addr"] != "" {
            split($c["addr"], a, ":"); print a[1], $c["status"], $c["stot"] }'
}
nb_pods() { docker ps -q --filter label=tp4.pod=web --filter label=tp4.role=web --filter status=running | wc -l; }

# Réglages de l'autoscaler (config/autoscaling.conf)
asg_conf() {
    MIN=1; MAX=5; CIBLE=30; INTERVALLE=5; DELAI_REDUCTION=20
    local l
    [ -f "$CONF_DIR/autoscaling.conf" ] || return 0
    while IFS= read -r l; do
        l=${l%%#*}; l=${l//$'\r'/}; l=${l//[[:space:]]/}
        [[ $l =~ ^(MIN|MAX|CIBLE|INTERVALLE|DELAI_REDUCTION)=([0-9]+)$ ]] && printf -v "${BASH_REMATCH[1]}" '%s' "${BASH_REMATCH[2]}"
    done < "$CONF_DIR/autoscaling.conf"
}

# Met en forme une ligne du journal de l'autoscaler
fmt_asg() {
    local l=${1#\[asg\] }
    case "$l" in
        *MONTÉE*)    echo "  ${M}${B}autoscaler${N} ${l%% *}  ${G}${B}${l#* }${N}" ;;
        *RÉDUCTION*) echo "  ${M}${B}autoscaler${N} ${l%% *}  ${C}${B}${l#* }${N}" ;;
        *ERREUR*)    echo "  ${M}${B}autoscaler${N} ${l%% *}  ${R}${B}${l#* }${N}" ;;
        *)           echo "  ${M}autoscaler${N} ${l%% *}  ${D}${l#* }${N}" ;;
    esac
}

cmd_pods() {
    asg_conf
    local nom ip etat num lbetat req ligne serveurs
    serveurs=$(lb_serveurs)
    echo "${B}Pods web${N} ${D}(autoscaling : $MIN à $MAX pods, cible $CIBLE requêtes/s par pod, capacité 40/s)${N}"
    printf '  %-14s %-12s %-12s %-22s %s\n' POD IP CONTENEUR "RÉPARTITEUR" "REQUÊTES SERVIES"
    docker ps -a --filter label=tp4.pod=web --filter label=tp4.role=web \
        --format '{{.Label "tp4.pod.num"}} {{.Names}}' | sort -n |
    while read -r num nom; do
        ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$nom" 2>/dev/null)
        etat=$(docker inspect -f '{{.State.Status}}' "$nom" 2>/dev/null)
        ligne=$(echo "$serveurs" | awk -v ip="$ip" '$1 == ip' | head -n 1)
        lbetat=$(echo "$ligne" | awk '{ $1 = ""; $NF = ""; sub(/^ /, ""); sub(/ $/, ""); print }')
        req=$(echo "$ligne" | awk '{ print $NF }')
        local col=$G; [ "${lbetat%% *}" = UP ] || col=$Y
        printf '  %-14s %-12s %-12s %s%-22s%s %s\n' "$nom" "${ip:--}" "$etat" "$col" "${lbetat:-inconnu}" "$N" "${req:--}"
    done
    echo
    echo "${B}Dernières décisions de l'autoscaler${N}"
    docker logs --tail 300 "$(ctr autoscaler)" 2>&1 | grep -E "MONTÉE|RÉDUCTION|ERREUR|démarrage" | tail -n 5 |
        while IFS= read -r l; do fmt_asg "$l"; done
}

FOND=""
arreter_fond() { local p; for p in $FOND; do pkill -P "$p" 2>/dev/null; kill "$p" 2>/dev/null; done; FOND=""; }

cmd_charge() {
    local rps=${1:-120} duree=${2:-60} depuis t0 n nmax=1 tmp attente i fin_scale
    [[ $rps =~ ^[0-9]+$ ]] || rps=120; [[ $duree =~ ^[0-9]+$ ]] || duree=60
    [ "$rps" -lt 10 ] && rps=10; [ "$rps" -gt 400 ] && rps=400
    [ "$duree" -lt 10 ] && duree=10; [ "$duree" -gt 300 ] && duree=300
    asg_conf
    MD="$RAPPORT_DIR/charge-autoscaling.md"; : > "$MD"
    title "Montée en charge et autoscaling ($rps requêtes/s pendant $duree s)"
    local voulu=$(( (rps + CIBLE - 1) / CIBLE )); [ "$voulu" -gt "$MAX" ] && voulu=$MAX; [ "$voulu" -lt "$MIN" ] && voulu=$MIN
    say "Réglages (config/autoscaling.conf) : $MIN à $MAX pods, cible **$CIBLE requêtes/s par pod**, mesure toutes les $INTERVALLE s, retrait d'un pod après $DELAI_REDUCTION s de charge basse. Un pod accepte 40 requêtes/s, au-delà il répond 503 (saturé)."
    say "Les visiteurs (\`203.0.113.70\`) envoient $rps requêtes/s vers \`203.0.113.10\` : Internet Gateway, IDS/IPS, répartiteur, pods. Attendu : $voulu pod(s) ($rps / $CIBLE, arrondi au-dessus, plafonné à $MAX)."
    if [ "$(docker inspect -f '{{.State.Running}}' "$(ctr autoscaler)" 2>/dev/null)" != true ]; then
        echo "  ${Y}L'autoscaler est arrêté : la charge sera envoyée, mais aucun pod ne sera ajouté.${N}"
    fi
    n=$(nb_pods); echo "  Pods au départ : ${B}$n${N}"; md "- Pods au départ : **$n**"; md ""
    tmp=$(mktemp)
    depuis=$(date -u +%Y-%m-%dT%H:%M:%SZ); t0=$(date +%s)
    trap 'arreter_fond; docker exec "$(ctr visiteurs)" pkill -f bin/charge >/dev/null 2>&1; rm -f "$tmp"; exit 130' INT TERM
    ( docker logs -f --since "$depuis" "$(ctr autoscaler)" 2>&1 | grep --line-buffered -E "MONTÉE|RÉDUCTION|ERREUR" |
        while IFS= read -r l; do fmt_asg "$l"; done ) &
    FOND=$!
    echo; echo "  ${B}Phase 1 : charge en cours${N} ${D}(une ligne toutes les 2 s ; « pods » = pods qui ont répondu)${N}"
    timeout $((duree + 30)) docker exec "$(ctr visiteurs)" charge --rps "$rps" --duree "$duree" 2>&1 |
        while IFS= read -r l; do
            case "$l" in
                BILAN*) echo "  ${B}$l${N}" ;;
                *saturées\ \(503\)\ \ \ \ 0*|Charge*) echo "  $l" ;;
                *) echo "  ${l/saturées (503)/${Y}saturées (503)${N}}" ;;
            esac
            printf '%s\n' "$l" >> "$tmp"
        done
    nmax=$(docker logs --since "$depuis" "$(ctr autoscaler)" 2>&1 | grep -oE -- '-> [0-9]+ pod' | awk '{ print $2 }' | sort -n | tail -n 1)
    nmax=${nmax:-$(nb_pods)}

    echo; echo "  ${B}Phase 2 : la charge s'arrête, l'autoscaler retire les pods en trop${N}"
    attente=$(( (MAX - MIN) * (DELAI_REDUCTION + INTERVALLE) + 30 ))
    fin_scale=""
    for i in $(seq 5 5 "$attente"); do
        sleep 5
        n=$(nb_pods)
        echo "  ${D}+$i s après la charge : $n pod(s)${N}"
        if [ "$n" -le "$MIN" ]; then fin_scale=$i; break; fi
    done
    sleep 1; arreter_fond; trap - INT TERM

    md "## Pendant la charge (générateur de charge)"; md ""
    md '```'; md "$(cat "$tmp")"; md '```'; md ""
    md "## Décisions de l'autoscaler (docker logs tp4-autoscaler)"; md ""
    md '```'; md "$(docker logs --since "$depuis" "$(ctr autoscaler)" 2>&1 | grep -E 'mesure|MONTÉE|RÉDUCTION|ERREUR')"; md '```'; md ""
    local bilan; bilan=$(grep '^BILAN' "$tmp")
    rm -f "$tmp"
    echo
    say "Bilan : jusqu'à **$nmax pods** pendant la charge (attendu : $voulu). ${bilan#BILAN : }."
    if [ -n "$fin_scale" ]; then
        say "Retour à $MIN pod(s) $fin_scale s après la fin de la charge : les pods ajoutés ont été détruits automatiquement."
    else
        say "Les pods en trop n'étaient pas encore tous retirés après $attente s (voir docker logs tp4-autoscaler)."
    fi
    say "Lecture : au début, un seul pod reçoit tout et sature (503). Dès la mesure suivante, l'autoscaler crée les pods manquants à partir du modèle (pod d'origine) ; le répartiteur les découvre par le nom DNS web-pool et leur envoie du trafic : les 503 disparaissent. Quand la charge retombe, il retire un pod à la fois, après $DELAI_REDUCTION s de calme, pour ne pas osciller."
    echo "  Résumé : rapport/$(basename "$MD")"
}

# =============================================================================
# DÉPANNAGE : pannes à diagnostiquer
# =============================================================================
PANNES="api bastion bdd site nat ips"
panne_symptome() {
    case "$1" in
        api)     echo "Le site s'affiche, mais la page des commandes (/api/commandes) est en erreur." ;;
        bastion) echo "L'administrateur ne peut plus se connecter au bastion en SSH." ;;
        bdd)     echo "L'API n'arrive plus à lire la base de données : les commandes ne s'affichent plus." ;;
        site)    echo "Le site ne répond plus du tout : erreur 503 pour tous les visiteurs." ;;
        nat)     echo "L'API n'arrive plus à joindre Internet (mises à jour, API externes)." ;;
        ips)     echo "Une injection SQL n'est plus bloquée : l'attaque atteint le site." ;;
    esac
}
panne_solution() {
    case "$1" in
        api)     echo "Une règle du Security Group de l'API a disparu : « api in tcp 10.0.1.0/24 8080 ». Preuve : REJECT SG-api-in dans les Flow Logs (sg-api.log), pour 10.0.1.x -> 10.0.2.10:8080." ;;
        bastion) echo "La règle 100 de la NACL de la zone admin (SSH depuis 203.0.113.50) a disparu. Preuve : REJECT NACL-admin-in-* dans router.log pour 203.0.113.50 -> 10.0.4.10:22." ;;
        bdd)     echo "La règle out 100 de la NACL de la zone données (réponses vers 10.0.2.0/24, ports 1024-65535) a disparu. La requête de l'API arrive, mais la RÉPONSE est bloquée : la NACL est stateless. Preuve : REJECT NACL-data-out-* de 10.0.3.10:5432 vers un port éphémère de 10.0.2.10." ;;
        site)    echo "La règle de sortie du Security Group du répartiteur (lb out tcp 10.0.1.0/24 80) a disparu : il ne joint plus aucun pod, ses contrôles de santé échouent et il répond 503. Preuve : REJECT SG-lb-out dans sg-lb.log, pods DOWN dans labctl pods." ;;
        nat)     echo "La traduction SNAT de la NAT Gateway pour la zone applicative a disparu : les paquets sortent avec l'IP privée 10.0.2.10 et la réponse ne revient jamais. Aucun REJECT : c'est une panne silencieuse, visible seulement dans la table nat du routeur (labctl status) et par l'ACCEPT sans réponse dans router.log." ;;
        ips)     echo "La chaîne TP4-IPS du routeur est vide : Suricata tourne mais ne reçoit plus aucun paquet. Preuve : labctl status (IDS/IPS désactivé alors que le conteneur ips tourne), aucune alerte dans labctl alertes." ;;
    esac
}
cmd_panne() {
    local nom=${1:-}
    if [ -z "$nom" ] || ! [[ " $PANNES " == *" $nom "* ]]; then
        echo "${B}Pannes disponibles${N} (labctl panne <nom>, puis labctl diagnostic, puis labctl reparer)"
        local p; for p in $PANNES; do printf '  %-8s %s\n' "$p" "$(panne_symptome "$p")"; done
        [ -z "$nom" ] && return 0 || return 2
    fi
    reset_quiet          # une seule panne à la fois
    case "$nom" in
        api)     dx sg-api "iptables -S SG-in | grep -- '--dport 8080' | sed 's/^-A /-D /' | while read -r r; do eval iptables \$r; done" ;;
        bastion) dx router "iptables -S NACL-admin-in | grep 'nacl-admin-in-100' | sed 's/^-A /-D /' | while read -r r; do eval iptables \$r; done" ;;
        bdd)     dx router "iptables -S NACL-data-out | grep 'nacl-data-out-100' | sed 's/^-A /-D /' | while read -r r; do eval iptables \$r; done" ;;
        site)    dx sg-lb "iptables -S SG-out | grep -- '--dport 80' | sed 's/^-A /-D /' | while read -r r; do eval iptables \$r; done" ;;
        nat)     dx router "iptables -t nat -S TP4-POST | grep -- '-s 10.0.2.0/24' | sed 's/^-A /-D /' | while read -r r; do eval iptables -t nat \$r; done; conntrack -F 2>/dev/null; true" ;;
        ips)     dx router "iptables -t mangle -F TP4-IPS" ;;
    esac
    echo "$nom" > "$RAPPORT_DIR/.panne" 2>/dev/null
    echo "${R}${B}Panne « $nom » provoquée.${N}"
    echo "Symptôme signalé par les utilisateurs : ${B}$(panne_symptome "$nom")${N}"
    echo
    echo "À vous : trouvez la cause. Outils : ${C}labctl diagnostic${N}, ${C}labctl flowlogs 30 REJECT${N}, ${C}labctl status${N}, ${C}labctl pods${N}."
    echo "Réparer : ${C}labctl reparer${N} (réapplique la configuration, comme un « terraform apply »)."
}
cmd_reparer() {
    local p=""; [ -f "$RAPPORT_DIR/.panne" ] && p=$(cat "$RAPPORT_DIR/.panne")
    reset_quiet
    if [ -n "$p" ]; then
        echo "${G}${B}Panne « $p » réparée${N} : configuration réappliquée depuis config/."
        echo "Cause : $(panne_solution "$p")"
    else
        echo "${G}Configuration réappliquée depuis config/.${N}"
    fi
}

# --- labctl diagnostic : vérifie chaque maillon et donne des pistes ---------------
DIAG_KO=0
diag() {   # diag "Libellé" OK|KO "détail" ["piste"]
    if [ "$2" = OK ]; then
        printf '  %s✔%s %s %s\n' "$G" "$N" "$(pad "$1" 44)" "${D}$3${N}"; md "- ✔ **$1** : $3"
    else
        DIAG_KO=$((DIAG_KO + 1))
        printf '  %s✘ %s%s %s\n' "$R$B" "$(pad "$1" 44)" "$N" "$3"; md "- ✘ **$1** : $3"
        [ -n "${4:-}" ] && { echo "      ${Y}Piste :${N} $4"; md "  - Piste : $4"; }
    fi
}
# Règles attendues (config/) et règles actives (iptables) d'un Security Group
sg_ecart() {
    local sg=$1 attendu actif
    attendu=$(tr -d '\r' < "$CONF_DIR/sg.rules" | grep -v '^[[:space:]]*#' | awk -v n="$sg" '$1 == n' | wc -l)
    actif=$(dx "sg-$sg" "iptables -S SG-in; iptables -S SG-out" 2>/dev/null | grep -c -- '-j ACCEPT')
    [ "$attendu" = "$actif" ] || echo "sg-$sg : $actif règle(s) active(s) pour $attendu dans config/sg.rules"
}
nacl_ecart() {
    local z s attendu actif out=""
    for z in public app data admin; do
        for s in in out; do
            attendu=$(tr -d '\r' < "$CONF_DIR/nacl.rules" | grep -v '^[[:space:]]*#' | awk -v z="$z" -v s="$s" '$1 == z && $2 == s' | wc -l)
            actif=$(echo "$NACL_S" | grep -- "-A NACL-$z-$s " | grep -c -- '--comment nacl-[a-z]*-[a-z]*-[0-9][0-9]* -j')
            [ "$attendu" = "$actif" ] || out="$out NACL-$z-$s : $actif règle(s) active(s) pour $attendu dans config/nacl.rules ;"
        done
    done
    echo "${out%;}"
}

cmd_diagnostic() {
    MD="$RAPPORT_DIR/diagnostic.md"; : > "$MD"
    title "Diagnostic du lab"
    DIAG_KO=0
    local c manque="" code out up total ecarts e liste n=0

    md "## Conteneurs"; md ""
    liste="router ips fail2ban lb sg-lb web sg-web api sg-api db sg-db bastion sg-bastion autoscaler
           poste-admin attaquant visiteurs site-externe acces-pc evebox"
    docker inspect "$(ctr console)" >/dev/null 2>&1 && liste="$liste console"
    for c in $liste; do
        n=$((n + 1))
        [ "$(docker inspect -f '{{.State.Running}}' "$(ctr "$c")" 2>/dev/null)" = true ] || manque="$manque $c"
    done
    if [ -z "$manque" ]; then diag "Conteneurs du lab" OK "$n conteneurs démarrés (+ $(( $(nb_pods) - 1 )) pod(s) ajouté(s))"
    else diag "Conteneurs du lab" KO "arrêtés ou absents :$manque" "docker compose up -d (puis docker compose logs <service> si l'un redémarre en boucle)"; fi

    md ""; md "## Chaîne applicative"; md ""
    code=$(dx visiteurs "curl -s -o /dev/null -w '%{http_code}' -m 5 http://203.0.113.10/" 2>/dev/null)
    up=$(lb_serveurs | awk '$2 == "UP"' | wc -l); total=$(nb_pods)
    case "$code" in
        200) diag "Site public (Internet -> 203.0.113.10)" OK "HTTP 200" ;;
        503) diag "Site public (Internet -> 203.0.113.10)" KO "HTTP 503 : le répartiteur n'a aucun pod en bonne santé" "labctl pods (pods DOWN ?) puis labctl flowlogs 20 SG-lb : le répartiteur joint-il les pods ?" ;;
        *)   diag "Site public (Internet -> 203.0.113.10)" KO "aucune réponse (code ${code:-?})" "labctl flowlogs 20 REJECT : NACL publique, IGW (labctl status), IP bannie (labctl bans) ?" ;;
    esac
    if [ "$up" -ge 1 ] && [ "$up" -ge "$total" ]; then diag "Répartiteur -> pods web" OK "$up pod(s) UP sur $total"
    else diag "Répartiteur -> pods web" KO "$up pod(s) UP sur $total dans le répartiteur" "contrôle de santé GET /sante en échec : Security Group du répartiteur (sortie) ou des pods (entrée) ?"; fi
    out=$(dx visiteurs "curl -s -m 8 -w ' %{http_code}' http://203.0.113.10/api/commandes" 2>/dev/null)
    if echo "$out" | grep -q 'client'; then diag "Chaîne web -> API -> BDD" OK "/api/commandes répond"
    else diag "Chaîne web -> API -> BDD" KO "/api/commandes : HTTP ${out##* }" "le web joint-il l'API (8080) ? l'API joint-elle la BDD (5432) ? labctl flowlogs 30 REJECT"; fi
    if dx api "nc -z -w 3 10.0.3.10 5432" >/dev/null 2>&1; then diag "API -> PostgreSQL 5432" OK "connexion établie"
    else diag "API -> PostgreSQL 5432" KO "connexion impossible" "regardez les REJECT des deux sens : la NACL est stateless, la réponse doit aussi être autorisée"; fi

    md ""; md "## Administration et sorties"; md ""
    if dx poste-admin "nc -z -w 3 203.0.113.40 22" >/dev/null 2>&1; then diag "Poste admin -> bastion SSH" OK "203.0.113.40:22 joignable"
    else diag "Poste admin -> bastion SSH" KO "203.0.113.40:22 injoignable" "labctl flowlogs 20 '10.0.4.10:22' : NACL admin ou SG du bastion ?"; fi
    if dx api "curl -sf -m 4 http://203.0.113.80/ | grep -q 203.0.113.254" >/dev/null 2>&1; then diag "API -> Internet (NAT Gateway)" OK "sortie vue comme 203.0.113.254"
    else diag "API -> Internet (NAT Gateway)" KO "pas de réponse du site externe" "flux ACCEPT sans réponse ? vérifiez la table nat du routeur (labctl status : SNAT de 10.0.2.0/24)"; fi

    md ""; md "## Sécurité"; md ""
    ids_detect
    if [ "$IPS_ACTIF" != off ]; then diag "IDS/IPS Suricata" OK "$(ids_libelle)"
    elif [ "$(docker inspect -f '{{.State.Running}}' "$(ctr ips)" 2>/dev/null)" = true ]; then
        diag "IDS/IPS Suricata" KO "le conteneur tourne mais la chaîne TP4-IPS du routeur est vide : aucun paquet inspecté" "labctl status (section IDS/IPS) ; réparer : labctl reparer"
    else diag "IDS/IPS Suricata" KO "conteneur ips arrêté" "docker compose logs ips"; fi
    if f2b ping >/dev/null 2>&1; then
        local b; b=$(f2b_bannies | paste -sd' ' -)
        diag "Fail2ban" OK "actif, IP bannies : ${b:-aucune}"
    else diag "Fail2ban" KO "ne répond pas" "docker compose logs fail2ban"; fi

    md ""; md "## Configuration appliquée = configuration voulue ?"; md ""
    NACL_S=$(dx router "iptables -S" 2>/dev/null)
    ecarts=""
    for c in lb web api db bastion; do e=$(sg_ecart "$c"); [ -n "$e" ] && ecarts="$ecarts $e ;"; done
    e=$(nacl_ecart); [ -n "$e" ] && ecarts="$ecarts $e"
    [ -z "$(dx router "iptables -t nat -S TP4-POST" 2>/dev/null | grep -- '-s 10.0.2.0/24')" ] && ecarts="$ecarts NAT Gateway : pas de SNAT pour 10.0.2.0/24 ;"
    ecarts=$(echo "$ecarts" | sed 's/^ *//; s/[ ;]*$//; s/ *; */ ; /g')
    if [ -z "$ecarts" ]; then diag "Règles actives = config/" OK "Security Groups, NACL et NAT conformes aux fichiers"
    else diag "Règles actives = config/" KO "$ecarts" "quelqu'un a modifié les règles à la main : labctl reparer les réapplique depuis config/"; fi

    md ""; md "## Refus des 3 dernières minutes (Flow Logs)"; md ""
    local refus coupure; coupure=$(date -u -d '-3 min' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)
    refus=$(cmd_flowlogs 2000 2>/dev/null | awk -v c="$coupure" '$1 >= c' | grep -E "REJECT|DROP" | grep -v "FAIL2BAN" |
        awk '{ src = ""; dst = ""
               for (j = 1; j <= NF; j++) if ($j == "->") { src = $(j-1); dst = $(j+1) }
               sub(/:[0-9]+$/, "", src)
               if (match(dst, /:[0-9]+$/) && substr(dst, RSTART + 1) + 0 >= 1024) dst = substr(dst, 1, RSTART) "(port éphémère)"
               k = $NF "  " src " -> " dst; n[k]++ } END { for (k in n) printf "%4d x  %s\n", n[k], k }' | sort -rn | head -n 6)
    echo; echo "  ${B}Refus des 3 dernières minutes (Flow Logs), les plus fréquents${N}"
    if [ -n "$refus" ]; then echo "$refus" | sed "s/^/    /"; md '```'; md "$refus"; md '```'
    else echo "    ${D}aucun${N}"; md "_aucun_"; fi

    echo
    if [ "$DIAG_KO" -eq 0 ]; then echo "  ${G}${B}Aucun problème détecté.${N}"; md ""; md "**Aucun problème détecté.**"
    else echo "  ${R}${B}$DIAG_KO problème(s) détecté(s).${N} Réparer : labctl reparer"; md ""; md "**$DIAG_KO problème(s) détecté(s).**"; fi
    [ -f "$RAPPORT_DIR/.panne" ] && echo "  ${D}(une panne d'exercice est en cours : labctl reparer pour l'annuler)${N}"
    echo "  Résumé : rapport/diagnostic.md"
}

# =============================================================================
# PARCOURS COMPLET (automatisation) : tout enchaîner et produire une synthèse
# =============================================================================
cmd_parcours() {
    local f="$RAPPORT_DIR/parcours-complet.md" debut etape t0 rc res lignes=""
    debut=$(date +%s)
    echo "${B}Parcours complet du TP 4${N} ${D}(diagnostic, tests, attaques, scénarios, montée en charge : 7 minutes environ)${N}"
    for etape in "diagnostic" "test" "attaque tout" "scenario tous" "charge 150 40"; do
        echo; echo "${C}${B}======== labctl $etape ========${N}"
        t0=$(date +%s)
        # shellcheck disable=SC2086
        ( bash "$0" $etape ); rc=$?
        res="terminé"; [ $rc -eq 0 ] || res="erreur (code $rc)"
        case "$etape" in
            test) res=$(grep -oE '\*\*[0-9]+ / [0-9]+ tests conformes\*\*' "$RAPPORT_DIR/resultats-tests.md" | tr -d '*') ;;
            diagnostic) res=$(grep -oE '\*\*(Aucun problème détecté|[0-9]+ problème\(s\) détecté\(s\))' "$RAPPORT_DIR/diagnostic.md" | tr -d '*') ;;
            charge*) res=$(grep -oE "jusqu'à \*\*[0-9]+ pods\*\*" "$RAPPORT_DIR/charge-autoscaling.md" | tr -d '*') ;;
        esac
        lignes="$lignes| labctl $etape | $res | $(( $(date +%s) - t0 )) s |"$'\n'
    done
    {
        echo "# TP 4 - Parcours complet"
        echo
        echo "- Date : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
        echo "- Durée totale : $(( ($(date +%s) - debut) / 60 )) min $(( ($(date +%s) - debut) % 60 )) s"
        echo
        echo "| Étape | Résultat | Durée |"
        echo "|-------|----------|-------|"
        printf '%s' "$lignes"
        echo
        echo "Rapports détaillés dans ce dossier : diagnostic.md, resultats-tests.md, attaque-*.md, scenario-*.md, charge-autoscaling.md."
    } > "$f"
    echo; echo "${B}Synthèse${N}"; printf '%s' "$lignes" | sed 's/^| /  /; s/ |$//; s/ | /  :  /g'
    echo "Rapport : rapport/parcours-complet.md"
}

case "${1:-aide}" in
    test)      cmd_test ;;
    flowlogs)  shift; cmd_flowlogs "$@" ;;
    reset)     reset_quiet; echo "Configuration réappliquée depuis config/." ;;
    status)    cmd_status ;;
    scenario)
        case "${2:-}" in
            permissif)  scen_permissif ;;
            routage)    scen_routage ;;
            visibilite) scen_visibilite ;;
            stateless)  scen_stateless ;;
            tous)       scen_permissif; scen_routage; scen_visibilite; scen_stateless ;;
            *) echo "scénarios : permissif | routage | visibilite | stateless | tous"; exit 2 ;;
        esac ;;
    attaque)
        case "${2:-}" in
            scan)    atk_scan ;;
            web)     atk_web ;;
            bastion) atk_bastion ;;
            bdd)     atk_bdd ;;
            lateral) atk_lateral ;;
            tout)    atk_scan; atk_web; atk_bastion; atk_bdd; atk_lateral ;;
            *) echo "attaques : scan | web | bastion | bdd | lateral | tout"; exit 2 ;;
        esac ;;
    ids)       cmd_ids_live ;;
    alertes)   shift; cmd_alertes "$@" ;;
    bans)      cmd_bans ;;
    debannir)  shift; cmd_debannir "$@" ;;
    charge)    shift; cmd_charge "$@" ;;
    pods)      cmd_pods ;;
    panne)     shift; cmd_panne "$@" ;;
    diagnostic) cmd_diagnostic ;;
    reparer)   cmd_reparer ;;
    parcours)  cmd_parcours ;;
    *) awk 'NR > 2 && /^# =====/ { exit } NR > 2 { sub(/^# ?/, ""); print }' "$0" ;;
esac
