# Image de l'IDS/IPS : Suricata (paquet Ubuntu 24.04) + règles Emerging Threats Open
FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends suricata suricata-update iptables ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Règles Emerging Threats Open, téléchargées une fois à la construction (un
# fichier par catégorie). Sans Internet, l'image se construit quand même et
# seules les règles du TP (config/ids/tp4.rules) sont chargées.
RUN mkdir -p /var/lib/suricata/rules; \
    suricata-update --no-merge --no-test --no-reload || true; \
    n=$(cat /var/lib/suricata/rules/emerging-*.rules 2>/dev/null | grep -c '^alert'); \
    if [ "${n:-0}" -gt 0 ]; then echo "Règles ET Open : $n règles actives"; \
    else echo "ATTENTION : règles ET Open non téléchargées, seules les règles du TP seront chargées"; fi

COPY ips/entrypoint.sh /usr/local/bin/ips-entrypoint
RUN sed -i 's/\r$//' /usr/local/bin/ips-entrypoint && chmod +x /usr/local/bin/ips-entrypoint
ENTRYPOINT ["/usr/local/bin/ips-entrypoint"]
