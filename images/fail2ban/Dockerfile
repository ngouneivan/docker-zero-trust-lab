# Image Fail2ban : bannit sur le routeur les IP signalées par l'IDS/IPS
FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends fail2ban iptables \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/fail2ban/jail.d/*.conf
COPY fail2ban/entrypoint.sh /usr/local/bin/f2b-entrypoint
RUN sed -i 's/\r$//' /usr/local/bin/f2b-entrypoint && chmod +x /usr/local/bin/f2b-entrypoint
ENTRYPOINT ["/usr/local/bin/f2b-entrypoint"]
