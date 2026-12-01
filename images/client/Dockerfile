# Postes « Internet » : poste admin, attaquant, visiteurs (charge) et initialisation des secrets
FROM alpine:3.20
RUN apk add --no-cache openssh-client netcat-openbsd curl nmap iproute2 bash python3
COPY client/ssh_config /root/.ssh/config
COPY client/tp4-init.sh /usr/local/bin/tp4-init
COPY client/charge.py /usr/local/bin/charge
RUN sed -i 's/\r$//' /root/.ssh/config /usr/local/bin/tp4-init /usr/local/bin/charge \
 && chmod 600 /root/.ssh/config && chmod +x /usr/local/bin/tp4-init /usr/local/bin/charge
