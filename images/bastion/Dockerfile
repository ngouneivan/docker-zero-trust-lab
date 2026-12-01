# Bastion (zone administration) : seul point d'entrée SSH vers les machines
FROM alpine:3.20
RUN apk add --no-cache openssh-server netcat-openbsd
COPY common/ssh-setup.sh /usr/local/bin/ssh-setup.sh
RUN sed -i 's/\r$//' /usr/local/bin/ssh-setup.sh && chmod +x /usr/local/bin/ssh-setup.sh
ENV SSH_FORWARDING=yes SSH_FOREGROUND=1
ENTRYPOINT ["/usr/local/bin/ssh-setup.sh"]
