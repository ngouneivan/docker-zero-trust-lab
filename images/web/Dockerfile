# Serveur web (zone publique) : nginx + reverse proxy vers l'API
FROM nginx:1.27-alpine
RUN apk add --no-cache openssh-server netcat-openbsd curl
COPY common/ssh-setup.sh /usr/local/bin/ssh-setup.sh
COPY web/nginx.conf /etc/nginx/conf.d/default.conf
COPY web/html/ /usr/share/nginx/html/
COPY web/entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/ssh-setup.sh /entrypoint.sh && chmod +x /usr/local/bin/ssh-setup.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
