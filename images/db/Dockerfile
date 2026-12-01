# Base de données (zone données) : PostgreSQL 16
FROM postgres:16-alpine
RUN apk add --no-cache openssh-server netcat-openbsd
COPY common/ssh-setup.sh /usr/local/bin/ssh-setup.sh
COPY db/init.sql /docker-entrypoint-initdb.d/01-init.sql
COPY db/entrypoint.sh /tp4-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/ssh-setup.sh /tp4-entrypoint.sh && chmod +x /usr/local/bin/ssh-setup.sh /tp4-entrypoint.sh
ENTRYPOINT ["/tp4-entrypoint.sh"]
CMD ["postgres"]
