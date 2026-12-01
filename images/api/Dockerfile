# API (zone applicative) : Python + pg8000 (client PostgreSQL pur Python)
FROM python:3.12-alpine
RUN apk add --no-cache openssh-server netcat-openbsd curl su-exec \
 && pip install --no-cache-dir "pg8000>=1.30,<2" \
 && adduser -D -H -s /sbin/nologin app
COPY common/ssh-setup.sh /usr/local/bin/ssh-setup.sh
COPY api/app.py /app/app.py
COPY api/entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/ssh-setup.sh /entrypoint.sh && chmod +x /usr/local/bin/ssh-setup.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
