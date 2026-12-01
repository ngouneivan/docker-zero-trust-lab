#!/bin/sh
set -e
/usr/local/bin/ssh-setup.sh
# L'API tourne avec un utilisateur non privilégié
exec su-exec app python3 /app/app.py
