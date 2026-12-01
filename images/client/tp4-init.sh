#!/bin/sh
# Génère, au premier démarrage uniquement :
#   - la paire de clés SSH du poste admin (privée -> poste admin, publique -> serveurs)
#   - le mot de passe PostgreSQL (partagé entre la BDD et l'API, jamais dans le dépôt)
set -e
if [ ! -f /keys-priv/id_ed25519 ]; then
    ssh-keygen -q -t ed25519 -N '' -C tp4-admin -f /keys-priv/id_ed25519
    echo "clé SSH du poste admin générée"
fi
cp /keys-priv/id_ed25519.pub /keys-pub/id_ed25519.pub
chmod 600 /keys-priv/id_ed25519
chmod 644 /keys-pub/id_ed25519.pub

if [ ! -s /secrets/db_password ]; then
    head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24 > /secrets/db_password
    echo "secret PostgreSQL généré"
fi
chmod 444 /secrets/db_password
echo "initialisation terminée"
