#!/bin/sh
# Prépare un serveur SSH durci : utilisateur « ops », clé publique uniquement,
# pas de root, pas de mot de passe.
#   SSH_FORWARDING=yes  : autorise le rebond (ProxyJump) - bastion uniquement
#   SSH_FOREGROUND=1    : sshd au premier plan (processus principal du conteneur)
set -e

if ! id ops >/dev/null 2>&1; then
    adduser -D -s /bin/sh ops
    echo 'ops:*' | chpasswd -e          # compte déverrouillé, sans mot de passe utilisable
fi
mkdir -p /home/ops/.ssh
cp /keys/id_ed25519.pub /home/ops/.ssh/authorized_keys
chown -R ops:ops /home/ops/.ssh
chmod 700 /home/ops/.ssh
chmod 600 /home/ops/.ssh/authorized_keys

ssh-keygen -A >/dev/null

cat > /etc/ssh/sshd_tp4.conf <<EOF
Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers ops
AllowTcpForwarding ${SSH_FORWARDING:-no}
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
MaxAuthTries 3
LoginGraceTime 20
EOF

if [ "${SSH_FOREGROUND:-0}" = 1 ]; then
    exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_tp4.conf
else
    /usr/sbin/sshd -f /etc/ssh/sshd_tp4.conf
fi
