#!/bin/bash
# Runs inside each lab agent container before wazuh-control start.
# Creates the files that the lab ossec.conf monitors.
set -e

# Fake auth and web access logs read by logcollector (log_format syslog)
mkdir -p /var/log/lab
touch /var/log/lab/auth.log /var/log/lab/access.log

# FIM directory (realtime) with a couple of baseline files
mkdir -p /lab/fim
[ -f /lab/fim/app.conf ] || printf 'listen_port=8080\ndebug=false\n' > /lab/fim/app.conf
[ -f /lab/fim/legacy.cfg ] || echo 'mode=legacy' > /lab/fim/legacy.cfg
[ -f /lab/fim/authorized_keys ] || echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILabKeyOnlyForTheWazuhLab lab@lab' > /lab/fim/authorized_keys

# Web root and root's SSH keys (realtime FIM, stage 1b scenarios)
mkdir -p /var/www/html
[ -f /var/www/html/index.html ] || printf '<html><body>%s</body></html>\n' "$HOSTNAME" > /var/www/html/index.html
mkdir -p -m 700 /root/.ssh
[ -f /root/.ssh/authorized_keys ] || echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILabAdminKeyForTheWazuhLab admin@lab' > /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys

# Rootcheck bait: a hidden file under /dev is reported as a host anomaly
touch /dev/.lab-hidden-bait

# Fingerprint of the lab config this container started with; `lab.sh up` restarts
# an agent whose fingerprint differs from lab/config/agent (config is copied at start).
mkdir -p /var/lib/lab
cat /wazuh-config-mount/etc/ossec.conf /entrypoint-scripts/*.sh | sha256sum | cut -d' ' -f1 > /var/lib/lab/config.sha256

# Re-use the existing registration (key exported from the manager by lab.sh up),
# so a recreated container keeps its agent id instead of enrolling as a duplicate.
key="/lab-keys/${HOSTNAME:-$(cat /etc/hostname)}.key"
if [ -s "$key" ] && [ ! -s /var/ossec/etc/client.keys ]; then
  cp "$key" /var/ossec/etc/client.keys
  chown root:wazuh /var/ossec/etc/client.keys
  chmod 640 /var/ossec/etc/client.keys
fi
