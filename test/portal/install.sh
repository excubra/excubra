#!/bin/bash
# Runs inside the machine of test/portal/run.sh: installs the portal as chapter
# "Einrichten" of docs/de/09-customer-portal.md says, and puts a server beside it.
#   install.sh <the key the portal has to know>
set -euo pipefail
useradd --system --home /var/lib/excubra-portal --shell /usr/sbin/nologin excubra
install -d -m 0755 /opt/excubra/bin
install -m 0755 /w/rel/excubra_0.90.1 /opt/excubra/bin/excubra
install -d -m 0750 -g excubra /etc/excubra
( umask 077; head -c 32 /dev/urandom | base64 > /etc/excubra/secret.key )
chown root:excubra /etc/excubra/secret.key && chmod 0640 /etc/excubra/secret.key
install -m 0644 /w/tls.crt /etc/excubra/tls.crt
install -m 0640 -g excubra /w/tls.key /etc/excubra/tls.key
cp /w/tls.crt /usr/local/share/ca-certificates/portal-test.crt
update-ca-certificates >/dev/null 2>&1
cat > /etc/excubra/portal.env <<EOF
EXCUBRA_PORTAL_URL=https://portal.test
EXCUBRA_PORTAL_KEY=$1
EXCUBRA_PORTAL_TLS=files
EXCUBRA_PORTAL_CERT=/etc/excubra/tls.crt
EXCUBRA_PORTAL_CERT_KEY=/etc/excubra/tls.key
EXCUBRA_SECRET_KEY_FILE=/etc/excubra/secret.key
EOF

cp -r /w/data /srv/data
cp /w/rel/excubra_0.90.2 /srv/excubra
cat > /srv/server.env <<EOF
EXCUBRA_DATA_DIR=/srv/data
EXCUBRA_INGEST_LISTEN=127.0.0.1:18443
EXCUBRA_INGEST_PUBLIC_HOST=localhost:18443
EXCUBRA_OVERLAY_LISTEN=127.0.0.1:18080
EXCUBRA_SELF_UPDATE=off
EXCUBRA_RELEASE_CATALOG=off
EXCUBRA_FEEDS=off
EXCUBRA_VULNS=off
EXCUBRA_BLOCKLIST=off
EOF

install -m 0644 /w/excubra-portal.service /etc/systemd/system/excubra-portal.service
systemctl daemon-reload
# the releases over https, with what the image has: openssl's own little web server
systemd-run -q --unit test-releases --working-directory /w/rel \
  openssl s_server -quiet -accept 127.0.0.1:8444 -cert /etc/excubra/tls.crt -key /etc/excubra/tls.key -WWW
systemd-run -q --unit test-server /srv/excubra server run --env-file /srv/server.env
systemctl enable -q --now excubra-portal
