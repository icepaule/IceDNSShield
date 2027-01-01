#!/bin/sh
# Installiert den CT-Waechter auf Debian/Ubuntu. Aufruf als root im Repo:  sh ct/install.sh [--wazuh-agent]
set -eu
[ "$(id -u)" = 0 ] || { echo "Bitte als root ausfuehren"; exit 1; }
cd "$(dirname "$0")/.."
export DEBIAN_FRONTEND=noninteractive
{ /usr/bin/python3 -c 'import cryptography' 2>/dev/null && [ -d /etc/cron.d ]; } || { apt-get update -qq && apt-get install -y -qq python3 python3-cryptography ca-certificates cron >/dev/null; }
id icednsct >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin icednsct
install -d -m 755 /opt/icednsshield-ct
install -m 644 ct/ct_watch.py ct/ct_config.py ct/ct_mail.py ct/ct_misp.py ct/brands.json /opt/icednsshield-ct/
install -d -o icednsct -g icednsct -m 755 /var/lib/icednsshield-ct /var/lib/icednsshield-ct/feed
[ -f /etc/icednsshield-ct.env ] || install -m 600 ct/icednsshield-ct.env.example /etc/icednsshield-ct.env
cat > /etc/cron.d/icednsshield-ct <<'CRON'
# Mail und MISP tun nichts, solange sie nicht konfiguriert sind
*/15 * * * * root /usr/bin/python3 -I /opt/icednsshield-ct/ct_mail.py >>/var/log/icednsshield-ct-cron.log 2>&1
10 * * * * root /usr/bin/python3 -I /opt/icednsshield-ct/ct_misp.py >>/var/log/icednsshield-ct-cron.log 2>&1
CRON
if [ "${1:-}" = "--wazuh-agent" ] && ! grep -q icednsshield-ct/treffer /var/ossec/etc/ossec.conf; then
  cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-ct
  cat >> /var/ossec/etc/ossec.conf <<'XML'
<ossec_config><localfile><log_format>json</log_format><location>/var/lib/icednsshield-ct/treffer.jsonl</location></localfile></ossec_config>
XML
  command -v systemctl >/dev/null && systemctl restart wazuh-agent
fi
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
  install -m 644 systemd/icednsshield-ct.service /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable icednsshield-ct
  echo "Naechste Schritte: /etc/icednsshield-ct.env anpassen, dann  systemctl restart icednsshield-ct"
else
  echo "Kein systemd: Dienst selbst starten (ct/ct_watch.py)"
fi
