# CT-Waechter in einer Laborumgebung aufbauen

## Voraussetzungen
* Debian 12/13 oder Ubuntu 22.04+, 1 vCPU, 1 GB RAM
* Ausgehend HTTPS zu `www.gstatic.com` und `storage.googleapis.com` bzw. den Log-Adressen der Log-Liste (direkt oder per `https_proxy`)
* Datenmenge: rund **75 GB Download am Tag**, vorher mit dem Netzbetrieb klaeren
* Optional: Wazuh (Manager + Agent), Mailrelay, MISP, AdGuard Home

## 1. Installieren
```sh
git clone https://github.com/icepaule/IceDNSShield.git && cd IceDNSShield
sudo sh ct/install.sh            # mit --wazuh-agent, wenn der Agent lokal laeuft
sudo editor /etc/icednsshield-ct.env
sudo systemctl restart icednsshield-ct && journalctl -fu icednsshield-ct
```
Mindestens setzen: `CT_OWN_DOMAINS` oder `CT_GROUP_<NAME>`.

## 2. Wazuh
```sh
cp wazuh/ct_watch_rules.xml /var/ossec/etc/rules/ && /var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
INDEXER_PASSWORD=... DASHBOARD_URL=https://wazuh.lan CT_ENV=/etc/icednsshield-ct.env \
  CT_DASHBOARD_GROUPS="firma:Firmen-Domains" python3 wazuh/ct_dashboard.py
```
Das Dashboard-Skript nach dem ersten Treffer erneut starten, damit die Feldliste die neuen Felder kennt.

## 3. Mail je Gruppe
`CT_MAIL_TO_FIRMA`, `CT_MAIL_FROM`, `CT_SMTP_*` setzen. Vorschau ohne Versand:
`sudo python3 -I /opt/icednsshield-ct/ct_mail.py --dry`

## 4. MISP
`MISP_URL` und `MISP_KEY` setzen. Nur starke Treffer, Verteilung "nur eigene Organisation".
Hat das MISP automatische Sperr-Abnehmer, wirken die Eintraege dort. Vorschau: `ct_misp.py --dry`

## Grenzen
Nur die Logs der gewaehlten Betreiber (`CT_OPERATORS`), nur Zertifikate bis 24 h Alter, Treffer sind heuristisch.

## AdGuard-Sperrliste (optional)
Der Wächter liefert selbst nichts per HTTP aus. `FEED_DIR/ct-fresh.txt` über einen Webserver bereitstellen und die Adresse als
`CT_FEED_URL` eintragen. Liegt `FEED_DIR` außerhalb von `/var/lib/icednsshield-ct`, braucht der Dienst dafür ein Drop-in mit
`ReadWritePaths=<Verzeichnis>`.
