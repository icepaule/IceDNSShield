# IceDNSShield

DNS-Abwehr fürs eigene Netz: Threat Intelligence wird zur Sperre, Sperren werden erklärt, und Freischaltungen gibt der Admin per Mail frei.

## Einblicke

### Freischaltung in vier Schritten
![Freischaltung in vier Schritten](docs/img/freischaltung.png)

Aufgenommen mit dem Code aus diesem Repo, mit Beispieldaten und nachgestelltem AdGuard.

### DNS-Dashboard in Wazuh
![DNS-Dashboard in Wazuh](docs/img/adguard-dns.png)

Aus meinem Heimnetz, Gerätenamen unkenntlich. Deine Fassung kann in Details abweichen.

## Datenfluss

```mermaid
flowchart TB
  subgraph Quellen
    MISP[(MISP)]
  end
  subgraph Blockseiten-Server
    SY[misp_ioc_sync.py]
    FEED[/misp-domains.txt<br/>misp-ips.txt/]
    BP[blockpage.py]
    PEND[(pending.json<br/>nur Token-Hash)]
    AS[adguard_sync.py]
  end
  AG[AdGuard Home]
  FW[Firewall]
  MAIL[Mailserver]
  ADM((Admin))
  CL((Gerät))
  subgraph Wazuh
    IDX[(Indexer)]
    RULES[Regeln] 
    DASH[Dashboards]
  end
  MISP -->|"IOCs mit to_ids"| SY
  SY --> FEED
  FEED -->|Domain-Liste| AG
  FEED -->|IP-Liste| FW
  CL -->|DNS-Anfrage| AG
  AG -->|"gesperrt: IP der Blockseite"| CL
  CL -->|"HTTP(S)"| BP
  BP -->|Sperrgrund abfragen| AG
  BP -->|speichert Anfrage| PEND
  BP -->|SMTP| MAIL --> ADM
  ADM -->|Link bestätigen| BP
  BP -->|"Regel @@"| AG
  AG -->|Anfrageprotokoll| AS
  AS -->|Dokumente| IDX
  AS -->|"Treffer als JSON-Log"| RULES
  IDX --> DASH
  RULES --> DASH
```

Anfragen landen im Indexer. Nur Sicherheitstreffer gehen zusätzlich als Ereignis an die Wazuh-Regeln.

## Bausteine
- **Blockseite** (`blockpage/`): zeigt statt eines Fehlers, warum eine Domain gesperrt ist, mit Knopf „Freischaltung anfragen“
- **MISP-Abgleich** (`misp/`): IOCs aus MISP als AdGuard-Filterliste und IP-Liste (z. B. für pfBlockerNG)
- **Wazuh** (`wazuh/`): DNS-Anfragen in den Indexer, Regeln für Schad- und MISP-Domains, Dashboards

```mermaid
flowchart LR
  MISP -->|IOC-Abgleich| AG[AdGuard Home]
  C[Gerät] -->|DNS-Anfrage| AG
  AG -->|gesperrt| BP[Blockseite]
  BP -->|Mail mit Freigabe-Link| A[Admin]
  A -->|bestätigt| BP
  BP -->|Ausnahmeregel| AG
  AG -->|Anfrageprotokoll| W[Wazuh]
```

## Freischaltung

```mermaid
sequenceDiagram
  participant N as Nutzer
  participant B as Blockseite
  participant M as Admin (Mail)
  participant G as AdGuard Home
  N->>B: Freischaltung anfragen (mit Begründung)
  B->>M: Mail mit Link, 7 Tage gültig
  M->>B: Link öffnen (nur LAN/VPN)
  B-->>M: Details, „nur Host“ oder „mit Subdomains“
  M->>B: bestätigen
  B->>G: Ausnahmeregel anlegen und Wirkung prüfen
```

## Einrichtung
1. In AdGuard Home den Sperrmodus „Benutzerdefinierte IP“ auf den Server mit der Blockseite setzen.
2. Code nach `/opt/icednsshield` kopieren, `icednsshield.env.example` nach `/etc/icednsshield.env` (Rechte 600) und ausfüllen.
3. `systemd/icednsshield-blockpage.service` aktivieren, `apache/icednsshield.conf` einbinden.
4. MISP-Abgleich per Timer: `python3 misp/misp_ioc_sync.py`
5. Wazuh: Regeln nach `/var/ossec/etc/rules/`, dann `wazuh/adguard_sync.py --setup`, danach regelmäßig ohne Argument. `LIST_CATEGORIES` ordnet Filterlisten-IDs den Kategorien zu, z. B. `{"1700000001": "misp"}`.

## Sicherheit
- Der Freigabe-Link ist ein Einmal-Token; gespeichert wird nur dessen Hash. Wer die Mail lesen kann, kann freigeben, deshalb Seite nur im LAN/VPN anbieten.
- Der Link nutzt in der Vorgabe HTTP. Wo möglich, `APPROVE_BASE` auf HTTPS setzen.
- Anfragen sind begrenzt (je Gerät und Adresse alle 30 Minuten, 20 pro Stunde gesamt).
- HTTPS-Seiten zeigen vor der Blockseite eine Zertifikatswarnung; das ist bei DNS-Sperren so.

## Lizenz
MIT
