#!/usr/bin/env python3
"""Mailt neue Treffer einer Gruppe (Nachahmungen, nicht die eigenen Zertifikate) an deren Empfaenger.
CT_MAIL_TO_<GRUPPE>=adresse[,adresse]  - ohne Empfaenger passiert nichts. --dry zeigt die Mails nur an.
Hostnamen werden entschaerft (example[.]com), damit nichts anklickbar ist und Filter nicht anschlagen."""
import csv, datetime, io, json, os, smtplib, ssl, sys
from email.message import EmailMessage
from html import escape

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ct_config  # noqa: E402,F401
import ct_watch as c  # noqa: E402

HITS = os.path.join(c.STATE_DIR, "treffer.jsonl")
SENT = os.environ.get("CT_MAIL_STATE", "/var/lib/icednsshield-ct-mail.json")
COLS = ["Zeit (UTC)", "Stufe", "Klasse", "Host", "Geschuetzte Domain", "Erkennung", "Aussteller", "Zertifikat ab"]


def level(h):
    """wie die Wazuh-Regeln 100501-100506"""
    if h["class"] == "block":
        return 12
    return 12 if h["method"] in ("tippfehler", "doppelgaenger") else 7


def defang(host):
    return host.replace(".", "[.]")


def row(t, h):
    return [t[:19].replace("T", " "), level(h), h["class"], defang(h["host"]), defang(h["brand"]),
            h["method"], h["issuer"], h["cert_not_before"][:16].replace("T", " ")]


def message(group, rows, to):
    m = EmailMessage()
    m["From"], m["To"] = os.environ.get("CT_MAIL_FROM", "ct-watch@localhost"), to
    m["Subject"] = f"CT-Watch {group.upper()}: {len(rows)} neue Treffer (hoechste Stufe {max(r[1] for r in rows)})"
    dash = os.environ.get("CT_DASHBOARD_URL", "")
    intro = ("Neue Zertifikate, die eine ueberwachte Domain nachahmen oder ihren Namen tragen. "
             "Heuristischer Treffer, die Seiten wurden nicht aufgerufen.")
    link = f"Wazuh-Dashboard: {dash} (Suche: data.ctw.group:{group})" if dash else ""
    m.set_content("\n".join([intro, link, ""] + [" | ".join(str(x) for x in r) for r in rows]))
    cells = lambda tag, r: "".join(f'<{tag} style="border:1px solid #ccc;padding:4px 8px;text-align:left">{escape(str(x))}</{tag}>' for x in r)
    m.add_alternative(f"<p>{escape(intro)}</p><p>{escape(link)}</p>"
                      f'<table style="border-collapse:collapse;font:13px sans-serif"><tr>{cells("th", COLS)}</tr>'
                      + "".join(f"<tr>{cells('td', r)}</tr>" for r in rows) + "</table>", subtype="html")
    out = io.StringIO()
    w = csv.writer(out, delimiter=";")
    w.writerow(COLS)
    # Zellen, die Tabellenprogramme als Formel lesen wuerden, entschaerfen
    w.writerows([("'" + x) if isinstance(x, str) and x[:1] in "=+-@" else x for x in r] for r in rows)
    m.add_attachment(out.getvalue().encode("utf-8-sig"), maintype="text", subtype="csv", filename=f"ct-watch-{group}.csv")
    return m


def send(m):
    host, mode = os.environ["CT_SMTP_HOST"], os.environ.get("CT_SMTP_MODE", "starttls")
    port = int(os.environ.get("CT_SMTP_PORT", {"ssl": 465, "starttls": 587, "plain": 25}[mode]))
    ctx = ssl.create_default_context()
    if os.environ.get("CT_SMTP_VERIFY", "1") == "0":
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with (smtplib.SMTP_SSL(host, port, timeout=30, context=ctx) if mode == "ssl" else smtplib.SMTP(host, port, timeout=30)) as s:
        if mode == "starttls":
            s.starttls(context=ctx)
        if os.environ.get("CT_SMTP_USER"):
            s.login(os.environ["CT_SMTP_USER"], os.environ["CT_SMTP_PASSWORD"])
        s.send_message(m)


def main():
    to = {k[len("CT_MAIL_TO_"):].lower(): v for k, v in os.environ.items() if k.startswith("CT_MAIL_TO_") and v}
    if not to:
        return
    try:
        sent = json.load(open(SENT))
    except (OSError, ValueError):
        sent = {}
    new = {g: {} for g in to}
    files = [HITS + ".1", HITS]             # .1: direkt nach der Rotation nichts verlieren
    for path in files:
        if not os.path.exists(path):
            continue
        with open(path) as f:
            for line in f:
                try:
                    e = json.loads(line)
                    h = e["ctw"]
                except (ValueError, KeyError):
                    continue
                group = c.GROUPS.get(h["brand"], "eigene" if h["brand"] in c.OWN else "marke")
                # erneut bewerten: Ausnahmen (CT_ALLOW) und verbesserte Regeln gelten auch fuer alte Zeilen
                if group in new and h["class"] != "eigene" and f"{group} {h['host']}" not in sent \
                        and c.matcher().classify(h["host"]):
                    new[group][h["host"]] = row(e["@timestamp"], h)
    failed = []
    for group, hits in new.items():
        if not hits:
            continue
        m = message(group, sorted(hits.values(), key=lambda r: (-r[1], r[3])), to[group])
        if "--dry" in sys.argv:
            print(m["To"], "|", m["Subject"], "\n", m.get_body(("plain",)).get_content())
            continue
        try:
            send(m)                         # Fehler: naechster Lauf versucht es erneut
        except (OSError, smtplib.SMTPException) as e:
            failed.append(f"{group}: {e}")  # die anderen Gruppen trotzdem bedienen
            continue
        today = datetime.date.today().isoformat()
        sent.update({f"{group} {host}": today for host in hits})
        with open(SENT, "w") as f:
            json.dump(sent, f)
        print(f"{datetime.datetime.now():%F %T} Mail {group}: {len(hits)} Treffer")

    if failed:
        sys.exit(f"{datetime.datetime.now():%F %T} Mailversand fehlgeschlagen - " + "; ".join(failed))


if __name__ == "__main__":
    main()
