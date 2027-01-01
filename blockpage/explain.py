"""Verstaendlicher Grund fuer die Blockseite: fragt AdGuard nach der greifenden Regel und
ergaenzt Details aus den CT-Treffern bzw. aus MISP."""
import glob, gzip, json, os, ssl, urllib.parse, urllib.request
from datetime import datetime

HITS = os.environ.get("CT_HITS", "/var/lib/icednsshield-ct/treffer.jsonl*")
MISP = os.environ.get("MISP_URL", "").rstrip("/")   # leer = ohne MISP-Details
LISTS = [   # (Teil des Listennamens, Erklaerung); erster Treffer gilt
    ("PhishTank", "Gemeldete Phishing-Seite: Sie soll Zugangsdaten oder Zahlungsdaten abgreifen."),
    ("Phishing", "Bekannte Phishing-Seite: Sie soll Zugangsdaten oder Zahlungsdaten abgreifen."),
    ("Scam", "Bekannte Betrugsseite (Fake-Shop, Abofalle o. Ä.)."),
    ("URLHaus", "Adresse, über die Schadsoftware verteilt wird."),
    ("Threat Intelligence", "Bekannte Schad-, Phishing- oder Steuerungsadresse (Threat-Intelligence-Liste)."),
    ("Badware Hoster", "Hoster, der häufig für Schadsoftware und Betrug genutzt wird."),
    ("Abused TLD", "Adress-Endung, die überwiegend für Betrug und Schadsoftware genutzt wird."),
    ("DynDNS", "Dynamische DNS-Adresse, häufig von Schadsoftware genutzt."),
    ("NoCoin", "Krypto-Mining im Browser."),
    ("Bypass", "Dienst zum Umgehen des Netzfilters (verschlüsseltes DNS, VPN, Proxy, Tor)."),
    ("Rebind", "Schutz vor DNS-Rebinding (Angriff auf Geräte im Heimnetz)."),
    ("Pop-Up", "Werbe- oder Pop-up-Netzwerk, oft mit gefälschten Warnmeldungen."),
    ("Popup", "Werbe- oder Pop-up-Netzwerk, oft mit gefälschten Warnmeldungen."),
    ("Tracker", "Tracking: sammelt Nutzungsdaten."),
    ("AdGuard DNS", "Werbung oder Tracking."),
    ("AdAway", "Werbung oder Tracking."),
]
METHODS = {"domain-vorgetaeuscht": "gibt vor, die echte Domain zu sein", "doppelgaenger": "nutzt zum Verwechseln ähnliche Zeichen",
           "tippfehler": "ist ein Vertipper der echten Adresse", "wort": "trägt den Markennamen zusammen mit einem Köderwort"}


def readable(domain):
    """Punycode so, wie der Browser es zeigen wuerde."""
    try:
        return ".".join(p.encode().decode("idna") if p.startswith("xn--") else p for p in domain.split("."))
    except UnicodeError:
        return domain


def ct_hit(domain, hits=None):
    for path in sorted(glob.glob(hits or HITS)):
        try:
            with (gzip.open if path.endswith(".gz") else open)(path, "rt") as f:
                for line in f:
                    if f'"{domain}"' not in line:
                        continue
                    h = json.loads(line)["ctw"]
                    if h["host"] == domain and h["class"] != "eigene":
                        return h
        except (OSError, ValueError, KeyError):
            continue


def misp_note(domain):
    if not MISP:
        return "", ""
    ctx = ssl.create_default_context()
    if os.environ.get("MISP_VERIFY", "1") == "0":
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        req = urllib.request.Request(MISP + "/attributes/restSearch",
                                     json.dumps({"returnFormat": "json", "value": domain, "includeEventUuid": True, "limit": 1}).encode(),
                                     {"Authorization": os.environ.get("MISP_KEY", ""), "Accept": "application/json",
                                      "Content-Type": "application/json"})
        with urllib.request.urlopen(req, context=ctx, timeout=6) as r:
            a = json.load(r)["response"]["Attribute"][0]
        return a.get("Event", {}).get("info", ""), a.get("comment", "")
    except (OSError, ValueError, KeyError, IndexError):
        return "", ""


def ct_text(h):
    brand = h["brand"].split(".")[0] if "." in h["brand"] else h["brand"]
    born = datetime.fromisoformat(h["cert_not_before"]).astimezone().strftime("%d.%m.%Y %H:%M")
    return (f"Phishing-Verdacht: Die Adresse ahmt „{brand}“ nach und {METHODS.get(h['method'], 'fällt durch ihren Namen auf')}. "
            f"Ihr Zertifikat war neu (ausgestellt {born} von {h['issuer']}). Bitte dort nichts eingeben.")


def explain(domain, adguard_call):
    """-> {reason, rule, filterlist} oder None, wenn AdGuard die Domain nicht (mehr) sperrt."""
    domain = domain.lower().rstrip(".")
    try:
        check = adguard_call("/control/filtering/check_host?" + urllib.parse.urlencode({"name": domain}))
        if not check.get("reason", "").startswith("Filtered"):
            return None
        rules = check.get("rules") or [{}]
        rule, fid = rules[0].get("text", ""), rules[0].get("filter_list_id", 0)
        names = {f["id"]: f["name"] for f in adguard_call("/control/filtering/status").get("filters") or []}
    except Exception:
        return None
    name = "Eigene Sperrregel" if not fid else names.get(fid, f"Liste {fid}")
    hit = ct_hit(domain)
    if name == "IceDNSShield CT" or name == "MISP Home IOC Feed" and hit:
        reason = ct_text(hit) if hit else ("Phishing-Verdacht: Die Adresse ahmt eine bekannte Marke nach und hatte ein "
                                           "höchstens 24 Stunden altes Zertifikat. Bitte dort nichts eingeben.")
    elif name == "MISP Home IOC Feed":
        event, comment = misp_note(domain)
        reason = "Als schädlich gemeldete Adresse in unserer Bedrohungsdatenbank (MISP)."
        if event:
            reason += f" Ereignis: {event[:120]}." + (f" Hinweis: {comment[:160]}" if comment else "")
    elif name == "Eigene Sperrregel":
        reason = "Von Hand gesperrt (eigene Regel des Netzwerkadministrators)."
    else:
        reason = next((text for key, text in LISTS if key.lower() in name.lower()), f"Steht auf der Sperrliste „{name}“.")
    shown = readable(domain)
    if shown != domain:
        reason += f" Im Browser sieht die Adresse wie „{shown}“ aus."
    return {"reason": reason, "rule": rule or "-", "filterlist": name}
