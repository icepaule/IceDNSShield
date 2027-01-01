#!/usr/bin/env python3
"""Verlaessliche CT-Sperren als Attribute in ein Tagesereignis im eigenen MISP (nur eigene Organisation).
Verlaesslich = Klasse 'block' UND (vorgetaeuschte Domain oder Punycode-Doppelgaenger oder zwei Koederwoerter).
--dry zeigt nur an, was angelegt wuerde.
MISP_URL, MISP_KEY_FILE bzw. MISP_KEY, MISP_VERIFY=0 bei selbstsigniertem Zertifikat."""
import datetime, json, os, ssl, sys, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ct_config  # noqa: E402,F401
import ct_watch as c  # noqa: E402

MISP = os.environ.get("MISP_URL", "").rstrip("/")
HITS = os.path.join(c.STATE_DIR, "treffer.jsonl")
SENT = os.environ.get("CT_MISP_STATE", "/var/lib/icednsshield-ct-misp.json")
CTX = ssl.create_default_context()
if os.environ.get("MISP_VERIFY", "1") == "0":
    CTX.check_hostname, CTX.verify_mode = False, ssl.CERT_NONE


def key():
    return os.environ.get("MISP_KEY") or open(os.environ["MISP_KEY_FILE"]).read().strip()


def api(path, body=None):
    req = urllib.request.Request(MISP + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": key(), "Accept": "application/json", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
        return json.load(r)


def reliable(h):
    if h["class"] != "block" or c.under(h["host"], "invalid"):
        return False
    lures = {m.group(0) for m in c.LURES.finditer(h["host"])}
    puny = any(p.startswith("xn--") for p in h["host"].split("."))
    # VPN-Tricks ('cache.netflix.com.x') und Testabfragen sind kein belegtes Phishing
    if h["host"].startswith("cache.") or "notexists" in h["host"]:
        return False
    # vorgetaeuschte Domain zaehlt nur mit .com/.de davor: 'vodafone-pt.com' kann echt sein
    fake = h["method"] == "domain-vorgetaeuscht" and any(
        x in h["host"] for d in c.BRANDS.get(h["brand"], [h["brand"]]) if d.endswith((".com", ".de"))
        for x in (d + ".", d.replace(".", "-") + "."))
    return fake or (h["method"] == "doppelgaenger" and puny) or len(lures) >= 2


def main():
    if not MISP and "--dry" not in sys.argv:
        return
    try:
        sent = json.load(open(SENT))
    except (OSError, ValueError):
        sent = {}
    new = {}
    with open(HITS) as f:
        for line in f:
            try:
                h = json.loads(line)["ctw"]
            except (ValueError, KeyError):
                continue
            if reliable(h) and h["host"] not in sent:
                new[h["host"]] = h
    if "--dry" in sys.argv:
        print(len(new), "neu:", *sorted(new), sep="\n  ")
        return
    if not new:
        return
    today = datetime.date.today().isoformat()
    title = f"CT-Watch: Marken-Nachahmungen mit frischem Zertifikat {today}"
    found = api("/events/restSearch", {"returnFormat": "json", "eventinfo": title, "metadata": True}).get("response", [])
    if found:
        event = found[0]["Event"]["id"]
    else:
        event = api("/events/add", {"Event": {"info": title, "date": today, "distribution": "0", "threat_level_id": "3", "analysis": "1"}})["Event"]["id"]
        api("/tags/attachTagToObject", {"uuid": api(f"/events/view/{event}")["Event"]["uuid"], "tag": "tlp:amber"})
    for host, h in new.items():
        try:
            api(f"/attributes/add/{event}", {"type": "hostname", "category": "Network activity", "value": host, "to_ids": True, "distribution": "5",
                                              "comment": f"CT-Watch: {h['brand']}, {h['method']}, Aussteller {h['issuer']}, Zertifikat ab {h['cert_not_before']}"})
        except urllib.error.HTTPError as e:
            if e.code != 403:        # 403 = steht schon drin oder Warnliste
                raise
        sent[host] = today
    api(f"/events/publish/{event}", {})      # ohne Mailversand; misp-ioc-sync nimmt nur veroeffentlichte
    with open(SENT, "w") as f:
        json.dump(sent, f)
    print(f"{datetime.datetime.now():%F %T} Ereignis {event}: {len(new)} Attribute")


if __name__ == "__main__":
    main()
