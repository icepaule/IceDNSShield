#!/usr/bin/env python3
"""AdGuard-Querylog -> Wazuh-Indexer + Sicherheitstreffer als Wazuh-Events.
'sync.py --setup' legt Index-Vorlagen und Loeschregeln an.
Indizes: adguard-queries-* (14 Tage), adguard-threats-* und adguard-stats-* (90 Tage)."""
import os, sys, json, re, time, hashlib, fcntl, requests, urllib3
from datetime import datetime, timedelta, timezone
urllib3.disable_warnings()

ES = os.environ.get("INDEXER_URL", "https://wazuh.lan:9200").rstrip("/")
AG = os.environ.get("ADGUARD_URL", "http://adguard.lan").rstrip("/")
STATE, EVENTS = "/var/lib/adguard-wazuh/state.json", "/var/log/adguard-wazuh/events.json"
BACKFILL_H, OVERLAP_S, DEDUPE_S, DISK_STOP = 48, 120, 3600, 95
# AdGuard filter_list_id -> Kategorie (misp, malware, phishing, umgehung, hoster, richtlinie).
# Die IDs sind je Installation verschieden: GET /control/filtering/status
LISTS = {int(k): v for k, v in json.loads(os.environ.get("LIST_CATEGORIES", "{}")).items()}
LISTS.setdefault(0, "eigene")
THREAT = ("misp", "malware", "phishing", "umgehung")
FIXED_NAMES = json.loads(os.environ.get("FIXED_NAMES", "{}"))  # {"IP": "Anzeigename"}

es = requests.Session(); es.verify = os.environ.get("TLS_VERIFY", "0") != "0"; es.auth = (os.environ.get("INDEXER_USER", "admin"), os.environ["INDEXER_PASSWORD"])


def ok(r):
    if r.status_code >= 300:
        sys.exit(f"HTTP {r.status_code} {r.request.method} {r.url}: {r.text[:500]}")
    return r


def setup():
    kw, long_, date = {"type": "keyword"}, {"type": "long"}, {"type": "date"}
    base = {f: kw for f in ("client_ip", "client_name", "domain", "qtype", "action", "category", "list", "rule", "status", "dim")}
    props = dict(base, **{"@timestamp": date, "cached": {"type": "boolean"}, "elapsed_ms": {"type": "float"}, "count": long_})
    for name, days in (("queries", 14), ("threats", 90), ("stats", 90)):
        ok(es.put(f"{ES}/_index_template/adguard-{name}", json={"index_patterns": [f"adguard-{name}-*"], "priority": 100,
            "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0, "codec": "best_compression"},
                         "mappings": {"dynamic": False, "properties": props}}}, timeout=60))
        pid = f"adguard-{name}"
        if es.get(f"{ES}/_plugins/_ism/policies/{pid}", timeout=30).status_code == 404:
            ok(es.put(f"{ES}/_plugins/_ism/policies/{pid}", json={"policy": {
                "description": f"adguard {name}: nach {days} Tagen loeschen", "default_state": "hot",
                "states": [{"name": "hot", "actions": [], "transitions": [{"state_name": "weg", "conditions": {"min_index_age": f"{days}d"}}]},
                           {"name": "weg", "actions": [{"delete": {}}], "transitions": []}],
                "ism_template": [{"index_patterns": [f"adguard-{name}-*"], "priority": 100}]}}, timeout=60))
    print("Vorlagen und Loeschregeln angelegt")


def parse(ts):
    """RFC3339 mit Nanosekunden -> aware datetime"""
    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", ts).replace("Z", "+00:00")).astimezone(timezone.utc)


def bulk(lines):
    for i in range(0, len(lines), 4000):
        r = ok(es.post(f"{ES}/_bulk", data=("\n".join(lines[i:i + 4000]) + "\n").encode(),
                       headers={"Content-Type": "application/x-ndjson"}, timeout=300)).json()
        if r["errors"]:
            sys.exit("bulk-Fehler: " + json.dumps([x for x in r["items"] if x["index"].get("error")][:2])[:600])


def doc(e, names, listnames):
    reason = e.get("reason", "")
    action = "blocked" if reason.startswith("Filtered") else "rewritten" if reason.startswith("Rewrite") else "allowed"
    rules = e.get("rules") or []
    fid = rules[0].get("filter_list_id", 0) if rules else None
    cat, lst = "", ""
    if action == "blocked":
        if reason == "FilteredSafeBrowsing":
            cat, lst = "malware", "AdGuard Safe Browsing"
        elif reason == "FilteredParental":
            cat, lst = "richtlinie", "AdGuard Jugendschutz"
        else:
            fid = fid or 0
            cat, lst = LISTS.get(fid, "werbung"), listnames.get(fid, "Eigene Regeln" if fid == 0 else str(fid))
    ip = e.get("client", "")
    ag_name = (e.get("client_info") or {}).get("name", "")
    name = FIXED_NAMES.get(ip) or names.get(ip) or (ag_name if not re.match(r"^[\d-]+$", ag_name) else "") or ip
    q = e.get("question") or {}
    return {"@timestamp": parse(e["time"]).isoformat(), "client_ip": ip, "client_name": name, "domain": q.get("name", ""),
            "qtype": q.get("type", ""), "action": action, "category": cat, "list": lst,
            "rule": rules[0].get("text", "") if rules else "", "status": e.get("status", ""),
            "cached": bool(e.get("cached")), "elapsed_ms": float(e.get("elapsedMs") or 0)}


def rollup(since):
    """Stundenwerte je Client und je Domain aus den Rohdaten neu berechnen (ueberschreibt dieselben IDs)."""
    start = since.replace(minute=0, second=0, microsecond=0)
    dims = {"client": ("client_ip", "client_name", "action", "category"), "domain": ("domain", "action", "category", "list")}
    for dim, fields in dims.items():
        after = None
        while True:
            comp = {"size": 3000, "sources": [{"h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"}}}] +
                    [{f: {"terms": {"field": f}}} for f in fields]}
            if after:
                comp["after"] = after
            a = ok(es.post(f"{ES}/adguard-queries-*/_search", json={"size": 0, "query": {"range": {"@timestamp": {"gte": start.isoformat()}}},
                           "aggs": {"c": {"composite": comp}}}, timeout=300)).json()["aggregations"]["c"]
            lines = []
            for b in a["buckets"]:
                k = b["key"]; t = datetime.fromtimestamp(k.pop("h") / 1000, timezone.utc)
                d = dict(k, dim=dim, count=b["doc_count"], **{"@timestamp": t.isoformat()})
                i = hashlib.sha1(json.dumps([dim, t.isoformat()] + [k[f] for f in fields]).encode()).hexdigest()
                y, w, _ = t.isocalendar()
                lines.append(json.dumps({"index": {"_index": f"adguard-stats-{y}.w{w:02d}", "_id": i}}) + "\n" + json.dumps(d))
            if lines:
                bulk(lines)
            after = a.get("after_key")
            if not after:
                break


def main():
    lock = open("/var/lib/adguard-wazuh/lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return
    disk = int(ok(es.get(f"{ES}/_cat/allocation?format=json", timeout=30)).json()[0]["disk.percent"])
    if disk >= DISK_STOP:
        sys.exit(f"Indexer-Platte zu {disk}% voll - nichts geschrieben")
    state = json.load(open(STATE)) if os.path.exists(STATE) else {}
    first = "last" not in state
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=BACKFILL_H) if first else parse(state["last"]) - timedelta(seconds=OVERLAP_S)
    ag = requests.Session()
    ok(ag.post(f"{AG}/control/login", json={"name": os.environ.get("ADGUARD_USER", "admin"), "password": os.environ["ADGUARD_PASSWORD"]}, timeout=30))
    listnames = {f["id"]: f["name"] for f in ok(ag.get(f"{AG}/control/filtering/status", timeout=30)).json()["filters"]}
    names = {}
    sent = {k: v for k, v in state.get("sent", {}).items() if time.time() - v < DEDUPE_S}
    older, newest, total, events = "", None, 0, []
    while True:
        r = ok(ag.get(f"{AG}/control/querylog", params={"limit": 2000, "older_than": older}, timeout=180)).json()
        data = r.get("data") or []
        lines = []
        for e in data:
            t = parse(e["time"])
            if t < since:
                continue
            d = doc(e, names, listnames)
            newest = max(newest or t, t)
            i = hashlib.sha1("|".join((e["time"], d["client_ip"], d["domain"], d["qtype"])).encode()).hexdigest()
            day = t.strftime("%Y.%m.%d")
            for kind in ("queries", "threats") if d["category"] in THREAT else ("queries",):
                lines.append(json.dumps({"index": {"_index": f"adguard-{kind}-{day}", "_id": i}}) + "\n" + json.dumps(d))
            total += 1
            # Alarme nur im laufenden Betrieb: beim Nachladen haette Wazuh den falschen Zeitstempel
            key = f'{d["client_ip"]}|{d["domain"]}'
            if not first and d["category"] in THREAT and key not in sent:
                sent[key] = time.time()
                events.append({"integration": "adguard", "ag": {k: d[k] for k in ("client_ip", "client_name", "domain", "category", "list", "qtype")}
                               | {"query_time": d["@timestamp"]}})
        if lines:
            bulk(lines)
        older = r.get("oldest") or ""
        if not data or not older or parse(older) < since:
            break
        time.sleep(0.5)  # schont kleine AdGuard-Hosts
    if events:
        with open(EVENTS, "a") as f:
            f.write("".join(json.dumps(x) + "\n" for x in reversed(events)))
    if total:
        ok(es.post(f"{ES}/adguard-queries-*/_refresh", timeout=120))
        rollup(since)
        state["last"] = newest.isoformat()
    state["sent"] = sent
    with open(STATE + ".tmp", "w") as f:
        json.dump(state, f)
    os.replace(STATE + ".tmp", STATE)
    print(f"uebertragen {total}, Alarme {len(events)}, Indexer-Platte {disk}%")


if __name__ == "__main__":
    setup() if "--setup" in sys.argv else main()
