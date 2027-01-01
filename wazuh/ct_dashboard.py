#!/usr/bin/env python3
"""Legt das Dashboard 'ct-watch' in Wazuh an (ueberschreibt nur diese Objekte).
Aufruf: INDEXER_PASSWORD=... DASHBOARD_URL=https://wazuh.lan python3 ct_dashboard.py
Eigene Abschnitte je Gruppe (CT_GROUP_<NAME> der Konfiguration):
  CT_ENV=/etc/icednsshield-ct.env CT_DASHBOARD_GROUPS="firma:Firmen-Domains" ..."""
import json, os, requests, urllib3
urllib3.disable_warnings()
D = os.environ.get("DASHBOARD_URL", "https://wazuh.lan").rstrip("/")
s = requests.Session(); s.verify = os.environ.get("TLS_VERIFY", "0") != "0"
s.auth = (os.environ.get("INDEXER_USER", "admin"), os.environ["INDEXER_PASSWORD"]); s.headers["osd-xsrf"] = "true"
CONF = {}
if os.environ.get("CT_ENV"):
    CONF = dict(l.split("=", 1) for l in open(os.environ["CT_ENV"]).read().split("\n") if "=" in l and not l.startswith("#"))
GROUPS = [g.split(":", 1) for g in os.environ.get("CT_DASHBOARD_GROUPS", "").split(",") if ":" in g]
NOT_GROUPS = "".join(f" and not data.ctw.group:{g}" for g, _ in GROUPS)
W, T = "wazuh-alerts-*", "adguard-threats-*"
CT = "data.integration:ct-watch"
objs = [{"type": "index-pattern", "id": T, "references": [], "attributes": {"title": T, "timeFieldName": "@timestamp"}}]
searches = set()
def ref(ip): return [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": ip}]
def src(q): return {"searchSourceJSON": json.dumps({"query": {"query": q, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}
def vis(i, title, typ, params, aggs=(), ip=None, q=""):
    objs.append({"type": "visualization", "id": i, "references": ref(ip) if ip else [], "attributes": {"title": title, "uiStateJSON": "{}", "version": 1,
        "kibanaSavedObjectMeta": src(q) if ip else {"searchSourceJSON": "{}"},
        "visState": json.dumps({"title": title, "type": typ, "params": params, "aggs": list(aggs)})}})
COUNT = {"id": "1", "type": "count", "schema": "metric", "params": {}}
def terms(i, field, n, schema, label):
    return {"id": i, "type": "terms", "schema": schema, "params": {"field": field, "size": n, "order": "desc", "orderBy": "1", "customLabel": label}}
def metric(i, title, q, ip=W):
    vis(i, title, "metric", {"metric": {"style": {"fontSize": 40}, "labels": {"show": True}, "colorsRange": [{"from": 0, "to": 1000000000}]}},
        [dict(COUNT, params={"customLabel": title})], ip, q)
def pie(i, title, field, q):
    vis(i, title, "pie", {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True, "labels": {"show": False}},
        [COUNT, terms("2", field, 12, "segment", title)], W, q)
def table(i, title, cols, q, ip=W, n=50):
    vis(i, title, "table", {"perPage": 10, "showPartialRows": False, "showTotal": False},
        [COUNT] + [terms(str(k + 2), f, n if k == 0 else 3, "bucket", l) for k, (f, l) in enumerate(cols)], ip, q)
def search(i, title, cols, q):
    searches.add(i)
    objs.append({"type": "search", "id": i, "references": ref(W), "attributes": {"title": title, "columns": cols, "sort": [["timestamp", "desc"]], "version": 1, "kibanaSavedObjectMeta": src(q)}})

vis("ct-info", "Hinweis", "markdown", {"fontSize": 12, "markdown":
    "**Certificate Transparency** - nur Zertifikate, die hoechstens 24 Stunden alt sind. *Gesperrt* = Marke plus Koeder oder vorgetaeuschte Domain "
    "(steht in AdGuard). *Verdacht* = unscharfe Treffer (Tippfehler, Doppelgaenger-Zeichen, Marke im Namen), nur zur Pruefung. "
    "**Suche** oben: `data.ctw.host:*paket*`, `data.ctw.brand:sparkasse`, `data.ctw.method:tippfehler`."})
metric("ct-block", "Gesperrte Phishing-Kandidaten", f"{CT} and data.ctw.class:block")
metric("ct-watch", "Verdachtsfaelle", f"{CT} and data.ctw.class:watch")
metric("ct-own-fake", "Nachahmungen eigener Domains", f"{CT} and data.ctw.own:true and not data.ctw.class:eigene")
metric("ct-own", "Zertifikate eigener Domains", f"{CT} and data.ctw.class:eigene")
metric("ct-hit", "Anfragen aus dem Netz auf gesperrte", 'list:"IceDNSShield CT"', T)
vis("ct-time", "Treffer im Zeitverlauf", "histogram", {"type": "histogram", "addTooltip": True, "addLegend": True, "legendPosition": "right", "grid": {},
    "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True, "scale": {"type": "linear"}, "labels": {"show": True, "filter": True}}],
    "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True, "scale": {"type": "linear"}, "labels": {"show": True}, "title": {"text": "Treffer"}}],
    "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"id": "1", "label": "Count"}, "valueAxis": "ValueAxis-1"}]},
    [COUNT, {"id": "2", "type": "date_histogram", "schema": "segment", "params": {"field": "timestamp", "interval": "auto", "min_doc_count": 1, "extended_bounds": {}}},
     terms("3", "data.ctw.class", 5, "group", "Klasse")], W, CT)
pie("ct-brand", "Nachgeahmte Marke", "data.ctw.brand", f"{CT} and not data.ctw.class:eigene")
pie("ct-method", "Erkennungsart", "data.ctw.method", f"{CT} and not data.ctw.class:eigene")
pie("ct-issuer", "Aussteller", "data.ctw.issuer", f"{CT} and not data.ctw.class:eigene")
table("ct-tld", "Endungen", [("data.ctw.tld", "Endung")], f"{CT} and not data.ctw.class:eigene")
table("ct-dom", "Haeufigste Domains", [("data.ctw.domain", "Domain"), ("data.ctw.brand", "Marke")], f"{CT} and not data.ctw.class:eigene")
table("ct-own-tab", "Eigene Domains: Zertifikate und Aussteller", [("data.ctw.host", "Host"), ("data.ctw.issuer", "Aussteller")], f"{CT} and data.ctw.class:eigene{NOT_GROUPS}")
cols = ["data.ctw.host", "data.ctw.brand", "data.ctw.method", "data.ctw.issuer", "data.ctw.cert_not_before"]
search("ct-own-s", "Nachahmungen eigener Domains", cols, f"{CT} and data.ctw.own:true and not data.ctw.class:eigene")
search("ct-block-s", "Gesperrte Phishing-Kandidaten", cols, f"{CT} and data.ctw.class:block")
search("ct-watch-s", "Verdachtsfaelle (unscharfe Suche)", cols, f"{CT} and data.ctw.class:watch")

layout = [("ct-info", 0, 0, 48, 4), ("ct-block", 0, 4, 10, 7), ("ct-watch", 10, 4, 10, 7), ("ct-own-fake", 20, 4, 10, 7), ("ct-own", 30, 4, 9, 7), ("ct-hit", 39, 4, 9, 7),
    ("ct-time", 0, 11, 48, 12), ("ct-block-s", 0, 23, 48, 16), ("ct-own-s", 0, 39, 30, 12), ("ct-own-tab", 30, 39, 18, 12),
    ("ct-brand", 0, 51, 16, 14), ("ct-method", 16, 51, 16, 14), ("ct-issuer", 32, 51, 16, 14), ("ct-dom", 0, 65, 32, 18), ("ct-tld", 32, 65, 16, 18), ("ct-watch-s", 0, 83, 48, 20)]
# je Gruppe: dritte Tabelle neben den eigenen Domains, darunter Domainliste und alle Ereignisse
if GROUPS:
    g_rows, y = [], 39
    for k, (g, label) in enumerate(GROUPS):
        table(f"ct-grp-{g}", f"{label}: Zertifikate und Treffer", [("data.ctw.host", "Host"), ("data.ctw.class", "Klasse")], f"{CT} and data.ctw.group:{g}")
        doms = sorted(x.strip() for x in CONF.get(f"CT_GROUP_{g.upper()}", "").split(",") if x.strip())
        vis(f"ct-grp-{g}-list", f"{label}: ueberwacht ({len(doms)})", "markdown", {"fontSize": 10, "markdown": "  \n".join(doms) or "keine Domains in CT_ENV"})
        search(f"ct-grp-{g}-s", f"{label}: Ereignisse", cols, f"{CT} and data.ctw.group:{g}")
    shift = 16 * len(GROUPS)
    layout = [(p, x, ly + shift if ly > 39 else ly, w, h) for p, x, ly, w, h in layout if p not in ("ct-own-s", "ct-own-tab")]
    layout += [("ct-own-s", 0, 39, 16, 12), ("ct-own-tab", 16, 39, 16, 12), (f"ct-grp-{GROUPS[0][0]}", 32, 39, 16, 12)]
    y = 51
    for k, (g, label) in enumerate(GROUPS):
        layout += [(f"ct-grp-{g}-list", 0, y, 12, 16), (f"ct-grp-{g}-s", 12, y, 36, 16)]
        if k:
            layout[-1] = (f"ct-grp-{g}-s", 12, y, 20, 16); layout.append((f"ct-grp-{g}", 32, y, 16, 16))
        y += 16
panels, refs = [], []
for n, (p, x, y, w, h) in enumerate(layout):
    panels.append({"version": "7.9.3", "panelIndex": str(n), "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(n)}, "embeddableConfig": {}, "panelRefName": f"panel_{n}"})
    refs.append({"name": f"panel_{n}", "type": "search" if p in searches else "visualization", "id": p})
objs.append({"type": "dashboard", "id": "ct-watch", "references": refs, "attributes": {"title": "CT-Watch Phishing", "version": 1, "panelsJSON": json.dumps(panels),
    "optionsJSON": json.dumps({"useMargins": True}), "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}})
r = s.post(D + "/api/saved_objects/_import?overwrite=true", files={"file": ("d.ndjson", "\n".join(json.dumps(o) for o in objs))}, timeout=120)
print(r.status_code, r.text[:600])

# Wazuh merkt sich die Felder des Index: neue Felder (data.ctw.*) erst nach dem Auffrischen sichtbar
p = s.get(D + "/api/saved_objects/index-pattern/" + W, timeout=60); p.raise_for_status()
f = s.get(D + "/api/index_patterns/_fields_for_wildcard", params={"pattern": W, "meta_fields": ["_source", "_id", "_type", "_index", "_score"]}, timeout=120)
f.raise_for_status()
fields = f.json()["fields"]
old = {x["name"] for x in json.loads(p.json()["attributes"].get("fields") or "[]")}
new = {x["name"] for x in fields}
if not {"data.ctw.host", "data.ctw.class"} <= new:
    print("Noch keine CT-Ereignisse im Index: Skript spaeter erneut starten")
elif old - new:
    print(f"Feldliste nicht angefasst, {len(old - new)} bekannte Felder wuerden fehlen: in der Oberflaeche auffrischen")
else:
    r = s.put(D + "/api/saved_objects/index-pattern/" + W, json={"attributes": {"fields": json.dumps(fields)}}, timeout=120)
    print("Feldliste aufgefrischt", r.status_code, len(old), "->", len(new))
