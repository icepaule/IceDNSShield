#!/usr/bin/env python3
"""Legt die Dashboards 'adguard-dns' und 'cyber-lagebild' an (ueberschreibt nur diese Objekte, GUI-Aenderungen daran gehen verloren).
Aufruf: INDEXER_PASSWORD=... DASHBOARD_URL=https://wazuh.lan python3 adguard_dashboard.py"""
import os, sys, json, requests, urllib3
urllib3.disable_warnings()
D = os.environ.get("DASHBOARD_URL", "https://wazuh.lan").rstrip("/")
s = requests.Session(); s.verify = False; s.auth = (os.environ.get("INDEXER_USER", "admin"), os.environ["INDEXER_PASSWORD"])
s.headers.update({"osd-xsrf": "true"})
Q, T, S = "adguard-queries-*", "adguard-threats-*", "adguard-stats-*"
W, V = "wazuh-alerts-*", "wazuh-states-vulnerabilities-*"
objs = [{"type": "index-pattern", "id": i, "references": [], "attributes": {"title": i, "timeFieldName": "@timestamp"}} for i in (Q, T, S)]
def ref(ip): return [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": ip}]
def src(query):
    return {"searchSourceJSON": json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}
def vis(i, title, typ, params, aggs=(), ip=None, query=""):
    objs.append({"type": "visualization", "id": i, "references": ref(ip) if ip else [], "attributes": {"title": title, "uiStateJSON": "{}", "version": 1,
        "kibanaSavedObjectMeta": src(query) if ip else {"searchSourceJSON": "{}"},
        "visState": json.dumps({"title": title, "type": typ, "params": params, "aggs": list(aggs)})}})
def m(ip, label):  # Messwert: Statistikindex summiert 'count', sonst Dokumente zaehlen
    return {"id": "1", "type": "sum" if ip == S else "count", "schema": "metric", "params": dict({"customLabel": label}, **({"field": "count"} if ip == S else {}))}
def terms(i, field, n, schema, label):
    return {"id": i, "type": "terms", "schema": schema, "params": {"field": field, "size": n, "order": "desc", "orderBy": "1", "customLabel": label}}
def metric(i, title, ip, query=""):
    vis(i, title, "metric", {"metric": {"style": {"fontSize": 40}, "labels": {"show": True}, "colorsRange": [{"from": 0, "to": 1000000000}]}}, [m(ip, title)], ip, query)
def timeline(i, title, ip, split, field="@timestamp", query="", ylabel="Anzahl"):
    aggs = [m(ip, ylabel), {"id": "2", "type": "date_histogram", "schema": "segment", "params": {"field": field, "interval": "auto", "min_doc_count": 1, "extended_bounds": {}}}]
    if split: aggs.append(terms("3", split, 8, "group", split))
    vis(i, title, "histogram", {"type": "histogram", "addTooltip": True, "addLegend": bool(split), "legendPosition": "right", "grid": {},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True, "scale": {"type": "linear"}, "labels": {"show": True, "filter": True, "truncate": 100}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True}, "title": {"text": ylabel}}],
        "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"id": "1", "label": ylabel}, "valueAxis": "ValueAxis-1"}]}, aggs, ip, query)
def table(i, title, ip, cols, query="", n=25):
    aggs = [m(ip, "Anzahl")] + [terms(str(k + 2), f, n if k == 0 else 3, "bucket", l) for k, (f, l) in enumerate(cols)]
    vis(i, title, "table", {"perPage": 10, "showPartialRows": False, "showTotal": False}, aggs, ip, query)
def pie(i, title, ip, field, query=""):
    vis(i, title, "pie", {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True, "labels": {"show": False}},
        [m(ip, "Anzahl"), terms("2", field, 10, "segment", field)], ip, query)
def text(i, md): vis(i, "Hinweis", "markdown", {"fontSize": 12, "openLinksInNewTab": False, "markdown": md})
searches = set()
def search(i, title, ip, cols, sort, query=""):
    searches.add(i)
    objs.append({"type": "search", "id": i, "references": ref(ip), "attributes": {"title": title, "columns": cols, "sort": [[sort, "desc"]], "version": 1, "kibanaSavedObjectMeta": src(query)}})
def dashboard(i, title, layout, timefrom):
    panels, refs = [], []
    for n, (p, x, y, w, h) in enumerate(layout):
        panels.append({"version": "7.9.3", "panelIndex": str(n), "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(n)}, "embeddableConfig": {}, "panelRefName": f"panel_{n}"})
        refs.append({"name": f"panel_{n}", "type": "search" if p in searches else "visualization", "id": p})
    objs.append({"type": "dashboard", "id": i, "references": refs, "attributes": {"title": title, "version": 1, "panelsJSON": json.dumps(panels),
        "optionsJSON": json.dumps({"useMargins": True}), "timeRestore": True, "timeFrom": timefrom, "timeTo": "now",
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}})
NAV = "[Cyber-Lagebild](#/view/cyber-lagebild) · [AdGuard DNS](#/view/adguard-dns)"

# ---------- AdGuard DNS ----------
C, DOM, BL = "dim:client", "dim:domain", "dim:client and action:blocked"
text("ag-nav", NAV + "\n\nStatistik je Stunde, 90 Tage. Einzelanfragen 14 Tage.")
metric("ag-total", "DNS-Anfragen", S, C)
metric("ag-blocked", "Blockiert", S, BL)
metric("ag-threats", "Sicherheitstreffer", T)
metric("ag-misp", "MISP-Treffer", T, "category:misp")
timeline("ag-time", "Anfragen im Zeitverlauf", S, "action", query=C, ylabel="Anfragen")
pie("ag-cat", "Blockgruende", S, "category", BL)
table("ag-clients", "Top Geraete (alle Anfragen)", S, [("client_name", "Geraet")], C)
table("ag-bclients", "Top Geraete (blockiert)", S, [("client_name", "Geraet")], BL)
table("ag-domains", "Top Domains", S, [("domain", "Domain")], DOM)
table("ag-bdomains", "Top blockierte Domains", S, [("domain", "Domain")], DOM + " and action:blocked")
table("ag-lists", "Treffer je Filterliste", S, [("list", "Liste")], DOM + " and action:blocked")
table("ag-thr-tab", "Sicherheitstreffer: Geraet und Domain", T, [("client_name", "Geraet"), ("domain", "Domain")])
search("ag-thr", "Sicherheitstreffer (einzeln)", T, ["client_name", "domain", "category", "list"], "@timestamp")
search("ag-raw", "Alle Anfragen (14 Tage)", Q, ["client_name", "domain", "qtype", "action", "list"], "@timestamp")
dashboard("adguard-dns", "AdGuard DNS", [("ag-nav", 0, 0, 48, 5), ("ag-total", 0, 5, 12, 7), ("ag-blocked", 12, 5, 12, 7), ("ag-threats", 24, 5, 12, 7), ("ag-misp", 36, 5, 12, 7),
    ("ag-time", 0, 12, 34, 14), ("ag-cat", 34, 12, 14, 14), ("ag-clients", 0, 26, 16, 16), ("ag-bclients", 16, 26, 16, 16), ("ag-lists", 32, 26, 16, 16),
    ("ag-domains", 0, 42, 24, 16), ("ag-bdomains", 24, 42, 24, 16), ("ag-thr-tab", 0, 58, 20, 18), ("ag-thr", 20, 58, 28, 18), ("ag-raw", 0, 76, 48, 20)], "now-24h")

# ---------- Gesamtlage ----------
HIGH, IDS, FW = "rule.level>=10", "rule.groups:suricata", "rule.groups:firewall_drop"
text("cl-nav", NAV + "\n\n**Gesamtlage** - der Zeitraum oben rechts gilt fuer alle zeitbezogenen Kacheln; Schwachstellen zeigen immer den aktuellen Stand.")
metric("cl-high", "Alarme ab Stufe 10", W, HIGH)
metric("cl-ids", "IDS-Treffer (Suricata)", W, IDS)
metric("cl-fw", "Firewall-Blocks", W, FW)
metric("cl-dns", "DNS-Sicherheitstreffer", T)
metric("cl-vuln", "Kritische Schwachstellen", V, "vulnerability.severity:Critical")

timeline("cl-alerts", "Wazuh-Alarme ab Stufe 7", W, "rule.level", "timestamp", "rule.level>=7", "Alarme")
timeline("cl-dnstime", "DNS-Sicherheitstreffer", T, "category", ylabel="Treffer")
table("cl-rules", "Wichtigste Alarme (ab Stufe 7)", W, [("rule.description", "Alarm"), ("rule.level", "Stufe")], "rule.level>=7")
table("cl-agents", "Betroffene Systeme (ab Stufe 7)", W, [("agent.name", "System")], "rule.level>=7")
pie("cl-mitre", "MITRE ATT&CK Taktiken", W, "rule.mitre.tactic")
table("cl-src", "Quell-IPs Firewall und IDS", W, [("data.srcip", "Quell-IP")], f"{FW} or {IDS}")
table("cl-dnsc", "DNS-Treffer je Geraet", T, [("client_name", "Geraet"), ("category", "Art")])
table("cl-dnsd", "DNS-Treffer je Domain", T, [("domain", "Domain"), ("list", "Liste")])
pie("cl-vsev", "Schwachstellen nach Schwere", V, "vulnerability.severity")
table("cl-vagent", "Kritisch/Hoch je System", V, [("agent.name", "System"), ("vulnerability.severity", "Schwere")], "vulnerability.severity:(Critical or High)")

dashboard("cyber-lagebild", "Cyber-Lagebild", [("cl-nav", 0, 0, 48, 5),
    ("cl-high", 0, 5, 8, 7), ("cl-ids", 8, 5, 8, 7), ("cl-fw", 16, 5, 8, 7), ("cl-dns", 24, 5, 8, 7), ("cl-vuln", 32, 5, 16, 7),
    ("cl-alerts", 0, 12, 28, 14), ("cl-dnstime", 28, 12, 20, 14), ("cl-rules", 0, 26, 30, 18), ("cl-agents", 30, 26, 18, 18),
    ("cl-src", 0, 44, 16, 16), ("cl-dnsc", 16, 44, 14, 16), ("cl-dnsd", 30, 44, 18, 16),
    ("cl-mitre", 0, 60, 16, 16), ("cl-vsev", 16, 60, 14, 16), ("cl-vagent", 30, 60, 18, 16)], "now-24h")

nd = "\n".join(json.dumps(o) for o in objs)
r = s.post(D + "/api/saved_objects/_import?overwrite=true", files={"file": ("d.ndjson", nd)}, timeout=120)
print(r.status_code, r.text[:900])

# Jede Kachel-Abfrage gegen den Indexer pruefen: leere oder falsche Felder fallen so auf
E = os.environ.get("INDEXER_URL", D + ":9200").rstrip("/")
for o in objs:
    if o["type"] != "visualization": continue
    st = json.loads(o["attributes"]["visState"])
    if not o["references"]: continue
    ip = o["references"][0]["id"]
    for a in st["aggs"]:
        f = a["params"].get("field")
        if f and not s.get(f"{E}/{ip}/_field_caps?fields={f}", timeout=30).json().get("fields"):
            print("FELD FEHLT:", o["id"], ip, f)
