#!/usr/bin/env python3
"""Zieht to_ids-markierte IOCs (IP/Domain/Hostname) aus dem lokalen MISP,
schreibt sie als pfBlockerNG-Alias-Liste und AdGuard-Adblock-Liste,
und synct die Domain-Liste als eigene AdGuard-Filterquelle."""
import json
import os
import ipaddress
import ssl
import sys
import urllib.request
from datetime import datetime, timezone

MISP_BASE = os.environ.get("MISP_URL", "https://misp.lan").rstrip("/")
MISP_KEY = os.environ["MISP_KEY"]

OUT_DIR = os.environ.get("FEED_DIR", "/var/www/html/misp-feeds")
IP_FILE = f"{OUT_DIR}/misp-ips.txt"
DOMAIN_FILE = f"{OUT_DIR}/misp-domains.txt"

ADGUARD_URL = os.environ.get("ADGUARD_URL", "http://adguard.lan").rstrip("/")
ADGUARD_USER = os.environ.get("ADGUARD_USER", "admin")
FEED_URL = os.environ.get("FEED_URL", "http://blockpage.lan/misp-feeds/misp-domains.txt")

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def log(msg):
    print(f"{datetime.now():%F %T} {msg}")


def misp_fetch(types):
    results = []
    page = 1
    while True:
        body = json.dumps({
            "returnFormat": "json",
            "type": types,
            "to_ids": True,
            "published": True,
            "enforceWarninglist": True,
            "limit": 5000,
            "page": page,
        }).encode()
        req = urllib.request.Request(
            f"{MISP_BASE}/attributes/restSearch",
            data=body,
            headers={
                "Authorization": MISP_KEY,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, context=CTX, timeout=60) as resp:
            data = json.loads(resp.read())
        attrs = data.get("response", {}).get("Attribute", [])
        if not attrs:
            break
        results.extend(attrs)
        if len(attrs) < 5000:
            break
        page += 1
    return results


def write_atomic(path, lines):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)


def sync_ips():
    attrs = misp_fetch(["ip-dst", "ip-src"])
    ips = set()
    for a in attrs:
        val = a["value"]
        try:
            ipaddress.ip_network(val, strict=False)
        except ValueError:
            continue
        ips.add(val)
    header = [
        f"# MISP IOC-Export (ip-dst/ip-src, to_ids=1) - {datetime.now(timezone.utc):%F %T} UTC",
        f"# Quelle: {MISP_BASE} - {len(ips)} Eintraege",
    ]
    write_atomic(IP_FILE, header + sorted(ips))
    log(f"IPs geschrieben: {len(ips)} -> {IP_FILE}")
    return len(ips)


def sync_domains():
    attrs = misp_fetch(["domain", "hostname"])
    domains = set()
    for a in attrs:
        val = a["value"].strip().lower()
        if not val or "/" in val or val.startswith("*"):
            continue
        domains.add(val)
    lines = [f"||{d}^" for d in sorted(domains)]
    header = [
        f"! MISP IOC-Export (domain/hostname, to_ids=1) - {datetime.now(timezone.utc):%F %T} UTC",
        f"! Quelle: {MISP_BASE} - {len(domains)} Eintraege",
        "! title: MISP Home IOC Feed",
    ]
    write_atomic(DOMAIN_FILE, header + lines)
    log(f"Domains geschrieben: {len(domains)} -> {DOMAIN_FILE}")
    return len(domains)


def adguard_login():
    pw = os.environ["ADGUARD_PASSWORD"]
    req = urllib.request.Request(
        f"{ADGUARD_URL}/control/login",
        data=json.dumps({"name": ADGUARD_USER, "password": pw}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    import http.cookiejar
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.open(req, timeout=15)
    return opener


def adguard_ensure_filter(opener, url, name):
    req = urllib.request.Request(f"{ADGUARD_URL}/control/filtering/status", method="GET")
    with opener.open(req, timeout=15) as resp:
        status = json.loads(resp.read())
    for f in status.get("filters", []):
        if f.get("url") == url:
            log(f"AdGuard-Filter '{name}' bereits vorhanden (id={f.get('id')})")
            return
    req = urllib.request.Request(
        f"{ADGUARD_URL}/control/filtering/add_url",
        data=json.dumps({"name": name, "url": url, "whitelist": False}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener.open(req, timeout=15)
    log(f"AdGuard-Filter '{name}' neu registriert: {url}")


def adguard_refresh(opener):
    req = urllib.request.Request(
        f"{ADGUARD_URL}/control/filtering/refresh",
        data=json.dumps({"whitelist": False}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        opener.open(req, timeout=90)
        log("AdGuard-Filterlisten-Refresh angestossen")
    except Exception as e:
        log(f"Hinweis: expliziter Refresh timed out/fehlgeschlagen ({e}) - "
            "add_url loest bereits einen initialen Fetch aus, nicht fatal")


def main():
    n_ips = sync_ips()
    n_domains = sync_domains()
    try:
        opener = adguard_login()
        adguard_ensure_filter(
            opener,
            FEED_URL,
            "MISP Home IOC Feed",
        )
        adguard_refresh(opener)
    except Exception as e:
        log(f"WARNUNG: AdGuard-Anbindung fehlgeschlagen: {e}")
        sys.exit(1)
    log(f"OK: {n_ips} IPs, {n_domains} Domains synchronisiert")


if __name__ == "__main__":
    main()
