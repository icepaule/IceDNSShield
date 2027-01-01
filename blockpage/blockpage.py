#!/usr/bin/env python3
"""Kleiner HTTP-Server, der anstelle von NXDOMAIN fuer von AdGuard geblockte
Domains eine Hinweisseite anzeigt (Grund, Quell-IP, Ziel-Domain, Zeit).
Laeuft hinter Apache (reverse proxy) auf 127.0.0.1:8099.
Konfiguration ueber Umgebungsvariablen, siehe icednsshield.env.example."""
import hashlib
import html
import json
import os
import re
import secrets
import smtplib
import ssl
import sys
import threading
import time
from email.message import EmailMessage
import urllib.parse
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from explain import explain

ADGUARD_URL = os.environ.get("ADGUARD_URL", "http://adguard.lan").rstrip("/")
ADGUARD_USER = os.environ.get("ADGUARD_USER", "admin")
REQUEST_MAIL_TO = os.environ.get("REQUEST_MAIL_TO", "admin@example.org")
MAIL_USER = os.environ.get("SMTP_USER", "dnsshield@example.org")
MAIL_FROM = os.environ.get("MAIL_FROM", MAIL_USER)
MAIL_HOST = os.environ.get("SMTP_HOST", "mail.example.org")
MAIL_PORT = int(os.environ.get("SMTP_PORT", "465"))
SMTP_TLS_VERIFY = os.environ.get("SMTP_TLS_VERIFY", "1") != "0"
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8099"))
REQUEST_PATH = "/__freigabe__"
RATE_SECONDS = 30 * 60      # je Client-IP + URL
GLOBAL_PER_HOUR = 20        # Notbremse gegen Mailflut ueber wechselnde URLs
APPROVE_PATH = "/__freigeben__"
APPROVE_BASE = os.environ.get("APPROVE_BASE", "http://blockpage.lan").rstrip("/")  # nur im LAN/VPN
APPROVE_TTL = 7 * 24 * 3600
PENDING_FILE = os.environ.get("PENDING_FILE", "/var/lib/icednsshield/pending.json")
HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$")
ADGUARD_PASS = os.environ.get("ADGUARD_PASSWORD", "")

PAGE_TEMPLATE = """<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Domain blockiert</title>
<style>
body {{ font-family: system-ui, sans-serif; background:#1b1b1f; color:#eee; display:flex;
       align-items:center; justify-content:center; min-height:100vh; margin:0; }}
.box {{ background:#26262c; border-radius:12px; padding:2rem 2.5rem; max-width:560px;
        box-shadow:0 4px 20px rgba(0,0,0,.4); }}
h1 {{ color:#ff6b6b; font-size:1.4rem; margin-top:0; }}
table {{ width:100%; border-collapse: collapse; margin-top:1rem; }}
td {{ padding: 0.3rem 0.5rem; border-bottom:1px solid #3a3a42; font-size:0.92rem; vertical-align:top; }}
td.k {{ color:#9aa; width:9rem; }}
.badge {{ display:inline-block; background:#ff6b6b22; color:#ff6b6b; border:1px solid #ff6b6b55;
          border-radius:6px; padding:0.15rem 0.6rem; font-size:0.8rem; }}
.button {{ background:#3b82f6; color:#fff; border:0; border-radius:6px; padding:0.6rem 1.1rem;
          margin-top:0.6rem; font-size:0.95rem; cursor:pointer; }}
input[type=text] {{ width:100%; box-sizing:border-box; margin-top:1.25rem; padding:0.5rem;
          background:#1b1b1f; color:#eee; border:1px solid #3a3a42; border-radius:6px; }}
</style></head>
<body><div class="box">
<h1>&#128683; Diese Seite wurde blockiert</h1>
<p><span class="badge">IceDNSShield</span></p>
<table>
<tr><td class="k">Domain</td><td>{domain}</td></tr>
<tr><td class="k">Deine IP</td><td>{client_ip}</td></tr>
<tr><td class="k">Grund</td><td>{reason}</td></tr>
<tr><td class="k">Regel</td><td>{rule}</td></tr>
<tr><td class="k">Filterliste</td><td>{filterlist}</td></tr>
<tr><td class="k">Zeit</td><td>{time}</td></tr>
</table>
<form method="post" action="{action}">
<input type="hidden" name="path" value="{path}">
<input type="text" name="comment" maxlength="300" placeholder="Wozu brauchst du die Seite? (optional)">
<button class="button" type="submit">&#9993; Freischaltung anfragen</button>
</form>
<p style="color:#888; font-size:0.8rem; margin-top:1.5rem;">
Wenn du denkst, das ist ein Fehler, frage die Freischaltung an. Die Anfrage geht direkt
an den Netzwerkadministrator.</p>
</div></body></html>
"""


def adguard_login():
    req = urllib.request.Request(
        f"{ADGUARD_URL}/control/login",
        data=json.dumps({"name": ADGUARD_USER, "password": ADGUARD_PASS}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    import http.cookiejar
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.open(req, timeout=10)
    return opener


_opener = None


def get_opener():
    global _opener
    if _opener is None:
        _opener = adguard_login()
    return _opener


def lookup_block_reason(client_ip, domain):
    try:
        opener = get_opener()
        qs = urllib.parse.urlencode({"limit": 50})
        req = urllib.request.Request(f"{ADGUARD_URL}/control/querylog?{qs}", method="GET")
        with opener.open(req, timeout=8) as resp:
            data = json.loads(resp.read())
    except Exception:
        global _opener
        _opener = None
        return None
    for entry in data.get("data", []):
        q = entry.get("question", {})
        qname = q.get("name", "").rstrip(".")
        if qname != domain:
            continue
        if entry.get("client", "") != client_ip:
            continue
        result = entry.get("reason", "")
        if not result or "Filtered" not in result and "Blocked" not in result:
            continue
        rule = ""
        filterlist = ""
        for rule_entry in entry.get("rules", []) or []:
            rule = rule_entry.get("text", "")
            filterlist = str(rule_entry.get("filter_list_id", ""))
            break
        return {"reason": result, "rule": rule, "filterlist": filterlist, "time": entry.get("time", "")}
    return None


RESULT_TEMPLATE = """<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>body {{ font-family: system-ui, sans-serif; background:#1b1b1f; color:#eee; padding:2rem; }}</style>
</head><body><h1>{title}</h1><p>{text}</p></body></html>
"""

APPROVE_TEMPLATE = """<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Freigabe {domain}</title>
<style>
body {{ font-family: system-ui, sans-serif; background:#1b1b1f; color:#eee; padding:1.5rem; }}
td {{ padding:0.3rem 0.5rem; border-bottom:1px solid #3a3a42; vertical-align:top; word-break:break-all; }}
td.k {{ color:#9aa; word-break:normal; }}
button {{ display:block; background:#3b82f6; color:#fff; border:0; border-radius:6px;
         padding:0.7rem 1.1rem; margin-top:0.8rem; font-size:0.95rem; cursor:pointer; }}
</style></head>
<body><h1>Freigabe bestätigen</h1><table>{rows}</table>
<form method="post" action="{action}">
<input type="hidden" name="t" value="{token}">
<button type="submit" name="scope" value="host">Nur {domain} freigeben</button>
<button type="submit" name="scope" value="sub">{domain} samt Subdomains freigeben</button>
</form>
<p style="color:#888">Die Regel bleibt dauerhaft, bis du sie in AdGuard löschst.</p>
</body></html>
"""

_rate_lock = threading.Lock()
_sent = {}          # (client_ip, url) -> Zeitpunkt
_recent = []        # Zeitpunkte aller Anfragen der letzten Stunde


def reserve_slot(key):
    """0 = Anfrage erlaubt (und vorgemerkt), sonst Wartezeit in Sekunden."""
    now = time.monotonic()
    with _rate_lock:
        for k in [k for k, t in _sent.items() if now - t >= RATE_SECONDS]:
            del _sent[k]
        _recent[:] = [t for t in _recent if now - t < 3600]
        if key in _sent:
            return RATE_SECONDS - (now - _sent[key])
        if len(_recent) >= GLOBAL_PER_HOUR:
            return 3600 - (now - _recent[0])
        _sent[key] = now
        _recent.append(now)
        return 0


def release_slot(key):
    with _rate_lock:
        t = _sent.pop(key, None)
        if t in _recent:
            _recent.remove(t)


def one_line(value, limit):
    return "".join(c if c.isprintable() else " " for c in str(value))[:limit].strip()


_pending_lock = threading.Lock()


def load_pending():
    """Offene Freigaben: sha256(Token) -> Anfrage. Abgelaufene fallen beim Lesen raus."""
    try:
        with open(PENDING_FILE) as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    now = time.time()
    return {k: v for k, v in data.items() if now - v["created"] < APPROVE_TTL}


def save_pending(data):
    tmp = PENDING_FILE + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump(data, fh)
    os.replace(tmp, PENDING_FILE)


def token_key(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_approval(domain, url, client_ip, info):
    token = secrets.token_urlsafe(32)
    with _pending_lock:
        data = load_pending()
        data[token_key(token)] = {
            "domain": domain, "url": url, "client_ip": client_ip, "created": time.time(),
            "reason": info["reason"], "rule": one_line(info["rule"], 200), "done": ""}
        save_pending(data)
    return token


def adguard_call(path, payload=None):
    """AdGuard-API mit einmaligem Neuanmelden, falls die Sitzung abgelaufen ist."""
    global _opener
    for attempt in (1, 2):
        try:
            req = urllib.request.Request(
                ADGUARD_URL + path,
                data=None if payload is None else json.dumps(payload).encode(),
                headers={} if payload is None else {"Content-Type": "application/json"})
            with get_opener().open(req, timeout=15) as resp:
                body = resp.read()
            return json.loads(body) if payload is None else None
        except Exception:
            _opener = None
            if attempt == 2:
                raise


def allow_is_active(domain):
    """AdGuard laedt Regeln asynchron, daher mehrfach nachfragen."""
    qs = urllib.parse.urlencode({"name": domain})
    for _ in range(20):
        time.sleep(2)
        if adguard_call(f"/control/filtering/check_host?{qs}")["reason"] == "NotFilteredWhiteList":
            return True
    return False


def add_allow_rule(rule):
    rules = adguard_call("/control/filtering/status")["user_rules"]
    if not isinstance(rules, list):
        raise ValueError("user_rules fehlt")    # nie eine unbekannte Liste ueberschreiben
    if rule not in rules:
        adguard_call("/control/filtering/set_rules", {"rules": rules + [rule]})


def send_request_mail(domain, url, client_ip, info, comment, token):
    msg = EmailMessage()
    msg["From"] = MAIL_FROM
    msg["To"] = REQUEST_MAIL_TO
    msg["Subject"] = f"Freischaltung: {domain}"
    msg.set_content("\n".join([
        "Anfrage zur Freischaltung von der AdGuard-Blockseite:",
        "",
        *(["Freigeben (nur im Heimnetz/VPN, 7 Tage gültig):",
           f"{APPROVE_BASE}{APPROVE_PATH}?t={token}"] if token else
          ["Kein Freigabe-Link: ungültiger Domainname."]),
        "",
        f"URL: {url}",
        f"Domain: {domain}",
        f"Anfragende IP: {client_ip}",
        f"Grund: {info['reason']}",
        f"Regel: {one_line(info['rule'], 200)}",
        f"Zeit: {datetime.now():%d.%m.%Y %H:%M}",
        f"Kommentar: {comment or '-'}",
    ]))
    ctx = ssl.create_default_context()
    if not SMTP_TLS_VERIFY:               # nur fuer eigene Mailserver ohne passendes Zertifikat
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with smtplib.SMTP_SSL(MAIL_HOST, MAIL_PORT, timeout=15, context=ctx) as smtp:
            smtp.login(MAIL_USER, os.environ.get("SMTP_PASSWORD", ""))
            smtp.send_message(msg)
        return True
    except (smtplib.SMTPException, OSError) as exc:
        print(f"Mailversand fehlgeschlagen: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == APPROVE_PATH:
            self.show_approval(urllib.parse.parse_qs(url.query).get("t", [""])[0])
        else:
            self.handle_request()

    def do_POST(self):
        if self.path == REQUEST_PATH:
            self.handle_freigabe()
        elif self.path == APPROVE_PATH:
            self.handle_approval()
        else:
            self.handle_request()

    def client_ip(self):
        # Nur der letzte Eintrag stammt von Apache, alles davor kann der Client faelschen.
        return self.headers.get("X-Forwarded-For", "").split(",")[-1].strip() or self.client_address[0]

    def send_page(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def result(self, status, title, text):
        self.send_page(status, RESULT_TEMPLATE.format(
            title=html.escape(title), text=html.escape(text)).encode("utf-8"))

    def read_form(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if not 0 <= length <= 8192:
            return None
        return urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))

    def open_approval(self, token):
        """Liefert die offene Anfrage zum Token oder zeigt den Grund an und liefert None."""
        entry = load_pending().get(token_key(token))
        if not entry:
            self.result(404, "Link ungültig", "Der Link ist unbekannt oder abgelaufen.")
        elif entry["done"]:
            self.result(410, "Bereits freigegeben", f"Angelegte Regel: {entry['done']}")
        else:
            return entry

    def show_approval(self, token):
        entry = self.open_approval(token)
        if not entry:
            return
        d = html.escape(entry["domain"])
        rows = "".join(f'<tr><td class="k">{k}</td><td>{html.escape(str(v))}</td></tr>' for k, v in (
            ("Domain", entry["domain"]), ("URL", entry["url"]), ("Anfragende IP", entry["client_ip"]),
            ("Grund", entry["reason"]), ("Blockregel", entry["rule"])))
        self.send_page(200, APPROVE_TEMPLATE.format(
            rows=rows, domain=d, action=APPROVE_PATH, token=html.escape(token)).encode("utf-8"))

    def handle_approval(self):
        form = self.read_form()
        if form is None:
            return self.result(400, "Ungültige Anfrage", "Es wurde nichts geändert.")
        token = form.get("t", [""])[0]
        scope = form.get("scope", [""])[0]
        if scope not in ("host", "sub"):
            return self.result(400, "Ungültige Anfrage", "Es wurde nichts geändert.")
        with _pending_lock:
            entry = self.open_approval(token)
            if not entry:
                return
            domain = entry["domain"]
            rule = f"@@|{domain}^" if scope == "host" else f"@@||{domain}^"
            try:
                add_allow_rule(rule)
                active = allow_is_active(domain)
            except Exception as exc:
                print(f"Freigabe fehlgeschlagen: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
                return self.result(502, "Freigabe fehlgeschlagen", "AdGuard hat nicht wie erwartet geantwortet. Bitte dort prüfen.")
            data = load_pending()
            data[token_key(token)]["done"] = rule
            save_pending(data)
        print(f"Freigegeben: {rule} (angefragt von {entry['client_ip']})", file=sys.stderr, flush=True)
        if not active:
            return self.result(200, "Regel angelegt, Wirkung nicht bestätigt",
                               f"{rule} steht in AdGuard, die Freigabe von {domain} wurde aber nicht bestätigt. Bitte dort prüfen.")
        self.result(200, "Freigegeben", f"Regel {rule} angelegt. Auf dem Gerät kann es eine Minute dauern.")

    def handle_freigabe(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= 8192:
            return self.result(400, "Ungültige Anfrage", "Die Anfrage wurde nicht gesendet.")
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        domain = one_line(self.headers.get("Host", "unbekannt").split(":")[0], 253).lower()
        path = one_line(form.get("path", ["/"])[0].split("?")[0].split("#")[0], 200)
        if not path.startswith("/"):
            path = "/"
        comment = one_line(form.get("comment", [""])[0], 300)
        client_ip = self.client_ip()

        key = (client_ip, domain + path)
        wait = reserve_slot(key)
        if wait:
            return self.result(429, "Bitte warten",
                               f"Eine Anfrage ist erst wieder in {int(wait // 60) + 1} Minuten möglich.")
        info = explain(domain, adguard_call) or lookup_block_reason(client_ip, domain) or {"reason": "unbekannt", "rule": "-"}
        token = None
        if HOSTNAME_RE.match(domain):
            try:
                token = create_approval(domain, domain + path, client_ip, info)
            except (OSError, ValueError) as exc:
                print(f"Freigabe-Link nicht erzeugt: {exc}", file=sys.stderr, flush=True)
        if send_request_mail(domain, domain + path, client_ip, info, comment, token):
            return self.result(200, "Anfrage gesendet", f"Die Freischaltung von {domain} wurde angefragt.")
        release_slot(key)
        self.result(502, "Versand fehlgeschlagen", "Die Mail konnte nicht gesendet werden. Bitte später erneut versuchen.")

    def handle_request(self):
        host = self.headers.get("Host", "unbekannt").split(":")[0]
        client_ip = self.client_ip()

        seen = lookup_block_reason(client_ip, host)
        why = explain(host, adguard_call)
        info = dict(seen or {"time": "", "reason": "", "rule": "", "filterlist": ""}, **why) if why else seen
        if info:
            reason = info["reason"]
            rule = info["rule"] or "-"
            filterlist = info["filterlist"] or "-"
            zeit = info["time"] or datetime.now().isoformat()
        else:
            reason = "Blockiert durch AdGuard Home (genaue Regel nicht in den letzten 50 Abfragen gefunden)"
            rule = "-"
            filterlist = "-"
            zeit = datetime.now().isoformat()

        body = PAGE_TEMPLATE.format(
            action=REQUEST_PATH,
            path=html.escape(self.path.split("?")[0].split("#")[0][:200]),
            domain=html.escape(host),
            client_ip=html.escape(client_ip),
            reason=html.escape(str(reason)),
            rule=html.escape(str(rule)),
            filterlist=html.escape(str(filterlist)),
            time=html.escape(str(zeit)),
        ).encode("utf-8")

        self.send_page(200, body)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", LISTEN_PORT), Handler)
    server.serve_forever()
