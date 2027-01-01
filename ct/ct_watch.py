#!/usr/bin/env python3
"""Liest neue Zertifikate aus Certificate-Transparency-Logs (Vorgabe: die von Google) und fuehrt
eine AdGuard-Sperrliste mit Hostnamen, die eine Marke nachahmen und deren Zertifikat hoechstens
24 Stunden alt ist. Es wird nichts an Dritte gesendet ausser dem Abruf der oeffentlichen Logs.

  ct_watch.py            Dauerlauf
  ct_watch.py --once 2   2 Minuten mitlesen, Liste schreiben, Ende
  ct_watch.py --refresh  Liste in AdGuard registrieren bzw. neu laden
"""
import concurrent.futures, datetime, gzip, http.cookiejar, json, os, re, sys, time, unicodedata, urllib.request
from cryptography import x509

HERE = os.path.dirname(os.path.abspath(__file__))
LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
OPERATORS = [o.strip() for o in os.environ.get("CT_OPERATORS", "Google").split(",")]
MAX_AGE = float(os.environ.get("CT_MAX_AGE_HOURS", "24")) * 3600
FEED_DIR = os.environ.get("FEED_DIR", "/var/www/html/misp-feeds")
STATE_DIR = os.environ.get("STATE_DIRECTORY", "/var/lib/icednsshield-ct")
FEED_URL = os.environ.get("CT_FEED_URL", "")          # gesetzt = in AdGuard registrieren und auffrischen
ADGUARD_URL = os.environ.get("ADGUARD_URL", "http://adguard.lan").rstrip("/")
REFRESH_S = int(os.environ.get("CT_REFRESH_MINUTES", "30")) * 60
BRANDS = json.load(open(os.environ.get("CT_BRANDS", os.path.join(HERE, "brands.json"))))
def env_list(name):
    return [x.strip().lower() for x in os.environ.get(name, "").split(",") if x.strip()]


# Gruppen fuer getrennte Anzeige und Mails: CT_GROUP_<NAME>=domain1,domain2  (z. B. CT_GROUP_FIRMA)
GROUPS = {d: k[len("CT_GROUP_"):].lower() for k in sorted(os.environ) if k.startswith("CT_GROUP_") for d in env_list(k)}
OWN = list(dict.fromkeys(env_list("CT_OWN_DOMAINS") + list(GROUPS)))
LURES = re.compile(r"log-?in|sign-?in|verify|verifi[kz]|secur|sicher|konto|account|bestaetig|confirm|update|"
                   r"entsperr|unlock|kunde|support|paket|zustell|gebuehr|tracking|redelivery|tan(?![a-z])|"
                   r"push-?tan|photo-?tan|wallet|refund|erstattung")
HOSTNAME = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$")
MATCHER = None
# gewoehnliche Woerter, die wie eine Marke aussehen
HARMLESS = ["amazone", "amazonas", "amazonia", "amazonic", "klara"]
MAX_BACKLOG = 2000   # Kacheln je Log; bei groesserem Rueckstand wird uebersprungen


def log(*a):
    print(f"{datetime.datetime.now():%F %T}", *a, flush=True)


def under(host, domain):
    return host == domain or host.endswith("." + domain)


def split_domain(host):
    """-> (Name der registrierten Domain, Endung). Ohne Public-Suffix-Liste: 'co.uk' & Co. als Heuristik."""
    parts = host.split(".")
    n = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "in") else 2
    return (parts[-n], ".".join(parts[-n + 1:])) if len(parts) >= n else (host, "")


# kyrillische und griechische Doppelgaenger, danach die ueblichen Ziffern- und Buchstabentricks
CONFUSABLE = str.maketrans("аеорсухіјѕԛԝɡɩӏαορνι", "aeopcyxijsqwgilaopvi")


def skeleton(word):
    """Wie das Wort auf den ersten Blick gelesen wird."""
    if word.startswith("xn--"):
        try:
            word = word.encode().decode("idna")
        except UnicodeError:
            return word
    word = "".join(c for c in unicodedata.normalize("NFKD", word) if not unicodedata.combining(c))
    word = word.translate(CONFUSABLE).replace("rn", "m").replace("vv", "w")
    return word.translate(str.maketrans("013457", "oleast"))


def variants(word):
    return {word} | {word[:i] + word[i + 1:] for i in range(len(word))}


def one_typo(a, b):
    """Genau ein Tippfehler: falsch, fehlend, zu viel oder zwei Nachbarn vertauscht."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) != len(b):
        long, short = (a, b) if len(a) > len(b) else (b, a)
        return long[i + 1:] == short[i:]
    return a[i + 1:] == b[i + 1:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


class Matcher:
    def __init__(self, brands, own=(), allow=(), ignore=()):
        self.brands, self.allow, self.ignore = brands, tuple(allow), set(ignore)
        self.own = {d.lower(): split_domain(d.lower())[0] for d in own}
        self.targets = {b.replace("-", ""): b for b in brands}
        self.targets.update({label.replace("-", ""): d for d, label in self.own.items()})
        self.typos = {}
        for word in self.targets:
            if len(word) >= 6:                      # kurze Namen: ein Tippfehler trifft beliebige Woerter
                for v in variants(word):
                    self.typos.setdefault(v, set()).add(word)

    def words(self, host):
        """Woerter des Hostnamens, dazu je Label auch ohne Bindestriche ('pay-pal')."""
        out = set()
        for label in host.split(".")[:-1]:
            if label.startswith("xn--"):
                out.add(label)
                continue
            parts = re.split(r"[-_]", label)
            out.update(parts)
            out.update(re.split(r"(?<=[a-z])(?=\d\d)|(?<=\d\d)(?=[a-z])", label))
            if len(parts) > 1:
                out.add("".join(parts))
                out.update(a + b for a, b in zip(parts, parts[1:]))
        return out - self.ignore - {""}

    def find(self, host, words):
        """-> (Zielwort, Methode) oder None."""
        label, _ = split_domain(host)
        name = label.replace("-", "")
        mine = {l.replace("-", "") for l in self.own.values()}     # eigene Namen: nur als ganzes Wort
        for harmless in self.ignore:              # 'amazonas' soll nicht als 'amazon' zaehlen
            host = host.replace(harmless, " ")
        for word, target in self.targets.items():
            if word not in mine and len(word) >= 6 and word in host or word in words:
                return word, "wort"
        for token in words:
            sk = skeleton(token)
            if sk != token:
                for word in self.targets:
                    if sk == word or word not in mine and len(word) >= 6 and word in sk:
                        return word, "doppelgaenger"
            if len(token) >= 5:
                for v in variants(token):
                    for word in self.typos.get(v, ()):
                        # bei eigenen Domains nur im registrierten Namen, und 'muster' ist kein
                        # Vertipper von 'mmuster': ausgelassene Buchstaben erst ab 8 Zeichen
                        if word in mine and (token != name or len(token) < len(word) < 8):
                            continue
                        if one_typo(token, word):
                            return word, "tippfehler"
        return None

    def classify(self, host):
        """-> (Klasse, Ziel, Methode) oder None.
        eigene = Zertifikat fuer eine eigene Domain (zur Kontrolle), block = hohe Sicherheit,
        watch = Verdacht: wird angezeigt, nicht gesperrt."""
        label, suffix = split_domain(host)
        for own in self.own:
            if under(host, own):
                return "eigene", own, "zertifikat"
        if any(under(host, d) for d in self.allow):
            return None
        found = self.find(host, self.words(host))
        if not found:
            return None
        word, method = found
        target = self.targets[word]
        official = [target] if target in self.own else self.brands[target]
        if any(under(host, d) for d in official):
            return None
        rest = host.replace(word, " ")
        # 'paypal.com.irgendwas.example' oder 'paypal-com-login.example'
        fake = any(re.search(r"(^|[.-])%s[.-](?!cn$)" % re.escape(d).replace(r"\.", r"[.-]"), host)
                   and not host.endswith(d + ".cn") for d in official)
        if fake:
            return "block", target, "domain-vorgetaeuscht"
        # die Marke selbst als registrierter Name (amazon.fr, microsoft.cz) gehoert meist ihr
        if method == "wort" and label.replace("-", "") == word:
            return ("watch", target, "andere-endung")
        lure = LURES.search(rest)
        # sehr kurze geschuetzte Namen (3-4 Zeichen) sind oft auch Woerter oder Kuerzel anderer:
        # nur melden, wenn es der registrierte Name ist oder ein Koeder dabeisteht, nie sperren
        if target in self.own and len(word) < 5 and method == "wort":
            if label.replace("-", "") == word:
                return "watch", target, "andere-endung"
            return ("watch", target, method) if lure else None
        # bei kurzen Namen trifft Ziffern-Lesart ('7hw') beliebiges: nur Punycode zaehlt
        if target in self.own and len(word) < 5 and not label.startswith("xn--"):
            return None
        if method == "doppelgaenger":
            return ("block" if lure or label.startswith("xn--") or skeleton(label).startswith(word) else "watch"), target, method
        return ("block" if lure else "watch"), target, method


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "IceDNSShield-ct", "Accept-Encoding": "gzip"})
    for attempt in (1, 2, 3):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read()
            return gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data
        except OSError:
            if attempt == 3:
                raise
            time.sleep(attempt)


def discover():
    """Zugelassene Logs im Kachel-Format (static-ct-api) der gewaehlten Betreiber."""
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    return [l["monitoring_url"] for o in json.loads(fetch(LOG_LIST))["operators"] if o["name"] in OPERATORS
            for l in o.get("tiled_logs", [])
            if "usable" in l.get("state", {}) and l.get("temporal_interval", {}).get("end_exclusive", "9") > now]


def tile_path(n):
    path = f"{n % 1000:03d}"
    while n >= 1000:
        n //= 1000
        path = f"x{n % 1000:03d}/{path}"
    return "tile/data/" + path


def certificates(data):
    """DER-Zertifikate (bzw. Precerts) aus einer Daten-Kachel."""
    pos = 0

    def take(n):
        nonlocal pos
        part = data[pos:pos + n]
        if len(part) != n:
            raise ValueError("Kachel abgeschnitten")
        pos += n
        return part

    def vector(size):
        return take(int.from_bytes(take(size), "big"))

    while pos < len(data):
        take(8)                                   # Zeitstempel
        if int.from_bytes(take(2), "big") == 0:   # Zertifikat
            cert = vector(3)
            vector(2)
        else:                                     # Precert
            take(32)
            vector(3)
            vector(2)
            cert = vector(3)
        vector(2)                                 # Fingerabdruecke der Kette
        yield cert


def issuer(cert):
    for oid in (x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME):
        attr = cert.issuer.get_attributes_for_oid(oid)
        if attr:
            return str(attr[0].value)
    return "?"


def matcher():
    global MATCHER
    if MATCHER is None:
        MATCHER = Matcher(BRANDS, OWN, env_list("CT_ALLOW"), HARMLESS + env_list("CT_IGNORE_WORDS"))
    return MATCHER


def matches(data, now):
    for der in certificates(data):
        try:
            cert = x509.load_der_x509_certificate(der)
            born = cert.not_valid_before_utc.timestamp() if hasattr(cert, "not_valid_before_utc") \
                else cert.not_valid_before.replace(tzinfo=datetime.timezone.utc).timestamp()
            if now - born > MAX_AGE:
                continue
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except (ValueError, x509.ExtensionNotFound):
            continue
        for name in names:
            host = name.lower().removeprefix("*.").rstrip(".")
            if not HOSTNAME.match(host):          # alles, was die Filterliste verbiegen koennte, faellt raus
                continue
            found = matcher().classify(host)
            if found:
                ca = issuer(cert)
                # Microsofts eigene CA stellt nur fuer Microsoft aus: kein Verdachtsfall
                if not (found[1] == "microsoft" and found[0] != "eigene" and ca == "Microsoft Corporation"):
                    yield host, born, found, ca


def load_state():
    try:
        with open(os.path.join(STATE_DIR, "state.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"pos": {}, "hosts": {}}


def write(path, text):
    with open(path + ".tmp", "w") as f:
        f.write(text)
    os.chmod(path + ".tmp", 0o644)
    os.replace(path + ".tmp", path)


def report_hit(hit):
    """JSON-Zeile fuer den Wazuh-Agenten und fuer ct_index.py."""
    hit["own"] = hit["brand"] in OWN
    hit["group"] = GROUPS.get(hit["brand"], "eigene" if hit["own"] else "marke")
    line = {"integration": "ct-watch", "ctw": hit, "@timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    with open(os.path.join(STATE_DIR, "treffer.jsonl"), "a") as f:
        f.write(json.dumps(line, ensure_ascii=False) + "\n")


def poll(state, logs, pool):
    entries = 0
    for base in logs:
        try:
            full = int(fetch(base + "checkpoint").split(b"\n")[1]) // 256
            start = state["pos"].get(base, full)
            if full - start > MAX_BACKLOG:
                log(f"Rueckstand, ueberspringe {full - start - MAX_BACKLOG} Kacheln: {base}")
                start = full - MAX_BACKLOG
            end = min(full, start + 200)
            for data in pool.map(lambda n: fetch(base + tile_path(n)), range(start, end)):
                for host, born, (cls, target, method), ca in matches(data, time.time()):
                    if host not in state["hosts"]:
                        state["hosts"][host] = [born, cls, target]
                        label, suffix = split_domain(host)
                        report_hit({"host": host, "domain": f"{label}.{suffix}", "tld": suffix,
                                    "class": cls, "brand": target, "method": method, "issuer": ca,
                                    "cert_not_before": datetime.datetime.fromtimestamp(born, datetime.timezone.utc).isoformat()})
                entries += 256
            state["pos"][base] = end
        except (OSError, ValueError, IndexError) as e:
            log("Fehler bei", base, type(e).__name__, e)   # Position bleibt, naechste Runde erneut
    return entries


def publish(state):
    now = time.time()
    state["hosts"] = {h: v for h, v in state["hosts"].items() if now - v[0] <= MAX_AGE}
    allow = env_list("CT_ALLOW")                  # neue Ausnahmen wirken sofort nach dem Neustart
    block = sorted(h for h, v in state["hosts"].items() if v[1] == "block" and not any(under(h, d) for d in allow))
    # Platzhalter, der nie aufloest: AdGuard lehnt eine Liste ohne Regel ab
    body = "||ct-watch.invalid^\n" + "".join(f"||{h}^\n" for h in block)
    path = os.path.join(FEED_DIR, "ct-fresh.txt")
    try:
        with open(path) as f:
            old = "".join(l for l in f if not l.startswith("!"))
    except OSError:
        old = None
    write(os.path.join(STATE_DIR, "state.json"), json.dumps(state))
    if body == old:
        return False
    write(path, f"! Title: IceDNSShield CT - Marken-Nachahmungen, Zertifikat max. {MAX_AGE / 3600:.0f} h alt\n"
                f"! Quelle: Certificate Transparency ({', '.join(OPERATORS)}), {len(block)} Eintraege\n" + body)
    return True


def refresh_adguard():
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(path, payload=None):
        req = urllib.request.Request(ADGUARD_URL + path, data=None if payload is None else json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with opener.open(req, timeout=120) as r:
            return r.read()

    call("/control/login", {"name": os.environ.get("ADGUARD_USER", "admin"), "password": os.environ["ADGUARD_PASSWORD"]})
    if any(f.get("url") == FEED_URL for f in json.loads(call("/control/filtering/status")).get("filters") or []):
        call("/control/filtering/refresh", {"whitelist": False})
    else:
        call("/control/filtering/add_url", {"name": "IceDNSShield CT", "url": FEED_URL, "whitelist": False})
        log("Filterliste in AdGuard registriert")


def main():
    if "--refresh" in sys.argv:                   # getrennt vom Dauerlauf, der so ohne Zugangsdaten auskommt
        refresh_adguard()
        return
    once = float(sys.argv[sys.argv.index("--once") + 1]) * 60 if "--once" in sys.argv else None
    os.makedirs(STATE_DIR, exist_ok=True)
    os.makedirs(FEED_DIR, exist_ok=True)
    state, started, refreshed, report, total = load_state(), time.time(), 0, time.time(), 0
    logs, discovered, dirty = [], 0, False
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        while True:
            if time.time() - discovered > 86400:
                try:
                    logs, discovered = discover(), time.time()
                    log("Logs:", len(logs))
                except (OSError, ValueError, KeyError) as e:
                    log("Log-Liste nicht lesbar:", e)
            n = poll(state, logs, pool)
            total += n
            dirty = publish(state) or dirty
            if dirty and FEED_URL and time.time() - refreshed > REFRESH_S:
                try:
                    refresh_adguard()
                    dirty, refreshed = False, time.time()
                except (OSError, ValueError, KeyError) as e:
                    log("AdGuard nicht erreichbar:", type(e).__name__, e)
                    refreshed = time.time() - REFRESH_S + 120
            if once and time.time() - started >= once or time.time() - report > 600:
                hosts = state["hosts"].values()
                log(f"gelesen {total}, eigene {sum(v[1] == 'eigene' for v in hosts)}, gesperrt {sum(v[1] == 'block' for v in hosts)}, beobachtet {sum(v[1] == 'watch' for v in hosts)}")
                report = time.time()
            if once and time.time() - started >= once:
                return
            if n < 5000:
                time.sleep(10)


if __name__ == "__main__":
    main()
