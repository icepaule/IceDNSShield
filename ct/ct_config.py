"""Liest die Konfigurationsdatei ins Environment (fuer Aufrufe aus Cron). Vor ct_watch importieren."""
import os

PATH = os.environ.get("CT_ENV", "/etc/icednsshield-ct.env")
try:
    with open(PATH) as f:
        for line in f:
            key, sep, value = line.strip().partition("=")
            if sep and not key.startswith("#"):
                os.environ.setdefault(key, value.strip().strip("\"'"))
except FileNotFoundError:
    pass
