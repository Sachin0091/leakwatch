"""Match items against the watchlist and produce the redacted record that gets stored."""
import re

from .config import is_onion
from .redact import redact

FREE = re.compile(r"(?i)\b(?:for free|free download|free leak|leaked for free|freely|shared publicly|publicly (?:posted|released|leaked)|"
                  r"shared (?:extensively|broadly|widely))\b|[\[(]free[\])]")
SALE = re.compile(r"(?i)\b(?:for sale|selling|auction)\b")
RECORDS = re.compile(r"(?i)\b(\d[\d,.]*)\s*(k|m|b|thousand|million|billion)?\+?\s+"
                     r"(?:\w+\s+){0,2}?(?:records|users|accounts|rows|lines|customers|members)\b")
SCALE = {"k": 10**3, "thousand": 10**3, "m": 10**6, "million": 10**6, "b": 10**9, "billion": 10**9}


class Watchlist:
    def __init__(self, domains, keywords, tlds=(), countries=()):
        self.countries = set(countries)
        self.rules = [
            # matches the domain, its subdomains and its email addresses, but not
            # notexample.com or example.com.other.net
            (d, "domain", re.compile(rf"(?i)(?<![\w-]){re.escape(d)}(?![\w-]|\.\w)")) for d in domains
        ] + [
            (k, "keyword", re.compile(rf"(?i)(?<!\w){re.escape(k)}(?!\w)")) for k in keywords
        ] + [
            # any site or email address under a domain ending, such as .np
            (f".{t}", "tld", re.compile(rf"(?i)(?<=[a-z0-9])\.{re.escape(t)}(?![\w-]|\.\w)")) for t in tlds
        ]

    def match(self, text, country=""):
        hits = [(term, kind) for term, kind, rx in self.rules if rx.search(text)]
        return hits + ([(f"country {country}", "country")] if country in self.countries else [])


def count_records(text):
    best = None
    for number, unit in RECORDS.findall(text):
        try:
            value = float(number.replace(",", "").rstrip("."))
        except ValueError:
            continue
        value = int(value * SCALE.get(unit.lower(), 1))
        best = max(best or 0, value)
    return best


def analyse(item, watch):
    raw = " ".join([item["title"], item["victim"], item["domain"], item["text"]])
    hits = watch.match(raw, item["country"])
    kinds = {kind for _, kind in hits}
    tags = list(item["tags"])
    if FREE.search(raw):
        tags.append("free")
    if SALE.search(raw):
        tags.append("for sale")
    url = item["url"]
    if is_onion(url) and not hits:
        url = ""  # keep dark web locations only for incidents that affect the watchlist
    return {
        "uid": item["uid"],
        "title": redact(item["title"], 200) or "(untitled)",
        "summary": redact(item["text"], 600),
        "url": url if url.startswith(("http://", "https://")) else "",
        "published": item["published"],
        "records": item["records"] if item["records"] is not None else count_records(raw),
        "data_types": item["data_types"],
        "tags": tags,
        "matched": [term for term, _ in hits],
        "severity": "critical" if "domain" in kinds else "high" if hits else "info",
    }
