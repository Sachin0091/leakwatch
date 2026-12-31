"""Load and validate config.yaml."""
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

SOURCE_TYPES = {"hibp", "victims", "rss", "html"}
MIN_INTERVAL = 30  # minutes; keeps us within the feeds' published limits
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}")


class ConfigError(Exception):
    pass


def is_onion(url):
    return (urlsplit(url).hostname or "").endswith(".onion")


def _strings(value, name):
    value = value or []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{name} must be a list of text values")
    return [v.strip() for v in value if v.strip()]


def load(path):
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except FileNotFoundError:
        raise ConfigError(f"{path} not found")
    except yaml.YAMLError as e:
        raise ConfigError(f"{path} is not valid YAML: {e}")
    if not isinstance(raw, dict):
        raise ConfigError(f"{path} must contain settings, not a list or plain text")

    watch = raw.get("watchlist") or {}
    domains = [d.lower().lstrip("@").rstrip(".") for d in _strings(watch.get("domains"), "watchlist.domains")]
    for d in domains:
        if not DOMAIN.fullmatch(d):
            raise ConfigError(f"watchlist.domains: '{d}' is not a domain (use mycompany.com, no https://)")
    keywords = _strings(watch.get("keywords"), "watchlist.keywords")
    for k in keywords:
        if len(k) < 3:
            raise ConfigError(f"watchlist.keywords: '{k}' is too short and would match everything")

    tlds = [t.lower().strip(".") for t in _strings(watch.get("tlds"), "watchlist.tlds")]
    for t in tlds:
        if not re.fullmatch(r"[a-z0-9-]{2,}(?:\.[a-z0-9-]{2,})*", t):
            raise ConfigError(f"watchlist.tlds: '{t}' is not a domain ending (use np)")
    countries = [c.upper() for c in _strings(watch.get("countries"), "watchlist.countries")]
    for c in countries:
        if not re.fullmatch(r"[A-Z]{2}", c):
            raise ConfigError(f"watchlist.countries: '{c}' must be a two-letter code (use NP)")

    sources, names = [], set()
    for s in raw.get("sources") or []:
        name, kind, url = s.get("name"), s.get("type"), s.get("url") or ""
        if not name or name in names:
            raise ConfigError(f"every source needs a unique name (problem: {name!r})")
        names.add(name)
        if kind not in SOURCE_TYPES:
            raise ConfigError(f"{name}: type must be one of {', '.join(sorted(SOURCE_TYPES))}")
        if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).hostname:
            raise ConfigError(f"{name}: url must start with http:// or https://")
        if kind == "html" and not s.get("item"):
            raise ConfigError(f"{name}: html sources need an 'item' CSS selector")
        interval = s.get("interval_minutes", 180)
        if not isinstance(interval, int) or interval < MIN_INTERVAL:
            raise ConfigError(f"{name}: interval_minutes must be {MIN_INTERVAL} or more")
        sources.append({**s, "interval_minutes": interval, "tor": is_onion(url) or bool(s.get("tor"))})
    if not sources:
        raise ConfigError("no sources are configured")

    alerts = raw.get("alerts") or {}
    if alerts.get("format", "slack") not in ("slack", "discord", "json"):
        raise ConfigError("alerts.format must be slack, discord or json")

    db = Path(raw.get("database") or "data/leakwatch.db")
    return {
        "domains": domains,
        "keywords": keywords,
        "tlds": tlds,
        "countries": countries,
        "sources": sources,
        "database": db if db.is_absolute() else path.resolve().parent / db,
        "max_age_days": int(raw.get("max_age_days") or 365),
        "tor_proxy": (raw.get("tor") or {}).get("proxy") or "127.0.0.1:9050",
        "webhook_env": alerts.get("webhook_env") or "LEAKWATCH_WEBHOOK",
        "alert_format": alerts.get("format", "slack"),
    }
