"""Send watchlist matches to a webhook."""
import os
from datetime import date, timedelta

import requests


def describe(f):
    parts = [f"[{f['severity'].upper()}] {f['title']}", f"Matched: {', '.join(f['matched'])}", f"Source: {f['source']}"]
    if f["published"]:
        parts.append(f"Date: {f['published']}")
    if f["records"]:
        parts.append(f"Records: {f['records']:,}")
    return "\n".join(parts)


def payload(f, fmt):
    text = describe(f)
    if fmt == "slack":
        return {"text": text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}
    if fmt == "discord":
        return {"content": text[:1900], "allowed_mentions": {"parse": []}}
    return {k: f[k] for k in ("severity", "title", "summary", "matched", "source", "url", "published", "records", "tags")}


def send(cfg, store, log=print):
    findings = store.pending_alerts()
    # A new watchlist can match years of history. List that in the dashboard instead of sending it all.
    cutoff = (date.today() - timedelta(days=30)).isoformat()
    old = [f for f in findings if f["published"] and f["published"] < cutoff]
    if old:
        store.mark_alerted([f["id"] for f in old])
        log(f"{len(old)} older matches added to the dashboard without an alert")
    findings = [f for f in findings if f not in old]
    if not findings:
        return
    for f in findings:
        log("\n" + describe(f))
    hook = os.environ.get(cfg["webhook_env"])
    if not hook:
        store.mark_alerted([f["id"] for f in findings])
        return
    for f in findings:
        try:
            requests.post(hook, json=payload(f, cfg["alert_format"]), timeout=20, allow_redirects=False).raise_for_status()
        except requests.RequestException as e:
            # Do not print the exception: it contains the secret webhook URL. Unsent alerts retry next time.
            log(f"Webhook failed ({type(e).__name__}); will retry on the next check")
            return
        store.mark_alerted([f["id"]])
