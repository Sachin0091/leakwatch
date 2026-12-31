"""Run the sources that are due."""
import time
from datetime import date, timedelta

from . import alerts
from .analyse import Watchlist, analyse
from .config import MIN_INTERVAL
from .fetch import Fetcher, FetchError
from .sources import PARSERS


def run_source(source, fetcher, watch, store, max_age_days):
    items = PARSERS[source["type"]](fetcher.get(source["url"], source["type"], source["tor"]), source)
    cutoff = (date.today() - timedelta(days=max_age_days)).isoformat()
    records = [analyse(i, watch) for i in items]
    keep = [r for r in records if r["matched"] or not r["published"] or r["published"] >= cutoff]
    return store.save(source["name"], keep), len(items)


def scan(cfg, store, log=print, fetcher=None, now_please=False):
    fetcher = fetcher or Fetcher(cfg["tor_proxy"])
    watch = Watchlist(cfg["domains"], cfg["keywords"], cfg.get("tlds", ()), cfg.get("countries", ()))
    states = store.states()
    failures = 0
    for s in cfg["sources"]:
        now = time.time()
        state = states.get(s["name"], {})
        due = state.get("next_run", 0)
        if now_please and state.get("last_ok") and not state.get("last_error"):
            due = min(due, state["last_ok"] + MIN_INTERVAL * 60)  # never faster than the feeds allow
        if due > now:
            log(f"{s['name']}: next check in {int((due - now) / 60) + 1} min")
            continue
        next_run = now + s["interval_minutes"] * 60
        try:
            new, total = run_source(s, fetcher, watch, store, cfg["max_age_days"])
        except FetchError as e:
            failures += 1
            store.set_state(s["name"], now + (e.retry_after or 600), error=str(e))
            log(f"{s['name']}: {e}")
        except Exception as e:  # one broken page must not stop the other sources
            failures += 1
            store.set_state(s["name"], next_run, error=f"could not read the page: {e}"[:300])
            log(f"{s['name']}: could not read the page: {e}")
        else:
            store.set_state(s["name"], next_run, count=total)
            log(f"{s['name']}: {total} entries read, {new} new saved")
    alerts.send(cfg, store, log)
    return failures
