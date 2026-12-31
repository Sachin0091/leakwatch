import argparse
import time

from . import config
from .fetch import Fetcher
from .scan import scan
from .store import Store


def main(argv=None):
    p = argparse.ArgumentParser(prog="leakwatch", description="Monitor leak posts and breach feeds for your organisation.")
    p.add_argument("-c", "--config", default="config.yaml")
    sub = p.add_subparsers(dest="command", required=True)
    sc = sub.add_parser("scan", help="check every source that is due, once")
    sc.add_argument("--now", action="store_true", help="skip the usual wait, for example after changing the watchlist")
    rp = sub.add_parser("report", help="draft a disclosure report for one finding")
    rp.add_argument("id", type=int, help="the number shown next to the finding in the dashboard")
    sub.add_parser("monitor", help="keep checking until stopped with Ctrl+C")
    sub.add_parser("check-tor", help="test the Tor connection")
    d = sub.add_parser("dashboard", help="open the local web dashboard")
    d.add_argument("--port", type=int, default=8787)
    args = p.parse_args(argv)

    try:
        cfg = config.load(args.config)
    except config.ConfigError as e:
        print(f"Configuration problem: {e}")
        return 2

    if args.command == "check-tor":
        ok, message = Fetcher(cfg["tor_proxy"]).tor_status()
        print(f"Tor: {message}" if ok else f"Tor is not reachable at {cfg['tor_proxy']} ({message})")
        return 0 if ok else 1

    if args.command == "dashboard":
        from .web import create_app
        print(f"Dashboard: http://127.0.0.1:{args.port}")
        create_app(cfg).run(host="127.0.0.1", port=args.port)
        return 0

    if args.command == "report":
        from .report import write_report
        store = Store(str(cfg["database"]))
        try:
            finding = store.get(args.id)
        finally:
            store.close()
        if not finding:
            print(f"There is no finding number {args.id}")
            return 1
        path, created = write_report(finding)
        print(f"Draft written to {path}" if created else f"{path} already exists and was left unchanged")
        return 0

    if not any(cfg[k] for k in ("domains", "keywords", "tlds", "countries")):
        print("Watchlist is empty: leaks will be listed, but nothing can alert. Add your domains to config.yaml.")
    store = Store(str(cfg["database"]))
    try:
        if args.command == "scan":
            return 1 if scan(cfg, store, now_please=args.now) else 0
        while True:
            print(time.strftime("\n%Y-%m-%d %H:%M:%S"))
            scan(cfg, store)
            states = store.states()
            due = min(states[s["name"]]["next_run"] for s in cfg["sources"])
            time.sleep(max(60, due - time.time()))
    except KeyboardInterrupt:
        print("\nStopped")
        return 0
    finally:
        store.close()
