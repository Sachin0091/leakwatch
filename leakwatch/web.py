"""Local dashboard. Binds to 127.0.0.1 only and has no login, so do not expose it to a network."""
import csv
import hmac
import io
import secrets
import time

from flask import Flask, Response, abort, g, redirect, render_template, request, url_for

from .config import is_onion
from .store import STATUSES, Store

PAGE = 50
FILTERS = ("q", "severity", "source", "status", "tag")


def ago(ts):
    if not ts:
        return "never"
    minutes = int((time.time() - ts) / 60)
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{minutes} min ago"
    return f"{minutes // 60} h ago" if minutes < 2880 else f"{minutes // 1440} days ago"


def csv_safe(value):
    """Stop spreadsheet apps from running scraped text as a formula."""
    value = "" if value is None else str(value)
    return "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r")) else value


def create_app(cfg):
    app = Flask(__name__)
    csrf = secrets.token_urlsafe(32)
    app.jinja_env.filters["ago"] = ago
    app.jinja_env.tests["onion"] = is_onion

    def store():
        if "store" not in g:
            g.store = Store(str(cfg["database"]))
        return g.store

    @app.teardown_appcontext
    def close(_):
        if "store" in g:
            g.pop("store").close()

    @app.before_request
    def guard():
        # Blocks DNS rebinding: other websites cannot reach the dashboard under their own name
        if request.host.rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):
            abort(400)
        if request.method == "POST" and not hmac.compare_digest(request.form.get("csrf", "").encode(), csrf.encode()):
            abort(403)

    @app.after_request
    def headers(r):
        r.headers["Content-Security-Policy"] = ("default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
                                                "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Cache-Control"] = "no-store"
        return r

    def filters():
        return {k: request.args.get(k, "").strip()[:200] for k in FILTERS}

    @app.get("/")
    def index():
        f = filters()
        page = min(max(request.args.get("page", 1, type=int), 1), 100_000)
        rows, total = store().search(**f, limit=PAGE, offset=(page - 1) * PAGE)
        states = store().states()
        return render_template(
            "index.html", rows=rows, total=total, f=f, page=page, pages=max(1, -(-total // PAGE)), csrf=csrf,
            statuses=STATUSES, open_matches=store().open_matches(), watching=(cfg["domains"] + cfg["keywords"] + [f".{t}" for t in cfg.get("tlds", ())]
                      + [f"country {c}" for c in cfg.get("countries", ())]),
            sources=[{"name": s["name"], "tor": s["tor"], **states.get(s["name"], {})} for s in cfg["sources"]],
            query={k: v for k, v in f.items() if v})

    @app.post("/findings/<int:finding_id>/status")
    def set_status(finding_id):
        status = request.form.get("status", "")
        if status not in STATUSES:
            abort(400)
        if not store().set_status(finding_id, status):
            abort(404)
        back = {k: v for k, v in request.args.items() if k in FILTERS + ("page",)}
        return redirect(url_for("index", **back, _anchor=f"f{finding_id}"), 303)

    @app.get("/export.csv")
    def export():
        rows, _ = store().search(**filters(), limit=100_000)
        out = io.StringIO()
        w = csv.writer(out)
        columns = ("published", "severity", "status", "title", "source", "records", "matched", "tags", "data_types", "summary", "url")
        w.writerow(columns)
        for r in rows:
            w.writerow([csv_safe(", ".join(r[c]) if isinstance(r[c], list) else r[c]) for c in columns])
        return Response(out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=leakwatch.csv"})

    return app
