import http.server
import json
import re
import threading

import pytest

from leakwatch import alerts, config, sources
from leakwatch.analyse import Watchlist, analyse, count_records
from leakwatch.fetch import Fetcher, FetchError
from leakwatch.redact import redact
from leakwatch.scan import scan
from leakwatch.store import Store
from leakwatch.web import create_app, csv_safe

ONION = "http://" + "a" * 56 + ".onion/forum"
PAGE = b"""<table>
<tr class=t><td><a class=s href=/t/1>[FREE] acme.com database 2.5M users</a></td><td>bob@acme.com:hunter2 https://mega.nz/x</td></tr>
<tr class=t><td><a class=s href=/t/2>other.org <script>alert(1)</script> 10k records for sale</a></td></tr></table>"""
SOURCE = {"name": "Forum", "type": "html", "url": ONION, "item": "tr.t", "title": "a.s", "interval_minutes": 60, "tor": True}


class FakeFetcher:
    def __init__(self, result=PAGE):
        self.result = result

    def get(self, *_):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def cfg(tmp_path):
    return {"domains": ["acme.com"], "keywords": [], "sources": [SOURCE], "database": tmp_path / "t.db",
            "max_age_days": 365, "tor_proxy": "127.0.0.1:1", "webhook_env": "LW_TEST_HOOK", "alert_format": "slack"}


@pytest.fixture
def store(cfg):
    s = Store(str(cfg["database"]))
    yield s
    s.close()


@pytest.mark.parametrize("text,hit", [
    ("dump of acme.com.", True), ("mail.acme.com", True), ("joe@ACME.com", True),
    ("notacme.com", False), ("acme.com.evil.net", False), ("acme.community", False), ("my-acme.com", False)])
def test_domain_matching(text, hit):
    assert bool(Watchlist(["acme.com"], []).match(text)) is hit


@pytest.mark.parametrize("secret", [
    "bob@x.com:hunter2", "bob@x.com", "password: hunter2", "https://mega.nz/file/abc", "magnet:?xt=urn:abc", "a" * 56 + ".onion/x",
    "5f4dcc3b5aa765d61d8327deb882cf99", "4111 1111 1111 1111", "123-45-6789", "+1 (555) 123-4567"])
def test_redaction(secret):
    out = redact(f"start {secret} end")
    assert secret not in out and "hunter2" not in out and "removed]" in out
    assert out.startswith("start") and out.endswith("end")


def test_redaction_keeps_useful_text():
    text = "In March 2020 acme.com lost 1,298,651 records and 26,000,000,000 rows"
    assert redact(text) == text


def test_record_counts():
    assert count_records("2.5M users") == 2_500_000
    assert count_records("1,298,651 customer records") == 1_298_651
    assert count_records("nothing here") is None


def test_scan_stores_only_redacted_data(cfg, store):
    logs = []
    assert scan(cfg, store, logs.append, FakeFetcher()) == 0
    rows, total = store.search()
    assert total == 2
    hit, other = sorted(rows, key=lambda r: r["severity"])
    assert hit["severity"] == "critical" and hit["matched"] == ["acme.com"] and "free" in hit["tags"]
    assert hit["records"] == 2_500_000 and hit["url"].endswith("/t/1")
    assert other["url"] == "" and "for sale" in other["tags"]
    assert not re.search(r"hunter2|bob@|mega\.nz", json.dumps(rows))
    assert any("CRITICAL" in line for line in logs)
    logs.clear()
    scan(cfg, store, logs.append, FakeFetcher())  # not due yet, and no repeat alert
    assert len(logs) == 1 and "next check" in logs[0]


def test_rescan_keeps_triage_status(cfg, store):
    records = [analyse(i, Watchlist(["acme.com"], [])) for i in sources.html(PAGE, SOURCE)]
    assert store.save("Forum", records) == 2
    fid = store.search(severity="matched")[0][0]["id"]
    store.set_status(fid, "resolved")
    assert store.save("Forum", records) == 0
    assert store.search(severity="matched")[0][0]["status"] == "resolved"


def test_rate_limit_and_layout_change_are_reported(cfg, store):
    import time
    assert scan(cfg, store, lambda _: None, FakeFetcher(FetchError("rate limited", 7200))) == 1
    assert store.states()["Forum"]["next_run"] > time.time() + 7000
    store.set_state("Forum", 0)
    assert scan(cfg, store, lambda _: None, FakeFetcher(b"<p>login</p>")) == 1
    assert "layout" in store.states()["Forum"]["last_error"]


def test_failed_webhook_is_retried_without_leaking_url(cfg, store, monkeypatch):
    monkeypatch.setenv("LW_TEST_HOOK", "http://127.0.0.1:1/secret-token")
    logs = []
    scan(cfg, store, logs.append, FakeFetcher())
    assert len(store.pending_alerts()) == 1 and "secret-token" not in "".join(logs)
    sent = []

    class Ok:
        def raise_for_status(self): pass
    monkeypatch.setattr(alerts.requests, "post", lambda url, **k: sent.append(k["json"]) or Ok())
    alerts.send(cfg, store, logs.append)
    assert len(sent) == 1 and store.pending_alerts() == []


def test_feed_parsers():
    b = [{"Name": "Acme", "Title": "Acme", "Domain": "acme.com", "AddedDate": "2026-01-02T00:00:00Z", "PwnCount": 5,
          "Description": "<b>Bad</b>", "DataClasses": ["Passwords"], "IsVerified": True}]
    assert sources.hibp(json.dumps(b), {})[0]["published"] == "2026-01-02"
    v = [{"post_title": "Acme", "group_name": "g", "discovered": "2026-01-02 03:04:05.000000", "post_url": ONION}]
    item = sources.victims(json.dumps(v), {})[0]
    assert item["published"] == "2026-01-02" and ".onion" not in json.dumps(item)
    r = b"<rss><channel><item><title>T</title><link>https://n.example/a</link><pubDate>Mon, 21 Dec 2026 22:07:26 +0000</pubDate></item></channel></rss>"
    assert sources.rss(r, {})[0]["published"] == "2026-12-21"


def test_fetcher_refuses_files_and_foreign_redirects():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            routes = {"/zip": (200, "application/zip", None), "/txt": (200, "text/plain", None),
                      "/away": (302, "text/html", "http://localhost:9/x"), "/ok": (200, "text/html", None)}
            code, ctype, loc = routes[self.path]
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if loc:
                self.send_header("Location", loc)
            self.end_headers()
            self.wfile.write(b"body")

        def log_message(self, *_): pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base, f = f"http://127.0.0.1:{srv.server_port}", Fetcher("127.0.0.1:1")
    assert f.get(base + "/ok", "html") == b"body"
    for path in ("/zip", "/txt", "/away"):
        with pytest.raises(FetchError):
            f.get(base + path, "html")
    with pytest.raises(FetchError, match="Tor"):  # onion never falls back to a direct connection
        f.get(ONION, "html")
    srv.shutdown()


def test_dashboard(cfg, store):
    scan(cfg, store, lambda _: None, FakeFetcher())
    c = create_app(cfg).test_client()
    page = c.get("/").text
    assert "Matches acme.com" in page and "<script>alert" not in page
    fid = store.search(severity="matched")[0][0]["id"]
    url = f"/findings/{fid}/status"
    assert c.post(url, data={"status": "resolved"}).status_code == 403
    token = re.search(r'name="csrf" value="([^"]+)"', page)[1]
    assert c.post(url, data={"status": "bogus", "csrf": token}).status_code == 400
    assert c.post(url, data={"status": "resolved", "csrf": token}).status_code == 303
    assert store.search(status="resolved")[1] == 1
    assert c.get("/", headers={"Host": "evil.example"}).status_code == 400
    assert c.get("/export.csv?tag=free").text.count("\n") == 2
    assert csv_safe("=cmd()") == "'=cmd()"


def test_config_errors(tmp_path):
    p = tmp_path / "c.yaml"
    for text in ("sources: []", "watchlist: {domains: ['https://acme.com']}",
                 "sources: [{name: a, type: rss, url: 'http://x.org', interval_minutes: 1}]",
                 "sources: [{name: a, type: html, url: 'http://x.org'}]"):
        p.write_text(text)
        with pytest.raises(config.ConfigError):
            config.load(p)


def test_onion_requests_go_through_the_proxy_by_name():
    """A stand-in SOCKS5 server checks that the onion name reaches the proxy instead of local DNS."""
    import socketserver
    seen = []

    class Socks(socketserver.StreamRequestHandler):
        def handle(self):
            self.rfile.read(self.rfile.read(2)[1])
            self.wfile.write(b"\x05\x00")
            head = self.rfile.read(4)
            assert head[3] == 3  # address type: domain name
            seen.append(self.rfile.read(self.rfile.read(1)[0]).decode())
            self.rfile.read(2)
            self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
            while self.rfile.readline().strip():
                pass
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(PAGE) + PAGE)

    with socketserver.TCPServer(("127.0.0.1", 0), Socks) as srv:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        assert Fetcher(f"127.0.0.1:{srv.server_address[1]}").get(ONION, "html") == PAGE
        srv.shutdown()
    assert seen == ["a" * 56 + ".onion"]


@pytest.mark.parametrize("text,country,hit", [
    ("portal.moha.gov.np leaked", "", True), ("a@bank.com.np", "", True), ("shop.np.", "", True), ("Acme", "NP", True),
    ("Kathmandu clinic", "", True), ("example.npm", "", False), ("x.np.example.org", "", False), ("numpy np array", "US", False)])
def test_country_watch(text, country, hit):
    assert bool(Watchlist([], ["Kathmandu"], ["np"], ["NP"]).match(text, country)) is hit


def test_old_matches_do_not_alert(cfg, store):
    page = b'<div class=p><b>acme.com dump</b><time>2020-01-01</time></div>'
    cfg["sources"] = [{**SOURCE, "item": ".p", "title": "b", "date": "time"}]
    logs = []
    scan(cfg, store, logs.append, FakeFetcher(page))
    assert store.search(severity="matched")[1] == 1 and store.pending_alerts() == []
    assert not any("CRITICAL" in line for line in logs)


def test_scan_now_respects_feed_limit(cfg, store):
    import time
    scan(cfg, store, lambda _: None, FakeFetcher())
    logs = []
    scan(cfg, store, logs.append, FakeFetcher(), now_please=True)
    assert "next check in" in logs[0] and int(re.search(r"in (\d+)", logs[0])[1]) <= 30
    store.db.execute("UPDATE source_state SET last_ok = ?", (int(time.time()) - 1900,))
    store.db.commit()
    logs.clear()
    scan(cfg, store, logs.append, FakeFetcher(), now_please=True)
    assert "entries read" in logs[0]


def test_report_is_drafted_once(cfg, store, tmp_path):
    from leakwatch.report import write_report
    scan(cfg, store, lambda _: None, FakeFetcher())
    f = store.search(severity="matched")[0][0]
    path, created = write_report(store.get(f["id"]), tmp_path / "r")
    assert created and "acme.com" in path.read_text() and "hunter2" not in path.read_text()
    path.write_text("edited")
    assert write_report(f, tmp_path / "r") == (path, False) and path.read_text() == "edited"
