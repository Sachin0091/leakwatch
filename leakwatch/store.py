"""SQLite storage."""
import json
import os
import sqlite3
import time

STATUSES = ("new", "investigating", "resolved", "ignored")
SEVERITIES = ("critical", "high", "info")

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL, uid TEXT NOT NULL,
  title TEXT NOT NULL, summary TEXT NOT NULL, url TEXT NOT NULL,
  published TEXT, records INTEGER,
  data_types TEXT NOT NULL, tags TEXT NOT NULL, matched TEXT NOT NULL, severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new', alerted INTEGER NOT NULL DEFAULT 0, first_seen INTEGER NOT NULL,
  UNIQUE (source, uid)
);
CREATE INDEX IF NOT EXISTS findings_order ON findings (published DESC, id DESC);
CREATE TABLE IF NOT EXISTS source_state (
  name TEXT PRIMARY KEY, next_run INTEGER NOT NULL DEFAULT 0,
  last_ok INTEGER, last_count INTEGER, last_error TEXT
);
"""


class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.db = sqlite3.connect(path, timeout=30)
        os.chmod(path, 0o600)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def save(self, source, records):
        """Insert or refresh findings. Returns how many were new. Triage status is preserved."""
        count = "SELECT count(*) FROM findings"
        before = self.db.execute(count).fetchone()[0]
        with self.db:
            self.db.executemany(
                """INSERT INTO findings (source, uid, title, summary, url, published, records, data_types, tags,
                                         matched, severity, first_seen)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT (source, uid) DO UPDATE SET title=excluded.title, summary=excluded.summary,
                     url=excluded.url, published=excluded.published, records=excluded.records,
                     data_types=excluded.data_types, tags=excluded.tags, matched=excluded.matched,
                     severity=excluded.severity""",
                [(source, r["uid"], r["title"], r["summary"], r["url"], r["published"], r["records"],
                  json.dumps(r["data_types"]), json.dumps(r["tags"]), json.dumps(r["matched"]), r["severity"],
                  int(time.time())) for r in records],
            )
        return self.db.execute(count).fetchone()[0] - before

    def pending_alerts(self):
        return self._rows("SELECT * FROM findings WHERE severity != 'info' AND alerted = 0 AND status = 'new' ORDER BY id")

    def get(self, finding_id):
        rows = self._rows("SELECT * FROM findings WHERE id = ?", (finding_id,))
        return rows[0] if rows else None

    def mark_alerted(self, ids):
        with self.db:
            self.db.executemany("UPDATE findings SET alerted = 1 WHERE id = ?", [(i,) for i in ids])

    def set_status(self, finding_id, status):
        if status not in STATUSES:
            raise ValueError("unknown status")
        with self.db:
            return self.db.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id)).rowcount

    def search(self, q="", severity="", source="", status="", tag="", limit=50, offset=0):
        where, args = ["1=1"], []
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(title LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\')")
            args += [like, like]
        if severity == "matched":
            where.append("severity != 'info'")
        for column, value in (("source", source), ("status", status)):
            if value:
                where.append(f"{column} = ?")
                args.append(value)
        if tag:
            where.append("EXISTS (SELECT 1 FROM json_each(tags) WHERE value = ?)")
            args.append(tag)
        clause = " AND ".join(where)
        total = self.db.execute(f"SELECT count(*) FROM findings WHERE {clause}", args).fetchone()[0]
        rows = self._rows(f"SELECT * FROM findings WHERE {clause} ORDER BY published DESC, id DESC LIMIT ? OFFSET ?",
                          args + [limit, offset])
        return rows, total

    def open_matches(self):
        return self.db.execute("SELECT count(*) FROM findings WHERE severity != 'info' "
                               "AND status IN ('new', 'investigating')").fetchone()[0]

    def states(self):
        return {r["name"]: dict(r) for r in self.db.execute("SELECT * FROM source_state")}

    def set_state(self, name, next_run, count=None, error=None):
        ok = None if error else int(time.time())
        with self.db:
            self.db.execute(
                """INSERT INTO source_state (name, next_run, last_ok, last_count, last_error) VALUES (?,?,?,?,?)
                   ON CONFLICT (name) DO UPDATE SET next_run=excluded.next_run,
                     last_ok=coalesce(excluded.last_ok, last_ok), last_count=coalesce(excluded.last_count, last_count),
                     last_error=excluded.last_error""",
                (name, int(next_run), ok, count, error))

    def _rows(self, sql, args=()):
        rows = [dict(r) for r in self.db.execute(sql, args)]
        for r in rows:
            for key in ("data_types", "tags", "matched"):
                r[key] = json.loads(r[key])
        return rows
