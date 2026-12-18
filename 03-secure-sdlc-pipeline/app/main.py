"""Case-status API for a KYC onboarding portal (demo).

Shows two controls from the threat model in ../02-threat-model:
- T7 (IDOR): every case lookup checks that the caller owns the case.
- T13 (injection): all SQL uses bound parameters, never string formatting.

Authentication is stubbed with an API-key header so the demo runs anywhere.
In production this would be an OAuth token from the identity provider.
"""

import os
import sqlite3

from flask import Flask, abort, g, jsonify, request

DB_PATH = os.environ.get("CASE_DB", ":memory:")

# Demo API keys mapped to client IDs. Production: validated identity tokens.
API_KEYS = {
    "key-client-a": "client-a",
    "key-client-b": "client-b",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    status TEXT NOT NULL
);
"""

SEED = [
    ("CASE-1001", "client-a", "under_review"),
    ("CASE-1002", "client-b", "approved"),
]


def create_app(db_path: str = DB_PATH) -> Flask:
    app = Flask(__name__)

    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.executescript(SCHEMA)
    conn.executemany("INSERT OR IGNORE INTO cases VALUES (?, ?, ?)", SEED)
    conn.commit()

    @app.before_request
    def authenticate():
        client_id = API_KEYS.get(request.headers.get("X-API-Key", ""))
        if client_id is None:
            abort(401)
        g.client_id = client_id

    @app.get("/cases/<case_id>")
    def get_case(case_id: str):
        # Bound parameters prevent SQL injection (T13).
        row = conn.execute(
            "SELECT id, client_id, status FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        # Same 404 for "missing" and "not yours", so case IDs cannot be probed (T7).
        if row is None or row[1] != g.client_id:
            abort(404)
        return jsonify({"id": row[0], "status": row[2]})

    @app.get("/cases")
    def list_cases():
        # DEMO ONLY: deliberately vulnerable. The status filter is pasted into
        # the SQL string, so a crafted value can read other clients' cases.
        # The Static analysis (Bandit) check should block this pull request.
        status = request.args.get("status", "under_review")
        rows = conn.execute(
            f"SELECT id, status FROM cases WHERE client_id = '{g.client_id}' AND status = '{status}'"
        ).fetchall()
        return jsonify([{"id": r[0], "status": r[1]} for r in rows])

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        return resp

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000)
