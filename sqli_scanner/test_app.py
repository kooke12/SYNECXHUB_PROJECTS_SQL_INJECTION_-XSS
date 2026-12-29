"""Deliberately vulnerable practice app. Listens on 127.0.0.1 only."""
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        p = urlsplit(self.path)
        i = parse_qs(p.query).get("id", ["1"])[0]
        body = '<a href="/item?id=1">item</a> <a href="/safe?id=1">safe</a>'
        if p.path in ("/item", "/safe"):
            db = sqlite3.connect(":memory:")
            db.executescript("create table t(id integer, name text); insert into t values(1,'Laptop');")
            try:
                if p.path == "/item":   # vulnerable on purpose
                    rows = db.execute(f"select name from t where id = {i}").fetchall()
                else:                   # the fix: parameterised query
                    rows = db.execute("select name from t where id = ?", (i,)).fetchall()
                body = f"<h1>Result</h1><p>{rows[0][0] if rows else 'Nothing found here'}</p>"
            except sqlite3.Error as e:
                body = f"sqlite3.OperationalError: {e}"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

HTTPServer(("127.0.0.1", 8001), H).serve_forever()
