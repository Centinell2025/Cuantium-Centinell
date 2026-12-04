"""Cuantium inventory service, bound to the local machine."""
import argparse
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MANDATORY = {"asset", "algorithm", "owner", "retention", "status"}
STATUSES = {"Pendiente", "En evaluación", "Piloto", "Validado"}


def valid_inventory(rows):
    return isinstance(rows, list) and len(rows) <= 5000 and all(
        isinstance(row, dict) and set(row) == MANDATORY
        and all(isinstance(value, str) and 0 < len(value.strip()) <= 160 for value in row.values())
        and row["status"] in STATUSES and row["retention"] in {"Corta", "Prolongada"}
        for row in rows
    )


def application(database):
    with sqlite3.connect(database) as db:
        db.execute("CREATE TABLE IF NOT EXISTS inventory (id INTEGER PRIMARY KEY, version INTEGER NOT NULL, data TEXT NOT NULL)")
        db.execute("INSERT OR IGNORE INTO inventory VALUES (1, 0, '[]')")

    class Handler(BaseHTTPRequestHandler):
        def send(self, status, value, mime="application/json"):
            body = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def allowed(self):
            host = self.headers.get("Host")
            return host in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"} and (
                self.headers.get("Origin") in {None, f"http://{host}"}
            )

        def do_GET(self):
            if not self.allowed():
                return self.send(403, {"error": "Origen no permitido"})
            if self.path in {"/", "/index.html"}:
                return self.send(200, (ROOT / "index.html").read_bytes(), "text/html")
            if self.path != "/api/inventory":
                return self.send(404, {"error": "Ruta desconocida"})
            with sqlite3.connect(database) as db:
                version, data = db.execute("SELECT version, data FROM inventory WHERE id=1").fetchone()
            self.send(200, {"version": version, "rows": json.loads(data)})

        def do_PUT(self):
            if not self.allowed():
                return self.send(403, {"error": "Origen no permitido"})
            if self.path != "/api/inventory":
                return self.send(404, {"error": "Ruta desconocida"})
            if self.headers.get_content_type() != "application/json":
                return self.send(415, {"error": "Se requiere JSON"})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 4_000_000:
                    return self.send(413, {"error": "Tamaño inválido"})
                data = json.loads(self.rfile.read(size))
                if not isinstance(data, dict) or type(data.get("version")) is not int or not 0 <= data["version"] < 2**63 - 1:
                    raise ValueError("Versión inválida")
                if not valid_inventory(data.get("rows")):
                    raise ValueError("Inventario inválido")
            except (ValueError, RecursionError):
                return self.send(400, {"error": "Inventario inválido"})
            with sqlite3.connect(database) as db:
                result = db.execute("UPDATE inventory SET version=version+1, data=? WHERE id=1 AND version=?",
                                    (json.dumps(data["rows"], ensure_ascii=False), data["version"]))
            if not result.rowcount:
                return self.send(409, {"error": "El inventario cambió. Carga la versión actual."})
            self.send(200, {"version": data["version"] + 1})

    return Handler


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", type=Path, default=Path("cuantium.sqlite3"))
    options = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", options.port), application(options.db)) as server:
        print(f"http://127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()
