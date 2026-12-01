"""API de démonstration du TP 4 : lit les commandes dans PostgreSQL (zone données)."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pg8000.native

DB_HOST = os.environ.get("DB_HOST", "10.0.3.10")
DB_NAME = os.environ.get("DB_NAME", "boutique")
DB_USER = os.environ.get("DB_USER", "app")
DB_PASSWORD_FILE = os.environ.get("DB_PASSWORD_FILE", "/secrets/db_password")


def db_password():
    # Le secret est lu dans un fichier monté, jamais dans le code ni dans l'image
    with open(DB_PASSWORD_FILE, encoding="utf-8") as f:
        return f.read().strip()


def commandes():
    con = pg8000.native.Connection(DB_USER, host=DB_HOST, database=DB_NAME,
                                   password=db_password(), timeout=4)
    try:
        rows = con.run("SELECT id, client, produit, montant FROM commandes ORDER BY id")
    finally:
        con.close()
    return [{"id": r[0], "client": r[1], "produit": r[2], "montant": float(r[3])} for r in rows]


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/health":
            self.reply(200, {"status": "ok", "service": "api"})
        elif self.path == "/api/commandes":
            try:
                self.reply(200, {"source": f"{DB_HOST}:5432", "commandes": commandes()})
            except Exception as e:  # noqa: BLE001 - on renvoie l'erreur au client de démo
                self.reply(502, {"erreur": f"base de données injoignable : {e}"})
        else:
            self.reply(404, {"erreur": "introuvable"})

    def log_message(self, fmt, *args):
        print(f"[api] {self.client_address[0]} {fmt % args}", flush=True)


if __name__ == "__main__":
    print("[api] écoute sur 0.0.0.0:8080", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
