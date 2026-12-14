"""Regresión de rc-6 (revisión de código del 2026-12-10)."""
import json, threading
from http.server import HTTPServer, SimpleHTTPRequestHandler
from vibescan.cli import main

class H(SimpleHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><body>hola</body></html>"
        self.send_response(200); self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass

def test_cli_reusar_out_no_mezcla_logs(tmp_path):
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        args = ["scan", f"127.0.0.1:{srv.server_port}", "--rps", "50", "--out", str(tmp_path)]
        assert main(args) == 0
        assert main(args) == 0
    finally:
        srv.shutdown()
    lines = (tmp_path / "requests.jsonl").read_text(encoding="utf-8").splitlines()
    count = json.loads((tmp_path / "findings.json").read_text(encoding="utf-8"))["request_count"]
    assert len(lines) == count, f"requests.jsonl {len(lines)} vs request_count {count}"
