"""Regresión de rc-5 (revisión de código del 2026-12-10)."""
import socket
from vibescan.cli import main

def test_cli_scan_inalcanzable_no_devuelve_0(tmp_path, capsys):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    rc = main(["scan", f"127.0.0.1:{port}", "--timeout", "2", "--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc != 0 and "incompleto" in out.lower(), f"rc={rc}\n{out}"
