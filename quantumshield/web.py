import json
import os
import http.server
import shutil
import subprocess
import sys
import webbrowser
from typing import Optional

from .discovery import CryptoScanner
from .cbom import CBOMGenerator
from .risk import RiskCalculator
from .recommender import MigrationRecommender
from .refactor import CodeRefactorer

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB limit per file scan


class QuantumWebHandler(http.server.SimpleHTTPRequestHandler):
    """Serves the QuantumShield GUI and provides live REST API endpoints for file scanning & auto-fixing."""

    def __init__(self, *args, directory=None, **kwargs):
        super().__init__(*args, directory=BASE_DIR, **kwargs)

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _send_json(self, status_code: int, payload: dict):
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api/health":
            self._send_json(200, {
                "status": "ok",
                "service": "QuantumShield Live Analyzer API",
                "version": "0.2.0",
                "standards": ["NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)", "NIST FIPS 205 (SLH-DSA)"]
            })
            return

        if path == "/api/rules":
            self._send_json(200, {
                "rules": CryptoScanner.RULES,
                "supported_extensions": CryptoScanner.SUPPORTED_EXTENSIONS
            })
            return

        if path == "/":
            self.path = "/index.html"

        super().do_GET()

    def do_POST(self):
        path = self.path.split("?")[0]
        if path != "/api/scan":
            self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length header"})
            return

        if content_length <= 0:
            self._send_json(400, {"error": "Empty request body"})
            return

        if content_length > MAX_UPLOAD_BYTES:
            self._send_json(413, {"error": f"File too large. Max supported size is {MAX_UPLOAD_BYTES // (1024 * 1024)} MB."})
            return

        try:
            raw_body = self.rfile.read(content_length)
            data = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            self._send_json(400, {"error": f"Invalid JSON payload: {exc}"})
            return

        filename = os.path.basename(data.get("filename") or "uploaded_code.py")
        content = data.get("content")
        if content is None or not isinstance(content, str):
            self._send_json(400, {"error": "Missing 'content' string field"})
            return

        exposure = data.get("exposure", "public")
        retention = data.get("retention", "10+")
        compliance = data.get("compliance", "cnsa")
        mode = data.get("mode", "hybrid")
        if mode not in ("hybrid", "pqc"):
            mode = "hybrid"

        # 1. Discover vulnerabilities using real CryptoScanner
        findings = CryptoScanner.scan_content(content, filename=filename, use_extension_filter=True)

        # If extension is recognized but returned 0 findings, also do a smart fallback check across code patterns
        # only when filename has no extension or .txt (handled in scan_content already).

        # 2. Risk calculation
        calculator = RiskCalculator(exposure=exposure, retention=retention, compliance=compliance)
        risk = calculator.evaluate(findings)

        # 3. Per-finding recommendations
        recommendations = [MigrationRecommender.get_recommendation(f) for f in findings]

        # 4. Step-by-step migration instructions
        instructions = MigrationRecommender.get_migration_instructions(filename, findings, mode=mode)

        # 5. Automated fixed code
        refactor_result = CodeRefactorer.refactor_with_details(content, filename=filename, mode=mode)

        # 6. CycloneDX 1.6 CBOM
        cbom = CBOMGenerator(project_name=filename).generate(findings)

        self._send_json(200, {
            "filename": filename,
            "line_count": len(content.splitlines()),
            "findings": [f.to_dict() for f in findings],
            "risk": risk,
            "recommendations": recommendations,
            "instructions": instructions,
            "refactor": refactor_result,
            "cbom": cbom
        })


def _open_gui_window(url: str, app_window: bool = False):
    if app_window and sys.platform.startswith("win"):
        candidates = [
            shutil.which("msedge"),
            shutil.which("chrome"),
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ]
        for exe in candidates:
            if exe and os.path.exists(exe):
                try:
                    subprocess.Popen([exe, f"--app={url}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    return
                except Exception:
                    pass
    try:
        webbrowser.open(url)
    except Exception:
        pass


def start_server(
    port: Optional[int] = None,
    host: str = "0.0.0.0",
    open_browser: bool = True,
    app_window: bool = False
):
    if port is None:
        port = int(os.environ.get("PORT", "8080"))

    class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
        allow_reuse_address = True

    with ReusableThreadingHTTPServer((host, port), QuantumWebHandler) as httpd:
        display_host = "localhost" if host in ("0.0.0.0", "127.0.0.1") else host
        url = f"http://{display_host}:{port}/"
        print("==================================================")
        print("QuantumShield Full GUI & Live Scanner Server")
        print(f"URL: {url}")
        print(f"API: {url}api/scan")
        print("Press Ctrl+C to stop.")
        print("==================================================")
        if open_browser:
            _open_gui_window(url, app_window=app_window)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down QuantumShield Web UI server.")
