import os
import http.server
import socketserver
import webbrowser

class QuantumWebHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, directory=None, **kwargs):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        super().__init__(*args, directory=base_dir, **kwargs)

def start_server(port: int = 8080, open_browser: bool = True):
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.chdir(base_dir)

    handler = QuantumWebHandler
    with socketserver.TCPServer(("", port), handler) as httpd:
        url = f"http://localhost:{port}/index.html"
        print(f"==================================================")
        print(f"🛡️ QuantumShield Web UI Dashboard active at:")
        print(f"👉 {url}")
        print(f"==================================================")
        if open_browser:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down QuantumShield Web UI server.")
