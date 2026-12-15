#!/usr/bin/env python3
"""Verify page protection works for clients requesting gzip."""
import gzip
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from test_observe_headers import GATEWAY, TEMPLATE, docker

WASM = Path(os.environ.get("OBFUSCATOR_WASM", Path(__file__).resolve().parent / "target/wasm32-wasip1/release/cc_defense.wasm"))
HTML = (b'<html><body id="loginform" class="demo"><script>var ConsoleEnterExecutes=false\n'
        b'AJAX.scriptHandler.add("example")</script><p>PAGE_PROTECTION_GZIP_TEST</p></body></html>')

LARGE_HTML = HTML.replace(b"</body>", b"<p>" + b"x" * (230 * 1024) + b"</p></body>")


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        compressed = "gzip" in self.headers.get("Accept-Encoding", "")
        html = LARGE_HTML if self.path.startswith("/large") else HTML
        body = gzip.compress(html) if compressed else html
        chunked = self.path.endswith("-chunked")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(body)))
        if compressed:
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        if chunked:
            for offset in range(0, len(body), 8192):
                chunk = body[offset:offset + 8192]
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.flush()
                time.sleep(.01)
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.wfile.write(body)

    def log_message(self, *_):
        pass


def request(port, protect=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Accept-Encoding": "gzip"}
        if protect:
            headers["X-Protect"] = protect
        conn.request("GET", "/", headers=headers)
        response = conn.getresponse()
        return response.status, dict((key.lower(), value) for key, value in response.getheaders()), response.read()
    finally:
        conn.close()


def main():
    assert WASM.is_file(), WASM
    gateway_ip = json.loads(docker("network", "inspect", "bridge"))[0]["IPAM"]["Config"][0]["Gateway"]
    backend = ThreadingHTTPServer((gateway_ip, 0), Backend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    name = f"cc-obfuscator-gzip-{os.getpid()}"
    try:
        config = {"rule_name": "cc-obfuscator-gzip-test", "failure_mode": "fail_open",
                  "redis": {"service_name": "redis"},
                  "ssukka": {"structural": False, "js_ast": False, "rename_ids": True},
                  "rule_by_obfuscator_items": [{"id": "obfuscator-test", "limit_by_header": "x-protect",
                                                 "limit_keys": [{"key": "yes"}]},
                                               {"id": "obfuscator-new", "limit_by_header": "x-protect",
                                                "limit_keys": [{"key": "new"}], "encrypt_html": True,
                                                "encrypt_css": True, "encrypt_js": True},
                                               {"id": "obfuscator-off", "limit_by_header": "x-protect",
                                                "limit_keys": [{"key": "off"}], "encrypt_html": False,
                                                "encrypt_css": False, "encrypt_js": False}]}
        template = TEMPLATE.read_text().replace(
            'direct_response: {status: 200, body: {inline_string: "upstream-ok"}}',
            'route: {cluster: test_backend}',
        )
        template = template.replace("          codec_type: AUTO", "          codec_type: AUTO\n"
                                    "          http2_protocol_options: {initial_stream_window_size: 1048576}")
        template, count = re.subn(r"value: '\{\"useCRS\".*\}'",
                                  lambda _: "value: '" + json.dumps(config, separators=(",", ":")) + "'", template)
        assert count == 1
        template += f"""\n  clusters:
  - name: test_backend
    connect_timeout: 1s
    type: STATIC
    load_assignment:
      cluster_name: test_backend
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: {{address: {gateway_ip}, port_value: {backend.server_port}}}
"""
        with tempfile.TemporaryDirectory(prefix="cc-obfuscator-gzip-") as directory:
            config_file = Path(directory) / "envoy.yaml"
            config_file.write_text(template)
            docker("run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::10000", "-p", "127.0.0.1::9901",
                   "--entrypoint", "envoy", "-v", f"{config_file}:/etc/envoy/envoy.yaml:ro",
                   "-v", f"{WASM}:/etc/envoy/plugin.wasm:ro", GATEWAY,
                   "-c", "/etc/envoy/envoy.yaml", "--concurrency", "2", "--log-level", "warning")
            port = int(docker("port", name, "10000/tcp").rsplit(":", 1)[1])
            admin = int(docker("port", name, "9901/tcp").rsplit(":", 1)[1])
            for _ in range(60):
                try:
                    if urllib.request.urlopen(f"http://127.0.0.1:{admin}/ready", timeout=1).read() == b"LIVE\n":
                        break
                except OSError:
                    time.sleep(.2)
            else:
                raise RuntimeError("Envoy did not become ready: " + docker("logs", name))
            for mode in (None, "off"):
                status, headers, body = request(port, mode)
                assert status == 200 and headers.get("content-encoding") == "gzip" and gzip.decompress(body) == HTML
            for mode in ("yes", "new"):
                status, headers, body = request(port, mode)
                assert status == 200 and "content-encoding" not in headers, (status, headers)
                assert headers.get("cache-control") == "no-store", headers
                assert b"PAGE_PROTECTION_GZIP_TEST" not in body and b"TextDecoder" in body, body[:200]
                assert b'id="loginform"' in body and b'class="demo"' in body, body[:200]
                script = re.search(rb"<script>(.*?)</script>", body, re.I | re.S)[1]
                assert b"=>{" in script, script
                subprocess.run(["node"], input=(
                    b'var AJAX={scriptHandler:{add(value){if(value!=="example"||ConsoleEnterExecutes!==false)throw Error("changed script behavior");globalThis.called=true;}}};\n'
                    + script + b'\nif(!globalThis.called)throw Error("script did not call AJAX");'
                ), check=True)
            print("gzip client: unmatched and all-off stay gzip; legacy and new use the same HTML and JS presets")

            for path in ("/", "/small-chunked", "/large-fixed", "/large-chunked"):
                body = subprocess.check_output([
                    "curl", "--fail", "--silent", "--show-error", "--http2-prior-knowledge",
                    "--max-time", "8", "-H", "X-Protect: yes", "-H", "Accept-Encoding: gzip",
                    f"http://127.0.0.1:{port}{path}",
                ])
                original = LARGE_HTML if path.startswith("/large") else HTML
                if path.endswith("-chunked"):
                    assert body == original, (path, len(body), len(original))
                else:
                    assert body and body != original and b"PAGE_PROTECTION_GZIP_TEST" not in body, (path, len(body))
            print("HTTP/2: fixed-length HTML is obfuscated; chunked HTML passes through")
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        backend.shutdown()
        backend.server_close()


if __name__ == "__main__":
    main()
