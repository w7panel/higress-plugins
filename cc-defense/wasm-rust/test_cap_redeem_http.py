#!/usr/bin/env python3
"""Check Redis-backed Cap redemption through an isolated Envoy and Redis."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

from test_observe_headers import GATEWAY, TEMPLATE, docker, free_port

WASM = Path(__file__).resolve().parent / "target/wasm32-wasip1/release/cc_defense.wasm"


class Backend(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", "0")))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_):
        pass


def post(port, endpoint, body):
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/.well-known/cc-defense/cap/{endpoint}",
        data=json.dumps(body).encode(), headers={"content-type": "application/json"},
    )
    try:
        response = urllib.request.urlopen(request, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def main():
    assert WASM.is_file(), f"Build first: cargo build --locked --release --target wasm32-wasip1 ({WASM})"
    gateway = json.loads(docker("network", "inspect", "bridge"))[0]["IPAM"]["Config"][0]["Gateway"]
    redis_port = free_port(gateway)
    password = "task18-test-only"
    redis = subprocess.Popen(
        ["redis-server", "--bind", gateway, "--port", str(redis_port),
         "--requirepass", password, "--save", "", "--appendonly", "no"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    backend = ThreadingHTTPServer((gateway, 0), Backend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    name = f"cc-cap-redeem-{os.getpid()}"
    try:
        config = {
            "rule_name": name,
            "redis": {"service_name": "redis", "service_port": redis_port, "password": password},
            "challenge": {"protocol": "cap", "level": "click", "secret": "task18-test-only-secret-0123456789"},
        }
        # Envoy direct_response skips request-body callbacks, so use a real upstream.
        envoy = TEMPLATE.read_text().replace(
            'direct_response: {status: 200, body: {inline_string: "upstream-ok"}}',
            'route: {cluster: test_backend}',
        )
        envoy, count = re.subn(r"value: '\{\"useCRS\".*\}'", lambda _: "value: '" + json.dumps(config, separators=(",", ":")) + "'", envoy)
        assert count == 1
        envoy += f"""\n  clusters:
  - name: test_backend
    connect_timeout: 1s
    type: STATIC
    load_assignment:
      cluster_name: test_backend
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: {{address: {gateway}, port_value: {backend.server_port}}}
  - name: outbound|{redis_port}||redis
    connect_timeout: 1s
    type: STATIC
    load_assignment:
      cluster_name: outbound|{redis_port}||redis
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: {{address: {gateway}, port_value: {redis_port}}}
"""
        with tempfile.TemporaryDirectory(prefix="cc-cap-redeem-") as directory:
            config_file = Path(directory) / "envoy.yaml"
            config_file.write_text(envoy)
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
            status, challenge = post(port, "challenge", {})
            assert status == 200 and challenge.get("token"), (status, challenge)
            status, result = post(port, "redeem", {"token": challenge["token"], "solutions": []})
            assert (status, result.get("error")) == (403, "invalid_solution"), (status, result)
            status, result = post(port, "redeem", {"token": "invalid", "solutions": []})
            assert (status, result.get("error")) == (403, "invalid_token"), (status, result)
            print("Cap challenge 200; Redis-backed invalid solution 403; invalid token 403")
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        redis.terminate()
        redis.wait(timeout=5)
        backend.shutdown()
        backend.server_close()


if __name__ == "__main__":
    main()
