#!/usr/bin/env python3
"""Exercise observe-mode quota headers through an isolated Envoy and Redis."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GATEWAY = "higress-registry.cn-hangzhou.cr.aliyuncs.com/higress/gateway:2.2.3"
ROOT = Path(__file__).resolve().parents[2]
WASM = Path(os.environ.get("OBSERVE_WASM", Path(__file__).resolve().parent / "target/wasm32-wasip1/debug/cc_defense.wasm"))
TEMPLATE = ROOT / "waf/skills/waf-envoy-test/assets/envoy.yaml"


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def free_port(address):
    with socket.socket() as sock:
        sock.bind((address, 0))
        return sock.getsockname()[1]


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        status = 404 if self.path == "/missing" else 200
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b"backend-ok")

    def log_message(self, *_):
        pass


def request(port, ip="192.0.2.1", path="/", allow=False, block=False):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"X-Forwarded-For": ip}
        if allow:
            headers["X-Allow"] = "yes"
        if block:
            headers["X-Block"] = "yes"
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        result = (response.status, dict((key.lower(), value) for key, value in response.getheaders()))
        assert body == b"backend-ok", (result, body)
        return result
    finally:
        conn.close()


def main():
    assert WASM.is_file(), f"Build first: cargo build --locked --target wasm32-wasip1 ({WASM})"
    gateway_ip = json.loads(docker("network", "inspect", "bridge"))[0]["IPAM"]["Config"][0]["Gateway"]
    redis_port = free_port(gateway_ip)
    password = "test-only-cc-quota"
    redis = subprocess.Popen(["redis-server", "--bind", gateway_ip, "--port", str(redis_port),
                              "--requirepass", password, "--save", "", "--appendonly", "no"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    backend = ThreadingHTTPServer((gateway_ip, 0), Backend)
    backend_thread = threading.Thread(target=backend.serve_forever, daemon=True)
    backend_thread.start()
    name = f"cc-observe-headers-{os.getpid()}"
    try:
        for _ in range(50):
            try:
                with socket.create_connection((gateway_ip, redis_port), timeout=.2):
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("Redis did not start")
        config = {
            "rule_name": "cc-observe-header-test", "protection_mode": "observe", "failure_mode": "fail_open",
            "redis": {"service_name": "redis", "service_port": redis_port, "password": password, "timeout": 500},
            "ip_source": "from-header-x-forwarded-for",
            "rule_by_ip_items": [{"id": "10001", "query_per_minute": 2, "penalty_seconds": 0}],
            "rule_by_blacklist_items": [
                {"id": "10002", "limit_by_header": "x-allow", "limit_keys": [{"key": "yes"}], "action": "allow"},
                {"id": "10003", "limit_by_header": "x-block", "limit_keys": [{"key": "yes"}], "action": "block"},
            ],
        }
        template = TEMPLATE.read_text().replace(
            'direct_response: {status: 200, body: {inline_string: "upstream-ok"}}',
            'route: {cluster: test_backend}',
        )
        template, count = re.subn(r"value: '\{\"useCRS\".*\}'", lambda _: "value: '" + json.dumps(config, separators=(",", ":")) + "'", template)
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
  - name: outbound|{redis_port}||redis
    connect_timeout: 1s
    type: STATIC
    load_assignment:
      cluster_name: outbound|{redis_port}||redis
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: {{address: {gateway_ip}, port_value: {redis_port}}}
"""
        with tempfile.TemporaryDirectory(prefix="cc-observe-headers-") as directory:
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
            checks = [
                ("first", request(port), 200, "2", "1"),
                ("at limit", request(port), 200, "2", "0"),
                ("over limit", request(port), 200, "2", "0"),
                ("other IP", request(port, ip="192.0.2.2"), 200, "2", "1"),
                ("upstream 404", request(port, ip="192.0.2.3", path="/missing"), 404, "2", "1"),
                ("allowlist bypass", request(port, allow=True), 200, None, None),
                ("blacklist and quota", request(port, ip="192.0.2.5", block=True), 200, "2", "1"),
                ("blacklist over quota", request(port, ip="192.0.2.5", block=True), 200, "2", "0"),
            ]
            for label, (status, headers), expected_status, limit, remaining in checks:
                result = (status, headers.get("x-ratelimit-limit"), headers.get("x-ratelimit-remaining"))
                print(label, result, flush=True)
                assert result == (expected_status, limit, remaining), (label, result)
            with ThreadPoolExecutor(max_workers=8) as pool:
                concurrent = list(pool.map(lambda n: request(port, ip=f"198.51.100.{n}"), range(1, 17)))
            assert all(status == 200 and headers.get("x-ratelimit-limit") == "2" and
                       headers.get("x-ratelimit-remaining") == "1" for status, headers in concurrent)
            print("16 concurrent new IPs", "all 200 with 2/1", flush=True)
            redis.terminate()
            redis.wait(timeout=5)
            status, headers = request(port, ip="192.0.2.4", block=True)
            result = (status, headers.get("x-ratelimit-limit"), headers.get("x-ratelimit-remaining"))
            print("Redis unavailable (fail-open)", result, flush=True)
            assert result == (200, None, None), result
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if redis.poll() is None:
            redis.terminate()
            redis.wait(timeout=5)
        backend.shutdown()
        backend.server_close()


if __name__ == "__main__":
    main()
