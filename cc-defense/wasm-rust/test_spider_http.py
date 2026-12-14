#!/usr/bin/env python3
"""Exercise spider matching and async FCrDNS collection with isolated Envoy/Redis/DoH."""
import base64
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from test_observe_headers import GATEWAY, TEMPLATE, docker, free_port

DOH_HOST = os.environ.get("SPIDER_DOH_HOST", "dns.local")
DNS_TYPES = {1: "A", 12: "PTR", 28: "AAAA"}

WASM = Path(os.environ.get("SPIDER_WASM", Path(__file__).resolve().parent / "target/wasm32-wasip1/debug/cc_defense.wasm"))


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(.1)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"backend-ok")

    def log_message(self, *_):
        pass


class Dns(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        expected = "application/dns-message" if DOH_HOST == "doh.pub" else "application/dns-json"
        assert self.headers["Host"] == DOH_HOST and self.headers["Accept"] == expected
        if DOH_HOST == "doh.pub":
            assert url.path == "/dns-query"
            encoded = query["dns"][0]
            packet = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            assert packet[:12] == b"\0\0\x01\0\0\x01\0\0\0\0\0\0"
            parts, cursor = [], 12
            while packet[cursor]:
                end = cursor + 1 + packet[cursor]
                parts.append(packet[cursor + 1:end].decode())
                cursor = end
            record_type, record_class = struct.unpack("!2H", packet[cursor + 1:])
            assert record_class == 1
            name, kind = ".".join(parts), DNS_TYPES[record_type]
        else:
            assert url.path == "/resolve"
            name, kind = query["name"][0], query["type"][0]
        answers = []
        if kind == "PTR" and name == "1.100.51.198.in-addr.arpa":
            answers = [{"type": 12, "data": "crawl.googlebot.com."}]
        elif kind == "PTR" and name == "2.100.51.198.in-addr.arpa":
            answers = [{"type": 12, "data": "fakegooglebot.com."}]
        elif kind == "PTR" and name == "3.100.51.198.in-addr.arpa":
            answers = [{"type": 12, "data": "good.googlebot.com."}, {"type": 12, "data": "bad.googlebot.com."}]
        elif kind == "PTR" and name == "5.100.51.198.in-addr.arpa":
            answers = [{"type": 12, "data": "ptr.googlebot.com."}]
        elif kind == "A" and name == "crawl.googlebot.com":
            answers = [{"type": 1, "data": "198.51.100.1"}]
        elif kind == "A" and name == "good.googlebot.com":
            answers = [{"type": 1, "data": "198.51.100.3"}]
        elif kind == "A" and name == "bad.googlebot.com":
            answers = [{"type": 1, "data": "198.51.100.4"}]
        if DOH_HOST == "doh.pub":
            body = struct.pack("!6H", 0, 0x8180, 1, len(answers), 0, 0) + packet[12:]
            for answer in answers:
                value = answer["data"]
                if answer["type"] == 12:
                    labels = value.rstrip(".").encode().split(b".")
                    data = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
                else:
                    data = ipaddress.ip_address(value).packed
                body += b"\xc0\x0c" + struct.pack("!HHIH", answer["type"], 1, 60, len(data)) + data
        else:
            body = json.dumps({"Status": 0, "Answer": answers}).encode()
        self.send_response(200)
        self.send_header("content-type", expected)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def request(port, ip, agent="Googlebot", allow=False):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"X-Forwarded-For": ip, "User-Agent": agent}
        if allow:
            headers["X-Allow"] = "yes"
        connection.request("GET", "/", headers=headers)
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


def main():
    assert WASM.is_file(), f"Build Wasm first: {WASM}"
    gateway_ip = json.loads(docker("network", "inspect", "bridge"))[0]["IPAM"]["Config"][0]["Gateway"]
    redis_port = free_port(gateway_ip)
    password = "test-only-cc-spider"
    redis = subprocess.Popen(["redis-server", "--bind", gateway_ip, "--port", str(redis_port), "--requirepass", password, "--save", "", "--appendonly", "no"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    backend = ThreadingHTTPServer((gateway_ip, 0), Backend)
    dns = ThreadingHTTPServer((gateway_ip, 0), Dns)
    for server in (backend, dns):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    name = f"cc-spider-{os.getpid()}"
    try:
        config = {
            "rule_name": "cc-spider-test", "redis": {"service_name": "redis", "service_port": redis_port, "password": password, "timeout": 500},
            "doh_cluster": "doh-test", "doh_authority": DOH_HOST,
            "ip_groups": [{"id": "trusted", "name": "trusted", "cidrs": ["192.0.2.0/24"]}],
            "rule_by_blacklist_items": [{"id": "allow-spider-test", "limit_by_header": "x-allow", "limit_keys": [{"key": "yes"}], "action": "allow"}],
            "rule_by_spider_items": [{"id": "spider-googlebot", "limit_by_per_header": "user-agent",
                "limit_keys": [{"key": "regexp:Googlebot"}], "action": "block",
                "limit_by_ipgroup": {"enabled": True, "id": "trusted"},
                "ip_collection": {"enabled": True, "ip_group": "trusted", "verification": "fcrdns", "domain_suffixes": [".googlebot.com"]}},
                {"id": "spider-ptr", "limit_by_header": "user-agent", "limit_keys": [{"key": "PtrBot"}],
                 "action": "block", "ip_group_id": "trusted", "trusted_ip_collection": True, "verification": "ptr", "domain_suffixes": [".googlebot.com"]}],
        }
        template = TEMPLATE.read_text().replace('direct_response: {status: 200, body: {inline_string: "upstream-ok"}}', 'route: {cluster: test_backend}')
        template, count = re.subn(r"value: '\{\"useCRS\".*\}'", lambda _: "value: '" + json.dumps(config, separators=(",", ":")) + "'", template)
        assert count == 1
        template += "\n  clusters:\n"
        for cluster, port in (("test_backend", backend.server_port), (f"outbound|{redis_port}||redis", redis_port), ("doh-test", dns.server_port)):
            template += f"""  - name: {cluster}
    connect_timeout: 1s
    type: STATIC
    load_assignment:
      cluster_name: {cluster}
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: {{address: {gateway_ip}, port_value: {port}}}
"""
        with tempfile.TemporaryDirectory(prefix="cc-spider-") as directory:
            config_file = Path(directory) / "envoy.yaml"
            config_file.write_text(template)
            docker("run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::10000", "-p", "127.0.0.1::9901", "--entrypoint", "envoy", "-v", f"{config_file}:/etc/envoy/envoy.yaml:ro", "-v", f"{WASM}:/etc/envoy/plugin.wasm:ro", GATEWAY, "-c", "/etc/envoy/envoy.yaml", "--concurrency", "2", "--log-level", "warning")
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
            first, second = request(port, "192.0.2.1"), request(port, "192.0.2.1")
            assert (first, second) == (403, 403), ((first, second), docker("logs", name))
            assert [request(port, "192.0.2.7", allow=True) for _ in range(3)] == [200, 200, 200]
            dynamic_first = request(port, "198.51.100.1")
            assert dynamic_first == 200, (dynamic_first, docker("logs", name))
            for _ in range(30):
                if subprocess.check_output(["redis-cli", "-h", gateway_ip, "-p", str(redis_port), "KEYS", "cc:spider-group:*"], text=True, env={**os.environ, "REDISCLI_AUTH": password}).strip():
                    break
                time.sleep(.1)
            group_key = subprocess.check_output(["redis-cli", "-h", gateway_ip, "-p", str(redis_port), "KEYS", "cc:spider-group:*"], text=True, env={**os.environ, "REDISCLI_AUTH": password}).strip()
            assert group_key
            assert request(port, "198.51.100.1") == 403
            assert request(port, "198.51.100.2") == 200
            assert request(port, "198.51.100.2", agent="Other") == 200
            assert request(port, "198.51.100.3") == 200
            for _ in range(30):
                member = subprocess.check_output(["redis-cli", "-h", gateway_ip, "-p", str(redis_port), "SISMEMBER", group_key, "198.51.100.3"], text=True, env={**os.environ, "REDISCLI_AUTH": password}).strip()
                if member == "1":
                    break
                time.sleep(.1)
            assert member == "1", member
            assert request(port, "198.51.100.5", agent="PtrBot", allow=True) == 200
            time.sleep(2)
            assert subprocess.check_output(["redis-cli", "-h", gateway_ip, "-p", str(redis_port), "SISMEMBER", group_key, "198.51.100.5"], text=True, env={**os.environ, "REDISCLI_AUTH": password}).strip() == "0"
            assert request(port, "198.51.100.5", agent="PtrBot") == 403
            for _ in range(30):
                member = subprocess.check_output(["redis-cli", "-h", gateway_ip, "-p", str(redis_port), "SISMEMBER", group_key, "198.51.100.5"], text=True, env={**os.environ, "REDISCLI_AUTH": password}).strip()
                if member == "1":
                    break
                time.sleep(.1)
            assert member == "1", member
            members = subprocess.check_output(["redis-cli", "-h", gateway_ip, "-p", str(redis_port), "SMEMBERS", group_key], text=True, env={**os.environ, "REDISCLI_AUTH": password}).splitlines()
            assert "198.51.100.1" in members and "198.51.100.3" in members and "198.51.100.5" in members and "198.51.100.2" not in members, members
            print(f"{DOH_HOST}: spider static group, PTR/FCrDNS collection, dynamic group, UA filtering: passed")
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for server in (backend, dns):
            server.shutdown()
            server.server_close()
        redis.terminate()
        redis.wait(timeout=5)


if __name__ == "__main__":
    main()
