#!/usr/bin/env python3
"""Exercise spider matching and async FCrDNS collection with isolated Envoy/Redis/DoH."""
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import StreamRequestHandler, ThreadingTCPServer

from test_observe_headers import GATEWAY, TEMPLATE, docker, free_port

DOH_HOST = os.environ.get("SPIDER_DOH_HOST", "dns.local")
DOH_CLUSTER = os.environ.get("SPIDER_DOH_CLUSTER", "outbound|443||doh.dns")
DNS_TYPES = {1: "A", 12: "PTR", 28: "AAAA"}

DOH_PROXY = Path(os.environ["SPIDER_DOH_PROXY"]).resolve()
WASM = Path(os.environ.get("SPIDER_WASM", Path(__file__).resolve().parent / "target/wasm32-wasip1/debug/cc_defense.wasm"))


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(.1)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"backend-ok")

    def log_message(self, *_):
        pass


class Dns(StreamRequestHandler):
    def handle(self):
        size, = struct.unpack("!H", self.rfile.read(2))
        packet = self.rfile.read(size)
        assert packet[2:12] == b"\x01\0\0\x01\0\0\0\0\0\0"
        parts, cursor = [], 12
        while packet[cursor]:
            end = cursor + 1 + packet[cursor]
            parts.append(packet[cursor + 1:end].decode())
            cursor = end
        record_type, record_class = struct.unpack("!2H", packet[cursor + 1:])
        assert record_class == 1
        name, kind = ".".join(parts), DNS_TYPES[record_type]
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
        elif kind == "PTR" and name == ipaddress.ip_address("2001:db8::1").reverse_pointer:
            answers = [{"type": 12, "data": "ipv6.googlebot.com."}]
        elif kind == "AAAA" and name == "ipv6.googlebot.com":
            answers = [{"type": 28, "data": "2001:db8::1"}]
        body = packet[:2] + struct.pack("!5H", 0x8180, 1, len(answers), 0, 0) + packet[12:]
        for answer in answers:
            value = answer["data"]
            if answer["type"] == 12:
                labels = value.rstrip(".").encode().split(b".")
                data = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
            else:
                data = ipaddress.ip_address(value).packed
            body += b"\xc0\x0c" + struct.pack("!HHIH", answer["type"], 1, 60, len(data)) + data
        self.wfile.write(struct.pack("!H", len(body)) + body)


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
    assert DOH_PROXY.is_file(), f"Build doh-proxy first: {DOH_PROXY}"
    with tempfile.TemporaryDirectory(prefix="cc-spider-") as directory:
        run(Path(directory))


def run(directory):
    assert WASM.is_file(), f"Build Wasm first: {WASM}"
    gateway_ip = json.loads(docker("network", "inspect", "bridge"))[0]["IPAM"]["Config"][0]["Gateway"]
    redis_port = free_port(gateway_ip)
    password = "test-only-cc-spider"
    cert, key = directory / "tls.crt", directory / "tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", f"/CN={DOH_HOST}", "-addext", f"subjectAltName=DNS:{DOH_HOST}",
                    "-out", cert, "-keyout", key], check=True, capture_output=True)
    redis = subprocess.Popen(["redis-server", "--bind", gateway_ip, "--port", str(redis_port), "--requirepass", password, "--save", "", "--appendonly", "no"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    backend = ThreadingHTTPServer((gateway_ip, 0), Backend)
    dns = ThreadingTCPServer(("127.0.0.1", 0), Dns)
    doh_port = free_port(gateway_ip)
    doh = subprocess.Popen([DOH_PROXY, "--listen", f"{gateway_ip}:{doh_port}",
                            "--dns-upstream", f"127.0.0.1:{dns.server_address[1]}",
                            "--tls-crt", cert, "--tls-key", key])
    for server in (backend, dns):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    name = f"cc-spider-{os.getpid()}"
    try:
        config = {
            "rule_name": "cc-spider-test", "redis": {"service_name": "redis", "service_port": redis_port, "password": password, "timeout": 500},
            "doh_cluster": DOH_CLUSTER, "doh_authority": DOH_HOST,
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
        for cluster, port in (("test_backend", backend.server_port), (f"outbound|{redis_port}||redis", redis_port), (DOH_CLUSTER, doh_port)):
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
            if cluster == DOH_CLUSTER:
                template += f"""    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
        sni: {DOH_HOST}
        common_tls_context:
          validation_context:
            trusted_ca: {{inline_string: {json.dumps(cert.read_text())}}}
            match_typed_subject_alt_names:
            - san_type: DNS
              matcher: {{exact: {DOH_HOST}}}
"""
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
        assert request(port, "2001:db8::1") == 200
        for _ in range(30):
            member = subprocess.check_output(["redis-cli", "-h", gateway_ip, "-p", str(redis_port), "SISMEMBER", group_key, "2001:db8::1"], text=True, env={**os.environ, "REDISCLI_AUTH": password}).strip()
            if member == "1":
                break
            time.sleep(.1)
        assert member == "1", member
        assert "198.51.100.1" in members and "198.51.100.3" in members and "198.51.100.5" in members and "198.51.100.2" not in members, members
        print(f"{DOH_HOST}: spider static group, PTR and IPv4/IPv6 FCrDNS collection over HTTPS, dynamic group, UA filtering: passed")
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for server in (backend, dns):
            server.shutdown()
            server.server_close()
        doh.terminate()
        doh.wait(timeout=5)
        redis.terminate()
        redis.wait(timeout=5)


if __name__ == "__main__":
    main()
