#!/usr/bin/env python3
"""Run the deployed CC Wasm on two isolated local Higress Envoy instances."""
import collections
import concurrent.futures
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import urllib.request

GATEWAY = "higress-registry.cn-hangzhou.cr.aliyuncs.com/higress/gateway:2.2.3"
PLUGIN = "ccr.ccs.tencentyun.com/afan-public/w7panel-pluginccdefense:cc-defense-0.1.3-cap-6432-20261209a"
IPS = ["0.1.2.3", "10.1.2.3", "100.64.1.2", "127.0.0.1", "169.254.1.2", "172.16.1.2", "192.0.0.1", "192.0.2.1", "192.168.1.2", "198.18.1.2", "198.51.100.1", "203.0.113.1", "240.1.2.3", "255.255.255.255", "1.2.3.4", "8.8.8.8"]
CIDRS = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32"]
TEMPLATE = Path(__file__).resolve().parents[2] / "waf/skills/waf-envoy-test/assets/envoy.yaml"


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "10")
        self.end_headers()
        self.wfile.write(b"backend-ok")

    def log_message(self, *_):
        pass


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def stat(name):
    cpu = docker("exec", name, "cat", "/sys/fs/cgroup/cpu.stat")
    usage = int(re.search(r"^usage_usec (\d+)$", cpu, re.M).group(1))
    current = int(docker("exec", name, "cat", "/sys/fs/cgroup/memory.current"))
    peak = int(docker("exec", name, "cat", "/sys/fs/cgroup/memory.peak"))
    return usage, current, peak


def request_worker(port, worker, cycles):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    rows = []
    try:
        for cycle in range(cycles):
            for offset in range(len(IPS)):
                index = (offset + worker) % len(IPS)
                start = time.perf_counter_ns()
                connection.request("GET", "/", headers={"X-Forwarded-For": IPS[index]})
                response = connection.getresponse()
                body = response.read()
                if response.status == 200:
                    assert body == b"backend-ok", (IPS[index], body)
                rows.append((index, response.status, (time.perf_counter_ns() - start) / 1e6))
    finally:
        connection.close()
    return rows


def run_load(port, cycles):
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        rows = [row for future in (pool.submit(request_worker, port, worker, cycles) for worker in range(8)) for row in future.result()]
    bad = [(IPS[index], status) for index, status, _ in rows if status != (403 if index < 14 else 200)]
    assert not bad, bad[:10]
    return rows


def percentile(values, fraction):
    values = sorted(values)
    return round(values[max(0, int(len(values) * fraction + 0.999999) - 1)], 3)


def main():
    containers = []
    with tempfile.TemporaryDirectory(prefix="cc-ip-http-") as directory:
        path = Path(directory)
        gateway_ip = json.loads(docker("network", "inspect", "bridge"))[0]["IPAM"]["Config"][0]["Gateway"]
        backend = ThreadingHTTPServer((gateway_ip, 0), Backend)
        backend_thread = threading.Thread(target=backend.serve_forever, daemon=True)
        backend_thread.start()
        extractor = f"cc-ip-extract-{os.getpid()}"
        try:
            docker("create", "--name", extractor, PLUGIN, "/plugin.wasm")
            docker("cp", f"{extractor}:/plugin.wasm", str(path / "plugin.wasm"))
        finally:
            docker("rm", "-f", extractor)
        template = TEMPLATE.read_text().replace(
            'direct_response: {status: 200, body: {inline_string: "upstream-ok"}}',
            'route: {cluster: bench_backend}',
        )
        template += f"""\n  clusters:
  - name: bench_backend
    connect_timeout: 1s
    type: STATIC
    load_assignment:
      cluster_name: bench_backend
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: {{address: {gateway_ip}, port_value: {backend.server_port}}}
"""
        ports = {}
        try:
            for mode in ("cidr", "xdb"):
                group = {"id": "reserved", "name": "Reserved", "cidrs": CIDRS if mode == "cidr" else [], "regions": [] if mode == "cidr" else [{"field": "country", "value": "Reserved"}]}
                config = {"rule_name": "cc-bench", "redis": {"service_name": "redis.invalid"}, "ip_source": "from-header-x-forwarded-for", "ip_groups": [group], "rule_by_blacklist_items": [{"id": "10001", "limit_by_per_ip": "", "limit_keys": [{"key": "group:reserved"}], "action": "block"}]}
                yaml, count = re.subn(r"value: '\{\"useCRS\".*\}'", lambda _: "value: '" + json.dumps(config, separators=(",", ":")) + "'", template)
                assert count == 1
                config_file = path / f"{mode}.yaml"
                config_file.write_text(yaml)
                name = f"cc-ip-http-{mode}-{os.getpid()}"
                docker("run", "-d", "--rm", "--name", name, "--cpus", "2", "--memory", "2g", "-p", "127.0.0.1::10000", "-p", "127.0.0.1::9901", "--entrypoint", "envoy", "-v", f"{config_file}:/etc/envoy/envoy.yaml:ro", "-v", f"{path / 'plugin.wasm'}:/etc/envoy/plugin.wasm:ro", GATEWAY, "-c", "/etc/envoy/envoy.yaml", "--concurrency", "2", "--log-level", "warning")
                containers.append(name)
                port = int(docker("port", name, "10000/tcp").rsplit(":", 1)[1])
                admin = int(docker("port", name, "9901/tcp").rsplit(":", 1)[1])
                for attempt in range(120):
                    try:
                        if urllib.request.urlopen(f"http://127.0.0.1:{admin}/ready", timeout=1).read() == b"LIVE\n":
                            break
                    except OSError:
                        time.sleep(1)
                else:
                    raise RuntimeError(f"{mode} Envoy did not become ready")
                ports[mode] = (name, port)
            print("images", GATEWAY, PLUGIN)
            print("config", "14 CIDRs versus country=Reserved; X-Forwarded-For; 8 connections; local HTTP upstream; 2 Envoy workers; 2 CPU and 2 GiB per container")
            for mode in ("cidr", "xdb"):
                rows = run_load(ports[mode][1], 1)
                print("warmup", mode, len(rows), dict(collections.Counter(status for _, status, _ in rows)))
            results = []
            for round_no in range(5):
                for mode in (("cidr", "xdb") if round_no % 2 == 0 else ("xdb", "cidr")):
                    name, port = ports[mode]
                    before = stat(name)
                    start = time.perf_counter()
                    rows = run_load(port, 100)
                    elapsed = time.perf_counter() - start
                    after = stat(name)
                    latency = [row[2] for row in rows]
                    result = {"round": round_no + 1, "mode": mode, "requests": len(rows), "concurrency": 8, "status": dict(collections.Counter(status for _, status, _ in rows)), "elapsed_s": round(elapsed, 3), "rps": round(len(rows) / elapsed, 1), "p50_ms": percentile(latency, .5), "p95_ms": percentile(latency, .95), "p99_ms": percentile(latency, .99), "cpu_ms": round((after[0] - before[0]) / 1000, 2), "memory_before_mib": round(before[1] / 1048576, 2), "memory_after_mib": round(after[1] / 1048576, 2), "memory_peak_mib": round(after[2] / 1048576, 2)}
                    results.append(result)
                    print(json.dumps(result, ensure_ascii=False), flush=True)
            print("SUMMARY", json.dumps(results, ensure_ascii=False))
        finally:
            for name in containers:
                docker("stop", name)
            backend.shutdown()
            backend.server_close()


if __name__ == "__main__":
    main()
