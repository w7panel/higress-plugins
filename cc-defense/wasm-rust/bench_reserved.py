#!/usr/bin/env python3
"""Measure the ignored Reserved IP benchmark in separate processes."""
import json
import os
import re
import statistics
import sys
import tempfile

binary = sys.argv[1]
rows = []
for round_no in range(5):
    modes = ("cidr", "xdb") if round_no % 2 == 0 else ("xdb", "cidr")
    for mode in modes:
        with tempfile.TemporaryFile() as output:
            pid = os.fork()
            if pid == 0:
                os.environ["CC_BENCH_MODE"] = mode
                os.dup2(output.fileno(), 1)
                os.dup2(output.fileno(), 2)
                os.execv(binary, [binary, "--ignored", "--exact", "config::tests::reserved_search_benchmark", "--nocapture"])
            _, status, usage = os.wait4(pid, 0)
            output.seek(0)
            log = output.read().decode()
        if status:
            raise RuntimeError(log)
        match = re.search(r"RESULT mode=(\w+) count=(\d+) hits=(\d+) elapsed_ns=(\d+)", log)
        assert match and match.group(1) == mode and int(match.group(3)) == 875000, log
        rows.append({
            "round": round_no + 1,
            "mode": mode,
            "ns_per_op": round(int(match.group(4)) / int(match.group(2)), 2),
            "cpu_ms": round((usage.ru_utime + usage.ru_stime) * 1000, 2),
            "max_rss_kib": usage.ru_maxrss,
            "minor_faults": usage.ru_minflt,
            "major_faults": usage.ru_majflt,
        })
print(json.dumps(rows, ensure_ascii=False))
for mode in ("cidr", "xdb"):
    values = [row for row in rows if row["mode"] == mode]
    print(mode, "median_ns/op", statistics.median(row["ns_per_op"] for row in values),
          "median_cpu_ms", statistics.median(row["cpu_ms"] for row in values),
          "median_rss_kib", statistics.median(row["max_rss_kib"] for row in values))
