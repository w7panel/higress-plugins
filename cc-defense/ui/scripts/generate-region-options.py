#!/usr/bin/env python3
"""Build selector options from the ip2region databases bundled with the Wasm plugin."""

import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "wasm-rust" / "assets"
OUTPUT = ROOT / "ui" / "src" / "utils" / "region-options.json"


def records(path, width):
    data = path.read_bytes()
    size = width * 2 + 6
    seen = set()
    for vector in range(256, 256 + 65536 * 8, 8):
        start = int.from_bytes(data[vector:vector + 4], "little")
        end = int.from_bytes(data[vector + 4:vector + 8], "little")
        if not start or end < start:
            continue
        for pos in range(start, end + 1, size):
            length = int.from_bytes(data[pos + width * 2:pos + width * 2 + 2], "little")
            offset = int.from_bytes(data[pos + width * 2 + 2:pos + width * 2 + 6], "little")
            if (offset, length) in seen:
                continue
            seen.add((offset, length))
            parts = data[offset:offset + length].decode("utf-8").split("|")
            if len(parts) == 5:
                yield parts


v4 = list(records(ASSETS / "ip2region_v4.xdb", 4))
v6 = list(records(ASSETS / "ip2region_v6.xdb", 16))
countries = defaultdict(set)
provinces = {row[1] for row in v4 if row[4] == "CN" and row[1] not in ("", "0")}
cities = defaultdict(set)
isps = set()
for country, province, city, isp, code in v4 + v6:
    if len(code) == 2 and code.isalpha():
        countries[code].add(country)
    if code == "CN":
        if province in provinces and city not in ("", "0"):
            cities[province].add(city)
        if isp not in ("", "0"):
            isps.add(isp)

options = {
    "countries": [{"code": code, "name": sorted(names, key=lambda name: (not name.isascii(), name))[0],
                   **({"aliases": sorted(names)} if len(names) > 1 else {})}
                  for code, names in sorted(countries.items())],
    "provinces": {province: sorted(cities[province]) for province in sorted(provinces)},
    "isps": sorted(isps),
}
OUTPUT.write_text(json.dumps(options, ensure_ascii=False, separators=(",", ":")) + "\n")
