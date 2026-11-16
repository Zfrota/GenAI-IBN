#!/usr/bin/env python3
"""Generate the network inventory from a running ONOS controller.

Reads devices, hosts and links from the ONOS REST API and writes an
inventory YAML with switches, hosts (ip, mac, switch, port) and the
baseline link set. Roles (zones, groups, endpoints, services) are left as
empty sections: paste topologies/<name>/labels.yaml there. The inventory is
the input for the LLM context dictionary.

Hosts only appear in ONOS after they send traffic: run `pingall` in
Mininet first.

Usage (on the Benchmark VM, with intent_lab.sh's onos-lab running):
  set -a; . ~/Omega/.env; set +a
  python tools/inventory_from_onos.py --onos "$CONTROLLER_IP" --save-dir inventory/onos-dump -o inventory/inventory.yaml
  python tools/inventory_from_onos.py --from-dir inventory/onos-dump -o inventory/inventory.yaml   # offline

Only the Python standard library is used (no pip needed on the VM).
"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import sys
import urllib.request
from pathlib import Path

ENDPOINTS = {"devices": "/onos/v1/devices", "hosts": "/onos/v1/hosts", "links": "/onos/v1/links"}


def fetch(onos: str, port: int, user: str, password: str) -> dict:
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    out = {}
    for key, path in ENDPOINTS.items():
        req = urllib.request.Request(f"http://{onos}:{port}{path}",
                                     headers={"Authorization": f"Basic {auth}", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            out[key] = json.load(r)
    return out


def load_dir(d: Path) -> dict:
    return {k: json.loads((d / f"{k}.json").read_text()) for k in ENDPOINTS}


def switch_name(dev_id: str) -> str:
    """of:0000000000000003 -> s3 (Mininet default dpid = switch number)."""
    if dev_id.startswith("of:"):
        try:
            return f"s{int(dev_id[3:], 16)}"
        except ValueError:
            pass
    return dev_id.replace(":", "_")


def host_location(h: dict) -> tuple[str, str] | None:
    locs = h.get("locations") or ([h["location"]] if h.get("location") else [])
    if not locs:
        return None
    loc = locs[0]
    return loc.get("elementId"), str(loc.get("port"))


def host_name(ip: str | None, used: set[str], idx: int) -> str:
    """Mininet default: h1 has 10.0.0.1, h2 has 10.0.0.2, ..."""
    if ip:
        try:
            n = int(ipaddress.ip_address(ip)) - int(ipaddress.ip_address("10.0.0.0"))
            if 0 < n < 65536 and f"h{n}" not in used:
                return f"h{n}"
        except ValueError:
            pass
    name = f"host{idx}"
    while name in used:
        idx += 1
        name = f"host{idx}"
    return name


def build(data: dict) -> tuple[dict, list[str]]:
    notes: list[str] = []
    devices = [d for d in data["devices"].get("devices", []) if d.get("type", "SWITCH") == "SWITCH"]
    switches = {d["id"]: switch_name(d["id"]) for d in devices}
    unavailable = [switches[d["id"]] for d in devices if d.get("available") is False]
    if unavailable:
        notes.append(f"unavailable switches: {', '.join(unavailable)}")

    hosts: dict[str, dict] = {}
    for i, h in enumerate(sorted(data["hosts"].get("hosts", []), key=lambda h: (h.get("ipAddresses") or ["~"])[0]), 1):
        ips = h.get("ipAddresses") or []
        loc = host_location(h)
        if loc is None or loc[0] not in switches:
            notes.append(f"host {h.get('mac')} skipped: no switch location")
            continue
        if len(ips) != 1:
            notes.append(f"host {h.get('mac')} has {len(ips)} IPs: {ips}")
        name = host_name(ips[0] if ips else None, set(hosts), i)
        hosts[name] = {"ip": ips[0] if ips else None, "mac": h.get("mac", "").lower(),
                       "switch": switches[loc[0]], "port": int(loc[1]) if loc[1].isdigit() else loc[1]}

    links, seen = [], set()
    for l in data["links"].get("links", []):
        a, b = l["src"], l["dst"]
        if a["device"] not in switches or b["device"] not in switches:
            continue
        ends = tuple(sorted([(switches[a["device"]], str(a["port"])), (switches[b["device"]], str(b["port"]))]))
        if ends in seen:
            continue  # ONOS lists each direction separately
        seen.add(ends)
        if l.get("state", "ACTIVE") != "ACTIVE":
            notes.append(f"inactive link: {ends}")
        (s1, p1), (s2, p2) = ends
        links.append({"a": s1, "a_port": int(p1), "b": s2, "b_port": int(p2)})

    inv = {
        "switches": sorted(switches.values(), key=lambda s: (len(s), s)),
        "hosts": dict(sorted(hosts.items(), key=lambda kv: (len(kv[0]), kv[0]))),
        "links": sorted(links, key=lambda l: (l["a"], l["a_port"])),
        "device_ids": {v: k for k, v in sorted(switches.items(), key=lambda kv: kv[1])},
    }
    return inv, notes


PLACEHOLDERS = """
# ---------------------------------------------------------------------------
# Roles: replace with topologies/<name>/labels.yaml
# ---------------------------------------------------------------------------
zones: {}
#  suspect: {switches: [s3], trusted: false}

groups: {}
#  finance: {hosts: [h1, h2], sensitive: true}

endpoints: {}
#  db: {host: h5, sensitive: true}

services: {}
#  postgres: {proto: tcp, port: 5432}
"""


def to_yaml(inv: dict, source: str) -> str:
    lines = [f"# Generated from ONOS ({source}). Topology part: re-generate, don't edit.",
             "# 'links' is the baseline topology (what the network should look like).", ""]
    lines.append(f"switches: [{', '.join(inv['switches'])}]")
    lines.append("")
    lines.append("device_ids:   # name -> ONOS device id (what ONOS intents must use)")
    lines += [f"  {k}: \"{v}\"" for k, v in inv["device_ids"].items()]
    lines.append("")
    lines.append("hosts:")
    for n, h in inv["hosts"].items():
        lines.append(f"  {n}: {{ip: {h['ip']}, mac: \"{h['mac']}\", switch: {h['switch']}, port: {h['port']}}}")
    lines.append("")
    lines.append("links:")
    for l in inv["links"]:
        lines.append(f"  - {{a: {l['a']}, a_port: {l['a_port']}, b: {l['b']}, b_port: {l['b_port']}}}")
    return "\n".join(lines) + "\n" + PLACEHOLDERS


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--onos", help="ONOS host/IP")
    src.add_argument("--from-dir", type=Path, help="folder with devices.json, hosts.json, links.json")
    ap.add_argument("--port", type=int, default=int(os.environ.get("ONOS_LAB_PORT") or os.environ.get("ONOS_LAB_PORT") or 8182),
                    help="REST port (default: $ONOS_LAB_PORT, else 8182 = intent_lab.sh's onos-lab)")
    ap.add_argument("--user", default=os.environ.get("ONOS_API_USER", "onos"))
    ap.add_argument("--password", default=os.environ.get("ONOS_API_PASS", "rocks"),
                    help="default: $ONOS_API_PASS (e.g. after sourcing ~/Omega/.env), else 'rocks'")
    ap.add_argument("--save-dir", type=Path, help="also save the raw ONOS JSON here")
    ap.add_argument("-o", "--output", type=Path, help="output YAML (default: stdout)")
    a = ap.parse_args()

    try:
        data = fetch(a.onos, a.port, a.user, a.password) if a.onos else load_dir(a.from_dir)
    except Exception as e:  # noqa: BLE001
        print(f"error: could not read topology: {e}", file=sys.stderr)
        print(f"hint: is onos-lab up ('./intent_lab.sh status')? REST port {a.port}, user {a.user}; "
              "401 = wrong password (source ~/Omega/.env first)", file=sys.stderr)
        return 2

    if a.save_dir:
        a.save_dir.mkdir(parents=True, exist_ok=True)
        for k, v in data.items():
            (a.save_dir / f"{k}.json").write_text(json.dumps(v, indent=2))

    inv, notes = build(data)
    text = to_yaml(inv, a.onos or str(a.from_dir))
    if a.output:
        a.output.write_text(text)
    else:
        print(text)

    print(f"{len(inv['switches'])} switches, {len(inv['hosts'])} hosts, {len(inv['links'])} links",
          file=sys.stderr)
    if not inv["hosts"]:
        print("warning: no hosts found - run 'pingall' in Mininet and try again", file=sys.stderr)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
