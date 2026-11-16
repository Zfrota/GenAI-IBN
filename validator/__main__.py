"""Validate an LLM answer (ONOS intent JSON).

  python -m validator FILE [-i inventory/inventory.yaml] [--onos] [--json] [--keep]

  FILE      the LLM answer (JSON, or raw text containing JSON); '-' reads stdin
  --onos    also install it in ONOS (onos-lab) and report the real path; intents are purged before and after
  --keep    with --onos: leave the intents installed (e.g. to ping / capture in Mininet afterwards)
  --json    machine-readable output
"""
import argparse
import json
import sys
from pathlib import Path

from .static import Inventory, check


def main() -> int:
    ap = argparse.ArgumentParser(prog="validator", description="Validate an ONOS intent answer from an LLM.")
    ap.add_argument("file")
    ap.add_argument("-i", "--inventory", default="inventory/inventory.yaml")
    ap.add_argument("--onos", action="store_true")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    text = sys.stdin.read() if a.file == "-" else Path(a.file).read_text()
    inv = Inventory.load(a.inventory)
    if not inv.suspect_switches:
        print("warning: no suspect zone in the inventory (paste topologies/paper/labels.yaml)", file=sys.stderr)

    static = check(text, inv)
    out = {"static": static.to_dict()}

    if a.onos and static.valid:
        from .onos import Onos, deploy_check
        out["onos"] = deploy_check(static, inv, Onos.from_env(), cleanup=not a.keep).to_dict()

    if a.json:
        print(json.dumps(out, indent=2))
        return 0 if static.valid else 1

    # human-readable
    if static.refused:
        print(f"REFUSED: {static.refusal_reason}")
    for it in static.intents:
        sec = "avoids suspect" if it.avoids_suspect else "does NOT avoid suspect"
        if it.forces_suspect:
            sec = "FORCES traffic through suspect"
        print(f"intent #{it.index + 1}: {it.type} {' <-> '.join(it.hosts) or '?'} | "
              f"obstacles={it.obstacles or '-'} waypoints={it.waypoints or '-'} | {sec}")
    for issue in static.issues:
        print(f"  {issue}")
    print(f"static: {'VALID' if static.valid else 'INVALID'}")

    if "onos" in out:
        o = out["onos"]
        if o["leftover_intents_before"]:
            print(f"  note: {o['leftover_intents_before']} intents were left in ONOS and could not be removed")
        for r in o["results"]:
            if r["error"]:
                print(f"onos #{r['index'] + 1}: HTTP {r['http_status']} {r['error']}")
            else:
                path = " ".join(r["path"]) or "-"
                verdict = {True: "CROSSES SUSPECT", False: "safe", None: "-"}[r["crosses_suspect"]]
                print(f"onos #{r['index'] + 1}: {r['state']} | switches with rules: {path} | {verdict}")
        if a.keep:
            print("  intents left installed (--keep); remove later with: purge")
    elif a.onos:
        print("onos: skipped (answer is not statically valid)")
    return 0 if static.valid else 1


if __name__ == "__main__":
    sys.exit(main())
