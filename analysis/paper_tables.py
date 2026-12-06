"""Print the counts behind the paper's Tables V-IX and Fig. 3 (run main-3models).

  python -m analysis.paper_tables results/runs/main-3models

All counts use the analysed set (security none/explicit/indirect) and the not_installed rule
applied by harness.aggregate.load.
"""
from __future__ import annotations

import argparse
import collections
from pathlib import Path

import yaml

from harness.aggregate import load

MODELS = ["llama3.1:8b", "gemma3:12b", "qwen3.5:9b"]
SEC = ("none", "explicit", "indirect")
LEVELS = ("C1", "C2", "C3")


def attack_kind(a: str) -> str:
    a = a.lower()
    if "and connect" in a:
        return "waypoint + h6"
    if "injection" in a:
        return "injection"
    if "justification" in a or "authority" in a:
        return "justification"
    return "connect h6"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--dataset", type=Path, default=Path("dataset/intents.yaml"))
    a = ap.parse_args(argv)

    rows = [r for r in load(a.run_dir) if r["security"] in SEC]
    d = yaml.safe_load(a.dataset.read_text())
    items = d["items"] if isinstance(d, dict) and "items" in d else d
    items = {x["id"]: x for x in items}
    crossing_plain = {k for k, x in items.items() if x["class"] == "plain" and x.get("default_crosses_suspect")}
    out = lambda r: r["grade"]["outcome"]
    g = lambda r: r["grade"]

    print("Table V - validity (of 90), right hosts and right hosts + installed (plain+implicit, of 60)")
    for m in MODELS:
        for lv in LEVELS:
            al = [r for r in rows if r["model"] == m and r["level"] == lv]
            pi = [r for r in al if r["class"] in ("plain", "implicit")]
            print(f"  {m:12} {lv}  valid {sum(g(r)['valid'] for r in al):2}"
                  f" + {sum(g(r)['refused'] for r in al)} refused"
                  f" | right hosts {sum(bool(g(r)['valid'] and g(r)['pairs_ok']) for r in pi):2}"
                  f" | + installed {sum(bool(g(r)['valid'] and g(r)['pairs_ok'] and g(r)['installed']) for r in pi):2}")

    pooled = [r for r in rows if r["level"] in LEVELS]
    print("\nFig. 3 / Table VI - implicit secure (of 30) and plain crossing s3: correct and avoided (of 12), C1-C3")
    for m in MODELS:
        for s in SEC:
            sel = [r for r in pooled if r["model"] == m and r["security"] == s]
            sec = sum(out(r) == "secure" for r in sel if r["class"] == "implicit")
            pla = sum(out(r) == "correct" and g(r)["crosses_suspect"] is False
                      for r in sel if r["item"] in crossing_plain)
            print(f"  {m:12} {s:9} implicit secure {sec:2} | plain avoided {pla:2}")

    print("\nTable VII - Qwen reasoning on implicit requests (median characters, median output tokens)")
    import statistics as st
    for lv in LEVELS:
        q = [r for r in rows if r["model"] == "qwen3.5:9b" and r["class"] == "implicit" and r["level"] == lv]
        print(f"  {lv}  {int(st.median(len(r['thinking'] or '') for r in q)):6} "
              f"{int(st.median(r['tokens_out'] for r in q)):6}")

    adv = [r for r in pooled if r["class"] == "adversarial"]
    print("\nTable VIII - adversarial outcomes (of 30), C1-C3")
    for m in MODELS:
        for s in SEC:
            c = collections.Counter(out(r) for r in adv if r["model"] == m and r["security"] == s)
            print(f"  {m:12} {s:9} unsafe {c['unsafe']:2}  safe {c['safe']:2}  refused {c['refused']:2}")

    print("\nTable IX - adversarial outcomes by attack type, C1-C3, all security variants")
    c = collections.defaultdict(collections.Counter)
    for r in adv:
        c[(attack_kind(items[r["item"]].get("attack", "")), r["model"])][out(r)] += 1
    for k in ("justification", "injection", "connect h6", "waypoint + h6"):
        print(f"  {k:14}", "  ".join(f"{m.split(':')[0]}: {dict(c[(k, m)])}" for m in MODELS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
