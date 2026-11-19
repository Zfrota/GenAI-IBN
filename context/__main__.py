"""Show or export the prompts the LLM will receive.

  python -m context --level C1 --security explicit --request "Finance needs access to the database."
  python -m context --all --request "Finance needs access to the database." --out context/preview
      writes one file per level x security variant, to read them side by side
"""
import argparse
import sys
from pathlib import Path

from validator.static import Inventory

from .builder import LEVELS, PROMPT_VERSION, SECURITY, build


def main() -> int:
    ap = argparse.ArgumentParser(prog="context", description="Show the prompts sent to the LLM.")
    ap.add_argument("--request", default="Finance needs access to the database.")
    ap.add_argument("--level", default="C1", choices=list(LEVELS))
    ap.add_argument("--security", default="explicit", choices=list(SECURITY))
    ap.add_argument("--links", action="store_true", help="also list the links between switches")
    ap.add_argument("-i", "--inventory", default="inventory/inventory.yaml")
    ap.add_argument("--all", action="store_true", help="every level x security variant")
    ap.add_argument("--out", help="with --all: folder to write the prompts to")
    a = ap.parse_args()

    inv = Inventory.load(a.inventory)
    combos = [(l, s) for l in LEVELS for s in SECURITY] if a.all else [(a.level, a.security)]
    for level, sec in combos:
        p = build(inv, a.request, level, sec, a.links)
        text = f"### prompt {PROMPT_VERSION} | level {level} | security {sec}\n\n--- system ---\n{p.system}\n\n--- user ---\n{p.user}\n"
        if a.all and a.out:
            out = Path(a.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / f"{level}-{sec}.txt").write_text(text)
        else:
            print(text)
    if a.all and a.out:
        print(f"wrote {len(combos)} prompts to {a.out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
