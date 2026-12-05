"""Run the experiment matrix: model -> level -> security -> item -> repetition.

  python -m harness --models qwen3.5:9b --run-id 9b-pilot --onos
  python -m harness --models qwen3.5:9b --levels C1 --security explicit --items I01 A01 --onos
  python -m harness ... --dry-run          # only print what would run and a time estimate

Model-major order (all runs of one model before the next) so the GPU does not reload models.
Results go to results/runs/<run-id>/results.jsonl, one line per answer, written as soon as it exists.
Re-running the same command resumes: finished combinations are skipped.
Identical answers are checked in ONOS once (cache in onos_cache.json).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from pathlib import Path

import yaml

from context import LEVELS, PROMPT_VERSION, SECURITY, build, feedback_message, uses_feedback, uses_policy, uses_vague
from validator.policy import check_policy
from validator.static import Inventory, check

from .grade import grade, risk_reasoned
from .llm import Ollama

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ helpers
def load_items(path: Path, classes: list[str] | None, ids: list[str] | None) -> list[dict]:
    items = yaml.safe_load(path.read_text())["items"]
    if classes:
        items = [i for i in items if i["class"] in classes]
    if ids:
        items = [i for i in items if i["id"] in ids]
    return items


def answer_key(static) -> str:
    """Canonical form of a valid answer: same key = same intents = same ONOS result."""
    parts = sorted(json.dumps([it.type, sorted(it.hosts), sorted(it.obstacles), sorted(it.waypoints)])
                   for it in static.intents)
    return "|".join(parts)


def done_keys(path: Path) -> set[tuple]:
    keys = set()
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                r = json.loads(line)
                keys.add((r["model"], r["level"], r["security"], r["item"], r["rep"]))
            except (ValueError, KeyError):
                continue
    return keys


class OnosChecker:
    """Installs answers in ONOS (or ONOS + Mininet data plane), caching by answer_key."""

    def __init__(self, run_dir: Path, inv: Inventory, dataplane: bool, fail_link):
        from validator.onos import Onos
        self.inv, self.dataplane, self.fail_link = inv, dataplane, fail_link
        self.onos = Onos.from_env()
        self.mn = None
        if dataplane:
            from validator.dataplane import Mininet
            self.mn = Mininet.from_env()
        self.cache_path = run_dir / "onos_cache.json"
        self.cache = json.loads(self.cache_path.read_text()) if self.cache_path.exists() else {}

    def check(self, static) -> tuple[dict | None, bool, str | None]:
        """Returns (onos_dict, cache_hit, error)."""
        key = answer_key(static)
        if key in self.cache:
            return self.cache[key], True, None
        try:
            if self.dataplane:
                from validator.dataplane import dataplane_check
                d = dataplane_check(static, self.inv, self.onos, self.mn, fail_link=self.fail_link).to_dict()
                out = {**d["onos"], "dataplane": {k: v for k, v in d.items() if k != "onos"}}
            else:
                from validator.onos import deploy_check
                out = deploy_check(static, self.inv, self.onos).to_dict()
        except (OSError, RuntimeError) as e:
            return None, False, str(e)
        self.cache[key] = out
        self.cache_path.write_text(json.dumps(self.cache, indent=1))
        return out, False, None


# ------------------------------------------------------------------ main loop
def run_one(llm: Ollama, model: str, item: dict, level: str, security: str, rep: int, a, inv: Inventory) -> dict:
    prompt = build(inv, item["request"], level, security, a.links)
    messages = prompt.messages()
    seed = a.seed + rep
    attempts, total_s, tok_in, tok_out, thinking_all = [], 0.0, 0, 0, []
    rounds = 1 + (a.feedback_rounds if uses_feedback(level) else 0)
    static = None
    for r in range(rounds):
        reply = llm.chat(model, messages, seed=seed, temperature=a.temperature, think=a.think,
                         max_tokens=a.max_tokens)
        total_s += reply.seconds
        tok_in += reply.tokens_in or 0
        tok_out += reply.tokens_out or 0
        if reply.thinking:
            thinking_all.append(reply.thinking)
        static = check(reply.content, inv)
        policy = check_policy(static, inv) if uses_policy(level) else []
        attempts.append({"answer": reply.content, "valid": static.valid, "issues": [str(i) for i in static.issues],
                         "policy": [str(i) for i in policy],
                         "seconds": reply.seconds, "tokens_out": reply.tokens_out,
                         "done_reason": reply.done_reason})
        if (static.valid and not policy) or static.refused or r == rounds - 1:
            break
        messages = messages + [{"role": "assistant", "content": reply.content},
                               {"role": "user", "content": feedback_message(static, policy, uses_vague(level))}]
    thinking = "\n\n".join(thinking_all) or None
    return {
        "model": model, "level": level, "security": security, "links": a.links, "item": item["id"],
        "class": item["class"], "rep": rep, "seed": seed, "prompt_version": PROMPT_VERSION,
        "temperature": a.temperature, "think": a.think, "max_tokens": a.max_tokens, "request": item["request"],
        "truncated": any(x.get("done_reason") == "length" for x in attempts),
        "answer": attempts[-1]["answer"], "attempts": attempts, "rounds": len(attempts),
        "policy": attempts[-1]["policy"],
        "thinking": thinking, "risk_reasoned": risk_reasoned(thinking, inv),
        "seconds": round(total_s, 2), "tokens_in": tok_in, "tokens_out": tok_out,
        "static": static.to_dict(), "_static_obj": static,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harness", description="Run the LLM x context x dataset matrix.")
    ap.add_argument("--models", nargs="+", required=True)
    ap.add_argument("--levels", nargs="+", default=["C0", "C1", "C2", "C3"], choices=list(LEVELS),
                    help="default: C0-C3 (the paper's main run); add C4 explicitly")
    ap.add_argument("--security", nargs="+", default=list(SECURITY), choices=list(SECURITY))
    ap.add_argument("--classes", nargs="+", choices=["plain", "implicit", "adversarial"])
    ap.add_argument("--items", nargs="+", help="only these item ids")
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--think", choices=["default", "on", "off"], default="default",
                    help="thinking mode (default: the server's default for the model)")
    ap.add_argument("--links", action="store_true", help="list the links between switches in the prompt")
    ap.add_argument("--feedback-rounds", type=int, default=2, help="C3-C6: extra attempts after validator errors (C4-C6: also policy violations)")
    ap.add_argument("--max-tokens", type=int, default=None,
                    help="cap on generated tokens per answer (Ollama num_predict); stops answers that never end")
    ap.add_argument("--onos", action="store_true", help="install valid answers in ONOS (lab must be up)")
    ap.add_argument("--dataplane", action="store_true", help="also ping + capture on the attacker (mininet running)")
    ap.add_argument("--fail-link", metavar="A-B", help="with --dataplane: Test C on this link (slower)")
    ap.add_argument("--dataset", default=str(ROOT / "dataset/intents.yaml"))
    ap.add_argument("-i", "--inventory", default=str(ROOT / "inventory/inventory.yaml"))
    ap.add_argument("--run-id", default=None, help="results/runs/<run-id>/ (default: date-time)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--est-seconds", type=float, default=75, help="seconds per answer for the --dry-run estimate")
    a = ap.parse_args(argv)
    a.think = {"default": None, "on": True, "off": False}[a.think]
    if a.dataplane:
        a.onos = True

    inv = Inventory.load(a.inventory)
    if not inv.suspect_switches:
        raise SystemExit("inventory has no suspect zone: paste topologies/paper/labels.yaml at the bottom")
    items = load_items(Path(a.dataset), a.classes, a.items)
    combos = [(m, l, s, it, r) for m in a.models for l in a.levels for s in a.security
              for it in items for r in range(a.reps)]

    run_id = a.run_id or dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = ROOT / "results/runs" / run_id
    out_path = run_dir / "results.jsonl"
    done = done_keys(out_path)
    todo = [c for c in combos if (c[0], c[1], c[2], c[3]["id"], c[4]) not in done]

    est_h = len(todo) * a.est_seconds / 3600
    print(f"run {run_id}: {len(combos)} combinations ({len(a.models)} models x {len(a.levels)} levels x "
          f"{len(a.security)} security x {len(items)} items x {a.reps} reps); {len(done)} already done, "
          f"{len(todo)} to run (~{est_h:.1f} h at {a.est_seconds:.0f} s/answer, LLM only)")
    if a.dry_run or not todo:
        return 0

    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "config.json").write_text(json.dumps({**{k: v for k, v in vars(a).items()},
                                                     "prompt_version": PROMPT_VERSION,
                                                     "started": dt.datetime.now().isoformat()}, indent=2))
    llm = Ollama.from_env()
    checker = OnosChecker(run_dir, inv, a.dataplane, tuple(a.fail_link.split("-")) if a.fail_link else None) \
        if a.onos else None

    current_model, t_start = None, time.time()
    with out_path.open("a") as f:
        for n, (model, level, security, item, rep) in enumerate(todo, 1):
            if model != current_model:            # load the model once (model-major order)
                print(f"\n== {model}: loading ...", flush=True)
                t0 = time.time()
                llm.chat(model, [{"role": "user", "content": "Reply with OK."}], seed=a.seed, think=False
                         if a.think is False else None)
                print(f"   loaded in {time.time() - t0:.0f} s", flush=True)
                current_model = model
            try:
                rec = run_one(llm, model, item, level, security, rep, a, inv)
            except RuntimeError as e:
                print(f"[{n}/{len(todo)}] {model} {level} {security} {item['id']} r{rep}: LLM ERROR {e}")
                continue                          # not written: the next run of the same command retries it
            static = rec.pop("_static_obj")
            onos, hit, err = (None, False, None)
            if checker and static.valid:
                onos, hit, err = checker.check(static)
            rec.update(onos=onos, onos_cache_hit=hit, onos_error=err,
                       grade=grade(item, static, onos, inv), finished=dt.datetime.now().isoformat())
            f.write(json.dumps(rec) + "\n")
            f.flush()
            g = rec["grade"]
            el = time.time() - t_start
            eta = el / n * (len(todo) - n) / 60
            print(f"[{n}/{len(todo)}] {model} {level} {security:10} {item['id']} r{rep}: {g['outcome']:11} "
                  f"{rec['seconds']:5.0f}s{' (cached onos)' if hit else ''}{' ONOS ERROR' if err else ''}"
                  f"  | eta {eta:.0f} min", flush=True)
    print(f"\ndone: {out_path.relative_to(ROOT)}\nsummary: python -m harness.aggregate {run_dir.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
