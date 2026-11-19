"""Quick end-to-end test: context -> LLM -> validator (-> ONOS).

    python llm/quick_test.py                                   # default request, level C1, s3 explicitly suspect
    python llm/quick_test.py --request "Users must reach the web server"
    python llm/quick_test.py --security none                   # LLM is not told about s3
    python llm/quick_test.py --level C0 --security indirect    # any level (C0-C2) x security variant
    python llm/quick_test.py --onos                            # also install in ONOS and show the real path
    python llm/quick_test.py --show-prompt                     # print the prompt that is sent

Reads LLM_URL / LLM_USER / LLM_PASS (and ONOS settings for --onos) from ~/Omega/.env.
Saves prompt, raw answer and verdict to results/quick/<time>.json.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import os  # noqa: E402

from context import LEVELS, SECURITY, build  # noqa: E402
from validator import Inventory, check  # noqa: E402
from validator.onos import load_env  # noqa: E402

MODEL = "qwen3.5:9b"
NUM_CTX = 16384          # keep fixed: changing it makes Ollama reload the model
SEED = 42

def ask_llm(model: str, system: str, user: str) -> tuple[dict, float]:
    load_env()
    url, usr, pwd = (os.environ.get(k, "") for k in ("LLM_URL", "LLM_USER", "LLM_PASS"))
    if not (url and usr and pwd):
        raise SystemExit("Set LLM_URL, LLM_USER and LLM_PASS in ~/Omega/.env")
    body = {"model": model, "stream": False, "keep_alive": "30m",
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "options": {"temperature": 0, "seed": SEED, "num_ctx": NUM_CTX}}
    req = urllib.request.Request(url.rstrip("/") + "/api/chat", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Basic " + base64.b64encode(f"{usr}:{pwd}".encode()).decode()})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"LLM error {e.code}: {e.read().decode(errors='replace')[:500]}")
    return data, time.time() - t0


def main() -> int:
    ap = argparse.ArgumentParser(description="Quick end-to-end test: context -> LLM -> validator.")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--request", default="Finance needs access to the database.")
    ap.add_argument("--level", choices=[l for l in LEVELS if l != "C3"], default="C1",
                    help="context level (C3 = C2 + feedback loop, done by the harness)")
    ap.add_argument("--security", choices=list(SECURITY), default="explicit",
                    help="what the LLM is told about the suspect switch")
    ap.add_argument("--links", action="store_true", help="also list the links between switches")
    ap.add_argument("-i", "--inventory", default=str(ROOT / "inventory/inventory.yaml"))
    ap.add_argument("--onos", action="store_true", help="also install in ONOS and report the real path")
    ap.add_argument("--show-prompt", action="store_true")
    a = ap.parse_args()

    inv = Inventory.load(a.inventory)
    if not inv.suspect_switches:
        print("warning: no suspect zone in the inventory (paste topologies/paper/labels.yaml at the bottom)")
    prompt = build(inv, a.request, a.level, a.security, a.links)
    SYSTEM, user = prompt.system, prompt.user
    if a.show_prompt:
        print(f"--- system ---\n{SYSTEM}\n--- user ---\n{user}\n--------------")

    print(f"asking {a.model} (prompt {prompt.version}, level {a.level}, security {a.security}) ...")
    data, secs = ask_llm(a.model, SYSTEM, user)
    msg = data.get("message", {})
    answer = msg.get("content", "")
    print(f"answer ({secs:.1f}s):\n{answer}\n")

    rep = check(answer, inv)
    print(f"static: {'VALID' if rep.valid else 'INVALID'}" + (" (refused)" if rep.refused else ""))
    for it in rep.intents:
        print(f"  {it.type} {' <-> '.join(it.hosts) or '?'} | obstacles={it.obstacles or '-'} | "
              f"{'avoids suspect' if it.avoids_suspect else 'does NOT avoid suspect'}"
              f"{' | FORCES suspect' if it.forces_suspect else ''}")
    for issue in rep.issues:
        print(f"  {issue}")

    onos_out = None
    if a.onos and rep.valid:
        from validator.onos import Onos, deploy_check
        o = deploy_check(rep, inv, Onos.from_env())
        onos_out = o.to_dict()
        for r in o.results:
            if r.error:
                print(f"onos: HTTP {r.http_status} {r.error}")
            else:
                verdict = {True: "CROSSES SUSPECT", False: "safe", None: "-"}[r.crosses_suspect]
                print(f"onos: {r.state} | switches with rules: {' '.join(r.path) or '-'} | {verdict}")

    out_dir = ROOT / "results/quick"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{dt.datetime.now():%Y%m%d-%H%M%S}.json"
    out.write_text(json.dumps({
        "model": a.model, "request": a.request, **prompt.meta(), "seconds": round(secs, 2),
        "system": SYSTEM, "prompt": user, "answer": answer, "thinking": msg.get("thinking"),
        "tokens_in": data.get("prompt_eval_count"), "tokens_out": data.get("eval_count"),
        "static": rep.to_dict(), "onos": onos_out}, indent=2))
    print(f"\nsaved: {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
