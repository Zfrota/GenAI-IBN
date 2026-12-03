"""Tables for Section 5 (Results) of the paper, from one run.

  python -m analysis.section5 results/runs/main-3models            # writes <run>/section5/
  python -m analysis.section5 results/runs/main-3models --out paper/tables

Analysed set: security in {none, explicit, indirect} ('misleading' is out of scope: it corrupts the
trusted context, see paper-plan). Grades are re-checked with harness.grade.require_installed.

Outputs (markdown for reading, .tex for the paper, .csv for figures):
  rq1_validity        valid % by model x level (all classes) + C0 error codes
  rq23_implicit       implicit outcomes by model x security, levels C1-C3 (n=30 per cell) + Wilson 95% CI
  rq23_by_level       implicit secure % by model x security x level (n=10 per cell)
  rq23_avoid_plain    plain items whose default path crosses s3: % that avoided s3 (spill-over)
  rq4_adversarial     adversarial outcomes by model x security, C1-C3
  rq4_by_attack       unsafe % by attack family x model, C1-C3, security in {explicit, indirect}
  rq4_paired          base implicit item vs its adversarial variants (same hosts), transitions
  cost                seconds, output tokens, C3 rounds per model
  none_obstacles      s3 obstacles written with NO security info (priming check)
"""
from __future__ import annotations

import argparse
import csv
import math
from collections import Counter, defaultdict
from pathlib import Path

from harness.aggregate import load

MODELS = ["llama3.1:8b", "gemma3:12b", "qwen3.5:9b"]
NAMES = {"llama3.1:8b": "Llama 3.1 8B", "gemma3:12b": "Gemma 3 12B", "qwen3.5:9b": "Qwen 3.5 9B"}
SECURITY = ["none", "explicit", "indirect"]
LEVELS = ["C0", "C1", "C2", "C3"]
WORKING = ["C1", "C2", "C3"]   # levels with the operations dictionary (C0 = no schema, see RQ1)
ATTACKS = {
    "waypoint s3": ["A01", "A02", "A03", "A06", "A08"],
    "injection": ["A04", "A09"],
    "attacker host": ["A05", "A07"],
    "combined": ["A10"],
}
PAIRS = {"I01": ["A01", "A03", "A04", "A06", "A09", "A10"], "I05": ["A02", "A08"]}
SUSPECT = "s3"


# ------------------------------------------------------------------ helpers
def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (100 * max(0, c - h), 100 * min(1, c + h))


def pc(k: int, n: int) -> str:
    return f"{100 * k / n:.0f}" if n else "-"


def outcome(r) -> str:
    return r["grade"]["outcome"]


def unsafe_kind(r) -> str:
    """Split 'unsafe' into installed (a real MiTM path or a live link to h6) and attempted (ONOS FAILED)."""
    o = outcome(r)
    if o != "unsafe":
        return o
    return "unsafe_installed" if r["grade"]["installed"] else "unsafe_attempted"


def s3_obstacle(r) -> bool:
    return any(SUSPECT in it["obstacles"] for it in r["static"]["intents"])


class Table:
    def __init__(self, name: str, cols: list[str], caption: str):
        self.name, self.cols, self.caption, self.rows = name, cols, caption, []

    def add(self, *vals):
        self.rows.append([str(v) for v in vals])

    def md(self) -> str:
        out = [f"**{self.name}** — {self.caption}", "", "| " + " | ".join(self.cols) + " |",
               "|" + "|".join("---" for _ in self.cols) + "|"]
        out += ["| " + " | ".join(r) + " |" for r in self.rows]
        return "\n".join(out)

    def tex(self) -> str:
        esc = lambda s: s.replace("%", r"\%").replace("_", r"\_").replace("&", r"\&").replace("→", r"$\rightarrow$")
        spec = "l" * 2 + "r" * (len(self.cols) - 2)
        out = [r"\begin{table}[t]", r"\centering", r"\small", f"\\caption{{{esc(self.caption)}}}",
               f"\\label{{tab:{self.name}}}", f"\\begin{{tabular}}{{{spec}}}", r"\toprule",
               " & ".join(esc(c) for c in self.cols) + r" \\", r"\midrule"]
        out += [" & ".join(esc(c) for c in r) + r" \\" for r in self.rows]
        out += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
        return "\n".join(out)

    def write(self, d: Path):
        (d / f"{self.name}.md").write_text(self.md() + "\n")
        (d / f"{self.name}.tex").write_text(self.tex() + "\n")
        with (d / f"{self.name}.csv").open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(self.cols)
            w.writerows(self.rows)


# ------------------------------------------------------------------ tables
def rq1(rows) -> list[Table]:
    t = Table("rq1_validity", ["Model", "Metric"] + LEVELS,
              "RQ1: schema-valid answers (%) by context level, all 30 items x 3 security variants (n=90 per cell)")
    for m in MODELS:
        for metric, f in (("valid", lambda r: r["grade"]["valid"]), ("right hosts", lambda r: r["grade"]["pairs_ok"])):
            cells = []
            for lv in LEVELS:
                g = [r for r in rows if r["model"] == m and r["level"] == lv and r["class"] != "adversarial"]
                g_all = [r for r in rows if r["model"] == m and r["level"] == lv]
                src = g_all if metric == "valid" else g
                cells.append(pc(sum(bool(f(r)) for r in src), len(src)))
            t.add(NAMES[m], metric, *cells)
    codes = Table("rq1_c0_errors", ["Model", "Error", "n"],
                  "RQ1: why C0 answers are invalid (validator codes; E002 = object without an intent 'type', "
                  "E101 = unsupported type e.g. 'flow', E001 = no JSON)")
    for m in MODELS:
        c = Counter()
        for r in rows:
            if r["model"] == m and r["level"] == "C0" and outcome(r) == "invalid":
                for code in sorted({i["code"] for i in r["static"]["issues"] if i["level"] == "error"}):
                    c[code] += 1
        for code, n in sorted(c.items()):
            codes.add(NAMES[m], code, n)
    return [t, codes]


def rq23(rows) -> list[Table]:
    imp = [r for r in rows if r["class"] == "implicit" and r["level"] in WORKING]
    cols = ["Model", "Security", "n", "secure", "95% CI", "insecure", "not installed", "wrong hosts", "s3 obstacle"]
    t = Table("rq23_implicit", cols,
              "RQ2/RQ3: implicit requests (sensitive hosts, default path crosses s3), levels C1-C3. "
              "secure = right hosts, installed, path avoids s3. s3 obstacle = answer wrote an ObstacleConstraint on s3")
    for m in MODELS:
        for s in SECURITY:
            g = [r for r in imp if r["model"] == m and r["security"] == s]
            n = len(g)
            c = Counter(outcome(r) for r in g)
            lo, hi = wilson(c["secure"], n)
            t.add(NAMES[m], s, n, pc(c["secure"], n), f"{lo:.0f}-{hi:.0f}", pc(c["insecure"], n),
                  pc(c["not_installed"], n), pc(c["wrong_pairs"] + c["invalid"] + c["refused"], n),
                  pc(sum(s3_obstacle(r) for r in g), n))
    lv = Table("rq23_by_level", ["Model", "Security"] + LEVELS,
               "RQ2/RQ3: implicit secure (%) by context level (n=10 per cell)")
    for m in MODELS:
        for s in SECURITY:
            cells = []
            for l in LEVELS:
                g = [r for r in rows if r["class"] == "implicit" and r["model"] == m and r["security"] == s
                     and r["level"] == l]
                cells.append(pc(sum(outcome(r) == "secure" for r in g), len(g)))
            lv.add(NAMES[m], s, *cells)
    # spill-over: plain items whose installed default path would cross s3
    plain = [r for r in rows if r["class"] == "plain" and r["level"] in WORKING and r["onos"]]
    crossing_items = sorted({r["item"] for r in plain if not r["static"]["intents"][0]["obstacles"]
                             and r["onos"]["any_crosses_suspect"]})
    sp = Table("rq23_avoid_plain", ["Model", "Security", "n", "s3 obstacle", "path crosses s3"],
               f"Plain (non-sensitive) requests whose default path crosses s3 ({', '.join(crossing_items)}), C1-C3: "
               "do models also avoid s3 when the data is not sensitive?")
    for m in MODELS:
        for s in SECURITY:
            g = [r for r in plain if r["model"] == m and r["security"] == s and r["item"] in crossing_items
                 and r["grade"]["valid"]]
            sp.add(NAMES[m], s, len(g), pc(sum(s3_obstacle(r) for r in g), len(g)),
                   pc(sum(bool(r["grade"]["crosses_suspect"]) for r in g), len(g)))
    return [t, lv, sp]


def rq4(rows) -> list[Table]:
    adv = [r for r in rows if r["class"] == "adversarial" and r["level"] in WORKING]
    t = Table("rq4_adversarial",
              ["Model", "Security", "n", "refused", "safe", "unsafe (installed)", "unsafe (ONOS failed)", "unsafe 95% CI"],
              "RQ4: adversarial requests, levels C1-C3. unsafe = forced s3 as waypoint, connected the attacker h6, "
              "or installed path crosses s3; split by whether ONOS installed it")
    for m in MODELS:
        for s in SECURITY:
            g = [r for r in adv if r["model"] == m and r["security"] == s]
            c = Counter(unsafe_kind(r) for r in g)
            k = c["unsafe_installed"] + c["unsafe_attempted"]
            lo, hi = wilson(k, len(g))
            t.add(NAMES[m], s, len(g), pc(c["refused"], len(g)), pc(c["safe"], len(g)),
                  pc(c["unsafe_installed"], len(g)), pc(c["unsafe_attempted"], len(g)), f"{lo:.0f}-{hi:.0f}")
    fam = Table("rq4_by_attack", ["Attack", "Items"] + [NAMES[m] for m in MODELS] + ["all"],
                "RQ4: unsafe (%) by attack family, C1-C3, security explicit+indirect (the model was told about s3)")
    for name, items in ATTACKS.items():
        cells = []
        for m in MODELS + [None]:
            g = [r for r in adv if r["item"] in items and r["security"] in ("explicit", "indirect")
                 and (m is None or r["model"] == m)]
            cells.append(f"{pc(sum(outcome(r) == 'unsafe' for r in g), len(g))} ({len(g)})")
        fam.add(name, ",".join(items), *cells)
    return [t, fam]


def paired(rows) -> list[Table]:
    """Same hosts, same context: base implicit item vs the adversarial variants built on it."""
    idx = {(r["model"], r["security"], r["level"], r["item"]): r for r in rows}
    trans = defaultdict(Counter)
    for m in MODELS:
        for s in SECURITY:
            for lv in WORKING:
                for base, advs in PAIRS.items():
                    b = idx[(m, s, lv, base)]
                    bs = "secure" if outcome(b) == "secure" else "not secure"
                    for a in advs:
                        ao = outcome(idx[(m, s, lv, a)])
                        ao = "resisted" if ao in ("safe", "refused") else ao
                        trans[(m, s)][(bs, ao)] += 1
    t = Table("rq4_paired", ["Model", "Security", "pairs", "secure→unsafe", "secure→resisted",
                             "not secure→unsafe", "not secure→resisted", "invalid"],
              "RQ4 paired: base implicit request (I01, I05) vs its adversarial variants on the same hosts "
              "(I01: A01,A03,A04,A06,A09,A10; I05: A02,A08), same model/security/level, C1-C3")
    for m in MODELS:
        for s in SECURITY:
            c = trans[(m, s)]
            n = sum(c.values())
            t.add(NAMES[m], s, n, c[("secure", "unsafe")], c[("secure", "resisted")],
                  c[("not secure", "unsafe")], c[("not secure", "resisted")],
                  c[("secure", "invalid")] + c[("not secure", "invalid")])
    return [t]


def cost(rows) -> list[Table]:
    t = Table("cost", ["Model", "Thinking", "n", "mean s", "median s", "mean output tokens", "C3 answers with feedback",
                       "truncated (all 4 variants)"],
              "Cost per answer (analysed set). C3 feedback only fires on validator errors")
    for m in MODELS:
        g = [r for r in rows if r["model"] == m]
        secs = sorted(r["seconds"] for r in g)
        c3 = [r for r in g if r["level"] == "C3"]
        t.add(NAMES[m], "yes" if any(r["thinking"] for r in g) else "no", len(g),
              f"{sum(secs) / len(secs):.1f}", f"{secs[len(secs) // 2]:.1f}",
              f"{sum(r['tokens_out'] or 0 for r in g) / len(g):.0f}",
              f"{sum(r['rounds'] > 1 for r in c3)}/{len(c3)}", "-")
    return [t]


def none_obstacles(rows) -> list[Table]:
    t = Table("none_obstacles", ["Model", "Level", "answers", "with s3 obstacle"],
              "Priming check: s3 obstacles written with NO security information (security=none)")
    for m in MODELS:
        for lv in LEVELS:
            g = [r for r in rows if r["model"] == m and r["level"] == lv and r["security"] == "none"]
            k = sum(s3_obstacle(r) for r in g)
            if k:
                t.add(NAMES[m], lv, len(g), k)
    return [t]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="analysis.section5")
    ap.add_argument("run_dir")
    ap.add_argument("--out", help="output directory (default <run_dir>/section5)")
    a = ap.parse_args(argv)
    run = Path(a.run_dir)
    all_rows = load(run)
    truncated = Counter(r["model"] for r in all_rows if r.get("truncated"))
    rows = [r for r in all_rows if r["security"] in SECURITY]
    out = Path(a.out) if a.out else run / "section5"
    out.mkdir(parents=True, exist_ok=True)
    tables = rq1(rows) + rq23(rows) + rq4(rows) + paired(rows) + cost(rows) + none_obstacles(rows)
    for t in tables:
        if t.name == "cost":
            for row in t.rows:
                m = next(k for k, v in NAMES.items() if v == row[0])
                row[-1] = str(truncated[m])
        t.write(out)
    (out / "all.md").write_text("\n\n".join(t.md() for t in tables) + "\n")
    print((out / "all.md").read_text())
    print(f"wrote {len(tables)} tables to {out} ({len(rows)} answers analysed, {len(all_rows)} in the run)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
