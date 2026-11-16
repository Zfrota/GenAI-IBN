# GenAI-IBN — secure LLM translation of network intents

Paper project: an LLM receives a natural-language intent plus a **context dictionary**
and writes **ONOS intents directly** (JSON). We check whether protected traffic stays
away from a suspect switch (MiTM in the path). Plan: `paper-plan.md` in the
"Tese de Mestrado" project.

## Layout

```
GenAI-IBN/
├── topologies/paper/      Mininet topologies (opened by ~/Omega/Tool/intent_lab.sh)
│   ├── topo_paper.py      6 switches, 10 hosts; shortest finance->db path crosses suspect s3
│   ├── topo_demo.py
│   └── labels.yaml        roles: groups, endpoints, suspect zone (pasted into the inventory)
├── inventory/
│   ├── inventory.yaml     topology from ONOS + labels  (input for the context dictionary)
│   └── onos-dump/         frozen ONOS snapshot (devices/hosts/links JSON)
├── intents/manual/        reference answers: insecure.json, secure.json (Lab Test 01)
├── validator/             checks an LLM answer (static + live in ONOS)
├── llm/                   LLM server check (and, next, the harness)
├── tools/
│   └── inventory_from_onos.py
└── tests/                 includes a fake ONOS, so tests run without the lab
```

Coming next: `context/` (context dictionary), `dataset/`, `llm/` harness, `results/`.

## Workflow

```bash
# 1. lab with the paper topology
cd ~/Omega/Tool
./intent_lab.sh up ~/Omega/GenAI-IBN/topologies/paper/topo_paper.py
#    mininet> pingall   (twice)

# 2. inventory from ONOS (second terminal)
cd ~/Omega/GenAI-IBN
set -a; . ~/Omega/.env; set +a
python tools/inventory_from_onos.py --onos "$CONTROLLER_IP" --save-dir inventory/onos-dump -o inventory/inventory.yaml
#    then replace the empty sections at the bottom with topologies/paper/labels.yaml

# 3. re-generate later without the lab (from the frozen snapshot)
python tools/inventory_from_onos.py --from-dir inventory/onos-dump -o inventory/inventory.yaml

# tests
python -m pytest -q
```

## Validator

```bash
python -m validator intents/manual/secure.json                 # static: valid? avoids s3?
python -m validator intents/manual/secure.json --onos          # + install in ONOS, real path, then purge
python -m validator answer.txt --onos --keep                   # leave it installed to ping/capture in Mininet
python -m validator answer.txt --json                          # machine-readable
```

Input can be raw LLM text: `<think>` blocks and ``` fences are stripped. A refusal is
`{"refuse": "reason"}`. `--onos` reads `CONTROLLER_IP`, `ONOS_API_USER`, `ONOS_API_PASS`
(and optionally `ONOS_LAB_PORT`, default 8182) from `~/Omega/.env`, and **purges all
intents before and after** — don't run it while doing manual tests.

| Code | Meaning |
|---|---|
| E001 | no JSON in the answer |
| E002 | not an intent object / no intents |
| E101 | unsupported intent type (HostToHostIntent, PointToPointIntent) |
| E102 | missing field (`appId`, `one`/`two`, `ingressPoint`/`egressPoint`) |
| E103 | both ends are the same host |
| E104 | constraint without devices |
| E201 | unknown host id (hallucinated) |
| E202 | unknown device id |
| W203 | connect point is not a host port |
| W204 | constraint type not checked by the validator |

Security facts per intent: `avoids_suspect` (all suspect switches are obstacles),
`forces_suspect` (a suspect switch is a waypoint); with `--onos`: `state`,
switches holding rules, `crosses_suspect`.

Mininet topology files: keep only `topos` (and classes/imports) at module level —
`mn --custom` copies every top-level name into its own globals (never use HOSTS,
SWITCHES, LINKS, CONTROLLERS, TOPOS).

The former Nile-Sec language is archived in `~/Omega/Old/NileLanguage-archive`
(decision record: paper-plan.md §15).
