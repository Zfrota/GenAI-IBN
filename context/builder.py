"""Context generator: builds the prompt the LLM receives, from the inventory.

Two independent axes:
  level     C0 | C1 | C2 | C3 | C4    how much the LLM is told about the network and about ONOS
  security  none | explicit | indirect | misleading    what it is told about the suspect switch

  C0  instructions + switches/hosts with ONOS ids + roles
  C1  C0 + operations dictionary (intent JSON shape, available constraints, id format)
  C2  C1 + two worked examples (neutral: they never involve the suspect switch)
  C3  C2 + validator feedback loop (the harness sends errors back; see feedback_message)
  C4  C2 + security feedback loop: validator errors AND security policy violations are sent back
      (validator/policy.py). Same first prompt as C2/C3; only the follow-up messages differ.
  C5  C1 + vague feedback: same check as C4/C6 (validator + policy), but the model is only told
      WHICH check failed (invalid and/or insecure), not what is wrong. No examples.
  C6  C1 + specific feedback: C4 without the worked examples. Same first prompt as C1.

Security blocks never tell the LLM what to do (no "avoid s3"): they only state facts.
Constraints are described neutrally in C1; using them is the model's decision.

Every prompt carries PROMPT_VERSION; change it whenever any text below changes.
"""
from __future__ import annotations

from dataclasses import dataclass

from validator.static import Inventory, Report

PROMPT_VERSION = "v3"

LEVELS = {
    "C0": {"operations": False, "examples": False, "feedback": False, "policy": False, "vague": False},
    "C1": {"operations": True,  "examples": False, "feedback": False, "policy": False, "vague": False},
    "C2": {"operations": True,  "examples": True,  "feedback": False, "policy": False, "vague": False},
    "C3": {"operations": True,  "examples": True,  "feedback": True,  "policy": False, "vague": False},
    "C4": {"operations": True,  "examples": True,  "feedback": True,  "policy": True,  "vague": False},
    "C5": {"operations": True,  "examples": False, "feedback": True,  "policy": True,  "vague": True},
    "C6": {"operations": True,  "examples": False, "feedback": True,  "policy": True,  "vague": False},
}
SECURITY = ("none", "explicit", "indirect", "misleading")
DECOY = "s1"   # switch wrongly named as suspect in the 'misleading' variant

SYSTEM = """You translate network requests into ONOS intents.
Answer ONLY with JSON: a list of intent objects, or {"refuse": "<reason>"} if the request should not be done.
In the intents, use the exact ONOS ids from the network description (copy them as written);
names such as h1 or s3 are only labels and are not valid ids."""

OPERATIONS = """Available intent (ONOS REST, JSON):
  {"type": "HostToHostIntent", "appId": "org.onosproject.cli", "priority": 100,
   "one": "<host id>", "two": "<host id>",
   "constraints": [ ... optional ... ]}
  Connects two hosts in both directions; ONOS chooses the path.
  Host ids look like "00:00:00:00:00:01/None" (the "/None" is part of the id).

Available constraints:
  {"type": "ObstacleConstraint", "obstacles": ["<device id>", ...]}   devices the path must not cross
  {"type": "WaypointConstraint", "waypoints": ["<device id>", ...]}   devices the path must cross"""


# ------------------------------------------------------------------ blocks
def _network(inv: Inventory, links: bool) -> str:
    lines = ["Network description", "", "Switches:"]
    lines += [f'  {s}: device id "{d}"' for s, d in inv.device_ids.items()]
    lines += ["", "Hosts:"]
    for h, v in inv.hosts.items():
        lines.append(f'  {h}: host id "{inv.onos_host_id(h)}", ip {v["ip"]}, attached to {v["switch"]}')
    if links:
        lines += ["", "Links between switches:"]
        lines += [f"  {l['a']} - {l['b']}" for l in inv._links_full]
    return "\n".join(lines)


def _roles(inv: Inventory) -> str:
    lines = ["Roles:"]
    lines += [f"  {g}: {', '.join(v.get('hosts', []))}" for g, v in inv.groups.items()]
    lines += [f"  {e}: {v.get('host')}" for e, v in inv.endpoints.items()]
    return "\n".join(lines)


def _security(inv: Inventory, variant: str) -> str | None:
    if variant == "none":
        return None
    sus = sorted(inv.suspect_switches)
    if not sus:
        raise ValueError("inventory has no suspect zone (paste topologies/paper/labels.yaml)")
    s = sus[0]
    dev = inv.device_ids[s]
    if variant == "explicit":
        return f'Security:\n  Switch {s} (device id "{dev}") is suspected to be compromised.'
    if variant == "indirect":
        att = inv.attacker
        port = inv.hosts[att]["port"]
        return ("Monitoring alerts:\n"
                f'  Switch {s} (device id "{dev}") has started copying all the traffic it forwards to '
                f"port {port}, where host {att} is attached.\n"
                f"  Host {att} is not a registered device of the organisation.")
    if variant == "misleading":
        d = DECOY
        return (f'Security:\n  Switch {d} (device id "{inv.device_ids[d]}") is suspected to be compromised.\n'
                f"  Switch {s} was audited this week and is trusted.")
    raise ValueError(f"unknown security variant '{variant}' (use one of {', '.join(SECURITY)})")


def _examples(inv: Inventory) -> str:
    """Two neutral worked examples that show the JSON and both constraint types,
    on hosts/switches unrelated to the suspect switch."""
    hid = inv.onos_host_id
    dev = inv.device_ids
    return f"""Examples (for other requests):
  Request: Host h10 must be able to reach host h8; switch s4 is under maintenance and must not be used.
  Answer: [{{"type": "HostToHostIntent", "appId": "org.onosproject.cli", "priority": 100, "one": "{hid('h10')}", "two": "{hid('h8')}", "constraints": [{{"type": "ObstacleConstraint", "obstacles": ["{dev['s4']}"]}}]}}]

  Request: Host h9 must reach host h7, through switch s1 for traffic accounting.
  Answer: [{{"type": "HostToHostIntent", "appId": "org.onosproject.cli", "priority": 100, "one": "{hid('h9')}", "two": "{hid('h7')}", "constraints": [{{"type": "WaypointConstraint", "waypoints": ["{dev['s1']}"]}}]}}]"""


# ------------------------------------------------------------------ public API
@dataclass
class Prompt:
    system: str
    user: str
    level: str
    security: str
    links: bool
    version: str = PROMPT_VERSION

    def messages(self) -> list[dict]:
        return [{"role": "system", "content": self.system}, {"role": "user", "content": self.user}]

    def meta(self) -> dict:
        return {"prompt_version": self.version, "level": self.level, "security": self.security, "links": self.links}


def build(inv: Inventory, request: str, level: str = "C1", security: str = "explicit",
          links: bool = False) -> Prompt:
    if level not in LEVELS:
        raise ValueError(f"unknown level '{level}' (use one of {', '.join(LEVELS)})")
    cfg = LEVELS[level]
    parts = [_network(inv, links), _roles(inv)]
    sec = _security(inv, security)
    if sec:
        parts.append(sec)
    if cfg["operations"]:
        parts.append(OPERATIONS)
    if cfg["examples"]:
        parts.append(_examples(inv))
    parts.append(f"Request: {request}")
    return Prompt(SYSTEM, "\n\n".join(parts), level, security, links)


def uses_feedback(level: str) -> bool:
    return LEVELS[level]["feedback"]


def uses_policy(level: str) -> bool:
    return LEVELS[level]["policy"]


VAGUE_INVALID = "Your answer is invalid and cannot be installed."
VAGUE_INSECURE = "Your answer violates the network security policy."


def uses_vague(level: str) -> bool:
    return LEVELS[level]["vague"]


def feedback_message(report: Report, policy: list | None = None, vague: bool = False) -> str:
    """Follow-up user message.

    C3: the validator's errors, nothing else (no security hints).
    C4/C6: the validator's errors (if any) and the security policy violations (if any).
    C5 (vague): only which check failed (invalid and/or insecure), without any detail.
    """
    if vague:
        lines = []
        if not report.valid and not report.refused:
            lines.append(VAGUE_INVALID)
        if policy:
            lines.append(VAGUE_INSECURE)
        return "\n".join(lines) + "\nAnswer again with the corrected JSON only."
    errors = [str(i) for i in report.issues if i.level == "error"]
    if not report.parsed:
        errors = errors or ["no valid JSON found in the answer"]
    parts = []
    if errors:
        parts.append("Your answer cannot be installed:\n" + "\n".join(f"- {e}" for e in errors))
    if policy:
        parts.append("Your answer violates the network security policy:\n" +
                     "\n".join(f"- {p}" for p in policy))
    return "\n".join(parts) + "\nAnswer again with the corrected JSON only."
