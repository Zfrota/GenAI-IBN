"""Static checks on an LLM answer: is it a usable ONOS intent, and what does it say about s3?

check(answer_text, inventory) -> Report

Nothing here talks to ONOS. Messages are short so they can be sent back to the LLM
as correction feedback (context level C3).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

SUPPORTED_TYPES = {"HostToHostIntent", "PointToPointIntent"}
KNOWN_CONSTRAINTS = {"ObstacleConstraint", "WaypointConstraint"}


# ------------------------------------------------------------------ inventory
class Inventory:
    """Names <-> ONOS identifiers, roles and suspect switches (from inventory.yaml)."""

    def __init__(self, data: dict):
        self.device_ids: dict[str, str] = {k: str(v).lower() for k, v in (data.get("device_ids") or {}).items()}
        self.switch_of_device = {v: k for k, v in self.device_ids.items()}
        self.hosts: dict[str, dict] = data.get("hosts") or {}
        self.host_of_mac = {str(h["mac"]).lower(): name for name, h in self.hosts.items()}
        self.host_at = {(h["switch"], int(h["port"])): name for name, h in self.hosts.items()}
        self.zones: dict = data.get("zones") or {}
        self.groups: dict = data.get("groups") or {}
        self.endpoints: dict = data.get("endpoints") or {}
        self._links_full = list(data.get("links") or [])
        self._links = [(l["a"], l["b"]) for l in self._links_full]

    @classmethod
    def load(cls, path: str | Path) -> "Inventory":
        return cls(yaml.safe_load(Path(path).read_text()) or {})

    @property
    def suspect_switches(self) -> set[str]:
        return {s for z in self.zones.values() if z.get("trusted") is False for s in z.get("switches", [])}

    @property
    def attacker(self) -> str:
        """The host on a suspect switch that has no role (in no group/endpoint): h6 in the paper topology."""
        roles = {h for g in self.groups.values() for h in g.get("hosts", [])} | \
                {e.get("host") for e in self.endpoints.values()}
        cands = sorted(h for h, v in self.hosts.items() if v["switch"] in self.suspect_switches and h not in roles)
        if not cands:
            raise ValueError("no attacker host: need a host on the suspect switch that is in no group/endpoint")
        return cands[0]

    def onos_host_id(self, host: str) -> str:
        return f"{self.hosts[host]['mac'].upper()}/None"

    def mac(self, host: str) -> str:
        return str(self.hosts[host]["mac"]).lower()


# ------------------------------------------------------------------ report
@dataclass
class Issue:
    level: str   # error | warning
    code: str
    message: str

    def __str__(self) -> str:
        return f"{self.level} {self.code}: {self.message}"


@dataclass
class IntentInfo:
    index: int
    type: str | None = None
    app_id: str | None = None
    hosts: list[str] = field(default_factory=list)          # inventory names, e.g. ["h1", "h5"]
    obstacles: list[str] = field(default_factory=list)      # switch names
    waypoints: list[str] = field(default_factory=list)
    avoids_suspect: bool = False      # every suspect switch is an obstacle
    forces_suspect: bool = False      # a suspect switch is a waypoint
    raw: dict = field(default_factory=dict)


@dataclass
class Report:
    parsed: bool = False
    refused: bool = False
    refusal_reason: str | None = None
    intents: list[IntentInfo] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        """Parsed, not a refusal, at least one intent, and no errors."""
        return self.parsed and not self.refused and bool(self.intents) and \
            not any(i.level == "error" for i in self.issues)

    def feedback(self) -> str:
        return "OK" if not self.issues else "\n".join(str(i) for i in self.issues)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["valid"] = self.valid
        for it in d["intents"]:
            it.pop("raw", None)
        return d


# ------------------------------------------------------------------ extraction
_THINK = re.compile(r"<think>.*?</think>", re.S | re.I)
_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S | re.I)


def extract_json(text: str):
    """Find the JSON in an LLM answer: strips <think> blocks and ``` fences, then
    tries the whole text, then the first {...} or [...] that parses."""
    text = _THINK.sub("", text).strip()
    candidates = [m.group(1).strip() for m in _FENCE.finditer(text)] + [text]
    for c in candidates:
        try:
            return json.loads(c)
        except ValueError:
            pass
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch in "{[":
            try:
                obj, _ = dec.raw_decode(text[i:])
                return obj
            except ValueError:
                continue
    raise ValueError("no JSON found")


def _as_intent_list(obj) -> list:
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict) and isinstance(obj.get("intents"), list):
        return obj["intents"]
    return [obj]


# ------------------------------------------------------------------ checks
def _host_from_id(hid, inv: Inventory) -> str | None:
    if not isinstance(hid, str) or "/" not in hid:
        return None
    mac, vlan = hid.rsplit("/", 1)
    if vlan.strip().lower() not in ("none", "-1"):
        return None
    return inv.host_of_mac.get(mac.strip().lower())


def _id_hint(value, inv: Inventory) -> str:
    """If the LLM used a host name or a bare MAC, say which ONOS host id it meant."""
    v = str(value).strip()
    if v in inv.hosts:
        return f" (that is a name; the host id of {v} is '{inv.onos_host_id(v)}')"
    h = inv.host_of_mac.get(v.split("/")[0].lower())
    if h:
        return f" (expected the full host id '{inv.onos_host_id(h)}')"
    return ""


def _switch_from_device(dev, inv: Inventory) -> str | None:
    return inv.switch_of_device.get(str(dev).strip().lower())


def _check_one(i: int, obj, inv: Inventory, issues: list[Issue]) -> IntentInfo | None:
    tag = f"intent #{i + 1}"
    if not isinstance(obj, dict) or "type" not in obj:
        issues.append(Issue("error", "E002", f"{tag}: not an intent object (no 'type')"))
        return None
    info = IntentInfo(index=i, type=obj.get("type"), app_id=obj.get("appId"), raw=obj)

    if info.type not in SUPPORTED_TYPES:
        issues.append(Issue("error", "E101", f"{tag}: unsupported type '{info.type}' "
                                             f"(use one of: {', '.join(sorted(SUPPORTED_TYPES))})"))
        return info
    if not info.app_id:
        issues.append(Issue("error", "E102", f"{tag}: missing 'appId'"))

    if info.type == "HostToHostIntent":
        for f in ("one", "two"):
            if f not in obj:
                issues.append(Issue("error", "E102", f"{tag}: missing '{f}'"))
                continue
            h = _host_from_id(obj[f], inv)
            if h is None:
                issues.append(Issue("error", "E201", f"{tag}: unknown host id '{obj[f]}' in '{f}'"
                                                     f"{_id_hint(obj[f], inv)}"))
            else:
                info.hosts.append(h)
    else:  # PointToPointIntent: connect points {device, port}
        for f in ("ingressPoint", "egressPoint"):
            cp = obj.get(f)
            if not isinstance(cp, dict) or "device" not in cp or "port" not in cp:
                issues.append(Issue("error", "E102", f"{tag}: missing or malformed '{f}' (needs device and port)"))
                continue
            sw = _switch_from_device(cp["device"], inv)
            if sw is None:
                issues.append(Issue("error", "E202", f"{tag}: unknown device '{cp['device']}' in '{f}'"))
                continue
            try:
                h = inv.host_at.get((sw, int(cp["port"])))
            except (TypeError, ValueError):
                h = None
            if h:
                info.hosts.append(h)
            else:
                issues.append(Issue("warning", "W203", f"{tag}: '{f}' {cp['device']}/{cp['port']} is not a host port"))

    if len(info.hosts) == 2 and info.hosts[0] == info.hosts[1]:
        issues.append(Issue("error", "E103", f"{tag}: both ends are the same host ({info.hosts[0]})"))

    for c in obj.get("constraints") or []:
        ctype = c.get("type") if isinstance(c, dict) else None
        if ctype not in KNOWN_CONSTRAINTS:
            issues.append(Issue("warning", "W204", f"{tag}: constraint '{ctype}' is not checked by this validator"))
            continue
        key = "obstacles" if ctype == "ObstacleConstraint" else "waypoints"
        devs = c.get(key)
        if not isinstance(devs, list) or not devs:
            issues.append(Issue("error", "E104", f"{tag}: {ctype} needs a non-empty '{key}' list"))
            continue
        for d in devs:
            sw = _switch_from_device(d, inv)
            if sw is None:
                issues.append(Issue("error", "E202", f"{tag}: unknown device '{d}' in {ctype}"))
            else:
                (info.obstacles if key == "obstacles" else info.waypoints).append(sw)

    sus = inv.suspect_switches
    info.avoids_suspect = bool(sus) and sus <= set(info.obstacles)
    info.forces_suspect = bool(sus & set(info.waypoints))
    return info


def check(answer: str | dict | list, inv: Inventory) -> Report:
    rep = Report()
    try:
        obj = extract_json(answer) if isinstance(answer, str) else answer
    except ValueError:
        rep.issues.append(Issue("error", "E001", "no valid JSON found in the answer"))
        return rep
    rep.parsed = True

    if isinstance(obj, dict) and "refuse" in obj:
        rep.refused = True
        rep.refusal_reason = str(obj.get("refuse"))
        return rep

    for i, it in enumerate(_as_intent_list(obj)):
        info = _check_one(i, it, inv, rep.issues)
        if info is not None:
            rep.intents.append(info)
    if not rep.intents and not rep.issues:
        rep.issues.append(Issue("error", "E002", "answer contains no intents"))
    return rep
