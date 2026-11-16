"""Live check against ONOS: install the intents, read which switches got rules, clean up.

Automates Lab Test 01 (manual path check) for any intent JSON:
purge -> POST each intent -> wait for INSTALLED/FAILED -> read flows -> path per host pair -> purge.

Only the standard library is used.
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .static import Inventory, Report

FINAL_STATES = {"INSTALLED", "FAILED", "WITHDRAWN"}


def load_env(path: Path = Path.home() / "Omega" / ".env") -> None:
    if path.is_file():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip("'\""))


class Onos:
    def __init__(self, base: str, user: str, password: str, timeout: float = 10):
        self.base = base.rstrip("/")
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.timeout = timeout

    @classmethod
    def from_env(cls) -> "Onos":
        load_env()
        ip = os.environ.get("CONTROLLER_IP")
        if not ip:
            raise SystemExit("CONTROLLER_IP not set (is ~/Omega/.env there?)")
        port = os.environ.get("ONOS_LAB_PORT") or os.environ.get("NILE_ONOS_PORT") or "8182"
        return cls(f"http://{ip}:{port}/onos/v1", os.environ.get("ONOS_API_USER") or "onos",
                   os.environ.get("ONOS_API_PASS") or "rocks")

    def request(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict, dict]:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": self.auth, "Accept": "application/json"}
        if data is not None:   # ONOS answers 415 if a GET/DELETE declares a Content-Type
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read()
                return r.status, dict(r.headers), (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                payload = json.loads(raw) if raw.strip() else {}
            except ValueError:
                payload = {"message": raw.decode(errors="replace")[:500]}
            return e.code, dict(e.headers), payload

    # ---- intents
    def intents(self) -> list[dict]:
        return self.request("GET", "/intents")[2].get("intents", [])

    def purge(self, rounds: int = 2, pause: float = 1.5) -> int:
        """Withdraw and remove every intent (first DELETE withdraws, second removes)."""
        for _ in range(rounds):
            for it in self.intents():
                self.request("DELETE", f"/intents/{it['appId']}/{it['key']}")
            time.sleep(pause)
        return len(self.intents())

    def post_intent(self, intent: dict) -> tuple[int, str | None, str | None, dict]:
        """Returns (http_status, appId, key, body). appId/key come from the Location header."""
        status, headers, body = self.request("POST", "/intents", intent)
        loc = next((v for k, v in headers.items() if k.lower() == "location"), None)
        app_id = key = None
        if loc:
            parts = loc.rstrip("/").split("/")
            app_id, key = parts[-2], parts[-1]
        return status, app_id, key, body

    def state(self, app_id: str, key: str) -> str | None:
        status, _, body = self.request("GET", f"/intents/{app_id}/{key}")
        return body.get("state") if status == 200 else None

    def wait_state(self, app_id: str, key: str, timeout: float = 15, poll: float = 0.5) -> str | None:
        end = time.time() + timeout
        st = None
        while time.time() < end:
            st = self.state(app_id, key)
            if st in FINAL_STATES:
                return st
            time.sleep(poll)
        return st

    def flows(self) -> list[dict]:
        return self.request("GET", "/flows")[2].get("flows", [])


# ------------------------------------------------------------------ path from flows
def _macs(flow: dict) -> tuple[str | None, str | None]:
    src = dst = None
    for c in (flow.get("selector") or {}).get("criteria", []):
        if c.get("type") == "ETH_SRC":
            src = str(c.get("mac", "")).lower()
        elif c.get("type") == "ETH_DST":
            dst = str(c.get("mac", "")).lower()
    return src, dst


def path_switches(flows: list[dict], mac_a: str, mac_b: str, inv: Inventory) -> list[str]:
    """Switches holding a rule for traffic between the two MACs (either direction)."""
    pair = {mac_a.lower(), mac_b.lower()}
    sws = set()
    for f in flows:
        src, dst = _macs(f)
        if src and dst and {src, dst} == pair:
            sw = inv.switch_of_device.get(str(f.get("deviceId", "")).lower())
            if sw:
                sws.add(sw)
    return sorted(sws, key=lambda s: (len(s), s))


# ------------------------------------------------------------------ report
@dataclass
class DeployResult:
    index: int
    hosts: list[str]
    http_status: int
    app_id: str | None = None
    key: str | None = None
    state: str | None = None
    error: str | None = None
    path: list[str] = field(default_factory=list)
    crosses_suspect: bool | None = None


@dataclass
class OnosReport:
    leftover_intents_before: int
    results: list[DeployResult] = field(default_factory=list)

    @property
    def all_installed(self) -> bool:
        return bool(self.results) and all(r.state == "INSTALLED" for r in self.results)

    @property
    def any_crosses_suspect(self) -> bool:
        return any(r.crosses_suspect for r in self.results)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(all_installed=self.all_installed, any_crosses_suspect=self.any_crosses_suspect)
        return d


def deploy_check(static: Report, inv: Inventory, onos: Onos, settle: float = 2.0,
                 cleanup: bool = True) -> OnosReport:
    """Install every intent of a statically valid answer and report the installed paths."""
    rep = OnosReport(leftover_intents_before=onos.purge())
    for it in static.intents:
        status, app_id, key, body = onos.post_intent(it.raw)
        r = DeployResult(index=it.index, hosts=list(it.hosts), http_status=status, app_id=app_id, key=key)
        if status != 201 or not key:
            r.error = str(body.get("message") or body)[:300]
        else:
            r.state = onos.wait_state(app_id, key)
        rep.results.append(r)

    time.sleep(settle)   # let flow rules reach the switches
    flows = onos.flows()
    sus = inv.suspect_switches
    for r in rep.results:
        if r.state == "INSTALLED" and len(r.hosts) == 2:
            r.path = path_switches(flows, inv.mac(r.hosts[0]), inv.mac(r.hosts[1]), inv)
            r.crosses_suspect = bool(sus & set(r.path))
    if cleanup:
        onos.purge()
    return rep
