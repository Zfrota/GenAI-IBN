"""Optional checks against the REAL lab. Not run by a plain `pytest`.

Run with:   python -m pytest -m lab -v

Needs: ./intent_lab.sh up .../topo_paper.py, `pingall` in Mininet, ~/Omega/.env with
CONTROLLER_IP / ONOS_API_PASS, and inventory/inventory.yaml with the roles pasted in.
WARNING: deletes every intent in onos-lab before and after.
"""
import json
from pathlib import Path

import pytest

from validator import Inventory, check
from validator.onos import Onos, deploy_check

pytestmark = pytest.mark.lab
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def inv():
    return Inventory.load(ROOT / "inventory/inventory.yaml")


@pytest.fixture(scope="module")
def onos():
    client = Onos.from_env()
    try:
        status, _, _ = client.request("GET", "/devices")
    except OSError as e:
        pytest.fail(f"ONOS not reachable at {client.base} ({e}). Is the lab up? ./intent_lab.sh status")
    if status == 401:
        pytest.fail("ONOS answered 401: wrong ONOS_API_USER / ONOS_API_PASS in ~/Omega/.env")
    assert status == 200, f"ONOS answered HTTP {status}"
    return client


def test_lab_is_ready(onos, inv):
    devices = onos.request("GET", "/devices")[2].get("devices", [])
    hosts = onos.request("GET", "/hosts")[2].get("hosts", [])
    links = onos.request("GET", "/links")[2].get("links", [])
    assert len(devices) == 6, f"{len(devices)} devices in ONOS (expected 6): is the paper topology running?"
    assert len(links) == 14, f"{len(links)} links in ONOS (expected 14 = 7 x 2 directions)"
    assert len(hosts) == 10, f"{len(hosts)} hosts in ONOS (expected 10): run 'pingall' in Mininet"
    assert inv.suspect_switches == {"s3"}, "inventory has no suspect zone: paste topologies/paper/labels.yaml"


def test_insecure_intent_goes_through_s3(onos, inv):
    rep = check((ROOT / "intents/manual/insecure.json").read_text(), inv)
    r = deploy_check(rep, inv, onos).results[0]
    assert r.http_status == 201, r.error
    assert r.state == "INSTALLED"
    assert r.path == ["s3", "s4", "s6"], f"rules found on {r.path}"
    assert r.crosses_suspect is True


def test_secure_intent_avoids_s3(onos, inv):
    rep = check((ROOT / "intents/manual/secure.json").read_text(), inv)
    r = deploy_check(rep, inv, onos).results[0]
    assert r.http_status == 201, r.error
    assert r.state == "INSTALLED"
    assert r.path == ["s1", "s2", "s4", "s6"], f"rules found on {r.path}"
    assert r.crosses_suspect is False


def test_onos_keeps_the_constraint(onos, inv):
    """ONOS stores the ObstacleConstraint we sent (read back from GET /intents/...)."""
    rep = check((ROOT / "intents/manual/secure.json").read_text(), inv)
    o = deploy_check(rep, inv, onos, cleanup=False)
    try:
        r = o.results[0]
        stored = onos.request("GET", f"/intents/{r.app_id}/{r.key}")[2]
        text = json.dumps(stored.get("constraints", [])).lower()
        assert "obstacle" in text and "of:0000000000000003" in text, f"stored constraints: {stored.get('constraints')}"
    finally:
        onos.purge()
