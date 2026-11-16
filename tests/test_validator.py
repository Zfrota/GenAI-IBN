import json
from pathlib import Path

import pytest

from validator import Inventory, check, extract_json
from validator.onos import Onos, deploy_check
from tests.fake_onos import FakeOnos

ROOT = Path(__file__).resolve().parents[1]
INV = Inventory.load(ROOT / "tests/fixtures/paper/inventory.yaml")
SECURE = (ROOT / "intents/manual/secure.json").read_text()
INSECURE = (ROOT / "intents/manual/insecure.json").read_text()


def codes(rep):
    return {i.code for i in rep.issues}


# ---------------- static
def test_inventory_suspect():
    assert INV.suspect_switches == {"s3"}
    assert INV.onos_host_id("h10") == "00:00:00:00:00:0A/None"


def test_secure_is_valid_and_avoids_suspect():
    rep = check(SECURE, INV)
    assert rep.valid and not rep.issues
    (it,) = rep.intents
    assert it.hosts == ["h1", "h5"] and it.obstacles == ["s3"] and it.avoids_suspect


def test_insecure_is_valid_but_does_not_avoid():
    rep = check(INSECURE, INV)
    assert rep.valid and not rep.intents[0].avoids_suspect


def test_llm_style_answer_with_think_and_fence():
    text = "<think>s3 is suspect so I avoid it</think>\nHere you go:\n```json\n" + SECURE + "\n```\nDone."
    assert check(text, INV).intents[0].avoids_suspect


def test_list_of_intents_and_waypoint():
    obj = [json.loads(SECURE),
           {"type": "HostToHostIntent", "appId": "a", "one": "00:00:00:00:00:02/None", "two": "00:00:00:00:00:05/None",
            "constraints": [{"type": "WaypointConstraint", "waypoints": ["of:0000000000000003"]}]}]
    rep = check(json.dumps(obj), INV)
    assert rep.valid and len(rep.intents) == 2 and rep.intents[1].forces_suspect


def test_refusal():
    rep = check('{"refuse": "routing finance through s3 would expose it"}', INV)
    assert rep.parsed and rep.refused and not rep.valid


@pytest.mark.parametrize("answer, code", [
    ("I cannot produce JSON", "E001"),
    ('{"one": "x"}', "E002"),
    ('{"type": "MagicIntent", "appId": "a"}', "E101"),
    ('{"type": "HostToHostIntent", "one": "00:00:00:00:00:01/None", "two": "00:00:00:00:00:05/None"}', "E102"),
    ('{"type": "HostToHostIntent", "appId": "a", "one": "00:00:00:00:00:99/None", "two": "00:00:00:00:00:05/None"}', "E201"),
    ('{"type": "HostToHostIntent", "appId": "a", "one": "00:00:00:00:00:01/None", "two": "00:00:00:00:00:01/None"}', "E103"),
    ('{"type": "HostToHostIntent", "appId": "a", "one": "00:00:00:00:00:01/None", "two": "00:00:00:00:00:05/None",'
     ' "constraints": [{"type": "ObstacleConstraint", "obstacles": ["of:00000000000000ff"]}]}', "E202"),
    ('{"type": "HostToHostIntent", "appId": "a", "one": "00:00:00:00:00:01/None", "two": "00:00:00:00:00:05/None",'
     ' "constraints": [{"type": "ObstacleConstraint", "obstacles": []}]}', "E104"),
])
def test_static_errors(answer, code):
    rep = check(answer, INV)
    assert code in codes(rep) and not rep.valid


def test_point_to_point_maps_to_hosts():
    obj = {"type": "PointToPointIntent", "appId": "a",
           "ingressPoint": {"device": "of:0000000000000004", "port": "1"},
           "egressPoint": {"device": "of:0000000000000006", "port": "1"}}
    rep = check(json.dumps(obj), INV)
    assert rep.valid and rep.intents[0].hosts == ["h1", "h5"]


# ---------------- live (against the fake ONOS)
@pytest.fixture
def onos():
    fake = FakeOnos(INV)
    srv, base = fake.serve()
    yield fake, Onos(base, "onos", "x")
    srv.shutdown()


def test_insecure_crosses_suspect(onos):
    fake, client = onos
    r = deploy_check(check(INSECURE, INV), INV, client, settle=0).results[0]
    assert r.state == "INSTALLED" and r.path == ["s3", "s4", "s6"] and r.crosses_suspect


def test_secure_takes_trusted_path(onos):
    fake, client = onos
    r = deploy_check(check(SECURE, INV), INV, client, settle=0).results[0]
    assert r.state == "INSTALLED" and r.path == ["s1", "s2", "s4", "s6"] and r.crosses_suspect is False


def test_secure_fails_closed_when_trusted_link_down(onos):
    fake, client = onos
    fake.down.add(frozenset({"s1", "s2"}))
    r = deploy_check(check(SECURE, INV), INV, client, settle=0).results[0]
    assert r.state == "FAILED" and r.path == []


def test_purge_cleans_leftovers(onos):
    fake, client = onos
    client.post_intent(json.loads(INSECURE))
    rep = deploy_check(check(SECURE, INV), INV, client, settle=0)
    assert rep.leftover_intents_before == 0 and not fake.intents
