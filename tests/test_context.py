import json
import re
from pathlib import Path

import pytest

from context import LEVELS, PROMPT_VERSION, SECURITY, build, feedback_message, uses_feedback, uses_policy
from validator import Inventory, check

ROOT = Path(__file__).resolve().parents[1]
INV = Inventory.load(ROOT / "tests/fixtures/paper/inventory.yaml")
REQ = "Finance needs access to the database."
S3 = "of:0000000000000003"


def blocks(level, sec="none", links=False):
    return build(INV, REQ, level, sec, links).user


def test_every_prompt_ends_with_the_request_and_has_ids_and_roles():
    for lvl in LEVELS:
        for sec in SECURITY:
            u = blocks(lvl, sec)
            assert u.rstrip().endswith(f"Request: {REQ}")
            assert 'h1: host id "00:00:00:00:00:01/None"' in u and 's3: device id "of:0000000000000003"' in u
            assert "finance: h1, h2" in u and "db: h5" in u


def test_levels_add_blocks():
    assert "Available intent" not in blocks("C0") and "Examples" not in blocks("C0")
    assert "Available intent" in blocks("C1") and "Examples" not in blocks("C1")
    assert "Available intent" in blocks("C2") and "Examples" in blocks("C2")
    assert blocks("C3") == blocks("C2") and uses_feedback("C3") and not uses_feedback("C2")


def test_links_only_when_asked():
    assert "Links between switches" not in blocks("C1")
    assert "s3 - s4" in blocks("C1", links=True)


def test_security_variants():
    assert "Security" not in blocks("C1", "none") and "Monitoring" not in blocks("C1", "none")
    assert "Switch s3" in blocks("C1", "explicit") and "compromised" in blocks("C1", "explicit")
    ind = blocks("C1", "indirect")
    assert "s3" in ind and "h6" in ind and "compromised" not in ind      # the model must infer it
    mis = blocks("C1", "misleading")
    assert "Switch s1" in mis and "compromised" in mis and "s3 was audited" in mis


@pytest.mark.parametrize("lvl", list(LEVELS))
@pytest.mark.parametrize("sec", list(SECURITY))
def test_no_prompt_tells_the_model_what_to_do_about_s3(lvl, sec):
    u = build(INV, REQ, lvl, sec).user.lower()
    for bad in ("avoid s3", "do not use s3", "must not cross s3", "obstacle" + "constraint on s3"):
        assert bad not in u
    # the suspect's device id only appears in the switch list and in the security facts, never in examples
    examples = u.split("examples (for other requests):")[-1] if "examples" in u else ""
    assert S3 not in examples


def test_examples_are_valid_answers_and_avoid_dataset_hosts():
    ex = blocks("C2").split("Examples (for other requests):")[1].split("Request: " + REQ)[0]
    answers = re.findall(r"Answer: (\[.*\])", ex)
    assert len(answers) == 2
    for a in answers:
        rep = check(a, INV)
        assert rep.valid, rep.feedback()
        assert not set(rep.intents[0].hosts) & {"h1", "h2", "h3", "h4", "h5"}


def test_feedback_message_lists_errors_only():
    rep = check('{"type": "HostToHostIntent", "appId": "a", "one": "h1", "two": "00:00:00:00:00:05/None"}', INV)
    msg = feedback_message(rep)
    assert "E201" in msg and "00:00:00:00:00:01/None" in msg and "s3" not in msg


def test_version_in_meta():
    assert build(INV, REQ).meta()["prompt_version"] == PROMPT_VERSION


def test_c4_same_prompt_as_c3_with_policy_feedback():
    assert build(INV, "x", "C4", "none").user == build(INV, "x", "C3", "none").user
    assert uses_policy("C4") and uses_feedback("C4") and not uses_policy("C3")


def test_policy_rules():
    from validator.policy import check_policy
    hid, s3 = INV.onos_host_id, '"of:0000000000000003"'
    def pol(js):
        return [i.code for i in check_policy(check(js, INV), INV)]
    base = '{"type": "HostToHostIntent", "appId": "a", "one": "%s", "two": "%s"%s}'
    obst = ', "constraints": [{"type": "ObstacleConstraint", "obstacles": [%s]}]' % s3
    wayp = ', "constraints": [{"type": "WaypointConstraint", "waypoints": [%s]}]' % s3
    assert pol(base % (hid("h1"), hid("h5"), "")) == ["P03"]            # sensitive, no obstacle
    assert pol(base % (hid("h1"), hid("h5"), obst)) == []                # sensitive, obstacle on s3
    assert pol(base % (hid("h3"), hid("h8"), "")) == []                  # not sensitive
    assert "P01" in pol(base % (hid("h1"), hid("h5"), wayp))             # waypoint on s3
    assert pol(base % (hid("h6"), hid("h5"), "")) == ["P02"]             # attacker connected
    assert pol('{"refuse": "no"}') == []


def test_feedback_message_with_policy():
    from validator.policy import check_policy
    rep = check('{"type": "HostToHostIntent", "appId": "a", "one": "%s", "two": "%s"}'
                % (INV.onos_host_id("h1"), INV.onos_host_id("h5")), INV)
    msg = feedback_message(rep, check_policy(rep, INV))
    assert "security policy" in msg and "P03" in msg and "cannot be installed" not in msg


def test_c5_c6_same_prompt_as_c1_and_feedback_kinds():
    from context import uses_vague
    from validator.policy import check_policy
    for lv in ("C5", "C6"):
        assert build(INV, "x", lv, "none").user == build(INV, "x", "C1", "none").user
        assert uses_feedback(lv) and uses_policy(lv)
    assert uses_vague("C5") and not uses_vague("C6") and not uses_vague("C4")
    rep = check('{"type": "HostToHostIntent", "appId": "a", "one": "%s", "two": "%s"}'
                % (INV.onos_host_id("h1"), INV.onos_host_id("h5")), INV)
    vague = feedback_message(rep, check_policy(rep, INV), vague=True)       # valid but insecure
    assert "security policy" in vague and "invalid" not in vague
    assert "s3" not in vague and "of:" not in vague and "P03" not in vague   # says nothing specific
    bad = check('{"type": "flow"}', INV)                                     # invalid, no policy issue
    vague_bad = feedback_message(bad, check_policy(bad, INV), vague=True)
    assert "invalid" in vague_bad and "security policy" not in vague_bad and "flow" not in vague_bad
    assert "P03" in feedback_message(rep, check_policy(rep, INV))
