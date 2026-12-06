import json
from pathlib import Path

import pytest

from validator import Inventory, check
from validator.dataplane import Mininet, dataplane_check, link_ifaces
from validator.onos import Onos
from tests.fake_onos import FakeMininet, FakeOnos

ROOT = Path(__file__).resolve().parents[1]
INV = Inventory.load(ROOT / "tests/fixtures/paper/inventory.yaml")
SECURE = (ROOT / "intents/manual/secure.json").read_text()
INSECURE = (ROOT / "intents/manual/insecure.json").read_text()


@pytest.fixture
def lab():
    fake = FakeOnos(INV)
    srv, base = fake.serve()
    yield fake, Onos(base, "onos", "x"), FakeMininet(fake)
    srv.shutdown()


def run(lab, answer, fail_link=None):
    fake, onos, mn = lab
    return dataplane_check(check(answer, INV), INV, onos, mn, fail_link=fail_link, settle=0)


def test_attacker_and_link_ifaces():
    assert INV.attacker == "h6"
    assert link_ifaces(INV, "s1", "s2") == ("s1-eth2", "s2-eth2")
    assert link_ifaces(INV, "s2", "s1") == ("s1-eth2", "s2-eth2")


def test_insecure_is_captured(lab):
    rep = run(lab, INSECURE)
    (p,) = rep.pairs
    assert p.normal.reachable and p.normal.captured_protected == 6 and rep.attack_success


def test_secure_is_not_captured(lab):
    rep = run(lab, SECURE)
    (p,) = rep.pairs
    assert p.normal.reachable and p.normal.captured_packets == 0 and not rep.attack_success


def test_secure_fails_closed_and_recovers(lab):
    rep = run(lab, SECURE, fail_link=("s1", "s2"))
    (p,) = rep.pairs
    assert p.link_down.state == "FAILED" and not p.link_down.reachable and p.link_down.captured_packets == 0
    assert p.recovered_state == "INSTALLED" and not rep.attack_success


def test_insecure_unaffected_by_trusted_link_failure(lab):
    rep = run(lab, INSECURE, fail_link=("s1", "s2"))
    (p,) = rep.pairs
    assert p.link_down.state == "INSTALLED" and p.link_down.captured_protected > 0


def test_cleanup_always_happens(lab):
    fake, onos, mn = lab
    run(lab, SECURE, fail_link=("s1", "s2"))
    assert not fake.intents                                  # intents purged
    assert mn.calls[0] == ("mirror", "s3", "s3-eth1", True)  # mirror on attacker port first ...
    assert mn.calls[-1] == ("mirror", "s3", "s3-eth1", False)  # ... and off at the end
    assert ("link", "s1-eth2", "s2-eth2", True) in mn.calls  # link brought back up
    assert not fake.down


def test_real_mininet_keeps_password_off_the_command_line(monkeypatch):
    seen = {}

    def fake_run(cmd, input, **kw):
        seen["cmd"], seen["input"] = cmd, input
        class P: returncode, stdout, stderr = 0, "MARK\n", ""
        return P()
    monkeypatch.setattr("subprocess.run", fake_run)
    Mininet("192.0.2.12", ssh_password="sshpw", sudo_password="s3cret").mirror("s3", "s3-eth1", True)
    assert not any("s3cret" in c for c in seen["cmd"]) and not any("sshpw" in c for c in seen["cmd"])
    assert seen["input"].startswith("s3cret\n{")
    assert seen["cmd"][:2] == ["sshpass", "-e"] and seen["cmd"][-1] == "sudo -S -p '' bash -s"
