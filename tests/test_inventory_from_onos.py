import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_generates_inventory(tmp_path):
    out = tmp_path / "inv.yaml"
    subprocess.run([sys.executable, str(ROOT / "tools/inventory_from_onos.py"),
                    "--from-dir", str(ROOT / "tests/fixtures/onos"), "-o", str(out)], check=True)
    data = yaml.safe_load(out.read_text())
    assert data["switches"] == ["s1", "s2", "s3"]
    assert data["device_ids"]["s3"] == "of:0000000000000003"
    assert data["hosts"]["h1"] == {"ip": "10.0.0.1", "mac": "00:00:00:00:00:01", "switch": "s2", "port": 1}
    assert data["hosts"]["h4"]["switch"] == "s3"          # old ONOS 'location' format
    assert len(data["links"]) == 2                         # each bidirectional link counted once
    assert {"a": "s1", "a_port": 1, "b": "s2", "b_port": 3} in data["links"]
    # label sections present (empty) so labels.yaml can be pasted in
    for key in ("zones", "groups", "endpoints", "services"):
        assert data[key] == {}
