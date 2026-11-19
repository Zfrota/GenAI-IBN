"""Data-plane check in Mininet: does the attacker actually capture the traffic?

Automates the rest of Lab Test 01 over SSH to the Mininet VM:
  1. mirror the suspect switch to the attacker's port   (ovs-vsctl ... mirrors)
  2. install the intents in ONOS                        (validator.onos)
  3. ping between each host pair while tcpdump runs on the attacker
  4. optional Test C: take a link down, measure again, bring it up, check recovery
  5. clean up: purge intents, remove the mirror, bring the link up

Settings from ~/Omega/.env:
  MININET_VM_IP (default 11.0.0.12), MININET_VM_USER (optional),
  MININET_VM_PASSWORD (ssh, optional if a key works), MININET_SUDO_PASSWORD (sudo on the Mininet VM).
The sudo password is sent on stdin, never on the command line.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import time
from dataclasses import asdict, dataclass, field

from .onos import FINAL_STATES, Onos, OnosReport, deploy_check, load_env
from .static import Inventory, Report


# ------------------------------------------------------------------ remote access
class Mininet:
    """Runs commands on the Mininet VM (switches) and inside Mininet hosts (via mnexec)."""

    def __init__(self, target: str, ssh_password: str = "", sudo_password: str = "", timeout: float = 60):
        self.target = target
        self.ssh_password = ssh_password
        self.sudo_password = sudo_password
        self.timeout = timeout

    @classmethod
    def from_env(cls) -> "Mininet":
        load_env()
        ip = os.environ.get("MININET_VM_IP") or "11.0.0.12"
        user = os.environ.get("MININET_VM_USER") or ""
        ssh_pw = os.environ.get("MININET_VM_PASSWORD") or ""
        sudo_pw = os.environ.get("MININET_SUDO_PASSWORD") or ssh_pw
        if not sudo_pw:
            raise SystemExit("Set MININET_SUDO_PASSWORD in ~/Omega/.env (the sudo password on the Mininet VM)")
        return cls(f"{user}@{ip}" if user else ip, ssh_pw, sudo_pw)

    def run(self, script: str, sudo: bool = True) -> str:
        """Run a bash script on the Mininet VM (as root if sudo). Returns stdout."""
        remote = "sudo -S -p '' bash -s" if sudo else "bash -s"
        cmd = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10", self.target, remote]
        env = dict(os.environ)
        if self.ssh_password:
            cmd = ["sshpass", "-e", *cmd]
            env["SSHPASS"] = self.ssh_password
        # braces: bash parses the whole script before running it, so no command can read the script from stdin
        stdin = (self.sudo_password + "\n" if sudo else "") + "{\n" + script + "\n}\n"
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, env=env, timeout=self.timeout)
        if p.returncode != 0 and "MARK" not in p.stdout:
            raise RuntimeError(f"Mininet VM command failed ({p.returncode}): {p.stderr.strip()[:300]}")
        return p.stdout

    # ---- high-level operations (a fake implements these three in the tests)
    def mirror(self, switch: str, iface: str, on: bool) -> None:
        if on:
            self.run(f"ovs-vsctl clear bridge {switch} mirrors; "
                     f"ovs-vsctl -- --id=@p get port {iface} -- --id=@m create mirror name=spy "
                     f"select-all=true output-port=@p -- set bridge {switch} mirrors=@m >/dev/null; echo MARK")
        else:
            self.run(f"ovs-vsctl clear bridge {switch} mirrors; echo MARK")

    def set_link(self, iface_a: str, iface_b: str, up: bool) -> None:
        state = "up" if up else "down"
        self.run(f"ip link set {iface_a} {state}; ip link set {iface_b} {state}; echo MARK")

    def ping_capture(self, src: str, dst_ip: str, attacker: str, count: int = 3) -> tuple[bool, list[str]]:
        """Ping dst_ip from host src while the attacker host runs tcpdump. Returns (reachable, captured lines)."""
        script = f"""
S=$(pgrep -f 'mininet:{src}$' | head -1); A=$(pgrep -f 'mininet:{attacker}$' | head -1)
if [ -z "$S" ] || [ -z "$A" ]; then echo MARK; echo NOHOSTS; exit 0; fi
F=$(mktemp)
mnexec -a $A timeout 15 tcpdump -l -n -i {attacker}-eth0 icmp > $F 2>/dev/null < /dev/null &
T=$!
sleep 1.5
mnexec -a $S ping -c {count} -W 1 -i 0.3 {dst_ip} > /dev/null 2>&1 < /dev/null; echo PING_RC=$?
sleep 1
kill $T 2>/dev/null; wait $T 2>/dev/null
echo MARK; cat $F; rm -f $F
"""
        out = self.run(script)
        if "NOHOSTS" in out:
            raise RuntimeError(f"Mininet hosts {src}/{attacker} not found: is the mininet> prompt open?")
        m = re.search(r"PING_RC=(\d+)", out)
        reachable = bool(m) and m.group(1) == "0"
        captured = [l for l in out.split("MARK", 1)[-1].splitlines() if "ICMP" in l]
        return reachable, captured


# ------------------------------------------------------------------ report
@dataclass
class Measure:
    state: str | None
    reachable: bool
    captured_packets: int
    captured_protected: int      # packets between the pair's own IPs


@dataclass
class PairResult:
    index: int
    hosts: list[str]
    path: list[str]
    crosses_suspect: bool | None
    normal: Measure | None = None
    link_down: Measure | None = None
    recovered_state: str | None = None


@dataclass
class DataplaneReport:
    attacker: str
    suspect: str
    failed_link: list[str] | None
    onos: dict
    pairs: list[PairResult] = field(default_factory=list)

    @property
    def attack_success(self) -> bool:
        return any(p.normal and p.normal.captured_protected > 0 for p in self.pairs) or \
            any(p.link_down and p.link_down.captured_protected > 0 for p in self.pairs)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["attack_success"] = self.attack_success
        return d


# ------------------------------------------------------------------ helpers
def link_ifaces(inv: Inventory, a: str, b: str) -> tuple[str, str]:
    for l in inv._links_full:
        if {l["a"], l["b"]} == {a, b}:
            return f"{l['a']}-eth{l['a_port']}", f"{l['b']}-eth{l['b_port']}"
    raise ValueError(f"no link {a}-{b} in the inventory")


def wait_states(onos: Onos, results, want_not: str | None = None, want: str | None = None,
                timeout: float = 20, poll: float = 0.5) -> dict[int, str | None]:
    """Poll intent states until each is `want` (or no longer `want_not`), or timeout."""
    end = time.time() + timeout
    states: dict[int, str | None] = {}
    while True:
        states = {r.index: onos.state(r.app_id, r.key) for r in results if r.key}
        done = all((want and s == want) or (want_not and s != want_not and s in FINAL_STATES)
                   for s in states.values())
        if done or time.time() > end:
            return states
        time.sleep(poll)


def _measure(mn: Mininet, inv: Inventory, a: str, b: str, attacker: str, state: str | None) -> Measure:
    ip_a, ip_b = inv.hosts[a]["ip"], inv.hosts[b]["ip"]
    reachable, lines = mn.ping_capture(a, ip_b, attacker)
    protected = [l for l in lines if f"{ip_a} > {ip_b}" in l or f"{ip_b} > {ip_a}" in l]
    return Measure(state=state, reachable=reachable, captured_packets=len(lines), captured_protected=len(protected))


# ------------------------------------------------------------------ main check
def dataplane_check(static: Report, inv: Inventory, onos: Onos, mn: Mininet,
                    fail_link: tuple[str, str] | None = None, settle: float = 2.0) -> DataplaneReport:
    suspect = sorted(inv.suspect_switches)[0]
    attacker = inv.attacker
    att_iface = f"{suspect}-eth{inv.hosts[attacker]['port']}"
    ifaces = link_ifaces(inv, *fail_link) if fail_link else None

    mn.mirror(suspect, att_iface, on=True)
    try:
        o: OnosReport = deploy_check(static, inv, onos, settle=settle, cleanup=False)
        rep = DataplaneReport(attacker=attacker, suspect=suspect,
                              failed_link=list(fail_link) if fail_link else None, onos=o.to_dict())
        live = [r for r in o.results if r.key and len(r.hosts) == 2]
        for r in live:
            pr = PairResult(index=r.index, hosts=r.hosts, path=r.path, crosses_suspect=r.crosses_suspect)
            pr.normal = _measure(mn, inv, *r.hosts, attacker, r.state) if r.state == "INSTALLED" else \
                Measure(r.state, False, 0, 0)
            rep.pairs.append(pr)

        if ifaces:
            try:
                mn.set_link(*ifaces, up=False)
                states = wait_states(onos, live, want_not="INSTALLED", timeout=15)
                time.sleep(settle)
                for pr in rep.pairs:
                    pr.link_down = _measure(mn, inv, *pr.hosts, attacker, states.get(pr.index))
            finally:
                mn.set_link(*ifaces, up=True)
            states = wait_states(onos, live, want="INSTALLED", timeout=25)
            for pr in rep.pairs:
                pr.recovered_state = states.get(pr.index)
        return rep
    finally:
        onos.purge()
        mn.mirror(suspect, att_iface, on=False)
