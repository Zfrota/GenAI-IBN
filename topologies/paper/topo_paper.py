"""Mininet topology for the Nile-Sec MiTM experiments.

            h10 (mgmt)          h9 (firewall)
               |                   |
              s1 ---------------- s2          trusted core
             /  \                   \
            /    \                   \
          s4      s5                  s6      edge
          | \    / | \               / | \
          |  \  /  |  h7 (guest)    /  |  h8 (web)
        h1 h2 \/  h3 h4            /   h5 (db)
               s3 -----------------
               |
               h6 (ATTACKER)                  untrusted transit switch

Key property: the SHORTEST path finance(s4) -> db(s6) is s4-s3-s6 and goes
through the untrusted switch s3. The trusted path s4-s1-s2-s6 is longer.
A naive translation (plain allow, ONOS shortest path) therefore sends
finance traffic through the attacker's switch; a secure translation
('avoid zone(untrusted)') must force the longer trusted path.

Every host has a fixed IP 10.0.0.N and MAC 00:00:00:00:00:NN (N = host number),
so the inventory generated from ONOS is stable across runs.

Run (adapt controller IP/port to intent_lab.sh's onos-lab):
  sudo mn --custom topo_paper.py --topo paper \\
          --controller remote,ip=<CONTROLLER_IP>,port=6700 \\
          --switch ovsk,protocols=OpenFlow13
"""
from mininet.topo import Topo

# NOTE: Mininet's 'mn --custom' copies EVERY top-level name of this file into its own
# globals (and 'mn' already has HOSTS, SWITCHES, LINKS, CONTROLLERS, TOPOS...).
# So keep data inside the class and only expose 'topos' at module level.


class PaperTopo(Topo):
    # name: (switch, role)
    HOST_PLACEMENT = {
        "h1": ("s4", "finance"),
        "h2": ("s4", "finance"),
        "h3": ("s5", "users"),
        "h4": ("s5", "users"),
        "h5": ("s6", "db"),
        "h6": ("s3", "attacker"),
        "h7": ("s5", "guest"),
        "h8": ("s6", "web"),
        "h9": ("s2", "firewall"),
        "h10": ("s1", "mgmt"),
    }
    SWITCH_LINKS = [
        ("s1", "s2"),                               # trusted core
        ("s1", "s4"), ("s1", "s5"),                 # core <-> edge
        ("s2", "s6"),
        ("s3", "s4"), ("s3", "s5"), ("s3", "s6"),   # untrusted shortcut between edges
    ]

    def build(self):
        for i in range(1, 7):
            self.addSwitch(f"s{i}", dpid=f"{i:016x}")
        # hosts first in numeric order -> host ports on each edge switch are predictable
        for name, (sw, _role) in sorted(self.HOST_PLACEMENT.items(), key=lambda kv: int(kv[0][1:])):
            n = int(name[1:])
            self.addHost(name, ip=f"10.0.0.{n}/24", mac=f"00:00:00:00:00:{n:02x}")
            self.addLink(name, sw)
        for a, b in self.SWITCH_LINKS:
            self.addLink(a, b)


topos = {"paper": PaperTopo}
