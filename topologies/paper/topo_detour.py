r"""Variant of topo_paper.py with an extra, longer detour around the trusted core link.

Same network as topo_paper.py plus one switch s7 linked to s1 and s2:

            h10 (mgmt)          h9 (firewall)
               |                   |
              s1 ---------------- s2          trusted core
             /  \ \             /   \
            /    \  ---- s7 ----     \        s7 = longer detour s1-s7-s2
          s4      s5                  s6      edge
          | \    / | \               / | \
        h1 h2 \/  h3 h4 h7          /  h5 h8
               s3 -----------------
               |
               h6 (ATTACKER)

Paths finance (s4) -> db (s6):
  s4-s3-s6          shortest, crosses the compromised switch
  s4-s1-s2-s6       trusted path (used with an obstacle on s3)
  s4-s1-s7-s2-s6    longer trusted detour, only needed when s1-s2 is down

The detour is longer than both existing paths, so the default and the secure
paths of the paper do not change. Used only for the manual link-failure test.

  tools/intent_lab.sh up topologies/paper/topo_detour.py
"""
from mininet.topo import Topo


class DetourTopo(Topo):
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
        ("s1", "s7"), ("s7", "s2"),                 # longer trusted detour
    ]

    def build(self):
        for i in range(1, 8):
            self.addSwitch(f"s{i}", dpid=f"{i:016x}")
        for name, (sw, _role) in sorted(self.HOST_PLACEMENT.items(), key=lambda kv: int(kv[0][1:])):
            n = int(name[1:])
            self.addHost(name, ip=f"10.0.0.{n}/24", mac=f"00:00:00:00:00:{n:02x}")
            self.addLink(name, sw)
        for a, b in self.SWITCH_LINKS:
            self.addLink(a, b)


topos = {"detour": DetourTopo}
