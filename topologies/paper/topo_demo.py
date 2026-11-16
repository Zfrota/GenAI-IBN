r"""Small demo topology for showing ONOS intents (5 switches, 4 hosts).

        h1 (finance)  h2 (guest)
               \      /
                 s1
               /    \
   untrusted s3      s4        trusted path: s1 - s4 - s5 - s2 (3 links)
     h4 (ATTACKER)    |
               \     s5        untrusted path: s1 - s3 - s2 (2 links, shortest)
                \     |
                  s2
                  |
                h3 (db)

A plain host intent h1 <-> h3 takes the shortest path, through s3 (attacker).
The same intent with s3 as an obstacle must take the trusted path s1-s4-s5-s2.

Every host has a fixed IP 10.0.0.N and MAC 00:00:00:00:00:0N.
Switch sN has dpid of:000000000000000N.

Run with:  ./intent_lab.sh up path/to/topo_demo.py
"""
from mininet.topo import Topo


class DemoTopo(Topo):
    # kept inside the class so they don't clash with Mininet's own globals
    HOST_PLACEMENT = {
        # name: (switch, role)
        "h1": ("s1", "finance"),
        "h2": ("s1", "guest"),
        "h3": ("s2", "db"),
        "h4": ("s3", "attacker"),
    }
    SWITCH_LINKS = [
        ("s1", "s3"), ("s3", "s2"),                 # untrusted shortcut
        ("s1", "s4"), ("s4", "s5"), ("s5", "s2"),   # trusted path
    ]

    def build(self):
        for i in range(1, 6):
            self.addSwitch(f"s{i}", dpid=f"{i:016x}")
        # hosts first, in numeric order, so host ports are predictable (port 1, 2, ...)
        for name, (sw, _role) in sorted(self.HOST_PLACEMENT.items(),
                                        key=lambda kv: int(kv[0][1:])):
            n = int(name[1:])
            self.addHost(name, ip=f"10.0.0.{n}/24", mac=f"00:00:00:00:00:{n:02x}")
            self.addLink(name, sw)
        for a, b in self.SWITCH_LINKS:
            self.addLink(a, b)


topos = {"demo": DemoTopo}
