"""Minimal fake ONOS REST API for tests: intents + flows on the paper topology.

Paths are shortest paths (BFS) over the inventory links, excluding ObstacleConstraint devices
and forcing WaypointConstraint devices, like ONOS does. Flows carry ETH_SRC/ETH_DST criteria.
"""
import json
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeOnos:
    def __init__(self, inv):
        self.inv = inv
        self.adj = {s: set() for s in inv.device_ids}
        for l in inv_links(inv):
            self.adj[l[0]].add(l[1]); self.adj[l[1]].add(l[0])
        self.intents = {}   # (app, key) -> {"intent":..., "state":..., "path":[...]}
        self.next_key = 0
        self.down = set()   # frozenset({a,b}) links that are down

    def bfs(self, a, b, avoid):
        prev = {a: None}; q = deque([a])
        while q:
            u = q.popleft()
            if u == b:
                break
            for v in sorted(self.adj[u]):
                if v not in prev and v not in avoid and frozenset({u, v}) not in self.down:
                    prev[v] = u; q.append(v)
        if b not in prev:
            return None
        p = [b]
        while prev[p[-1]] is not None:
            p.append(prev[p[-1]])
        return p[::-1]

    def compile(self, intent):
        inv = self.inv
        mac = {str(h["mac"]).lower(): n for n, h in inv.hosts.items()}
        ha = mac.get(intent["one"].split("/")[0].lower()); hb = mac.get(intent["two"].split("/")[0].lower())
        sa, sb = inv.hosts[ha]["switch"], inv.hosts[hb]["switch"]
        avoid, way = set(), []
        for c in intent.get("constraints", []):
            if c["type"] == "ObstacleConstraint":
                avoid |= {inv.switch_of_device[d.lower()] for d in c["obstacles"]}
            if c["type"] == "WaypointConstraint":
                way += [inv.switch_of_device[d.lower()] for d in c["waypoints"]]
        if sa in avoid or sb in avoid:
            return ha, hb, None
        stops, path = [sa, *way, sb], [sa]
        for x, y in zip(stops, stops[1:]):
            seg = self.bfs(x, y, avoid)
            if seg is None:
                return ha, hb, None
            path += seg[1:]
        return ha, hb, path

    def flows(self):
        out = []
        for rec in self.intents.values():
            if rec["state"] != "INSTALLED":
                continue
            ma, mb = rec["macs"]
            for sw in rec["path"]:
                dev = self.inv.device_ids[sw]
                for s, d in ((ma, mb), (mb, ma)):
                    out.append({"deviceId": dev, "appId": "org.onosproject.net.intent", "state": "ADDED",
                                "selector": {"criteria": [{"type": "ETH_DST", "mac": d.upper()},
                                                          {"type": "ETH_SRC", "mac": s.upper()}]}})
        return out

    def serve(self):
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def send(self, code, body=None, headers=None):
                raw = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers(); self.wfile.write(raw)

            def no_body_type(self):
                """Real ONOS answers 415 when a GET/DELETE carries a Content-Type header."""
                if self.headers.get("Content-Type"):
                    self.send(415, {"code": 415, "message": "HTTP 415 Unsupported Media Type"})
                    return False
                return True

            def do_GET(self):
                if not self.no_body_type():
                    return
                p = self.path.split("/onos/v1")[-1].split("?")[0]
                if p == "/intents":
                    return self.send(200, {"intents": [{"appId": a, "key": k, "state": r["state"]}
                                                       for (a, k), r in fake.intents.items()]})
                if p == "/flows":
                    return self.send(200, {"flows": fake.flows()})
                if p == "/devices":
                    return self.send(200, {"devices": [{"id": d, "available": True} for d in fake.inv.device_ids.values()]})
                if p == "/hosts":
                    return self.send(200, {"hosts": [{"id": fake.inv.onos_host_id(h)} for h in fake.inv.hosts]})
                if p == "/links":
                    ids = fake.inv.device_ids
                    return self.send(200, {"links": [{"src": {"device": ids[x]}, "dst": {"device": ids[y]}}
                                                     for a, b in inv_links(fake.inv) for x, y in ((a, b), (b, a))]})
                parts = p.strip("/").split("/")
                if len(parts) == 3 and parts[0] == "intents":
                    r = fake.intents.get((parts[1], parts[2]))
                    return self.send(200, {**r["intent"], "state": r["state"]}) if r else self.send(404, {"code": 404})
                self.send(404, {"code": 404})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if body.get("type") != "HostToHostIntent" or "appId" not in body:
                    return self.send(400, {"code": 400, "message": "bad intent"})
                ha, hb, path = fake.compile(body)
                key = str(fake.next_key); fake.next_key += 1
                fake.intents[(body["appId"], key)] = {
                    "intent": body, "state": "INSTALLED" if path else "FAILED", "path": path or [],
                    "macs": (fake.inv.mac(ha), fake.inv.mac(hb))}
                self.send(201, None, {"Location": f"http://x/onos/v1/intents/{body['appId']}/{key}"})

            def do_DELETE(self):
                if not self.no_body_type():
                    return
                parts = self.path.split("/onos/v1")[-1].strip("/").split("/")
                k = (parts[1], parts[2])
                r = fake.intents.get(k)
                if not r:
                    return self.send(404, {"code": 404})
                if r["state"] == "WITHDRAWN":
                    del fake.intents[k]
                else:
                    r["state"] = "WITHDRAWN"
                self.send(204)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, f"http://127.0.0.1:{srv.server_port}/onos/v1"


def inv_links(inv):
    return inv._links


