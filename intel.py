#!/usr/bin/env python3
"""
intel.py — what is the field actually firing at us, ranked, mapped to our own source.

replay.py learns exploits to fire back. This reads the same capture for the other question:
which attacks are hitting us right now, how many times, and which of them worked. That is a
patch queue in priority order — patch what is being used against you this hour, not what you
imagine might be.

    python3 intel.py --pcap state/pcaps --root /srv/notes --port 5000
    python3 intel.py --pcap state/pcaps --json

Output ranks by (did it steal a flag, then volume). Each family is matched against our own copy
of the service, so you get the file:line to fix instead of a URL to squint at.

Tshark only. No root needed to analyse an existing capture.
"""
import os, sys, re, json, glob, argparse

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import cfg
config = cfg.config
import replay
import hunt

try:
    FLAG_RE = re.compile(config.FLAG_REGEX)
except Exception:
    FLAG_RE = re.compile(r"[A-Z0-9]{31}=")


def normalize(uri):
    """Collapse the parts an attacker rotates (ids, hex, long tokens) so one attack family is
    one row instead of forty."""
    path = uri.split("?")[0]
    path = re.sub(r"/[0-9]{1,10}(?=/|$)", "/#", path)
    path = re.sub(r"/[0-9a-f]{8,}(?=/|$)", "/#", path, flags=re.I)
    q = uri.split("?", 1)[1] if "?" in uri else ""
    names = [kv.split("=")[0] for kv in q.split("&") if kv]
    return path, tuple(names)


def collect(pcapdir):
    requests = {}
    for pcap in sorted(glob.glob(os.path.join(pcapdir, "*.pcap"))):
        for pkt in replay._tshark(pcap, "http.request",
                                  ["frame.number", "http.request.method",
                                   "http.request.uri", "ip.src"]):
            L = pkt.get("_source", {}).get("layers", {})
            fn = str(replay._get(L, "frame.number") or "")
            if not fn:
                continue
            requests[fn] = {"method": str(replay._get(L, "http.request.method") or "GET"),
                            "uri": str(replay._get(L, "http.request.uri") or "/"),
                            "src": str(replay._get(L, "ip.src") or "?")}
        for pkt in replay._tshark(pcap, "http.response", ["http.request_in", "http.file_data"]):
            L = pkt.get("_source", {}).get("layers", {})
            req = str(replay._get(L, "http.request_in") or "")
            body = replay._unhex(replay._get(L, "http.file_data") or "")
            if req in requests and FLAG_RE.search(body.decode("latin-1")):
                requests[req]["stole"] = True
    return requests


def families(requests):
    fams = {}
    for r in requests.values():
        path, params = normalize(r["uri"])
        key = (r["method"], path, params)
        f = fams.setdefault(key, {"hits": 0, "steals": 0, "src": set(), "sample": r["uri"]})
        f["hits"] += 1
        f["steals"] += 1 if r.get("stole") else 0
        f["src"].add(r["src"])
    return fams


def map_to_source(fams, root):
    """Route -> the finding in OUR copy, so the report says file:line, not 'some endpoint'."""
    if not root or not os.path.isdir(root):
        return {}
    out = {}
    try:
        findings = hunt.scan(root)
    except Exception:
        return {}
    for key in fams:
        path = key[1]
        best = None
        for f in findings:
            route = f["route"].split("?")[0]
            if route and (path == route or path.startswith(route.rstrip("/") + "/")
                          or route == "/"):
                if best is None or len(route) > len(best["route"]):
                    best = f
        if best:
            out[key] = f"{best['file']}:{best['line']}  ({best['class']})"
    # no sink matched: still say whether the route EXISTS, because a route with no finding is
    # usually an authz or logic bug, not a dead end
    routes = set()
    try:
        for path in hunt.source_files(root):
            try:
                txt = open(path, encoding="utf-8", errors="replace").read()
            except Exception:
                continue
            for _pos, r in hunt._routes(txt):
                routes.add(r.split("?")[0].rstrip("/"))
    except Exception:
        pass
    for key in fams:
        if key in out:
            continue
        pth = key[1]
        if any(pth == r or pth.startswith(r + "/") for r in routes if r):
            out[key] = "no sink matched — likely authz/logic"
    return out


def report(fams, mapping, as_json=False):
    rows = sorted(fams.items(), key=lambda kv: (-kv[1]["steals"], -kv[1]["hits"]))
    if as_json:
        print(json.dumps([{"method": k[0], "path": k[1], "params": list(k[2]),
                           "hits": v["hits"], "steals": v["steals"],
                           "sources": sorted(v["src"]), "sample": v["sample"],
                           "patch": mapping.get(k, "")} for k, v in rows], indent=2))
        return rows
    if not rows:
        print("no HTTP requests in the capture.")
        return rows
    print(f"{'HITS':>5} {'STOLE':>5}  {'FAMILY':44} PATCH AT")
    for k, v in rows:
        label = f"{k[0]} {k[1]}" + (("?" + ",".join(k[2])) if k[2] else "")
        print(f"{v['hits']:>5} {v['steals']:>5}  {label[:44]:44} {mapping.get(k, '-')}")
    steal = sum(v["steals"] for v in fams.values())
    if steal:
        print(f"\n{steal} successful theft(s) in this capture — the rows with STOLE > 0 are the "
              f"ones actually costing you points. Patch those first.")
    return rows


def main():
    ap = argparse.ArgumentParser(description="rank inbound attacks and map them to our source")
    ap.add_argument("--pcap", default=os.path.join(cfg.STATE_DIR, "pcaps"))
    ap.add_argument("--root", default="", help="our copy of the service, for file:line mapping")
    ap.add_argument("--port", type=int, default=0, help="(reserved) filter to one service port")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    reqs = collect(a.pcap)
    fams = families(reqs)
    mapping = map_to_source(fams, a.root)
    report(fams, mapping, a.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
