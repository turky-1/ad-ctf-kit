#!/usr/bin/env python3
"""
replay.py — TRAFFIC-REPLAY AUTO-ATTACKER (deterministic, no AI).

The beginner's best A/D weapon. Other teams attack YOUR vulnbox to steal your flags.
This tool watches that incoming traffic, spots the HTTP requests whose *reply* carried
a flag (i.e. a working exploit someone just fired at you), and saves each as a "recipe".
The farm's exploits/zz_replay.py then re-fires those same recipes at EVERY enemy team
each tick. You steal other teams' exploits automatically, without reading one line of
their code.

USAGE (on your vulnbox, capture needs root):
    sudo python3 replay.py run          # the game-day daemon: capture + harvest loop
    sudo python3 replay.py capture      # just capture pcaps (foreground)
    python3 replay.py harvest           # one scan of existing pcaps -> recipes.json
    python3 replay.py show              # list the recipes learned so far
    python3 replay.py clear             # forget all recipes (fresh start)

Stop the daemon: touch ad/STOP  (or Ctrl-C).
Everything it learns lives in ad/state/recipes.json (read by exploits/zz_replay.py).
"""
import os, sys, re, glob, json, time, hashlib, subprocess, binascii
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import cfg
config = cfg.config

DIR     = os.path.dirname(os.path.realpath(__file__))
STOP    = os.path.join(DIR, "STOP")
PCAPDIR = os.path.join(cfg.STATE_DIR, "pcaps")
RECIPES = os.path.join(cfg.STATE_DIR, "recipes.json")
FLAG_RE = re.compile(config.FLAG_REGEX)

# ───────────────────────── capture ─────────────────────────

def _bpf():
    """Only capture traffic to/from our service ports, to keep pcaps small."""
    ports = config.service_ports()
    if not ports:
        return "tcp"
    return "tcp and (" + " or ".join(f"port {p}" for p in ports) + ")"

def capture():
    os.makedirs(PCAPDIR, exist_ok=True)
    iface = config.CAPTURE_IFACE
    rotate = str(config.CAPTURE_SECONDS)
    out = os.path.join(PCAPDIR, "cap-%Y%m%d-%H%M%S.pcap")
    cmd = ["tcpdump", "-i", iface, "-s", "0", "-G", rotate, "-w", out, "-Z", "root", _bpf()]
    print(f"[capture] iface={iface} filter='{_bpf()}' -> {PCAPDIR}/  (rotate {rotate}s)")
    print(f"[capture] {' '.join(cmd)}")
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        print("\n[capture] stopped.")

# ───────────────────────── harvest ─────────────────────────

def _unhex(field):
    """tshark -T json gives byte fields as hex (maybe colon-separated). Decode to bytes."""
    if not field:
        return b""
    s = field.replace(":", "").replace(" ", "")
    try:
        return binascii.unhexlify(s)
    except Exception:
        return field.encode("utf-8", "replace")

def _tshark(pcap, display_filter, fields):
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "json"]
    for f in fields:
        cmd += ["-e", f]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return json.loads(r.stdout or "[]")
    except Exception as e:
        print(f"[harvest] tshark error on {os.path.basename(pcap)}: {e}")
        return []

def _get(layers, key):
    v = layers.get(key)
    if isinstance(v, list):
        return v[0] if v else None
    return v

def _recipe_key(method, uri, body):
    # Generalize over the team-specific flag-id: collapse digit runs so the SAME
    # exploit against different ids maps to one recipe.
    raw = f"{method} {uri} ".encode("utf-8", "replace") + (body or b"")
    norm = re.sub(rb"\d+", b"#", raw)
    return hashlib.sha1(norm).hexdigest()[:16]

def harvest_pcap(pcap):
    """Return list of recipe dicts found in one pcap."""
    # 1) responses that contain a flag -> remember which request frame produced them
    flag_reqs = {}   # request_frame_number -> port
    resps = _tshark(pcap, "http.response", ["http.request_in", "tcp.dstport", "http.file_data"])
    for pkt in resps:
        L = pkt.get("_source", {}).get("layers", {})
        body = _unhex(_get(L, "http.file_data"))
        if FLAG_RE.search(body.decode("latin-1")):
            req_frame = _get(L, "http.request_in")
            if req_frame:
                flag_reqs[str(req_frame)] = _get(L, "tcp.dstport")
    if not flag_reqs:
        return []

    # 2) pull the exact requests that triggered those flag-bearing responses
    recipes = []
    reqs = _tshark(pcap, "http.request", [
        "frame.number", "tcp.dstport", "http.request.method",
        "http.request.uri", "http.request.line", "http.file_data"])
    for pkt in reqs:
        L = pkt.get("_source", {}).get("layers", {})
        fn = _get(L, "frame.number")
        if fn not in flag_reqs:
            continue
        method = _get(L, "http.request.method") or "GET"
        uri    = _get(L, "http.request.uri") or "/"
        port   = _get(L, "tcp.dstport") or flag_reqs.get(fn) or "80"
        lines  = L.get("http.request.line") or []
        if isinstance(lines, str):
            lines = [lines]
        # drop volatile/host/length headers; replay rebuilds Host + Content-Length
        headers = [h.rstrip("\r\n") for h in lines
                   if h and not re.match(r"(?i)(host|content-length|connection|accept-encoding):", h)]
        body = _unhex(_get(L, "http.file_data"))
        recipes.append({
            "key": _recipe_key(method, uri, body),
            "proto": "http", "port": int(port), "method": method, "uri": uri,
            "headers": headers, "body_hex": body.hex(),
            "learned": time.strftime("%Y-%m-%d %H:%M:%S"),
        })
    return recipes

def _http_streams(pcap):
    """TCP stream ids tshark parsed as HTTP — so raw harvest can skip them (no dup)."""
    s=set()
    for pkt in _tshark(pcap, "http.request", ["tcp.stream"]):
        v=_get(pkt.get("_source",{}).get("layers",{}), "tcp.stream")
        if v is not None: s.add(str(v))
    return s

def harvest_pcap_raw(pcap):
    """RAW-TCP replay: for any non-HTTP stream whose server->client bytes held a flag,
    save the client->server bytes as a payload to replay. Covers custom binary/line services."""
    http_streams=_http_streams(pcap)
    ports={str(p) for p in config.service_ports()}
    streams={}
    for pkt in _tshark(pcap, "tcp.payload",
                       ["tcp.stream","tcp.srcport","tcp.dstport","tcp.payload"]):
        L=pkt.get("_source",{}).get("layers",{})
        st=_get(L,"tcp.stream")
        if st is None or str(st) in http_streams: continue
        pl=_get(L,"tcp.payload")
        if not pl: continue
        streams.setdefault(str(st),[]).append(
            (_get(L,"tcp.srcport"), _get(L,"tcp.dstport"), _unhex(pl)))
    recipes=[]
    for st,pkts in streams.items():
        if ports:
            srv=next((str(dp) for sp,dp,_ in pkts if str(dp) in ports),
                     next((str(sp) for sp,dp,_ in pkts if str(sp) in ports), None))
            if srv is None: continue
        else:
            srv=str(pkts[0][1])                      # dstport of first payload = server
        c2s=b"".join(b for sp,dp,b in pkts if str(dp)==srv)
        s2c=b"".join(b for sp,dp,b in pkts if str(sp)==srv)
        if c2s and FLAG_RE.search(s2c.decode("latin-1")):
            recipes.append({"key":_recipe_key("RAW", ":"+srv, c2s), "proto":"tcp",
                            "port":int(srv), "payload_hex":c2s.hex(),
                            "learned":time.strftime("%Y-%m-%d %H:%M:%S")})
    return recipes

def _collapse(seq):
    """Consecutive packets in the same direction are one logical message."""
    out = []
    for d, b in seq:
        if out and out[-1]["dir"] == d:
            out[-1]["bytes"] += b
        else:
            out.append({"dir": d, "bytes": b})
    return out


def _echo_token(server_bytes, client_bytes):
    """If the client's answer repeats a token the server just sent (a nonce, a session id),
    record WHERE that token sat, so replay can substitute the new one. Without this, every
    challenge/response protocol fails on its second run."""
    words = server_bytes.decode("latin-1").split()
    for idx, w in enumerate(words):
        if len(w) >= 4 and w.encode("latin-1") in client_bytes:
            return {"index": idx, "literal": w}
    return None


def harvest_pcap_seq(pcap):
    """RAW-TCP ordered exchange. Unlike the single-blob harvest this keeps the direction and
    order of every message, so banner-first and challenge/response services replay correctly."""
    http_streams = _http_streams(pcap)
    ports = {str(p) for p in config.service_ports()}
    pkts = _tshark(pcap, "tcp.payload",
                   ["tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.payload",
                    "frame.time_epoch"])
    streams = {}
    for pkt in pkts:
        L = pkt.get("_source", {}).get("layers", {})
        st = _get(L, "tcp.stream")
        pl = _get(L, "tcp.payload")
        if st is None or not pl or str(st) in http_streams:
            continue
        streams.setdefault(str(st), []).append({
            "t": float(_get(L, "frame.time_epoch") or 0),
            "sp": str(_get(L, "tcp.srcport")), "dp": str(_get(L, "tcp.dstport")),
            "b": _unhex(pl)})

    recipes = []
    for st, plist in streams.items():
        plist.sort(key=lambda x: x["t"])
        # Which side is the server? service_ports answers it when configured; otherwise try
        # BOTH and keep the one where the flag appears in the server->client direction. A
        # server that speaks first otherwise gets inverted by the "dstport" guess.
        cands = []
        if ports:
            cands = [p["dp"] for p in plist if p["dp"] in ports] + \
                    [p["sp"] for p in plist if p["sp"] in ports]
        cands += [plist[0]["dp"], plist[0]["sp"]]
        seq = None
        for srv in dict.fromkeys(c for c in cands if c):
            try_seq = _collapse([("s" if p["sp"] == srv else "c", p["b"]) for p in plist])
            if any(x["dir"] == "s" and FLAG_RE.search(x["bytes"].decode("latin-1"))
                   for x in try_seq):
                seq = try_seq
                break
        if not seq:
            continue
        steps = []
        for i, x in enumerate(seq):
            step = {"dir": x["dir"], "bytes": x["bytes"].hex()}
            if x["dir"] == "c" and i > 0 and seq[i - 1]["dir"] == "s":
                tok = _echo_token(seq[i - 1]["bytes"], x["bytes"])
                if tok:
                    step["echo"] = tok
            steps.append(step)
        recipes.append({"key": _recipe_key("SEQ", ":" + srv, b""), "proto": "tcp-seq",
                        "port": int(srv), "steps": steps,
                        "learned": time.strftime("%Y-%m-%d %H:%M:%S")})
    return recipes


def load_recipes():
    try:
        with open(RECIPES) as f:
            return json.load(f)
    except Exception:
        return {}

def save_recipes(recs):
    os.makedirs(os.path.dirname(RECIPES), exist_ok=True)
    tmp = RECIPES + ".tmp"
    with open(tmp, "w") as f:
        json.dump(recs, f, indent=2)
    os.replace(tmp, RECIPES)

def harvest():
    recs = load_recipes()
    before = len(recs)
    for pcap in sorted(glob.glob(os.path.join(PCAPDIR, "*.pcap"))):
        for r in harvest_pcap(pcap):
            if r["key"] not in recs:
                recs[r["key"]] = r
                print(f"[harvest] NEW http recipe: {r['method']} {r['uri']} (:{r['port']})")
        for r in harvest_pcap_raw(pcap):
            if r["key"] not in recs:
                recs[r["key"]] = r
                print(f"[harvest] NEW raw-tcp recipe: :{r['port']} ({len(r['payload_hex'])//2} bytes)")
        for r in harvest_pcap_seq(pcap):
            if r["key"] not in recs:
                recs[r["key"]] = r
                print(f"[harvest] NEW stateful recipe: :{r['port']} "
                      f"({len(r['steps'])} step(s), "
                      f"{sum(1 for s in r['steps'] if s.get('echo'))} echo)")
    if len(recs) != before:
        save_recipes(recs)
    print(f"[harvest] {len(recs)} recipe(s) total ({len(recs)-before} new).")
    return recs

def _prune_pcaps():
    files = sorted(glob.glob(os.path.join(PCAPDIR, "*.pcap")))
    for old in files[:-config.PCAP_KEEP]:
        try: os.remove(old)
        except Exception: pass

# ───────────────────────── daemon ─────────────────────────

def run():
    if os.path.exists(STOP):
        os.remove(STOP)
    os.makedirs(PCAPDIR, exist_ok=True)
    # start capture in the background
    cap = subprocess.Popen([sys.executable, __file__, "capture"])
    print(f"[run] capture pid={cap.pid}; harvesting every {config.HARVEST_EVERY}s. touch {STOP} to stop.")
    try:
        while not os.path.exists(STOP):
            time.sleep(config.HARVEST_EVERY)
            harvest()
            _prune_pcaps()
    except KeyboardInterrupt:
        pass
    finally:
        cap.terminate()
        print("[run] stopped (capture terminated).")

def show():
    recs = load_recipes()
    if not recs:
        print("no recipes yet — run `sudo python3 replay.py run` during the game.")
        return
    print(f"{len(recs)} recipe(s) learned:")
    for r in recs.values():
        proto = r.get("proto", "http")
        if proto == "tcp-seq":
            echo = sum(1 for st in r.get("steps", []) if st.get("echo"))
            print(f"  • SEQ   :{r['port']} {len(r.get('steps', []))} step(s), "
                  f"{echo} echo   (learned {r['learned']})")
        elif proto == "tcp":
            print(f"  • RAW   :{r['port']} {len(r.get('payload_hex', '')) // 2} bytes"
                  f"   (learned {r['learned']})")
        else:
            print(f"  • {r.get('method', 'GET'):5} :{r['port']} {r.get('uri', '/')}"
                  f"   (learned {r['learned']})")

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if   cmd == "capture": capture()
    elif cmd == "harvest": harvest()
    elif cmd == "run":     run()
    elif cmd == "show":    show()
    elif cmd == "clear":
        try: os.remove(RECIPES)
        except FileNotFoundError: pass
        print("recipes cleared.")
    else:
        print(__doc__)

if __name__ == "__main__":
    main()
