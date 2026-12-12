#!/usr/bin/env python3
"""
decoy.py — CHECKER FINGERPRINT + DECOY-FLAG INTERCEPTOR (deterministic, no AI).

Scoring is relative. Every point an enemy fails to take is worth the same as a point you
take, and it costs you nothing to defend. The standard attack against you is automated:
somebody's replay/farm scrapes FLAG_REGEX out of your service and submits it. So make the
scrape return a flag that is shape-valid and worthless.

  • The game checker must keep reading your real flag, or you lose SLA. So the checker is
    allow-listed by source address and everyone else gets a decoy of identical length.
  • Decoys are deterministic per real flag, so an attacker who rescrapes sees a stable value
    and never notices. They burn submit quota and rate limit on garbage.

    python3 decoy.py learn                     # who received a real flag from us? (= checker)
    python3 decoy.py proxy --listen 0.0.0.0:9000 --backend 127.0.0.1:9001 \
        --allow 10.10.0.0/24 --observe         # dry run: log, rewrite nothing
    python3 decoy.py proxy --listen 0.0.0.0:9000 --backend 127.0.0.1:9001 \
        --allow 10.10.0.0/24                    # live
    python3 decoy.py bait                      # who took a decoy

Safety: the proxy REFUSES to start with an empty --allow list. Serving decoys to the game
checker is how you self-inflict a zero. Learn the allow-list first, then run --observe for a
tick, then go live. Wire it as: real service moves to 127.0.0.1:9001, proxy holds :9000.
"""
import os, sys, re, json, time, socket, threading, hashlib, argparse, ipaddress

DIR   = os.path.dirname(os.path.realpath(__file__))
STAT  = cfg.STATE_DIR if "cfg" in dir() else os.path.join(DIR, "state")
BAIT  = os.path.join(STAT, "decoys.jsonl")

sys.path.insert(0, DIR)
try:
    import cfg
    config = cfg.config
    FLAG_RE = re.compile(config.FLAG_REGEX)
    _PORTS  = set(config.service_ports())
except Exception:
    FLAG_RE = re.compile(r"[A-Z0-9]{31}=")
    _PORTS  = set()

_ALLOWED = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
TAIL = 40   # >= max flag length; a flag straddling a chunk boundary is held and re-scanned


# ── decoy generation ─────────────────────────────────────────────────────────
def decoy_for(flag, salt=""):
    """Same length, same character class, invalid to the gameserver.

    `salt` makes the decoy unique per request. That matters: a deterministic decoy can be
    deduplicated by the attacker's farm after one submission, so it costs them nothing. A
    fresh one every response costs them a submit slot every time they scrape."""
    key = hashlib.sha256(("ad-decoy:" + salt + ":" + flag).encode()).digest()
    n = len(flag)
    out = []
    for i in range(n):
        c = flag[i]
        if c.isupper():
            out.append(_ALLOWED[key[i % len(key)] % 26])
        elif c.isdigit():
            out.append(_ALLOWED[26 + key[i % len(key)] % 10])
        elif c == "=":
            out.append("=")
        else:
            out.append(c)
    s = "".join(out)
    return s if s != flag else "A" + s[1:]


class Scrubber:
    """Streaming server->client rewriter. Keeps a short tail so a split flag is still caught."""

    def __init__(self, enabled, peer, log=True, mult=1, unique=True):
        self.enabled = enabled
        self.peer = peer
        self.buf = b""
        self.log = log
        self.hits = 0
        self.mult = max(1, int(mult))
        self.unique = unique
        self.n = 0

    def _sub(self, m):
        real = m.group(0)
        salt = f"{self.peer}:{time.time_ns()}:{self.n}" if self.unique else ""
        self.n += 1
        dec = decoy_for(real, salt)
        self.hits += 1
        if self.log:
            _bait(self.peer, real, dec)
        # one real flag -> N shape-valid fakes. Their farm regexes all of them out and
        # spends N submit slots (and N rate-limit units) on values that cannot be accepted.
        return "\n".join([dec] * self.mult) if self.mult > 1 else dec

    def feed(self, data):
        if not self.enabled:
            return data
        self.buf += data
        if len(self.buf) <= TAIL:
            return b""
        safe, self.buf = self.buf[:-TAIL], self.buf[-TAIL:]
        return FLAG_RE.sub(self._sub, safe.decode("latin-1")).encode("latin-1")

    def flush(self):
        """Emit the held tail. MUST be called before the client socket is shut down."""
        if not self.enabled:
            return b""
        rest, self.buf = self.buf, b""
        return FLAG_RE.sub(self._sub, rest.decode("latin-1")).encode("latin-1")


def _bait(peer, real, dec):
    try:
        os.makedirs(STAT, exist_ok=True)
        with open(BAIT, "a") as f:
            f.write(json.dumps({"t": time.strftime("%Y-%m-%d %H:%M:%S"), "peer": peer,
                                "real_sha": hashlib.sha256(real.encode()).hexdigest()[:12],
                                "decoy": dec}) + "\n")
    except Exception:
        pass


def _allowed_net(nets, peer_ip):
    try:
        ip = ipaddress.ip_address(peer_ip)
    except Exception:
        return False
    return any(ip in n for n in nets)


# ── proxy ────────────────────────────────────────────────────────────────────
def _pump(src, dst, transform=None):
    """Copy one direction until EOF. Does NOT shut dst down — the caller sequences that,
    so a scrubbed tail is never lost to an early half-close."""
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(transform(data) if transform else data)
    except Exception:
        pass


def proxy(listen, backend, nets, observe=False):
    lh, lp = listen
    bh, bp = backend
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((lh, lp)); srv.listen(256)
    mode = "OBSERVE (no rewrite)" if observe else "LIVE (decoying non-checkers)"
    print(f"[decoy] {mode} :{lp} -> {bh}:{bp}  allow={[str(n) for n in nets]}", flush=True)
    print("[decoy] every peer NOT in the allow-list receives decoy flags.\n", flush=True)
    served = 0
    while True:
        try:
            c, addr = srv.accept()
        except KeyboardInterrupt:
            break
        peer = addr[0]
        try:
            b = socket.create_connection((bh, bp), timeout=5)
        except Exception:
            c.close(); continue
        ok = _allowed_net(nets, peer)
        scrub = Scrubber(enabled=(not ok and not observe), peer=peer,
                         mult=getattr(config, "DECOY_MULT", 4) if config else 4,
                         unique=getattr(config, "DECOY_UNIQUE", True) if config else True)
        if not ok:
            served += 1
            print(f"[decoy] decoying peer {peer}  (non-checker peers so far: {served})", flush=True)
        t1 = threading.Thread(target=_pump, args=(c, b), daemon=True)
        t2 = threading.Thread(target=_pump, args=(b, c, scrub.feed), daemon=True)
        t1.start(); t2.start()
        t2.join()
        try:
            tail = scrub.flush()
            if tail:
                c.sendall(tail)
        except Exception:
            pass
        try: c.shutdown(socket.SHUT_WR)
        except Exception: pass
        t1.join(timeout=20)
        for sock in (c, b):
            try: sock.close()
            except Exception: pass


# ── learn: who actually receives a real flag from us ─────────────────────────
def _tshark(pcap, dfilter, fields):
    import subprocess
    cmd = ["tshark", "-r", pcap, "-Y", dfilter, "-T", "json"]
    for f in fields:
        cmd += ["-e", f]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        return json.loads(r.stdout or "[]")
    except Exception as e:
        print(f"[decoy] tshark failed on {os.path.basename(pcap)}: {e}")
        return []


def _one(v):
    return v[0] if isinstance(v, list) and v else (v if not isinstance(v, list) else None)


def learn(pcapdir):
    import glob
    counts, uas, reqs = {}, {}, {}
    files = sorted(glob.glob(os.path.join(pcapdir, "*.pcap")))
    if not files:
        print(f"[decoy] no pcaps in {pcapdir} — run replay capture during the game first.")
        return 2
    for pcap in files:
        for pkt in _tshark(pcap, "http.response",
                           ["ip.src", "ip.dst", "http.user_agent",
                            "http.request_in", "http.file_data"]):
            L = pkt.get("_source", {}).get("layers", {})
            body = _one(L.get("http.file_data")) or ""
            if not body:
                continue
            try:
                raw = bytes.fromhex(body.replace(":", "").replace(" ", ""))
            except Exception:
                raw = body.encode("latin-1", "replace")
            if FLAG_RE.search(raw.decode("latin-1")):
                ip = str(_one(L.get("ip.src")) or "?")
                counts[ip] = counts.get(ip, 0) + 1
                ua = str(_one(L.get("http.user_agent")) or "-")
                uas.setdefault(ip, {}).setdefault(ua, 0)
                uas[ip][ua] += 1
    if not counts:
        print("[decoy] no flag-bearing responses found. Was the capture on our service ports?")
        return 1
    print("peers that RECEIVED a real flag from us (the checker is the boring, periodic one):\n")
    print(f"{'FLAGS':>6}  {'PEER':16}  USER-AGENT")
    for ip, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        ua = max(uas.get(ip, {"-": 1}).items(), key=lambda kv: kv[1])[0]
        print(f"{n:>6}  {ip:16}  {ua[:60]}")
    print("\nallow-list candidate (verify it is the checker, not a lucky attacker):")
    print(f"  --allow {','.join(ip + '/32' for ip, n in sorted(counts.items(), key=lambda kv: -kv[1])[:2])}")
    return 0


# ── bait report ──────────────────────────────────────────────────────────────
def bait():
    if not os.path.exists(BAIT):
        print("no decoy flags served yet.")
        return 0
    per = {}
    with open(BAIT) as f:
        for line in f:
            try: r = json.loads(line)
            except Exception: continue
            per[r["peer"]] = per.get(r["peer"], 0) + 1
    print(f"{'DECOYS':>7}  PEER")
    for ip, n in sorted(per.items(), key=lambda kv: -kv[1]):
        print(f"{n:>7}  {ip}")
    print(f"\n{sum(per.values())} decoy flag(s) handed out. Each one is a wasted submit slot.")
    return 0


# ── selftest ─────────────────────────────────────────────────────────────────
def selftest():
    real = "A" * 31 + "="
    d = decoy_for(real)
    d2 = decoy_for(real, "other")
    ok = [len(d) == len(real), d != real, bool(FLAG_RE.fullmatch(d)), d != d2]
    s = Scrubber(True, "1.2.3.4", log=False)
    stream = (b"HTTP/1.1 200 OK\r\n\r\nflag=" + real.encode() + b"\nbye\n")
    out = s.feed(stream) + s.flush()
    ok.append(FLAG_RE.search(out.decode()) is not None and real.encode() not in out)
    # a flag split across two chunks
    s2 = Scrubber(True, "1.2.3.4", log=False)
    a, b = stream[:-10], stream[-10:]
    out2 = s2.feed(a) + s2.feed(b) + s2.flush()
    ok.append(real.encode() not in out2)
    # scrubber disabled = byte identical
    s3 = Scrubber(False, "1.2.3.4", log=False)
    out3 = s3.feed(stream) + s3.flush()
    ok.append(out3 == stream)
    # multiplier: one real flag becomes N fakes in the stream
    s4 = Scrubber(True, "1.2.3.4", mult=4, log=False)
    out4 = s4.feed(stream) + s4.flush()
    ok.append(len(FLAG_RE.findall(out4.decode("latin-1"))) == 4)
    # uniqueness: two scrapes of the same service yield different fakes
    s5 = Scrubber(True, "1.2.3.4", mult=1, log=False)
    o5 = s5.feed(stream) + s5.flush()
    s6 = Scrubber(True, "1.2.3.4", mult=1, log=False)
    o6 = s6.feed(stream) + s6.flush()
    ok.append(o5 != o6)
    for i, v in enumerate(ok, 1):
        print(f"  {'ok  ' if v else 'FAIL'} test {i}")
    print(f"{sum(ok)}/{len(ok)} pass")
    return 0 if all(ok) else 1


def main():
    ap = argparse.ArgumentParser(description="checker fingerprint + decoy flags")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("proxy")
    p.add_argument("--listen", default="0.0.0.0:9000")
    p.add_argument("--backend", default="127.0.0.1:9001")
    p.add_argument("--allow", default="", help="comma-separated CIDRs that get the REAL flag")
    p.add_argument("--observe", action="store_true", help="log decoy candidates, rewrite nothing")

    lp = sub.add_parser("learn")
    lp.add_argument("--pcap", default=os.path.join(STAT, "pcaps"))

    sub.add_parser("bait")
    sub.add_parser("selftest")

    a = ap.parse_args()
    cmd = a.cmd or "selftest"
    if cmd == "selftest":
        return selftest()
    if cmd == "bait":
        return bait()
    if cmd == "learn":
        return learn(a.pcap)
    if cmd == "proxy":
        if not getattr(config, "ALLOW_INBOUND_PROXY", False):
            print("[decoy] DISABLED. Rules 8.9 prohibit blocking or filtering inbound")
            print("        competition traffic with a proxy or WAF. This module is kept for")
            print("        other events; set ALLOW_INBOUND_PROXY = True only if your rules allow it.")
            return 3
        if not a.allow.strip():
            print("[decoy] REFUSING: --allow is empty. Without it you would decoy the game")
            print("        checker and lose SLA. Run `decoy.py learn` first.")
            return 2
        try:
            nets = [ipaddress.ip_network(x.strip(), strict=False)
                    for x in a.allow.split(",") if x.strip()]
        except Exception as e:
            print(f"[decoy] bad --allow: {e}"); return 2
        lh, lp = a.listen.rsplit(":", 1)
        bh, bp = a.backend.rsplit(":", 1)
        try:
            proxy((lh, int(lp)), (bh, int(bp)), nets, a.observe)
        except KeyboardInterrupt:
            print("\n[decoy] stopped.")
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
