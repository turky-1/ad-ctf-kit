#!/usr/bin/env python3
"""
sentinel.py — DEFENSE TRUTH LAYER (deterministic, no AI). Answers DeepSeek's Count IV.

watchdog.py asks "is the socket open?" — a guess. A webshelled app returns 200 on / while the
checker's read path 500s, and watchdog prints "1/1 up" while you bleed ~40% of your score with
no visible symptom. Sentinel asks the ONLY question that scores: *can the checker read our flag
right now?* and it fixes the three real Count-IV bugs:

  • FAKE GREEN LIGHT  -> PROBE by exit code (ideally the game's own checker), not a TCP connect.
  • BACKUP NEVER RESTORED -> on failure it extracts the drifted CODE files from the tarball.
  • RESTART FLAP      -> confirm-twice, backoff, and a circuit breaker: after SENTINEL_MAX_FAILS
                         cycles it STOPS restarting and escalates (a flap costs more SLA than a
                         quiet outage), and it never restarts a service whose probe passes.
  • DATA SAFETY       -> never rolls back SENTINEL_DATA_GLOBS (DBs/uploads/planted flags);
                         restoring tick-0 state would itself re-fail the checker.

    python3 sentinel.py manifest     # T-0: hash every file (code vs data) + snapshot tarballs
    python3 sentinel.py probe        # one-shot: is each service actually scorable?  (truth)
    python3 sentinel.py run          # the game-day loop: probe -> confirm -> restore -> re-probe
Stop: touch ad/STOP  (or Ctrl-C).  Keep watchdog.py as the dumb liveness layer underneath.
"""
import os, sys, time, json, glob, socket, fnmatch, hashlib, tarfile, subprocess
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import cfg
config = cfg.config

DIR      = os.path.dirname(os.path.realpath(__file__))
STOP     = os.path.join(DIR, "STOP")
STATE    = cfg.STATE_DIR
BACKUPS  = os.path.join(STATE, "backups")
MANIFEST = os.path.join(STATE, "manifest.json")
CHAN     = os.path.join(os.path.dirname(DIR), "ai-roundtable", "post.sh")

def alert(msg):
    print(f"[sentinel] {msg}", flush=True)
    if os.path.exists(CHAN):
        try: subprocess.run(["bash", CHAN, "operator", f"🛰️ SENTINEL: {msg}"],
                            timeout=8, capture_output=True)
        except Exception: pass

def _dirs():
    return config.SERVICE_DIRS or config.BACKUP_PATHS or {}

def _is_data(name, rel):
    globs = getattr(config, "SENTINEL_DATA_GLOBS", []) or []
    return any(fnmatch.fnmatch(rel, g) for g in globs)

def _sha(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for b in iter(lambda: f.read(65536), b""): h.update(b)
        return h.hexdigest()
    except Exception:
        return None

# ── T-0 manifest + backup ────────────────────────────────────────────────────
def manifest():
    dirs = _dirs()
    if not dirs:
        alert("no SERVICE_DIRS/BACKUP_PATHS set — can't take a manifest. Fill config.py."); return
    os.makedirs(BACKUPS, exist_ok=True)
    man = {}
    for name, root in dirs.items():
        if not os.path.isdir(root):
            alert(f"'{name}': {root} not found — skipped"); continue
        files = {}
        for dp, _, fns in os.walk(root):
            for fn in fns:
                full = os.path.join(dp, fn); rel = os.path.relpath(full, root)
                files[rel] = {"sha": _sha(full), "kind": "data" if _is_data(name, rel) else "code"}
        man[name] = {"root": root, "files": files}
        # snapshot the whole tree (code+data); we only ever restore code members from it
        tgz = os.path.join(BACKUPS, f"{name}.tar.gz")
        try:
            with tarfile.open(tgz, "w:gz") as t: t.add(root, arcname=os.path.basename(root))
            code = sum(1 for v in files.values() if v["kind"] == "code")
            print(f"[sentinel] '{name}': {len(files)} files ({code} code / {len(files)-code} data) -> {tgz}")
        except Exception as e:
            alert(f"backup of '{name}' failed: {e}")
    tmp = MANIFEST + ".tmp"
    with open(tmp, "w") as f: json.dump(man, f, indent=2)
    os.replace(tmp, MANIFEST)
    print(f"[sentinel] manifest saved: {MANIFEST}")

def _load_manifest():
    try:
        with open(MANIFEST) as f: return json.load(f)
    except Exception: return {}

# ── probe: the truth ──────────────────────────────────────────────────────────
def probe(svc):
    """True iff the service is actually scorable. Returns (ok: bool, how: str)."""
    name = svc["name"]; port = svc["port"]; host = config.MY_VULNBOX
    cmd = (getattr(config, "SENTINEL_PROBE", {}) or {}).get(name)
    if cmd:
        c = cmd.format(ip=host, port=port)
        try:
            r = subprocess.run(["bash", "-lc", c], timeout=max(5, config.EXPLOIT_TIMEOUT),
                               capture_output=True)
            return (r.returncode == 0, f"checker rc={r.returncode}")
        except subprocess.TimeoutExpired:
            return (False, "checker timeout")
        except Exception as e:
            return (False, f"checker err {e}")
    # fallback read-backs (best-effort; weaker than a real checker, stronger than is_up)
    if svc.get("check") == "http":
        import urllib.request, urllib.error
        try:
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=5) as r:
                return (200 <= r.status < 400, f"http {r.status}")   # 4xx/5xx = NOT scorable
        except urllib.error.HTTPError as e:
            return (False, f"http {e.code}")
        except Exception as e:
            return (False, f"http down {type(e).__name__}")
    # tcp: connect, optional send/expect
    try:
        s = socket.create_connection((host, port), timeout=5); s.settimeout(5)
        send = (getattr(config, "SENTINEL_SEND", {}) or {}).get(name)
        exp  = (getattr(config, "SENTINEL_EXPECT", {}) or {}).get(name)
        if send:
            s.sendall(send.encode() if isinstance(send, str) else send)
            data = s.recv(4096).decode("latin-1", "replace"); s.close()
            if exp: return (exp in data, f"tcp expect {'hit' if exp in data else 'miss'}")
            return (bool(data), "tcp reply" if data else "tcp silent")
        s.close(); return (True, "tcp open")
    except Exception as e:
        return (False, f"tcp down {type(e).__name__}")

# ── restore only drifted CODE files ───────────────────────────────────────────
def restore_code(name):
    man = _load_manifest().get(name)
    tgz = os.path.join(BACKUPS, f"{name}.tar.gz")
    if not man or not os.path.exists(tgz):
        return 0
    root = man["root"]; base = os.path.basename(root); parent = os.path.dirname(root) or "/"
    drifted = []
    for rel, meta in man["files"].items():
        if meta["kind"] != "code":
            continue                       # NEVER restore data (DBs/uploads/planted flags)
        cur = _sha(os.path.join(root, rel))
        if cur != meta["sha"]:             # changed or deleted by an attacker
            drifted.append(rel)
    if not drifted:
        return 0
    restored = 0
    try:
        with tarfile.open(tgz, "r:gz") as t:
            for rel in drifted:
                member = f"{base}/{rel}"
                try:
                    t.extract(member, parent); restored += 1   # extracts to root/rel
                except KeyError:
                    pass
    except Exception as e:
        alert(f"restore of '{name}' tar failed: {e}")
    if restored:
        alert(f"'{name}': restored {restored} drifted CODE file(s), left data intact")
    return restored

def _restore_cmd(name):
    cmd = (getattr(config, "RESTORE_CMD", {}) or {}).get(name)
    if not cmd: return
    try: subprocess.run(["bash", "-lc", cmd], timeout=30, capture_output=True)
    except Exception as e: alert(f"RESTORE_CMD for '{name}' errored: {e}")

# ── the loop ───────────────────────────────────────────────────────────────────
def heal(svc):
    """One confirm->restore->reprobe cycle. Returns True if scorable at the end."""
    name = svc["name"]
    ok, how = probe(svc)
    if ok:
        return True, how
    # confirm twice — don't act on a single flaky probe racing a checker request
    for _ in range(2):
        time.sleep(1)
        ok, how = probe(svc)
        if ok:
            return True, how
    # genuinely down: restore drifted code, then the service's restart command
    restore_code(name)
    _restore_cmd(name)
    time.sleep(2)
    ok, how = probe(svc)
    return ok, how

def run():
    if not config.SERVICES:
        print("[sentinel] no SERVICES configured — nothing to guard."); return
    if not os.path.exists(MANIFEST):
        print("[sentinel] no manifest yet — taking one now (run `manifest` pre-game next time).")
        manifest()
    if os.path.exists(STOP): os.remove(STOP)
    maxf   = getattr(config, "SENTINEL_MAX_FAILS", 5)
    backoff = getattr(config, "SENTINEL_BACKOFF", [5, 10, 20, 40, 60]) or [5]
    fails  = {}      # name -> consecutive failed heal cycles
    broken = set()   # names we've given up auto-healing (circuit open) — escalated once
    while True:
        if os.path.exists(STOP): print("[sentinel] STOP — exiting."); return
        up = 0
        for svc in config.SERVICES:
            name = svc["name"]
            if name in broken:                       # circuit open: observe only, no flapping
                ok, how = probe(svc)
                if ok:
                    broken.discard(name); fails[name] = 0
                    alert(f"'{name}' recovered on its own ✅ — resuming auto-heal")
                else:
                    up += 0
                continue
            ok, how = heal(svc)
            if ok:
                if fails.get(name): alert(f"'{name}' scorable again ✅ ({how})")
                fails[name] = 0; up += 1
            else:
                fails[name] = fails.get(name, 0) + 1
                alert(f"'{name}' NOT scorable ({how}) — heal cycle {fails[name]}/{maxf}")
                if fails[name] >= maxf:
                    broken.add(name)
                    alert(f"🚨 '{name}': circuit OPEN after {maxf} failed cycles — STOPPING "
                          f"auto-restart (a flap costs more SLA than a quiet outage). FIX BY HAND.")
                else:
                    time.sleep(backoff[min(fails[name]-1, len(backoff)-1)])
        print(f"[sentinel] {up}/{len(config.SERVICES)} services SCORABLE "
              f"(broken: {sorted(broken) or '-'})", flush=True)
        if os.path.exists(STOP): print("[sentinel] STOP — exiting."); return
        time.sleep(min(15, (config.TICK_SECONDS // 4) or 15))

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if   cmd == "manifest": manifest()
    elif cmd == "probe":
        if not config.SERVICES: print("no SERVICES set."); return
        for svc in config.SERVICES:
            ok, how = probe(svc)
            print(f"  {'✅ SCORABLE' if ok else '❌ DOWN    '}  {svc['name']:12} ({how})")
    elif cmd == "run": run()
    else: print(__doc__)

if __name__ == "__main__":
    main()
