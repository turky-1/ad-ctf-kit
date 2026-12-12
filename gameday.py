#!/usr/bin/env python3
"""
gameday.py — the first twenty minutes, as one command.

At T+0 you have five services, no notes, and a clock. This does the whole opening sequence and
prints one table so you know what is proven and what is still open:

    1. hunt scan     every service (route / param / sink)
    2. hunt auto     authenticated probe, emit a module per hit
    3. arsenal       blind pass at the first enemy, for whatever the source missed
    4. validate      prove everything against our own box

    python3 gameday.py                      # every service in config.SERVICE_DIRS
    python3 gameday.py /srv/notes /srv/shop # explicit dirs (matched to ports by name)

Everything it runs is a command you could type; it just does it in the right order and keeps
the output. Then: autopilot.
"""
import os, re, sys, subprocess, argparse
from concurrent.futures import ThreadPoolExecutor

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import cfg
config = cfg.config

PY = sys.executable


def run(args, timeout=180):
    try:
        r = subprocess.run([PY] + args, cwd=DIR, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        return ""
    except Exception as e:
        return f"ERROR {e}"


def service_map():
    """name -> (dir, port). SERVICE_DIRS and SERVICES are matched by name."""
    dirs = getattr(config, "SERVICE_DIRS", {}) or {}
    ports = {s["name"]: s.get("port") for s in (getattr(config, "SERVICES", []) or [])}
    out = {}
    for name, path in dirs.items():
        out[name] = (path, ports.get(name))
    # a service dir without a port still gets scanned, just not probed
    for s in (getattr(config, "SERVICES", []) or []):
        out.setdefault(s["name"], (None, s.get("port")))
    return out


def count_findings(text):
    m = re.search(r"^(\d+) finding\(s\)", text, re.M)
    if m:
        return int(m.group(1))
    return 0 if "no findings" in text else None


def main():
    ap = argparse.ArgumentParser(description="the T+0 sequence in one command")
    ap.add_argument("dirs", nargs="*")
    ap.add_argument("--skip-arsenal", action="store_true")
    ap.add_argument("--skip-validate", action="store_true")
    a = ap.parse_args()

    smap = service_map()
    targets = []
    if a.dirs:
        for d in a.dirs:
            base = os.path.basename(os.path.abspath(d))
            port = None
            for name, (p, prt) in smap.items():
                if p and os.path.abspath(p) == os.path.abspath(d):
                    port = prt
                    break
                if name == base:
                    port = prt
            if port is None:
                for s in (getattr(config, "SERVICES", []) or []):
                    if s["name"] == base:
                        port = s.get("port")
            targets.append((base, d, port))
    else:
        targets = [(n, p, prt) for n, (p, prt) in smap.items() if p]

    if not targets:
        print("no service directories — set SERVICE_DIRS in config.py or pass dirs")
        return 2

    vulnbox = getattr(config, "MY_VULNBOX", "127.0.0.1")
    print(f"\nGAMEDAY — {len(targets)} service(s), vulnbox {vulnbox}")
    print(f"  running {len(targets)} scans + probes in parallel (max 4)...")

    def work(item):
        name, path, port = item
        sc = run([os.path.join(DIR, "hunt.py"), "scan", path])
        nf = count_findings(sc)
        found = nf if nf is not None else 0
        written, notes = 0, []
        if port:
            au = run([os.path.join(DIR, "hunt.py"), "auto", path,
                      "--at", f"{vulnbox}:{port}", "--auth", "auto"])
            written = au.count("wrote ")
            notes = [l.strip() for l in au.splitlines() if l.strip().startswith(("✓", "!"))]
        return {"name": name, "port": port, "found": found, "written": written, "notes": notes}

    import time as _t
    t0 = _t.time()
    arsenal_future = None
    ex_ar = None
    if not a.skip_arsenal and config.enemy_ips():
        ex_ar = ThreadPoolExecutor(max_workers=1)
        arsenal_future = ex_ar.submit(
            run, [os.path.join(DIR, "arsenal.py"), "attack", config.enemy_ips()[0], "--emit"], 120)

    rows = []
    with ThreadPoolExecutor(max_workers=4) as ex:
        for r in ex.map(work, targets):
            rows.append(r)
            print(f"  [{r['name']:8}] findings {r['found']}  modules {r['written']}")
            for n in r["notes"]:
                print(f"           {n}")

    print(f"  (scans + probes took {_t.time()-t0:.1f}s)")
    if not a.skip_arsenal:
        enemies = config.enemy_ips()
        if enemies:
            print(f"\n[arsenal] blind pass at {enemies[0]}")
            ar = arsenal_future.result() if arsenal_future else ""
            for line in ar.splitlines():
                if line.strip().startswith("+"):
                    print("  " + line.strip())
            written = ar.count("wrote ")
            print(f"  {written} module(s) written")
        else:
            print("\n[arsenal] skipped — enemy_ips() is empty (fill TEAM_IDS / MY_TEAM_ID)")

    if ex_ar:
        ex_ar.shutdown(wait=False)
    proven = total = None
    if not a.skip_validate:
        print("\n[validate] proving every module against our own box")
        t1 = _t.time()
        va = run([os.path.join(DIR, "validate.py"), "--jobs", "8", "--timeout", "8"], timeout=300)
        print(f"  (validate took {_t.time()-t1:.1f}s)")
        m = re.search(r"(\d+)/(\d+) modules proven", va)
        if m:
            proven, total = int(m.group(1)), int(m.group(2))
        for line in va.splitlines():
            if line.startswith(("OK", "EMPTY", "ERROR", "TIMEOUT")):
                print("  " + line)

    print("\n" + "=" * 58)
    print(f"{'SERVICE':16} {'PORT':>6} {'FINDINGS':>9} {'MODULES':>8}")
    for r in rows:
        print(f"{r['name']:16} {str(r['port'] or '-'):>6} {r['found']:>9} {r['written']:>8}")
    if proven is not None:
        print(f"\nproven: {proven}/{total} module(s) land against our own box")
        if proven == 0:
            print("NOTHING IS PROVEN. Do not start the farm: no exploit works yet.")
    open_ = [r["name"] for r in rows if r["found"] == 0]
    if open_:
        print(f"still open (no finding from source): {', '.join(open_)} — these are your "
              f"hand-work services, or `arsenal`/`replay` territory")
    print("\nnext:  autopilot        (the event runs itself from here)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
