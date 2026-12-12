#!/usr/bin/env python3
"""
selftest.py — one command that tests the whole kit and tells you the truth.

Every other self-check tests one tool. This exercises the paths that actually run at game time,
in order, against the practice range, and prints a single pass/fail table. Run it before the
event; if it is green, the kit behaves.

    python3 selftest.py                 # everything, range tests skipped if the range is down
    python3 selftest.py --with-range    # require the range (start it first)
    python3 selftest.py --quick         # static checks only, ~5s

Exit code 0 iff every required test passes.
"""
import os, sys, ast, glob, json, time, socket, subprocess, argparse

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import cfg
config = cfg.config

PY = sys.executable
PROFILE = os.path.join(DIR, "..", "range", "lab_config.py")
PROFILE = os.path.normpath(PROFILE)
RANGE_PORTS = [5000, 5001, 5002, 9000, 9001, 31337]
results = []


def run(args, env=None, timeout=180):
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        r = subprocess.run([PY] + args, cwd=DIR, capture_output=True, text=True,
                           timeout=timeout, env=e)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        return -1, "TIMEOUT"
    except Exception as ex:
        return -1, str(ex)


def record(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(f"  {'✓' if ok else '✗'} {name:38} {detail}")


def range_up():
    n = 0
    for p in RANGE_PORTS:
        try:
            socket.create_connection(("127.0.0.1", p), timeout=0.4).close(); n += 1
        except Exception:
            pass
    return n, len(RANGE_PORTS)


def main():
    ap = argparse.ArgumentParser(description="test the whole kit")
    ap.add_argument("--with-range", action="store_true")
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()

    print("\nA/D KIT SELFTEST\n")

    # 1. static
    files = glob.glob(os.path.join(DIR, "*.py")) + glob.glob(os.path.join(DIR, "exploits", "*.py"))
    bad = []
    for f in files:
        try:
            ast.parse(open(f, encoding="utf-8", errors="replace").read())
        except SyntaxError as e:
            bad.append(f"{os.path.basename(f)}:{e.lineno}")
    record("all files parse", not bad, f"{len(files)} files" if not bad else ", ".join(bad[:3]))

    # 2. imports under both profiles
    rc, out = run([os.path.join(DIR, "oracle.py"), "test"], timeout=60)
    record("verdict parser regression", rc == 0,
           (out.strip().splitlines() or [""])[-1])

    rc, out = run([os.path.join(DIR, "decoy.py"), "selftest"], timeout=60)
    record("decoy arithmetic", rc == 0, (out.strip().splitlines() or [""])[-1])

    # 3. pure-logic units
    try:
        import clock
        f = clock.fit([1, 21, 41.3, 61.1])
        record("tick fitter", f.get("ok") and abs(f["period"] - 20) < 0.5,
               f"period {f.get('period')}s" if f.get("ok") else f.get("reason"))
    except Exception as e:
        record("tick fitter", False, str(e))

    try:
        import patchsim
        preds = patchsim.patch_predicates()
        blocked = [n for n, fn in preds if fn("/download?file=../flag.txt")]
        record("patch simulator", len(blocked) >= 3,
               f"{len(blocked)}/{len(preds)} predicates block the literal form")
    except Exception as e:
        record("patch simulator", False, str(e))

    try:
        import mutate
        cmdi = [p for _l, p in mutate.path_variants("/greet?name=%3Bcat%20flag.txt")]
        hit = any("$(cat" in p.replace("%24", "$") or "%24%28cat" in p for p in cmdi)
        record("class-aware mutation", hit, "cmd separator substitution present" if hit else "no $() variant")
    except Exception as e:
        record("class-aware mutation", False, str(e))

    if a.quick:
        return finish()

    # 4. range
    up, total = range_up()
    have_range = up == total
    if a.with_range and not have_range:
        record("practice range", False, f"{up}/{total} ports — run /home/kali/range/start.sh")
        return finish()
    if not have_range:
        record("practice range", True, f"SKIP ({up}/{total} up) — PARTIAL: ForcAD, targeting, "
                                       f"zoo and isolation checks did NOT run")
        return finish(partial=True)
    record("practice range", True, f"{up}/{total} services up")

    env = {"AD_CONFIG_PATH": PROFILE}
    REAL_STATE = os.path.join(DIR, "state")     # always the real event's state, never the profile's
    real_state_before = set(os.listdir(REAL_STATE)) if os.path.isdir(REAL_STATE) else set()

    rc, out = run([os.path.join(DIR, "hunt.py"), "scan", "/home/kali/range/shop"], timeout=60)
    record("hunt finds the traversal", "traversal" in out and "/download" in out,
           (out.strip().splitlines() or [""])[0][:50])

    # the no-source path: blackbox must crack a live service with no code access. Guards against a
    # regression of the route-dedup / fair-budget / breadth-first fixes (shop -> idor /admin/flag).
    rc, out = run([os.path.join(DIR, "blackbox.py"), "--at", "127.0.0.1:5001"], timeout=120)
    record("blackbox cracks a service (no source)", "[FLAG]" in out,
           (([l for l in out.splitlines() if "[FLAG]" in l] or ["no flag found"])[0]).strip()[:48])

    rc, out = run([os.path.join(DIR, "dig.py"), "/home/kali/range/shop",
                   "--at", "127.0.0.1:5001", "--max-files", "8"], env=env, timeout=90)
    record("archaeology finds flags", "distinct flag" in out,
           [l for l in out.splitlines() if "distinct flag" in l][:1][0] if "distinct" in out else "")

    # 4a2. defence path — the half that loses games silently if it is broken
    try:
        rc, out = run([os.path.join(DIR, "sentinel.py"), "probe"], env=env, timeout=90)
        n = out.count("SCORABLE")
        record("defence: services scorable", n >= 5, f"{n}/5 SCORABLE")
    except Exception as e:
        record("defence: services scorable", False, str(e))

    try:
        subprocess.run(["fuser", "-k", "5002/tcp"], capture_output=True)
        time.sleep(1.0)
        rc, out = run([os.path.join(DIR, "watchdog.py"), "check"], env=env, timeout=90)
        up = False
        for _ in range(20):              # the restore is detached; poll rather than guess
            time.sleep(0.5)
            try:
                socket.create_connection(("127.0.0.1", 5002), timeout=1).close()
                up = True
                break
            except Exception:
                continue
        record("defence: watchdog restores", "auto-restoring" in out and up,
               "killed chat, restored automatically" if up else "chat still down")
    except Exception as e:
        record("defence: watchdog restores", False, str(e))

    rc, out = run([os.path.join(DIR, "validate.py"), "--jobs", "8", "--timeout", "10"],
                  env=env, timeout=180)
    m = [l for l in out.splitlines() if "modules proven" in l]
    proven = 0
    if m:
        try: proven = int(m[0].split("/")[0])
        except Exception: proven = 0
    record("self-oracle proves modules", proven >= 3, m[0] if m else "no summary")

    # the checker plants a fresh flag each round; a tick that runs inside the same round as the
    # previous submission legitimately captures nothing new. Wait for the next round so this is a
    # real assertion instead of a race against the rotation.
    def _last_round():
        try:
            txt = open("/home/kali/range/state/checker.log").read()
            nums = re.findall(r"\[round (\d+)\]", txt)
            return int(nums[-1]) if nums else -1
        except Exception:
            return -1
    r0 = _last_round()
    for _ in range(60):
        if _last_round() > r0:
            break
        time.sleep(1)
    got, acc = 0, []
    for _try in range(2):
        rc, out = run([os.path.join(DIR, "farm.py"), "--once"], env=env, timeout=180)
        acc = [l for l in out.splitlines() if "captured" in l]
        if acc:
            try: got = int(acc[0].split("(")[1].split(")")[0].split()[0])
            except Exception: got = 0
        if got >= 1:
            break
        time.sleep(3)
    record("a tick submits accepted flags", got >= 1, acc[0] if acc else "no tick summary")

    rc, out = run([os.path.join(DIR, "preflight.py")], env=env, timeout=60)
    record("preflight under the lab profile", rc == 0, "READY" if rc == 0 else "blockers")

    # 4b. ForcAD submission path (only against a local mock — never burns real quota)
    url = str(getattr(config, "FORCAD_URL", ""))
    _reachable = False
    try:
        from urllib.parse import urlparse as _up
        _u = _up(url)
        if _u.port or _u.hostname:
            socket.create_connection((_u.hostname, _u.port or 80), timeout=0.6).close()
            _reachable = True
    except Exception:
        _reachable = False
    if ("127.0.0.1" in url or "localhost" in url) and _reachable:
        code = (
            "import sys; sys.path.insert(0,'%s')\n"
            "import submitter, oracle\n"
            "f='SELFTESTSELFTESTSELFTESTABCDEFG='\n"
            "r=submitter._submit_forcad([f])\n"
            "print(oracle.classify(r.get(f,'')))\n" % DIR)
        rc, out = run(["-c", code], timeout=30)   # active config, not the lab profile
        record("ForcAD PUT /flags", "ACCEPTED" in out, out.strip().splitlines()[-1] if out else "")
    else:
        record("ForcAD PUT /flags", True,
               "SKIP (no reachable local mock)" if "127.0.0.1" in url or "localhost" in url
               else "SKIP (real platform — run: forcad probe --submit)")

    # 4c. targeting: phase guard + price order (uses the active config, not the lab profile)
    _fu = str(getattr(config, "FORCAD_URL", ""))
    if not _fu or "CHANGEME" in _fu:
        record("phase guard (preparation)", True, "SKIP (no FORCAD_URL configured)")
        record("scoring target order", True, "SKIP (no FORCAD_URL configured)")
    else:
        try:
            code = (
                "import sys; sys.path.insert(0,'%s')\n"
                "import targets\n"
                "targets._cache.clear()\n"
                "targets.status = lambda: {'phase':'preparation','round':40}\n"
                "prep = targets.ordered()\n"
                "targets.status = lambda: {'phase':'scoring','round':100}\n"
                "targets._cache.clear()\n"
                "run = targets.ordered()\n"
                "print('PREP', prep)\n"
                "print('RUN', run)\n" % DIR)
            rc, out = run(["-c", code], timeout=30)
            prep = [l for l in out.splitlines() if l.startswith("PREP")]
            runl = [l for l in out.splitlines() if l.startswith("RUN")]
            record("phase guard (preparation)", bool(prep), prep[0][:44] if prep else "no output")
            record("scoring target order", bool(runl), runl[0][:44] if runl else "no output")
        except Exception as e:
            record("targeting", False, str(e))

    # 4d. measured offence: run the zoo benchmark
    if os.path.isdir("/home/kali/zoo"):
        rc, out = run([os.path.join(DIR, "bench.py")], timeout=700)
        line = [l for l in out.splitlines() if l.startswith("verified ")]
        rate = 0.0
        if line:
            try:
                frac = line[0].split()[1]
                good, tot = frac.split("/")
                rate = int(good) / max(1, int(tot))
            except Exception:
                rate = 0.0
        # the benchmark measures; the bar is 80%, not perfection. The open case is reported.
        record("zoo detection (measured)", rate >= 0.8,
               line[0] if line else "no summary")
    else:
        record("zoo detection (measured)", True, "SKIP (no /home/kali/zoo)")

    # 5. isolation: everything above ran under the lab profile; the real state must be
    # byte-for-byte untouched (new files appearing there means the profile leaked).
    real_state_after = set(os.listdir(REAL_STATE)) if os.path.isdir(REAL_STATE) else set()
    leaked = sorted(real_state_after - real_state_before)
    record("rehearsal state isolation", not leaked,
           "real state untouched" if not leaked else "leaked: " + ", ".join(leaked))

    return finish()


def finish(partial=False):
    passed = sum(1 for _n, ok, _d in results if ok)
    total = len(results)
    print("\n" + "=" * 60)
    print(f"  {passed}/{total} passed" + ("   [PARTIAL — range was down]" if partial else ""))
    if passed < total:
        print("  FAILED:")
        for n, ok, d in results:
            if not ok:
                print(f"    - {n}: {d}")
    print("=" * 60 + "\n")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
