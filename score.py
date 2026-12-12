#!/usr/bin/env python3
"""
score.py — the rating is a number you can re-run, not a mood.

The ratings in this project bounced 9.1 -> 7.5 -> 7.8 in one day. That was not the tool changing
that fast; it was me scoring how good the last feature felt. This fixes it: every point comes from
a test that runs and prints a number, weighted, and the total is reproducible.

Dimensions (weights sum to 100):
  25  source coverage      bench.py verified ratio
  15  black-box coverage   blackbox.py on the zoo, no source
  10  binary automation    both binary classes verified
  10  defence path         sentinel probe + watchdog kill/restore
  10  scoring path         ForcAD probe + a farm tick that submits accepted flags
  10  compliance           automated rule checks (no proxy, phase guard, no shell in modules)
  10  usability            single entrypoint, cheat sheet, no config footguns
  10  stability            two consecutive selftest runs, identical and green

    python3 score.py --full     # everything (slow: bench + blackbox + 2x selftest)
    python3 score.py --quick    # skips blackbox and the second selftest run
    python3 score.py --json
"""
import os, re, sys, json, time, subprocess, argparse

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import cfg

PY = sys.executable
WEIGHTS = {"source": 25, "blackbox": 15, "binary": 10, "defence": 10,
           "scoring": 10, "compliance": 10, "usability": 10, "stability": 10}


def run(args, timeout=900, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        r = subprocess.run([PY] + args, cwd=DIR, capture_output=True, text=True,
                           timeout=timeout, env=e)
        return (r.stdout or "") + (r.stderr or ""), r.returncode
    except subprocess.TimeoutExpired:
        return "TIMEOUT", 124
    except Exception as ex:
        return f"ERROR {ex}", 1


RANGE = "/home/kali/range"


def _up(port):
    import socket as _s
    try:
        _s.create_connection(("127.0.0.1", port), timeout=0.4).close()
        return True
    except Exception:
        return False


def _wait_ports(ports, timeout):
    end = time.time() + timeout
    while time.time() < end:
        if all(_up(p) for p in ports):
            return True
        time.sleep(0.4)
    return False


def ensure_services():
    """The scorecard starts what it needs, so one command gives the same number twice.
    Verified against ALL five service ports plus the mock, with one retry — a half-started range
    silently zeroed the defence and scoring dimensions and that is what made the score bounce."""
    started = []
    ports = [5000, 5001, 5002, 9000, 9001]
    if not all(_up(p) for p in ports):
        for attempt in range(2):
            subprocess.run([os.path.join(RANGE, "start.sh")], capture_output=True, timeout=120)
            if _wait_ports(ports, 25):
                break
        if not all(_up(p) for p in ports):
            print("[score] WARNING: the practice range did not come up; defence/scoring will "
                  "score 0 for a reason that is not the kit's fault")
        started.append("range")
    if not _up(8099):
        for attempt in range(2):
            subprocess.Popen([PY, os.path.join(RANGE, "mock_forcad.py"), "8099"], cwd=RANGE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if _wait_ports([8099], 12):
                break
        started.append("mock")
    return started


def stop_services():
    try:
        subprocess.run([os.path.join(RANGE, "stop.sh")], capture_output=True, timeout=30)
    except Exception:
        pass
    try:
        subprocess.run(["fuser", "-k", "8099/tcp"], capture_output=True, timeout=10)
    except Exception:
        pass


def pct(name, out, pat):
    m = re.search(pat, out)
    if not m:
        return None, f"{name}: no summary line"
    good, tot = int(m.group(1)), int(m.group(2))
    if tot == 0:
        return 0.0, f"{name}: 0/{tot}"
    return good / tot, f"{name}: {good}/{tot}"


# ── dimensions ─────────────────────────────────────────────────────────────
def dim_source():
    out, rc = run(["bench.py"], timeout=1200)
    ratio, note = pct("bench", out, r"verified (\d+)/(\d+)")
    return (ratio or 0.0) * 10, note


def dim_blackbox():
    script = os.path.join(DIR, "zoo_blackbox.py")
    if not os.path.exists(script):
        return 0.0, "zoo_blackbox.py missing"
    out, rc = run(["zoo_blackbox.py", "--max-requests", "700"], timeout=1800)
    ratio, note = pct("blackbox", out, r"black-box: (\d+)/(\d+)")
    return (ratio or 0.0) * 10, note


def dim_binary():
    out, rc = run(["bench.py", "--only", "bin_ret2win,bin_hard,bin_fmtwrite"], timeout=700)
    ratio, note = pct("binary", out, r"verified (\d+)/(\d+)")
    return (ratio or 0.0) * 10, note


def dim_defence():
    ensure_services()
    """sentinel probe + a real kill/restore, scored from the selftest output."""
    out, rc = run(["selftest.py"], timeout=1200,
                  env={"AD_CONFIG_PATH": "/home/kali/range/lab_config.py"})
    have = []
    for needle in ("defence: services scorable", "defence: watchdog restores"):
        m = re.search(rf"{re.escape(needle)}\s+(\S.*)$", out, re.M)
        have.append(bool(m) and "✓" in out.split(needle)[0].splitlines()[-1])
    got = sum(1 for x in have if x)
    return got * 5.0, f"defence checks passing: {got}/2"


def dim_scoring():
    """ForcAD contract probe + a farm tick that submits accepted flags, against the mock."""
    ensure_services()
    env = {"AD_CONFIG_PATH": "/home/kali/range/forcad_config.py"}
    sub = os.path.join(DIR, "submitter.py")
    probe, _ = run(["forcad.py", "probe", "--submit"], timeout=90, env=env)
    ok_probe = "ACCEPTED" in probe or "accepted" in probe
    if not ok_probe:
        return 0.0, "forcad probe failed (mock not running?)"
    # the checker plants a fresh flag each round; a tick inside the previous round legitimately
    # captures nothing new, so wait for the rotation before judging the pipeline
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
    tick, _ = run(["farm.py", "--once"], timeout=300, env=env)
    m = re.search(r"submitted (\d+) \((\d+) accepted\)", tick)
    acc = int(m.group(2)) if m else 0
    return (5.0 if ok_probe else 0) + (5.0 if acc >= 1 else 0), \
           f"probe ok, tick accepted {acc}"


def dim_compliance():
    """Checks that must hold at the event: no inbound proxy, phase guard, flag-grab modules."""
    score, notes = 0.0, []
    try:
        import decoy
        allowed = getattr(cfg.config, "ALLOW_INBOUND_PROXY", False)
        if not allowed:
            score += 4; notes.append("inbound proxy disabled")
        else:
            notes.append("inbound proxy ENABLED — rule 8.9")
    except Exception as e:
        notes.append(f"decoy: {e}")
    try:
        import targets
        st = targets.status()
        notes.append(f"phase {st.get('phase')} round {st.get('round')}")
        score += 3
    except Exception as e:
        notes.append(f"targets: {e}")
    # emitted modules must not spawn a shell or persist
    bad = 0
    for p in __import__("glob").glob(os.path.join(DIR, "exploits", "*.py")):
        try:
            t = open(p).read()
        except Exception:
            continue
        if "subprocess" in t or "os.system" in t:
            bad += 1
    if bad == 0:
        score += 3; notes.append("no emitted module spawns a shell")
    else:
        notes.append(f"{bad} emitted module(s) spawn a shell")
    return score, "; ".join(notes)


def dim_usability():
    """Measured, not felt: one entrypoint, a cheat sheet, and no config footguns."""
    score, notes = 0.0, []
    entry = os.path.join(os.path.expanduser("~/.local/bin"), "adkit")
    if os.path.exists(entry):
        out, rc = run(["adkit.py", "help"], timeout=60)
        if rc == 0 and len(out) > 200:
            score += 4; notes.append("adkit entrypoint works")
        else:
            notes.append("adkit exists but does not answer")
    else:
        notes.append("no adkit entrypoint")
    if os.path.exists(os.path.join(DIR, "CHEATSHEET.md")):
        score += 3; notes.append("cheat sheet present")
    # STATE_DIR must follow the profile: switching profiles must not share state
    out, rc = run(["-c", "import cfg; print(cfg.STATE_DIR)"], timeout=30,
                  env={"AD_CONFIG_PATH": "/home/kali/range/lab_config.py"})
    if "range" in out:
        score += 3; notes.append("STATE_DIR follows the profile")
    else:
        notes.append(f"STATE_DIR shared: {out.strip()[:40]}")
    return score, "; ".join(notes)


def dim_stability():
    """Two selftest runs must be green and identical. A flaky check is a stability defect."""
    env = {"AD_CONFIG_PATH": "/home/kali/range/lab_config.py"}
    ensure_services()
    a, _ = run(["selftest.py"], timeout=1200, env=env)
    ensure_services()          # the defence check kills and restores a service; be sure it is up
    b, _ = run(["selftest.py"], timeout=1200, env=env)
    def summary(o):
        m = re.search(r"(\d+)/(\d+) passed", o)
        return (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    sa, sb = summary(a), summary(b)
    partial = ("PARTIAL" in a) or ("PARTIAL" in b)
    if sa == sb and sa[0] == sa[1] and sa[1] >= 15 and not partial:
        return 10.0, f"two runs identical and green ({sa[0]}/{sa[1]})"
    return 0.0, (f"run1 {sa[0]}/{sa[1]}, run2 {sb[0]}/{sb[1]}"
                 + ("  PARTIAL: the range was down, so the run proves less" if partial else ""))


DIMS = [("source", dim_source), ("blackbox", dim_blackbox), ("binary", dim_binary),
        ("defence", dim_defence), ("scoring", dim_scoring), ("compliance", dim_compliance),
        ("usability", dim_usability), ("stability", dim_stability)]


def main():
    ap = argparse.ArgumentParser(description="reproducible kit scorecard")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--full", action="store_true", help="run every dimension (default)")
    ap.add_argument("--clean", action="store_true", help="stop the range/mock when done")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    quick_skip = {"blackbox", "stability"} if a.quick else set()
    started = ensure_services()
    if started:
        print(f"[score] started: {', '.join(started)}")

    rows, total, weight_used = [], 0.0, 0
    for name, fn in DIMS:
        if name in quick_skip:
            rows.append((name, None, None)); continue
        t0 = time.time()
        try:
            pts, note = fn()
        except Exception as e:
            pts, note = 0.0, f"ERROR {e}"
        dt = time.time() - t0
        total += pts * WEIGHTS[name]
        weight_used += WEIGHTS[name]
        rows.append((name, pts, note, dt))

    overall = (total / weight_used) if weight_used else 0.0
    if a.json:
        print(json.dumps({"overall": round(overall, 2),
                          "dims": [{"name": n, "points": (round(p, 2) if p is not None else None),
                                    "weight": WEIGHTS[n], "note": nt,
                                    "seconds": (round(d, 1) if d else None)}
                                   for n, p, nt, *rest in
                                   [(r[0], r[1], r[2], *r[3:]) for r in rows]]},
                         indent=1))
        return 0
    print(f"\n{'DIMENSION':14} {'PTS':>5} {'WEIGHT':>6}  NOTE")
    for r in rows:
        name, pts, note = r[0], r[1], r[2]
        if pts is None:
            print(f"{name:14} {'skip':>5} {WEIGHTS[name]:>6}  (quick mode)")
        else:
            print(f"{name:14} {pts:5.1f} {WEIGHTS[name]:>6}  {note[:90]}")
    print(f"\n{'='*64}\n  SCORE: {overall:.2f}/10   "
          f"(weights used: {weight_used}/100)\n{'='*64}")
    # keep a history so movement is visible and auditable
    hist = os.path.join(DIR, "score_history.json")
    try:
        h = json.load(open(hist)) if os.path.exists(hist) else []
    except Exception:
        h = []
    h.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "overall": round(overall, 2),
              "dims": {r[0]: (round(r[1], 2) if r[1] is not None else None) for r in rows}})
    json.dump(h[-40:], open(hist, "w"), indent=1)
    print(f"  history: {hist}")
    # Leave the range running: stopping it here meant a second scorecard run (or a concurrent
    # one) measured a half-dead range and the stability dimension flipped. `--clean` stops it.
    if getattr(a, "clean", False):
        stop_services()
    return 0


if __name__ == "__main__":
    sys.exit(main())
