#!/usr/bin/env python3
"""
autopilot.py — ONE process, the whole event, nobody watching.

You have zero A/D experience and the game is fully autonomous. That means the operator
interface has to be a single command, and the thing has to keep itself running for two days
without a human noticing anything. That is this file.

It owns the whole game-day loop:
  • refuses to start on a config that would attack your own team or defend nothing
  • backup -> harden (scan only) -> validate (self-oracle) -> calibrate the verdict parser
  • supervises the watchdog and the sniffer, restarting either one if it dies (with a budget)
  • runs the tick loop in-process: fire every proven module at every enemy, submit on capture
  • re-validates every 15 min so a module you add at T+2h gets proof and joins the tick
  • writes state/STATUS.txt — the only file you need to read

    python3 autopilot.py                # run the event (nohup it, or let it hold the tty)
    python3 autopilot.py status         # are we winning? (reads STATUS.txt, no side effects)
    python3 autopilot.py stop           # graceful stop of everything
    python3 autopilot.py selftest       # sanity + supervisor check, no game traffic
    python3 autopilot.py --ticks 1      # one tick and exit (for a dry run)

Kill switch: touch ad/STOP (same as every other module). Ctrl-C is graceful.
"""
import os, sys, re, json, time, signal, subprocess, importlib.util

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)

import cfg
config = cfg.config
import store, farm, oracle

STOP    = os.path.join(DIR, "STOP")
LOGDIR  = os.path.join(DIR, "logs")
STATEF  = cfg.STATE_DIR
STATUS  = os.path.join(STATEF, "STATUS.txt")
CHILDREN = {}
_running = {"on": True}


def _say(msg):
    print(f"[auto] {msg}", flush=True)


# ── config gate ─────────────────────────────────────────────────────────────
def sanity():
    """Everything that, if wrong, silently costs the whole event."""
    bad = []
    teams = list(getattr(config, "TEAM_IDS", []) or [])
    if not teams:
        bad.append("TEAM_IDS is empty — there is nobody to attack")
    if getattr(config, "MY_TEAM_ID", None) not in teams:
        bad.append(f"MY_TEAM_ID={getattr(config,'MY_TEAM_ID',None)} is not in TEAM_IDS — "
                   f"you would attack yourself and submit your own flags")
    if not config.enemy_ips():
        bad.append("enemy_ips() is empty after skipping MY_TEAM_ID")
    try:
        re.compile(config.FLAG_REGEX)
    except Exception as e:
        bad.append(f"FLAG_REGEX does not compile: {e}")
    s = getattr(config, "SUBMIT", {}) or {}
    if s.get("protocol") not in ("tcp", "http", "forcad"):
        bad.append("SUBMIT.protocol must be 'tcp' or 'http'")
    elif s.get("protocol") == "tcp" and not s.get("port"):
        bad.append("SUBMIT.port is unset")
    elif s.get("protocol") == "http" and not s.get("http_url"):
        bad.append("SUBMIT.http_url is unset")
    elif s.get("protocol") == "forcad":
        if not str(getattr(config, "FORCAD_URL", "")).startswith("http"):
            bad.append("FORCAD_URL is unset (ForcAD submission)")
        if "CHANGEME" in str(getattr(config, "FORCAD_TOKEN", "")):
            bad.append("FORCAD_TOKEN is unset (X-Team-Token)")
    if not getattr(config, "SERVICES", []):
        bad.append("SERVICES is empty — nothing to defend and the sniffer has no filter")
    return bad


# ── children ────────────────────────────────────────────────────────────────
def start_child(name, args):
    """(Re)start one supervised child. Restart history and the DEGRADED flag survive, or the
    budget resets on every restart and a crash-looping child restarts forever."""
    old = CHILDREN.get(name, {})
    os.makedirs(LOGDIR, exist_ok=True)
    fh = open(os.path.join(LOGDIR, f"{name}.log"), "a", buffering=1)
    p = subprocess.Popen([sys.executable] + args, cwd=DIR,
                         stdout=fh, stderr=subprocess.STDOUT)
    CHILDREN[name] = {"p": p, "args": args,
                      "restarts": list(old.get("restarts", [])),
                      "dead": bool(old.get("dead", False)),
                      "since": time.time()}
    _say(f"started {name} (pid {p.pid})")


def supervise():
    for name, c in list(CHILDREN.items()):
        if c["dead"] or c["p"].poll() is None:
            continue
        now = time.time()
        c["restarts"] = [t for t in c["restarts"] if now - t < 900]
        if len(c["restarts"]) >= 5:
            c["dead"] = True
            _say(f"{name} died 5x in 15min — marking DEGRADED, no more restarts")
            continue
        c["restarts"].append(now)
        _say(f"{name} exited rc={c['p'].returncode} — restarting "
             f"({len(c['restarts'])}/5 in 15min)")
        start_child(name, c["args"])


def stop_children():
    for name, c in CHILDREN.items():
        try:
            c["p"].terminate()
        except Exception:
            pass
    time.sleep(0.5)
    for name, c in CHILDREN.items():
        try:
            c["p"].kill()
        except Exception:
            pass


# ── phases ──────────────────────────────────────────────────────────────────
def run_validate(quiet=False):
    cmd = [sys.executable, os.path.join(DIR, "validate.py")]
    r = subprocess.run(cmd, cwd=DIR, capture_output=True, text=True)
    lines = [l for l in (r.stdout or "").splitlines() if l.strip()]
    summary = next((l for l in reversed(lines) if "proven" in l or "GATE" in l), "")
    _say(f"validate: {summary.strip() or 'no output'}")
    return r.returncode


def calibrate():
    """Submit one known-own flag to learn this gameserver's reject wording."""
    if not getattr(config, "CALIBRATE_ON_START", True):
        return
    try:
        with open(os.path.join(STATEF, "own_flags.json")) as f:
            own = json.load(f).get("flags") or []
    except Exception:
        _say("calibration skipped: no state/own_flags.json (run validate.py first)")
        return
    if not own:
        _say("calibration skipped: no own flags sampled")
        return
    d = oracle.calibrate(own[0])
    if d and d.get("norm"):
        _say(f"verdict calibration: reject wording = {d['raw']!r}")
        _say("any future reply that matches it is counted REJECTED, not ACCEPTED")
    else:
        _say(f"verdict calibration failed ({d}) — the first real reply is still authoritative")


def boot():
    if os.path.exists(STOP):
        os.remove(STOP)
    _say(f"profile: {cfg.PROFILE}  ({cfg.PATH})")
    _say(f"config: {config.SUBMIT.get('protocol')} submit, "
         f"{len(config.enemy_ips())} enemies, tick {config.TICK_SECONDS}s, "
         f"{len(config.SERVICES)} service(s) defended")
    problems = sanity()
    if problems:
        _say("REFUSING TO START — these kill the event silently:")
        for p in problems:
            print(f"        ✗ {p}")
        return False

    real_harden = bool(getattr(config, "AUTOPILOT_HARDEN_FIX", False))
    _say("backup: snapshotting service files")
    subprocess.run([sys.executable, os.path.join(DIR, "watchdog.py"), "backup"], cwd=DIR)
    _say("sentinel: hashing code/data + tar baseline (truth-layer T-0 manifest)")
    subprocess.run([sys.executable, os.path.join(DIR, "sentinel.py"), "manifest"], cwd=DIR)
    _say(f"harden: {'scan + auto-fix' if real_harden else 'scan only (safe)'}")
    subprocess.run([sys.executable, os.path.join(DIR, "harden.py")]
                   + ([] if real_harden else ["--scan"]), cwd=DIR)

    run_validate()
    calibrate()

    if config.SERVICES:
        start_child("watchdog", ["watchdog.py", "run"])      # fast dumb liveness (restart)
        start_child("sentinel", ["sentinel.py", "run"])      # truth layer: checker-reads-flag + heal
    else:
        _say("watchdog/sentinel not started (no SERVICES)")

    if os.geteuid() == 0:
        start_child("replay", ["replay.py", "run"])
    else:
        _say("replay needs root for packet capture — run this entire autopilot with sudo")
    return True


# ── status ──────────────────────────────────────────────────────────────────
def snapshot(note=""):
    total, d = store.stats()
    sc = oracle.scores()
    best = max(sc.items(), key=lambda kv: kv[1][2]) if sc else None
    val_age = "never"
    try:
        with open(os.path.join(STATEF, "validation.json")) as f:
            v = json.load(f)
        ok = sum(1 for r in v.get("results", {}).values() if r.get("status") == "OK")
        val_age = f"{ok}/{len(v.get('results',{}))} proven, {(time.time()-v.get('when',0))/60:.0f}m ago"
    except Exception:
        pass
    kids = ", ".join(f"{n}={'DEGRADED' if c['dead'] else ('RUN' if c['p'].poll() is None else 'DEAD')}"
                     for n, c in CHILDREN.items()) or "none"
    lines = [
        f"A/D AUTOPILOT — {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        f"ACCEPTED   {d['ACCEPTED']:>6}      (this is the score)",
        f"queued     {d['NEW']:>6}",
        f"rejected   {d['REJECTED']:>6}   dup {d['DUP']}   error {d['ERROR']}   expired {d['EXPIRED']}",
        f"total seen {total:>6}",
        "",
        f"best module  {best[0] + ' (' + str(best[1][0]) + '/' + str(best[1][1]) + ')' if best else 'none yet'}",
        f"self-oracle  {val_age}",
        f"children     {kids}",
    ]
    if note:
        lines += ["", note]
    text = "\n".join(lines) + "\n"
    try:
        os.makedirs(STATEF, exist_ok=True)
        with open(STATUS, "w") as f:
            f.write(text)
    except Exception:
        pass
    return text


# ── main loop ───────────────────────────────────────────────────────────────
def loop(max_ticks=None):
    n = 0
    last_val = time.time()
    while _running["on"] and not os.path.exists(STOP):
        n += 1
        t0 = time.time()
        try:
            farm.tick(n)
        except Exception as e:
            _say(f"tick {n} error: {e}")
        supervise()
        text = snapshot()
        print("\n".join(text.splitlines()[:6]), flush=True)
        if time.time() - last_val >= getattr(config, "AUTOPILOT_REVALIDATE_S", 900):
            last_val = time.time()
            run_validate()
        every = int(getattr(config, "HEAL_EVERY_TICKS", 5) or 0)
        if every and n % every == 0:
            try:
                r = subprocess.run([sys.executable, os.path.join(DIR, "heal.py")],
                                   cwd=DIR, capture_output=True, text=True, timeout=300)
                for line in (r.stdout or "").splitlines():
                    t = line.strip()
                    if t.startswith(("[offense]", "[defense]", "[poison]", "heal:",
                                     "re-armed", "kept", "reverted", "restarted")):
                        _say("heal " + t)
            except Exception as e:
                _say(f"heal failed: {e}")
        if max_ticks and n >= max_ticks:
            break
        wait = max(1, config.TICK_SECONDS - (time.time() - t0))
        end = time.time() + wait
        while time.time() < end and _running["on"] and not os.path.exists(STOP):
            time.sleep(1)
    _say("stopped.")
    stop_children()
    snapshot("autopilot stopped.")


def _sigterm(signum, frame):
    _running["on"] = False
    _say(f"signal {signum} — shutting down cleanly")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "status":
        try:
            print(open(STATUS).read())
        except Exception:
            print("no status yet — autopilot has not run.")
        return 0
    if cmd == "stop":
        open(STOP, "w").close()
        _say("STOP set — every module exits on its next loop.")
        return 0
    if cmd == "selftest":
        print("sanity gate:")
        for p in (sanity() or ["clean"]):
            print(f"  {'✗' if p != 'clean' else '✓'} {p}")
        start_child("_probe", ["-c", "import time; time.sleep(0.2)"])
        time.sleep(1.2)
        supervise()
        alive = CHILDREN["_probe"]["p"].poll() is None or CHILDREN["_probe"]["restarts"]
        print(f"supervisor: {'✓ restarted a dead child' if CHILDREN['_probe']['restarts'] else '✗ no restart'}")
        stop_children(); CHILDREN.clear()
        print("\n" + snapshot("selftest"))
        return 0 if alive else 1

    signal.signal(signal.SIGINT, _sigterm)
    signal.signal(signal.SIGTERM, _sigterm)
    ticks = None
    if "--ticks" in sys.argv:
        i = sys.argv.index("--ticks")
        ticks = int(sys.argv[i + 1]) if len(sys.argv) > i + 1 else 1
    if not boot():
        return 3
    loop(max_ticks=ticks)
    return 0


if __name__ == "__main__":
    sys.exit(main())
