#!/usr/bin/env python3
"""
adkit — one way in for a tired operator at T+0.

Thirty-six tools is a liability at 09:00 with a clock running. Everything that matters in the
first ten minutes is reachable from here, in the order you actually need it, with the failure
messages saying what to do instead of dumping a traceback.

    adkit                 # what to do right now, based on what is configured
    adkit probe           # does the real ForcAD contract match the mock?  (run this FIRST)
    adkit status          # platform phase, round, teams
    adkit test            # is the kit itself intact?  (quick selftest)
    adkit start           # scan -> auto -> validate -> first tick, on the real targets
    adkit event           # autopilot: the whole event, hands off
    adkit score           # the reproducible scorecard (quick)
    adkit range           # practice range: start, drill, stop
    adkit repl            # interactive console (same thing as `ad`)
    adkit help            # this text
"""
import os, sys, subprocess, shutil

DIR = os.path.dirname(os.path.realpath(__file__))
PY = sys.executable


def _cfg():
    sys.path.insert(0, DIR)
    import cfg
    return cfg


def say(msg):
    print(f"\n\033[1m{msg}\033[0m")


def run(args, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    return subprocess.call([PY] + args, cwd=DIR, env=e)


def configured():
    try:
        c = _cfg()
        url = str(getattr(c.config, "FORCAD_URL", "") or "")
        tok = str(getattr(c.config, "FORCAD_TOKEN", "") or "")
        return url and "CHANGEME" not in url, url, tok
    except SystemExit:
        return False, "", ""


def cmd_help():
    print(__doc__)


def cmd_advice():
    ok, url, tok = configured()
    if not ok:
        say("ForcAD is not configured yet")
        print("  Edit config.py: FORCAD_URL and FORCAD_TOKEN (the platform gives you both).")
        print("  Until then you can rehearse against the practice range:")
        print("      adkit range start   ->   adkit start   (lab profile)")
        print("\n  Order at T+0: probe -> status -> test -> start -> event")
        return 0
    say(f"ForcAD configured: {url}")
    print("  Next step, in order:")
    print("    1. adkit probe     verify the real contract (submit/parse/limits)")
    print("    2. adkit status    phase + round; before round 61 only the NPC is fair game")
    print("    3. adkit test      quick selftest; if it fails, fix the kit before firing")
    print("    4. adkit start     scan -> auto -> validate -> first tick")
    print("    5. adkit event     autopilot for the rest of the event")
    return 0


def cmd_probe():
    ok, url, tok = configured()
    if not ok:
        print("no FORCAD_URL configured — set it in config.py first."); return 2
    return run(["forcad.py", "probe", "--submit"])


def cmd_status():
    return run(["forcad.py", "status"])


def cmd_test():
    return run(["selftest.py", "--quick"])


def cmd_start():
    return run(["gameday.py"])


def cmd_event():
    print("starting autopilot — Ctrl-C to stop. It heals, revalidates and submits on its own.")
    return run(["autopilot.py"])


def cmd_score():
    return run(["score.py", "--quick"])


def cmd_repl():
    ad = os.path.expanduser("~/.local/bin/ad")
    if os.path.exists(ad):
        return subprocess.call([ad])
    return run(["adconsole.py"])


def cmd_range():
    script = "/home/kali/range/go.sh"
    if not os.path.exists(script):
        print("practice range not found at /home/kali/range"); return 2
    return subprocess.call([script] + sys.argv[2:])


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "advice"
    table = {"advice": cmd_advice, "help": cmd_help, "-h": cmd_help, "--help": cmd_help,
             "probe": cmd_probe, "status": cmd_status, "test": cmd_test,
             "start": cmd_start, "event": cmd_event, "score": cmd_score,
             "range": cmd_range, "repl": cmd_repl}
    fn = table.get(cmd)
    if not fn:
        print(f"unknown command {cmd!r}\n")
        print(__doc__)
        return 2
    return fn()


if __name__ == "__main__":
    sys.exit(main())
