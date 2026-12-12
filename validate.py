#!/usr/bin/env python3
"""
validate.py — SELF-ORACLE: prove every exploit against your OWN vulnbox before the game.

You defend the exact services you attack. Your vulnbox holds a live, format-correct flag
right now. So: an exploit that can pull a flag out of YOUR box can pull one out of an
enemy's — and one that cannot is a dead module you would otherwise spend the whole event
firing at nine teams while the farm reports "0 captured" and nobody knows why.

    python3 validate.py                # fire every exploits/*.py at config.MY_VULNBOX
    python3 validate.py --against IP   # validate against a lab box
    python3 validate.py --timeout 8 --jobs 8
    python3 validate.py --gate         # exit 1 unless >=1 exploit landed (pre-game go/no-go)
    python3 validate.py --show         # print the last run, change nothing

Writes state/validation.json. farm.py reads it: with config.VALIDATE_GATE on, a module that
validated as EMPTY/ERROR/TIMEOUT is skipped instead of burning a tick.

The flags this prints are YOUR OWN — the gameserver rejects them. Never submit them, and
never let them reach the store. This module deliberately does not import store or submitter.
"""
import os, sys, re, json, time, glob, argparse, subprocess
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import cfg
config = cfg.config

DIR   = os.path.dirname(os.path.realpath(__file__))
STATE = cfg.STATE_DIR
OUT   = os.path.join(STATE, "validation.json")
FLAG_RE = re.compile(config.FLAG_REGEX)


def exploits():
    """Same contract the farm uses: every non-underscore .py in exploits/."""
    return [p for p in sorted(glob.glob(os.path.join(DIR, "exploits", "*.py")))
            if not os.path.basename(p).startswith("_")]


def run_one(path, target, timeout):
    name = os.path.basename(path)
    t0 = time.time()
    cmd = [sys.executable, "-I", path, target]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           cwd=os.path.join(DIR, "exploits"))
        ms = int((time.time() - t0) * 1000)
        flags = FLAG_RE.findall(r.stdout or "")
        if flags:
            status = "OK"
        elif r.returncode != 0:
            status = "ERROR"
        else:
            status = "EMPTY"
        tail = (r.stderr or "").strip().splitlines()
        return {"name": name, "status": status, "flags": len(flags), "ms": ms,
                "sample": flags[:3],
                "rc": r.returncode, "err": tail[-1][:160] if tail else "",
                "at": time.strftime("%Y-%m-%d %H:%M:%S")}
    except subprocess.TimeoutExpired:
        return {"name": name, "status": "TIMEOUT", "flags": 0, "sample": [],
                "ms": int((time.time() - t0) * 1000), "rc": -1, "err": f"no result in {timeout}s",
                "at": time.strftime("%Y-%m-%d %H:%M:%S")}
    except Exception as e:
        return {"name": name, "status": "ERROR", "flags": 0, "sample": [], "ms": 0, "rc": -1,
                "err": f"{type(e).__name__}: {e}"[:160],
                "at": time.strftime("%Y-%m-%d %H:%M:%S")}


def main(argv=None):
    ap = argparse.ArgumentParser(description="prove exploits against your own vulnbox")
    ap.add_argument("--against", default=None, help="target IP (default: config.MY_VULNBOX)")
    ap.add_argument("--timeout", type=float, default=float(config.EXPLOIT_TIMEOUT))
    ap.add_argument("--jobs", type=int, default=min(8, config.MAX_PARALLEL or 8))
    ap.add_argument("--gate", action="store_true", help="exit 1 unless >=1 exploit landed")
    ap.add_argument("--show", action="store_true", help="print last results, run nothing")
    ap.add_argument("--json", action="store_true", help="machine output")
    args = ap.parse_args(argv)

    target = args.against or config.MY_VULNBOX

    if args.show:
        try:
            with open(OUT) as f:
                prev = json.load(f)
        except Exception:
            print("no prior validation — run: python3 validate.py")
            return 2
        _print(prev, target)
        return 0

    mods = exploits()
    if not mods:
        print("[validate] no exploits in exploits/ — nothing to prove.")
        return 1

    print(f"[validate] {len(mods)} module(s) -> {target}  (timeout {args.timeout}s, jobs {args.jobs})")
    print(f"[validate] these flags are YOUR OWN. Do not submit them.\n")

    results = {}
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
        futs = {ex.submit(run_one, m, target, args.timeout): m for m in mods}
        for fut in futs:
            pass
        for path, res in ((futs[f], f.result()) for f in futs):
            results[res["name"]] = res

    ok = [r for r in results.values() if r["status"] == "OK"]
    if args.json:
        print(json.dumps({"target": target, "results": results}, indent=2))
    else:
        _print({"target": target, "results": results}, target)

    os.makedirs(STATE, exist_ok=True)
    samples = sorted({f for r in results.values() for f in r.get("sample", [])})[:20]
    if samples:
        with open(os.path.join(STATE, "own_flags.json"), "w") as f:
            json.dump({"when": int(time.time()), "flags": samples}, f, indent=2)
    tmp = OUT + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"target": target, "when": int(time.time()),
                   "results": results}, f, indent=2)
    os.replace(tmp, OUT)

    if samples:
        print(f"\n[validate] saved {len(samples)} of YOUR OWN flag(s) to {os.path.relpath(os.path.join(STATE, 'own_flags.json'))}")
        print("[validate] autopilot uses one to learn the gameserver's reject wording.")
    if args.gate and not ok:
        print("\n[validate] GATE FAILED — no module pulled a flag out of your own box.")
        print("[validate] every exploit you fire at enemies today is currently a guess.")
        return 1
    return 0


def _print(payload, target):
    res = payload.get("results", {})
    when = payload.get("when")
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when)) if when else "?"
    print(f"target {target or payload.get('target')}   ({stamp})")
    print(f"{'STATUS':8} {'FLAGS':>5} {'MS':>7}  MODULE")
    for name in sorted(res):
        r = res[name]
        line = f"{r['status']:8} {r['flags']:>5} {r['ms']:>7}  {name}"
        if r.get("err") and r["status"] != "OK":
            line += f"   ({r['err']})"
        print(line)
    ok = sum(1 for r in res.values() if r["status"] == "OK")
    print(f"\n{ok}/{len(res)} modules proven against your own box.")
    if ok == 0:
        print("A module that cannot steal from YOU cannot steal from them. Fix it before the game.")


if __name__ == "__main__":
    sys.exit(main())
