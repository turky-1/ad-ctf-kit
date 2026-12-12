#!/usr/bin/env python3
"""
drill_patch.py — patching under fire.

Every service in the zoo kept its bug. That is not what an event looks like: after the first
steal, a real team patches. The question this drill answers is the one that decides placement —
*after the enemy fixes the bug, how fast does the kit have a working exploit again?*

    drill_patch.py --root /home/kali/range/shop --at 127.0.0.1:5001

  1. baseline: prove an exploit works (hunt auto -> emitted module returns the flag)
  2. the enemy patches: patch.py --apply, naive payload must now fail
  3. recovery: mutate the module, fire every variant, time until a flag comes back
  4. revert, so the range is usable afterwards

Deterministic. Reports wall-clock seconds, not impressions.
"""
import os, sys, time, json, glob, socket, subprocess, tempfile, argparse

DIR = os.path.dirname(os.path.realpath(__file__))
PY = sys.executable
sys.path.insert(0, DIR)
import cfg

FLAG_RE = __import__("re").compile(cfg.config.FLAG_REGEX)


def run(args, timeout=180, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        r = subprocess.run([PY] + args, cwd=DIR, capture_output=True, text=True,
                           timeout=timeout, env=e)
        return (r.stdout or "") + (r.stderr or ""), r.returncode
    except subprocess.TimeoutExpired:
        return "TIMEOUT", 124


def modules_return_flag(outdir, port, flag=None):
    """A module counts only if it returns THIS service's flag. Anything else is another
    service's module answering on another port — a false recovery (found the hard way)."""
    hits = []
    for m in sorted(glob.glob(os.path.join(outdir, "*.py"))):
        try:
            r = subprocess.run([PY, "-I", m, "127.0.0.1"], capture_output=True, text=True,
                               timeout=20)
        except Exception:
            continue
        out = r.stdout or ""
        if flag:
            if flag in out:
                hits.append(os.path.basename(m))
        elif FLAG_RE.search(out):
            hits.append(os.path.basename(m))
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="/home/kali/range/shop")
    ap.add_argument("--at", default="127.0.0.1:5001")
    ap.add_argument("--out", default=os.path.join(DIR, "exploits"))
    a = ap.parse_args()
    host, _, port = a.at.partition(":")
    env = {"AD_CONFIG_PATH": "/home/kali/range/lab_config.py"}

    def shop_flag():
        for name in ("flag.txt", "admin/flag.txt"):
            try:
                return open(os.path.join(a.root, name)).read().strip()
            except Exception:
                continue
        return None

    print(f"[drill] target {a.root} at {a.at}")

    # 1. baseline
    t0 = time.time()
    outdir = tempfile.mkdtemp(prefix="drill-")
    out, _ = run(["hunt.py", "auto", a.root, "--at", a.at, "--out", outdir], env=env)
    flag = shop_flag()
    baseline_hits = modules_return_flag(outdir, port, flag)
    t_baseline = time.time() - t0
    print(f"[drill] baseline: {len(baseline_hits)} working module(s) in {t_baseline:.1f}s")
    if not baseline_hits:
        print("[drill] no baseline exploit — nothing to defend against; aborting")
        return 1

    # 2. the enemy patches
    # the service is a running process: a patched FILE does nothing until it restarts
    fuser = subprocess.run(["bash", "-lc", f"fuser -k {port}/tcp 2>/dev/null || true"],
                           capture_output=True)
    restart = (f"cd {os.path.dirname(a.root)} && nohup python3 {os.path.basename(a.root)}/app.py "
               f">/dev/null 2>&1 &")
    out, _ = run(["patch.py", a.root, "--apply", "--at", a.at, "--restart", restart], env=env)
    for _ in range(30):
        try:
            socket.create_connection(("127.0.0.1", int(port)), timeout=1).close()
            break
        except Exception:
            time.sleep(0.3)
    after_patch = modules_return_flag(outdir, port, flag)
    patched_ok = not after_patch
    print(f"[drill] patched: {'yes' if patched_ok else 'NO — the naive exploit still works'}"
          f"  ({len(after_patch)} module(s) still landing)")
    if not patched_ok:
        run(["patch.py", a.root, "--revert"], env=env)
        return 1

    # 3. recovery: mutation against the patched service
    t1 = time.time()
    recovered = []
    for m in glob.glob(os.path.join(outdir, "*.py")):
        out, _ = run(["mutate.py", m, "--at", host, "--port", port, "--out", a.out], env=env)
        recovered = modules_return_flag(a.out, port, flag)
        if recovered:
            break
    t_recover = time.time() - t1
    print(f"[drill] recovery: {'YES in %.1fs' % t_recover if recovered else 'NO after %.1fs' % t_recover}"
          f"  ({', '.join(recovered[:2]) or 'no module'})")

    # 4. revert
    run(["patch.py", a.root, "--revert"], env=env)
    subprocess.run(["bash", "-lc", f"fuser -k {port}/tcp 2>/dev/null || true"], capture_output=True)
    subprocess.Popen(["bash", "-lc", restart], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    time.sleep(2.0)
    back = modules_return_flag(outdir, port, flag)
    print(f"[drill] reverted: baseline exploit works again: {'yes' if back else 'NO'}")

    verdict = {"baseline_s": round(t_baseline, 1), "patched": patched_ok,
               "recovered": bool(recovered), "recovery_s": round(t_recover, 1),
               "reverted_ok": bool(back)}
    print(json.dumps(verdict))
    return 0 if recovered else 2


if __name__ == "__main__":
    sys.exit(main())
