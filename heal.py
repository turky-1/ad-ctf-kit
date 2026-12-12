#!/usr/bin/env python3
"""
heal.py — the loops that run themselves, so an unskilled operator cannot lose by accident.

Three loops, no judgement required:

  OFFENSE   a module that keeps firing and keeps coming back empty has probably been patched
            out from under you. Mutate it against that enemy, prove the variant, re-arm it.
            (farm writes state/health.json; this reads it.)
  DEFENSE   a service we can still walk through is a service we have not fixed. If the exploit
            for it still lands on our own box, apply the safe patch, verify the route, keep or
            revert.
  POISON    teams whose flags never verify are quarantined by oracle.py on the submit path;
            this just reports them.

    python3 heal.py            # one pass
    python3 heal.py --dry      # say what it would do
    python3 heal.py --watch    # keep going, one pass per TICK_SECONDS

Everything it does is reversible: mutants are new files, patches keep a .bak and revert on a
failed verification.
"""
import os, re, sys, json, glob, time, argparse, subprocess

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import cfg
config = cfg.config
import mutate, oracle

HEALTH = os.path.join(cfg.STATE_DIR, "health.json")
MIN_STREAK = getattr(config, "HEAL_MIN_STREAK", 2)
MAX_PER_PASS = getattr(config, "HEAL_MAX_PER_PASS", 2)


def _health():
    try:
        with open(HEALTH) as f:
            return json.load(f)
    except Exception:
        return {}


def _port_of(module):
    try:
        src = open(module).read()
        m = re.search(r"^\s*PORT = (\d+)", src, re.M)
        return int(m.group(1)) if m else None
    except Exception:
        return None


HEAL_MAX = getattr(config, "HEAL_MAX_PER_MODULE", 2)


def dead_modules(h):
    """Dead, but not endlessly. A module we have already healed twice is either genuinely
    gone or the mutant keeps dying too; either way, stop spawning files for it."""
    out = []
    for n, r in h.items():
        if r.get("streak", 0) < MIN_STREAK:
            continue
        if r.get("heal_tries", 0) >= HEAL_MAX:
            continue
        if not os.path.exists(os.path.join(DIR, "exploits", n)):
            continue
        out.append(n)
    return out


def working_ports(h):
    """Ports we can still exploit on our own box — i.e. services we have not patched."""
    out = {}
    for name, r in h.items():
        if r.get("runs", 0) and r.get("streak", 0) == 0:
            p = _port_of(os.path.join(DIR, "exploits", name))
            if p:
                out.setdefault(p, []).append(name)
    return out


def heal_offense(h, dry=False):
    enemies = config.enemy_ips()
    healed = []
    if not enemies:
        return healed
    for name in dead_modules(h)[:MAX_PER_PASS]:
        mod = os.path.join(DIR, "exploits", name)
        req = mutate.module_request(mod)
        if not req:
            continue
        req["name"] = mod
        port = req["port"]
        print(f"  [offense] {name} has fired {h[name].get('runs')}x and come back empty "
              f"{h[name].get('empty')}x — mutating against {enemies[0]}:{port}")
        if dry:
            continue
        h[name]["heal_tries"] = h[name].get("heal_tries", 0) + 1
        wins, tried = mutate.try_mutants(req, enemies[0], port)
        print(f"            {tried} mutant(s) fired, {len(wins)} landed")
        if wins:
            label, path = wins[0]
            dest = mutate.emit_mutant(req, label, path, os.path.join(DIR, "exploits"))
            h[name]["streak"] = 0            # stop re-healing the same module every pass
            healed.append((name, label, dest))
            print(f"            re-armed as {os.path.basename(dest)}  ({label})")
    return healed


def heal_defense(h, dry=False):
    """Patch a service we can still exploit. Only when we know how to restart it AND the
    route verification will run — an unverifiable patch is how SLA gets destroyed."""
    done = []
    restore = getattr(config, "RESTORE_CMD", {}) or {}
    dirs = getattr(config, "SERVICE_DIRS", {}) or {}
    vuln = working_ports(h)
    for name, path in dirs.items():
        port = None
        for s in (getattr(config, "SERVICES", []) or []):
            if s["name"] == name:
                port = s.get("port")
        if not port or port not in vuln:
            continue
        if not restore.get(name):
            noted = h.setdefault("_noted", {})
            if not noted.get(name):
                print(f"  [defense] {name}: still exploitable, but no RESTORE_CMD[{name}] "
                      f"— cannot verify a patch, leaving it (noted, will not repeat)")
                noted[name] = int(time.time())
            continue
        import patch as patchmod
        try:
            plan = patchmod.plan(path)
        except Exception:
            plan = None
        if not plan or plan.get("already"):
            # the only thing still "working" reads inside the data dir, or the fix is in
            # place. Either way there is nothing to patch — do not touch the file again.
            noted = h.setdefault("_fixed", {})
            if not noted.get(name):
                print(f"  [defense] {name}: nothing left to patch (the remaining module reads "
                      f"data inside the service, not through the bug)")
                noted[name] = int(time.time())
            continue
        print(f"  [defense] {name}:{port} still exploitable by "
              f"{', '.join(vuln[port])} — patching")
        if dry:
            continue
        r = subprocess.run([sys.executable, os.path.join(DIR, "patch.py"), path, "--apply",
                            "--at", f"{getattr(config,'MY_VULNBOX','127.0.0.1')}:{port}",
                            "--restart", restore[name]],
                           cwd=DIR, capture_output=True, text=True, timeout=120)
        out = (r.stdout or "").strip().splitlines()
        for line in out[-3:]:
            print("            " + line.strip())
        if r.returncode == 0:
            done.append(name)
    return done


def poison_report():
    try:
        q = oracle.quarantined_teams()
    except Exception:
        return []
    if q:
        print(f"  [poison] quarantined (only rejects): {', '.join(sorted(q))}")
    return sorted(q)


def pass_once(dry=False):
    h = _health()
    if not h:
        print("  no health data yet — the farm has not run")
        return []
    print(f"heal: {len(h)} module(s) tracked, {len(dead_modules(h))} dead")
    a = heal_offense(h, dry)
    b = heal_defense(h, dry)
    poison_report()
    try:
        with open(HEALTH, "w") as f:
            json.dump(h, f, indent=1)
    except Exception:
        pass
    return a, b


def main():
    ap = argparse.ArgumentParser(description="self-healing loops")
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--watch", action="store_true")
    a = ap.parse_args()
    if not a.watch:
        pass_once(a.dry)
        return 0
    while True:
        try:
            pass_once(a.dry)
        except Exception as e:
            print(f"  heal error: {e}")
        time.sleep(max(10, int(getattr(config, "TICK_SECONDS", 60))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
