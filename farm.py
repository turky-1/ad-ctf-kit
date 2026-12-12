#!/usr/bin/env python3
"""Exploit farm — the heartbeat of A/D offense.
Every tick: run every exploit in exploits/ against every enemy team (in parallel),
scrape flags from their output, store them, and submit. Repeat until stopped.

  python3 farm.py           # loop forever, paced to TICK_SECONDS
  python3 farm.py --once     # run a single tick (for testing)
Stop: touch ad/STOP  (or Ctrl-C)
"""
import os, sys, re, glob, time, json, subprocess, threading, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
import cfg
config = cfg.config
import store, submitter, oracle

DIR=os.path.dirname(os.path.realpath(__file__))
STOP=os.path.join(DIR,"STOP")
VALIDATION=os.path.join(cfg.STATE_DIR,"validation.json")
HEALTH=os.path.join(cfg.STATE_DIR,"health.json")
FLAG_RE=re.compile(config.FLAG_REGEX)
_warned=set()
_last_per=None

def _validated():
    """{module: status} from the last validate.py run, or {} if stale/missing (fail-open)."""
    try:
        with open(VALIDATION) as f:
            v=json.load(f)
        if time.time()-v.get("when",0) > getattr(config,"VALIDATE_MAX_AGE_S",21600):
            return {}
        return {k:r.get("status") for k,r in v.get("results",{}).items()}
    except Exception:
        return {}

def exploits():
    """Every module, ordered by measured accept rate, minus anything that failed the
    self-oracle. A module that cannot steal a flag from OUR box cannot steal one from
    theirs — firing it at nine teams every tick is pure noise and hides the live module."""
    mods=oracle.order([p for p in glob.glob(os.path.join(DIR,"exploits","*.py"))
                       if not os.path.basename(p).startswith("_")])
    if not getattr(config,"VALIDATE_GATE",False):
        return mods
    v=_validated()
    if not v:
        return mods
    # Learning / broad-net modules are EXEMPT from the EMPTY gate: zz_replay has no stolen
    # recipes until an enemy hits us (empty pre-game by design), and gen_probe/aa_corpus are
    # opportunistic — EMPTY on OUR hardened box doesn't mean they can't hit a weaker enemy.
    # A genuinely broken run (ERROR/TIMEOUT) still gates them: a crashing module is noise.
    EXEMPT={"zz_replay.py","gen_probe.py","aa_corpus.py"} | set(getattr(config,"GATE_EXEMPT",[]) or [])
    keep=[]
    bad=set()
    for p in mods:
        b=os.path.basename(p); st=v.get(b)
        fail=("ERROR","TIMEOUT") if b in EXEMPT else ("EMPTY","ERROR","TIMEOUT")
        if st in fail: bad.add(b)
        else: keep.append(p)
    new=bad-_warned
    if new:
        print(f"[farm] validate gate: skipping {', '.join(sorted(new))} "
              f"(failed self-oracle — see: python3 validate.py --show)")
        _warned.update(new)
    return keep

def fetch_flag_ids():
    # NOTE: add an auth header here if your gameserver requires one (see config.SUBMIT).
    if not config.FLAG_IDS_URL: return {}
    try:
        with urllib.request.urlopen(config.FLAG_IDS_URL, timeout=8) as r:
            return json.loads(r.read().decode("utf-8","replace"))
    except Exception:
        return {}

def team_id_for(ip):
    """ForcAD keys attack_data by team id, not by IP. state/teams.json (forcad sync) maps them."""
    try:
        with open(os.path.join(cfg.STATE_DIR, "teams.json")) as f:
            for t in json.load(f):
                if t.get("ip") == ip:
                    return str(t.get("id"))
    except Exception:
        pass
    return None


def ids_for_ip(data, ip, cap=16):
    """Schema-agnostic: walk the flag-id feed and collect every scalar that sits under a
    key equal to this team's IP. Works across the many flag-id JSON layouts without us
    hardcoding one. Returns a de-duped list of candidate flag-ids (newest-ish first)."""
    found=[]
    def collect(o):
        if isinstance(o,(str,int,float)): found.append(str(o))
        elif isinstance(o,dict):
            for v in o.values(): collect(v)
        elif isinstance(o,list):
            for v in o: collect(v)
    def walk(o):
        if isinstance(o,dict):
            for k,v in o.items():
                if str(k)==ip: collect(v)
                walk(v)
        elif isinstance(o,list):
            for x in o: walk(x)
    walk(data)
    seen=set(); out=[]
    for x in reversed(found):            # feeds usually append; newest last
        if x not in seen and x!=ip: seen.add(x); out.append(x)
    return out[:cap]

# ── submit as soon as a flag lands, not at the end of the tick ───────────────
# First-blood and per-tick flag windows are races. A flag captured at t+2 that waits for the
# tick to end is a flag the fastest team already submitted.
_sub_lock = threading.Lock()
_WAKE = threading.Event()


def submit_now():
    """Serialised flush. Safe to call from the tick and the worker at the same time."""
    with _sub_lock:
        try:
            return submitter.submit_all()
        except Exception as e:
            print(f"[submit] error: {e}")
            return (0, 0)


def _submit_worker():
    while not os.path.exists(STOP):
        _WAKE.wait(timeout=5)
        _WAKE.clear()
        if os.path.exists(STOP):
            break
        submit_now()


def budget_for(n_tasks, parallel=None):
    """How long each task may run if EVERY task is to fit inside one tick. Without this the
    worst case is rounds x EXPLOIT_TIMEOUT, which on a five-service box is the whole tick."""
    tick = float(config.TICK_SECONDS)
    budget = tick * 0.8                     # leave room to submit and breathe
    par = max(1, parallel or config.MAX_PARALLEL)
    rounds = max(1, -(-n_tasks // par))
    per = budget / rounds
    return {"tick": tick, "budget": budget, "rounds": rounds,
            "per": max(2.0, min(float(config.EXPLOIT_TIMEOUT), per))}


def run_one(exploit, ip, hint, timeout=None):
    """Run one exploit against one team. Returns (exploit, ip, [flags])."""
    try:
        # -I = isolated: the untrusted-ish exploit can't be hijacked by cwd imports
        args=[sys.executable, "-I", exploit, ip]
        if hint is not None: args.append(json.dumps(hint) if not isinstance(hint,str) else hint)
        # Pass the configured flag regex to the exploit. Exploits run under -I (can't import
        # cfg), so a module like zz_replay that must find flags in a reply reads AD_FLAG_REGEX
        # instead of hard-coding the default — otherwise a non-default flag format silently
        # breaks replay. -E ignores only PYTHON* vars, so this custom one survives.
        child_env=dict(os.environ, AD_FLAG_REGEX=config.FLAG_REGEX)
        r=subprocess.run(args, capture_output=True, text=True,
                         timeout=(timeout or config.EXPLOIT_TIMEOUT),
                         cwd=os.path.join(DIR,"exploits"), env=child_env)
        flags=FLAG_RE.findall(r.stdout)
        return (os.path.basename(exploit), ip, flags, r.returncode, (r.stderr or "")[:120])
    except subprocess.TimeoutExpired:
        return (os.path.basename(exploit), ip, [], -1, "timeout")
    except Exception as e:
        return (os.path.basename(exploit), ip, [], -1, str(e)[:120])

def target_ips():
    """Phase-guarded and price-ordered when the platform is readable; plain enemies otherwise."""
    try:
        if getattr(config, "ENFORCE_PHASES", True) or getattr(config, "SCOREBOARD_ORDER", True):
            import targets
            out = targets.ordered()
            if out:
                return out
    except Exception:
        pass
    return config.enemy_ips()


def tick(n):
    exps=exploits(); ips=target_ips(); ids=fetch_flag_ids()
    if not exps:
        print(f"[tick {n}] no exploits in exploits/ yet — agents write them. Idle."); return
    total_tasks = len(exps) * len(ips)
    b = budget_for(total_tasks)
    global _last_per
    if b["per"] < float(config.EXPLOIT_TIMEOUT) and b["per"] != _last_per:
        _last_per = b["per"]
        print(f"[tick {n}] budget: {total_tasks} task(s) -> {b['rounds']} round(s), "
              f"{b['per']:.1f}s each (config said {config.EXPLOIT_TIMEOUT}s)")
    # a little slack past the budget: with rounds=1, per == budget, and without slack the
    # first task is already "too late to finish" by the time the loop reaches it.
    deadline = time.time() + b["budget"] + max(0.5, b["per"] * 0.1)
    tasks=[]; captured=0; skipped=0
    with ThreadPoolExecutor(max_workers=config.MAX_PARALLEL) as ex:
        # exploits() is already ordered best-accept-rate first, so a spent budget drops the
        # modules that were not landing anyway instead of the ones that were.
        for e in exps:
            for ip in ips:
                # only start a task that can FINISH inside the budget: the minimum per-task
                # timeout (2s) can exceed budget/rounds on a tiny tick, and without this the
                # "fits in the tick" promise quietly became false.
                if time.time() + b["per"] > deadline:
                    skipped += 1
                    continue
                perip = []
                if ids:
                    perip = ids_for_ip(ids, ip)
                    if not perip:
                        tid = team_id_for(ip)
                        if tid:
                            perip = ids_for_ip(ids, tid)
                hint=json.dumps(perip) if perip else None
                tasks.append(ex.submit(run_one, e, ip, hint, b["per"]))
        health = _load_health()
        fired = {}
        for fut in as_completed(tasks):
            name,ip,flags,rc,err=fut.result()
            fired.setdefault(name, [0, 0])
            fired[name][0] += 1
            if flags:
                new=store.add(flags, name, ip); captured+=new
                print(f"[tick {n}] {name} @ {ip}: +{len(flags)} ({new} new)")
            else:
                fired[name][1] += 1
                if rc!=0 and err:
                    print(f"[tick {n}] {name} @ {ip}: {err}")
        # a module that keeps firing and keeps coming back empty is how we notice the enemy
        # patched it. heal.py reads this file; the farm does not act on it itself.
        for name, (runs, empty) in fired.items():
            rec = health.get(name, {"runs": 0, "empty": 0, "streak": 0})
            rec["runs"] = rec.get("runs", 0) + runs
            rec["empty"] = rec.get("empty", 0) + empty
            rec["streak"] = rec.get("streak", 0) + 1 if empty == runs else 0
            rec["last"] = int(time.time())
            health[name] = rec
        _save_health(health)
    if skipped:
        print(f"[tick {n}] skipped {skipped} task(s) — tick budget spent, best modules went first")
        if skipped == total_tasks:
            print(f"[tick {n}] WARNING: tick ({config.TICK_SECONDS}s) is too short for "
                  f"{total_tasks} task(s) — nothing fired. Raise TICK_SECONDS or MAX_PARALLEL.")
    if captured:
        _WAKE.set()
    sent,acc=submit_now()
    total,d=store.stats()
    print(f"[tick {n}] captured {captured} new | submitted {sent} ({acc} accepted) | "
          f"totals ACCEPTED={d['ACCEPTED']} NEW={d['NEW']}")

def _load_health():
    try:
        with open(HEALTH) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_health(h):
    try:
        os.makedirs(os.path.dirname(HEALTH), exist_ok=True)
        tmp = HEALTH + ".tmp"
        with open(tmp, "w") as f:
            json.dump(h, f, indent=1)
        os.replace(tmp, HEALTH)
    except Exception:
        pass


def plan():
    """Will the tick actually finish? With 5 services the task count multiplies fast:
    modules x enemies, each capped by EXPLOIT_TIMEOUT, against MAX_PARALLEL slots."""
    exps = exploits(); ips = config.enemy_ips()
    svc = len(getattr(config, "SERVICES", []) or [])
    n_mod = len(exps)
    if "--modules" in sys.argv:                      # what-if before the modules exist
        try: n_mod = int(sys.argv[sys.argv.index("--modules") + 1])
        except Exception: pass
    tasks = n_mod * len(ips)
    par = max(1, config.MAX_PARALLEL)
    to = float(config.EXPLOIT_TIMEOUT)
    tick = float(config.TICK_SECONDS)
    rounds = -(-tasks // par)
    worst = rounds * to
    print(f"services defended   {svc}")
    print(f"modules             {n_mod}  {', '.join(os.path.basename(p) for p in exps) or '(none on disk)'}")
    print(f"enemy teams         {len(ips)}")
    print(f"tasks per tick      {tasks}   ({n_mod} x {len(ips)})")
    print(f"parallel slots      {par}  ->  {rounds} round(s) of up to {to:.0f}s")
    print(f"worst-case tick     {worst:.0f}s  of {tick:.0f}s", end="")
    if worst > tick:
        print(f"   OVER BUDGET by {worst - tick:.0f}s")
        print("  fix: lower EXPLOIT_TIMEOUT (aim <= tick/rounds), raise MAX_PARALLEL,")
        print("       or let the validate gate drop modules that never land.")
    elif worst > tick * 0.75:
        print("   tight — one slow module will push the tick over")
    else:
        print("   fine")
    if svc and svc < len(config.enemy_ips()):
        print(f"\n  note: {svc} service(s) defended — every one needs its own exploit module,")
        print("  and every unpatched one leaks 1/%d of your defense every round." % svc)
    return 0


def main():
    if "--plan" in sys.argv:
        return plan()
    once="--once" in sys.argv
    if os.path.exists(STOP): os.remove(STOP)
    print(f"[farm] {len(exploits())} exploit(s), {len(config.enemy_ips())} enemy teams, "
          f"tick={config.TICK_SECONDS}s. Touch {STOP} to stop.")
    if not once:      # in --once the tick owns the submission, so the numbers it prints are real
        threading.Thread(target=_submit_worker, daemon=True).start()
    align = "--align" in sys.argv
    n=0
    while True:
        if align:
            try:
                import clock
                fitr = clock.load()
                if fitr and fitr.get("ok"):
                    slept = clock.wait_next(fitr, max_wait=0.5 * float(config.TICK_SECONDS))
                    if slept:
                        print(f"[farm] aligned: waited {slept:.1f}s for the checker boundary")
            except Exception:
                pass
        n+=1; start=time.time()
        try: tick(n)
        except Exception as e: print(f"[tick {n}] farm error: {e}")
        if once or os.path.exists(STOP):
            print("[farm] stopped."); break
        time.sleep(max(1, config.TICK_SECONDS-(time.time()-start)))

if __name__=="__main__":
    sys.exit(main())
