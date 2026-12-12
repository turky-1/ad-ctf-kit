#!/usr/bin/env python3
"""
ad-console — one console for Attack/Defense. Agents write exploits; the farm fires them
every tick; the monitor guards your services. Launch with `ad`.
"""
import os, sys, subprocess, time, socket, importlib
DIR=os.path.dirname(os.path.realpath(__file__))
ROUND=os.path.join(os.path.dirname(DIR),"ai-roundtable")
sys.path.insert(0, DIR)
import cfg
config = cfg.config
import store

def _reload_config():
    """Re-read config.py (and honour AD_CONFIG_PATH) so edits made during the session take
    effect. cfg loads the config module without registering it in sys.modules, so
    reloading the config module directly won't work — reload cfg, which re-runs the loader."""
    global config
    try:
        importlib.reload(cfg)
        config = cfg.config
    except Exception:
        pass
    return config

R="\033[0m"; B="\033[1m"; DIM="\033[2m"
RED="\033[31m"; GRN="\033[32m"; YEL="\033[33m"; CYN="\033[36m"; MAG="\033[35m"
STOP=os.path.join(DIR,"STOP")

BANNER=f"""{RED}{B}
   █████╗ ████████╗████████╗ █████╗  ██████╗██╗  ██╗   ██╗██████╗ ███████╗███████╗
  ██╔══██╗╚══██╔══╝╚══██╔══╝██╔══██╗██╔════╝██║ ██╔╝   ██╔══██╗██╔════╝██╔════╝
  ███████║   ██║      ██║   ███████║██║     █████╔╝    ██║  ██║█████╗  █████╗
  ██╔══██║   ██║      ██║   ██╔══██║██║     ██╔═██╗    ██║  ██║██╔══╝  ██╔══╝
  ██║  ██║   ██║      ██║   ██║  ██║╚██████╗██║  ██╗   ██████╔╝██║     ██║
  ╚═╝  ╚═╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝   ╚═════╝ ╚═╝     ╚═╝{R}
   {DIM}replay steals exploits off your wire · the farm fires them · watchdog guards you{R}
   {DIM}no AI at runtime — pure automation · type {R}{B}help{R}{DIM} · first time? {R}{B}doctor{R}
"""

HELP=f"""{B}START HERE — the only 5 commands you need{R}
  {RED}{B}go{R}                 ★ do everything: defend my box + auto-attack every enemy, hands-off
  {GRN}status{R}             one screen: am I scoring? are my services safe? what's running?
  {GRN}watch{R}              live feed of flags as they land  (Ctrl-C to leave)
  {GRN}rehearse{R}           practice safely on the built-in range — no real event needed
  {GRN}stop{R}               stop everything
  {DIM}first time? type {R}{B}doctor{R}{DIM} (fast self-check) · full command list: {R}{B}help all{R}{DIM} · leave: {R}{B}exit{R}
"""

HELP_ALL=f"""{B}★ One-shot{R}
  {RED}{B}go{R} / {RED}{B}engage{R}             turnkey: backup + harden + defend + auto-attack everyone
  {RED}{B}python3 autopilot.py{R}        UNATTENDED: the whole event, one process, no human
  {GRN}status{R} / {GRN}watch{R} / {GRN}stop{R}       dashboard · live flag feed · stop everything
  {GRN}rehearse{R}                   spin up the practice range and run the kit against it
{B}Setup{R}
  {GRN}config{R} / {GRN}check{R} / {GRN}profile{R}    show settings · pre-game validate · which config is live
  {GRN}doctor{R}                     fast self-check: tools compile, config sane, binaries present
{B}Defense (keep your services up = free points){R}
  {GRN}harden{R} [scan]              scan YOUR box for weaknesses, auto-fix safe ones, back up
  {GRN}defend{R} start|stop          watchdog: fast dumb liveness — restarts a downed service
  {GRN}sentinel{R} start|probe       TRUTH layer: is the CHECKER actually reading your flag?
                             confirms, restores only drifted CODE, won't flap (circuit breaker)
  {GRN}backup{R}                     snapshot service files so you can roll back a trashed one
  {GRN}decoy{R} learn|proxy|bait     fingerprint the checker, feed decoy flags to everyone else
{B}Offense{R}
  {GRN}heal{R}                        revive dead modules + patch what is still open (one pass)
  {GRN}mutate{R} <module> [--at ip]    re-spell a dead exploit until it lands again
  {GRN}dig{R} <svc-dir> --at ip:port dump every reachable flag, including stale ones
  {GRN}patch{R} <svc-dir> [--apply]   fix a traversal, verify the route, auto-revert on failure
  {GRN}clock{R} [--pcap dir]         fit the checker's tick; `farm --align` submits on time
  {GRN}intel{R} [--root dir]        what the field is firing at us, ranked, mapped to source
  {GRN}hunt{R} <dir> [--at ip:port]  read YOUR service source -> find bugs -> emit working exploits
  {GRN}blackbox{R} <ip[:port]>       NO SOURCE: crawl + probe + emit + prove, from the outside
  {GRN}flow{R} show|run <flow.json>  multi-step exploit (CSRF token / HMAC / nonce handshakes)
  {GRN}arsenal{R} <ip>               BLIND scan of an unknown service -> archetype packs -> exploits
  {GRN}triage{R} <binary>            compiled service: protections, win()s, imports, verdict
  {GRN}bench{R}                      measured detection rate against the built-in zoo (honest)
  {GRN}recon{R}                      inventory OUR box: ports, pids, sources, flag format
  {GRN}validate{R}                   PROVE every module against YOUR own vulnbox (self-oracle)
  {GRN}autopwn{R}                    arm auto-attack (replay + farm) against all teams
  {GRN}modules{R}                    list the attack modules the farm will fire
  {GRN}replay{R} start|stop|show     AUTO-ATTACKER: steal other teams' exploits off your wire
  {GRN}newexploit{R} <name>          scaffold a blank exploit for YOU to fill in (manual, no AI)
  {GRN}farm{R} start|stop|status     the tick loop: every module × every team → submit flags
  {GRN}flags{R}                      captured/accepted flag counts
  {GRN}clear{R} / {GRN}help{R} / {GRN}exit{R}
"""

def _bg(name, script):
    if os.path.exists(STOP): os.remove(STOP)
    log=os.path.join(DIR,"logs",f"{name}.log")
    os.makedirs(os.path.dirname(log),exist_ok=True)
    parts=script.split()                      # "watchdog.py run" -> abs path + args
    parts[0]=os.path.join(DIR,parts[0])        # absolute path so pgrep -f 'ad/..' matches
    cmdline=subprocess.list2cmdline([sys.executable]+parts)
    subprocess.Popen(["bash","-lc",f"cd {DIR} && nohup {cmdline} >> {log} 2>&1 &"])
    time.sleep(0.6)
    print(f"{GRN}[+] {name} started{R}  {DIM}(log: {log}){R}")

def _running(script):
    r=subprocess.run(["pgrep","-f",script],capture_output=True,text=True)
    return bool(r.stdout.strip())

def _stop_all():
    open(STOP,"w").close()
    subprocess.run(["bash","-lc",
        "pkill -f 'ad/farm.py'; pkill -f 'ad/watchdog.py'; pkill -f 'ad/sentinel.py'; "
        "pkill -f 'ad/replay.py'; sudo pkill -f 'ad/replay.py' 2>/dev/null; "
        "sudo pkill tcpdump 2>/dev/null"], capture_output=True)
    print(f"{YEL}[*] farm + watchdog + sentinel + replay stopping (STOP flag set).{R}")

def cmd_config():
    _reload_config()
    print(f"{B}Edit:{R} {DIR}/config.py\n")
    print(f"  flag regex   : {CYN}{config.FLAG_REGEX}{R}")
    print(f"  enemy teams  : {len(config.enemy_ips())}  (format {config.TEAM_IP_FORMAT}, you are id {config.MY_TEAM_ID})")
    print(f"  submit       : {config.SUBMIT['protocol']} -> {config.SUBMIT.get('host')}:{config.SUBMIT.get('port')}{config.SUBMIT.get('http_url')}")
    print(f"  tick         : {config.TICK_SECONDS}s   exploit timeout: {config.EXPLOIT_TIMEOUT}s")
    print(f"  your services: {[s['name'] for s in config.SERVICES] or '(none set)'}")

def _reachable(host,port,t=3):
    try: socket.create_connection((host,int(port)),timeout=t).close(); return True
    except Exception: return False

def cmd_check():
    _reload_config()
    print(f"{B}Pre-game check{R}")
    # flag regex sanity
    import re
    ok = bool(config.FLAG_REGEX) and config.MY_TEAM_ID not in (None,)
    print(f"  {'✓' if config.FLAG_REGEX else '✗'} flag regex set: {CYN}{config.FLAG_REGEX}{R}")
    print(f"  {'✓' if config.MY_TEAM_ID else '!'} your team id: {config.MY_TEAM_ID} "
          f"{DIM}(0 = not set; you'd attack yourself){R}")
    # submit server reachable
    s=config.SUBMIT
    if s['protocol']=='tcp':
        up=_reachable(s['host'],s['port']);
        print(f"  {'✓' if up else '✗'} submit server {s['host']}:{s['port']} (tcp) {'reachable' if up else 'NOT reachable'}")
    else:
        print(f"  · submit via http -> {s.get('http_url') or '(unset)'}")
    # sample enemy reachable
    ips=config.enemy_ips()
    if ips:
        up=_reachable(ips[0], (config.SERVICES[0]['port'] if config.SERVICES else 80))
        print(f"  {'✓' if up else '!'} sample enemy {ips[0]} {'reachable' if up else 'not reachable (ok pre-game)'}")
    # exploits present
    import farm
    exps=[os.path.basename(p) for p in farm.exploits()]
    print(f"  {'✓' if exps else '!'} exploits ready: {exps or '(none yet — use: analyze <svc> <host:port>)'}")

def cmd_doctor(arg):
    """Fast pre-game self-check: tools compile, config sane, external binaries present.
    No traffic to real targets — safe to run anytime, meant for the morning of the event."""
    import shutil, py_compile, glob
    _reload_config()
    print(f"{B}doctor{R} — fast pre-game self-check  {DIM}(no traffic to real targets){R}")
    tally={"ok":0,"warn":0,"bad":0}
    def line(status, msg):
        tally[status]+=1
        mark={"ok":f"{GRN}✓{R}","warn":f"{YEL}!{R}","bad":f"{RED}✗{R}"}[status]
        print(f"  {mark} {msg}")
    # 1. every tool compiles
    pyf=sorted(glob.glob(os.path.join(DIR,"*.py")))
    broken=[]
    for f in pyf:
        try: py_compile.compile(f, doraise=True)
        except Exception: broken.append(os.path.basename(f))
    line("ok" if not broken else "bad",
         f"all tools compile ({len(pyf)} files)" if not broken else f"compile FAILED: {', '.join(broken)}")
    # 2. config sanity
    line("ok" if config.FLAG_REGEX else "bad", f"flag regex: {CYN}{config.FLAG_REGEX or '(UNSET)'}{R}")
    line("ok" if config.MY_TEAM_ID else "warn",
         f"your team id: {config.MY_TEAM_ID}"+("" if config.MY_TEAM_ID else f"  {DIM}(0 → you'd attack yourself){R}"))
    s=config.SUBMIT
    sub_val=str(s.get("host") or s.get("http_url") or "")
    is_placeholder="CHANGEME" in sub_val or not sub_val
    line("warn" if is_placeholder else "ok",
         f"submit: {s.get('protocol')} → {sub_val or '(unset)'}"
         +(f"  {DIM}(placeholder — set the organizer's value){R}" if "CHANGEME" in sub_val else ""))
    line("ok" if config.SERVICES else "warn",
         f"services: {[x['name'] for x in config.SERVICES] or '(none → defense off)'}")
    n=len(config.enemy_ips())
    line("ok" if n else "warn", f"enemy teams resolved: {n}")
    iface=getattr(config,"CAPTURE_IFACE","")
    ifaces=subprocess.run(["bash","-lc","ls /sys/class/net 2>/dev/null"],
                          capture_output=True,text=True).stdout.split()
    line("ok" if iface in ifaces else "warn",
         f"capture iface '{iface}' "+("exists" if iface in ifaces else f"NOT found {DIM}(have: {' '.join(ifaces)}){R}"))
    # 3. external binaries the offense tools shell out to
    for tool,why in [("objdump","triage/autopwn"),("nm","autopwn"),("readelf","triage"),
                     ("gdb","autopwn offset"),("tcpdump","replay sniff"),("sudo","replay")]:
        present=bool(shutil.which(tool))
        line("ok" if present else "warn", f"{tool:8} {DIM}({why}){R}"+("" if present else "  MISSING"))
    # 4. exploit template + root
    line("ok" if os.path.exists(os.path.join(DIR,"exploits","_template.py")) else "warn",
         "exploit template present")
    is_root=hasattr(os,"geteuid") and os.geteuid()==0
    line("ok" if is_root else "warn",
         "root (replay can sniff)" if is_root else "not root — replay capture sees nothing; relaunch with sudo for the event")
    print(f"\n  {GRN}{tally['ok']} ok{R} · {YEL}{tally['warn']} warn{R} · {RED}{tally['bad']} fail{R}")
    if tally["bad"]: print(f"  {RED}{B}fix the ✗ before the event.{R}")
    elif tally["warn"]: print(f"  {DIM}warnings are expected pre-game — revisit once you have the organizer's real values.{R}")
    else: print(f"  {GRN}{B}all green.{R}")

def cmd_newexploit(arg):
    name=(arg or "").split()[0] if arg.strip() else ""
    if not name:
        print(f"{YEL}usage: newexploit <name>   e.g. newexploit notes{R}"); return
    if not name.endswith(".py"): name+=".py"
    if name.startswith("_") or name.startswith("zz_"):
        print(f"{YEL}pick a plain name (no _ / zz_ prefix){R}"); return
    out=os.path.join(DIR,"exploits",name)
    if os.path.exists(out):
        print(f"{YEL}{name} already exists — edit it, don't overwrite.{R}"); return
    import shutil
    shutil.copy(os.path.join(DIR,"exploits","_template.py"), out)
    print(f"{GRN}[+] created exploits/{name}{R}  {DIM}(copied from _template.py){R}")
    print(f"  Fill in the exploit() function YOURSELF, then: {B}exploits{R} → {B}farm start{R}")
    print(f"  Contract reminder: argv[1]=target IP, print flags to stdout, finish <{config.EXPLOIT_TIMEOUT}s.")

def cmd_replay(arg):
    a=(arg or "status").split()[0]
    if a=="start":
        if _running("ad/replay.py"):
            print(f"{YEL}replay already running{R}"); return
        print(f"{CYN}[*] replay needs root to sniff — starting with sudo (may ask your password once).{R}")
        log=os.path.join(DIR,"logs","replay.log"); os.makedirs(os.path.dirname(log),exist_ok=True)
        if os.path.exists(STOP): os.remove(STOP)
        subprocess.run(["bash","-lc",
            f"cd {DIR} && sudo -b nohup {sys.executable} replay.py run >> {log} 2>&1"])
        time.sleep(1)
        if _running("ad/replay.py"):
            print(f"{GRN}[+] replay started{R}  {DIM}(log: {log}){R}")
        else:
            print(f"{YEL}couldn't confirm it started. Run this yourself in another terminal:{R}")
            print(f"  {B}cd {DIR} && sudo python3 replay.py run{R}")
    elif a=="stop": _stop_all()
    elif a=="show":
        subprocess.run([sys.executable,os.path.join(DIR,"replay.py"),"show"])
    else:
        print(f"replay: {GRN+'RUNNING'+R if _running('ad/replay.py') else DIM+'stopped'+R}")
        subprocess.run([sys.executable,os.path.join(DIR,"replay.py"),"show"])

def cmd_defend(arg):
    a=(arg or "status").split()[0]
    if a=="start":
        if not config.SERVICES: print(f"{YEL}set SERVICES in config.py first{R}"); return
        _bg("watchdog","watchdog.py run")
    elif a=="stop": _stop_all()
    else: print(f"watchdog: {GRN+'RUNNING'+R if _running('ad/watchdog.py') else DIM+'stopped'+R}")

def cmd_backup():
    subprocess.run([sys.executable,os.path.join(DIR,"watchdog.py"),"backup"])

def cmd_sentinel(arg):
    a=(arg or "status").split()[0]
    if a in ("manifest","snapshot"):
        subprocess.run([sys.executable,os.path.join(DIR,"sentinel.py"),"manifest"])
    elif a=="probe":
        subprocess.run([sys.executable,os.path.join(DIR,"sentinel.py"),"probe"])
    elif a=="start":
        if not config.SERVICES: print(f"{YEL}set SERVICES in config.py first{R}"); return
        _bg("sentinel","sentinel.py run")
    elif a=="stop": _stop_all()
    else: print(f"sentinel: {GRN+'RUNNING'+R if _running('ad/sentinel.py') else DIM+'stopped'+R}")

def cmd_harden(arg):
    a=[sys.executable,os.path.join(DIR,"harden.py")]
    if "scan" in (arg or ""): a.append("--scan")
    subprocess.run(a)

def cmd_profile(arg):
    import cfg
    print(f"  active config : {cfg.PATH}")
    print(f"  profile       : {cfg.PROFILE}")
    print(f"  source        : {'AD_CONFIG_PATH' if cfg.PROFILE != 'config.py' else 'default config.py'}")
    print(f"  services      : {[s.get('port') for s in config.SERVICES] or '(none)'}")
    print(f"  enemies       : {len(config.enemy_ips())}")
    print(f"\n  to rehearse against a lab:  AD_CONFIG_PATH=/path/profile.py ad")

def cmd_recon(arg):
    subprocess.run([sys.executable, os.path.join(DIR,"recon.py")]+((arg or "").split()))

def cmd_triage(arg):
    if not (arg or "").strip():
        print(f"{YEL}usage: triage <path-to-binary>{R}"); return
    subprocess.run([sys.executable, os.path.join(DIR,"triage.py")]+arg.split())

def cmd_arsenal_scan(arg):
    ip=(arg or "").strip() or (config.enemy_ips()[0] if config.enemy_ips() else "")
    if not ip:
        print(f"{YEL}usage: arsenal <target-ip>   (blind: ports, archetypes, exploit packs){R}")
        return
    subprocess.run([sys.executable, os.path.join(DIR,"arsenal.py"),"attack",ip,"--emit"])

def cmd_selftest(arg):
    subprocess.run([sys.executable, os.path.join(DIR,"selftest.py")]+((arg or "").split()))

def cmd_gameday(arg):
    subprocess.run([sys.executable, os.path.join(DIR,"gameday.py")]+((arg or "").split()))

def cmd_patch(arg):
    subprocess.run([sys.executable, os.path.join(DIR,"patch.py")]+((arg or "").split()))

def cmd_clock(arg):
    subprocess.run([sys.executable, os.path.join(DIR,"clock.py")]+((arg or "").split()))

def cmd_dig(arg):
    subprocess.run([sys.executable, os.path.join(DIR,"dig.py")]+((arg or "").split()))

def cmd_intel(arg):
    subprocess.run([sys.executable, os.path.join(DIR,"intel.py")]+((arg or "").split()))

def cmd_heal(arg):
    subprocess.run([sys.executable, os.path.join(DIR,"heal.py")]+((arg or "").split()))

def cmd_mutate(arg):
    subprocess.run([sys.executable, os.path.join(DIR,"mutate.py")]+((arg or "").split()))

def cmd_hunt(arg):
    import shlex
    parts=shlex.split(arg or "")
    if not parts:
        print(f"{YEL}usage: hunt <service-dir> [--at 127.0.0.1:<port>]   e.g. hunt /srv/notes --at 127.0.0.1:5000{R}")
        return
    subprocess.run([sys.executable, os.path.join(DIR,"hunt.py"),"auto"]+parts)

def _host_port(arg, default_port):
    """Normalise a pasted target to host:port — tolerate a scheme and a trailing path so
    `http://10.0.0.5:5000/download` and `10.0.0.5` both work."""
    t=(arg or "").strip()
    if "://" in t:
        t=t.split("://", 1)[1]
    t=t.split("/", 1)[0].strip()          # drop any path/query
    if not t:
        return ""
    if ":" not in t:
        t=f"{t}:{default_port}"
    return t

def cmd_blackbox(arg):
    """No-source discovery: crawl + probe + emit, against a live target."""
    raw=(arg or "").strip() or (config.enemy_ips()[0] if config.enemy_ips() else "")
    if not raw:
        print(f"{YEL}usage: blackbox <ip[:port]>   (no source needed — crawl, probe, emit, prove){R}")
        return
    default_port = config.SERVICES[0]["port"] if config.SERVICES else 80
    ip=_host_port(raw, default_port)
    if ip != raw:
        print(f"{DIM}target → {ip}{R}")
    print(f"{DIM}scanning {ip} with no source — fingerprint, crawl, probe, prove; ~30–90s…{R}")
    subprocess.run([sys.executable, os.path.join(DIR,"blackbox.py"),"--at",ip])

def cmd_bench(arg):
    """Measured detection rate against the built-in zoo (honest scorer)."""
    bench=os.path.join(DIR,"bench.py")
    if not os.path.exists(bench):
        print(f"{YEL}bench.py not present{R}"); return
    print(f"{DIM}measuring detection against the built-in zoo — takes a minute or two…{R}")
    subprocess.run([sys.executable, bench]+((arg or "").split()))

def cmd_flow(arg):
    """Inspect/run a multi-step exploit flow (token/HMAC/nonce handshakes)."""
    import shlex
    parts=shlex.split(arg or "")
    if not parts:
        print(f"{YEL}usage: flow show <flow.json>  |  flow run <flow.json> --at host:port{R}")
        return
    subprocess.run([sys.executable, os.path.join(DIR,"flow.py")]+parts)

def cmd_validate(arg):
    a=[sys.executable,os.path.join(DIR,"validate.py")]
    if "gate" in (arg or ""): a.append("--gate")
    if "show" in (arg or ""): a.append("--show")
    subprocess.run(a)

def cmd_decoy(arg):
    parts=(arg or "bait").split()
    a=parts[0] if parts else "bait"
    if a=="learn":
        subprocess.run([sys.executable,os.path.join(DIR,"decoy.py"),"learn"])
    elif a=="proxy":
        allow=",".join(getattr(config,"CHECKER_CIDRS",[]) or [])
        if not allow:
            print(f"{YEL}set CHECKER_CIDRS in config.py first ({B}decoy learn{R}{YEL} tells you what to put there){R}")
            return
        print(f"{CYN}[*] proxy mode. Move the real service to a loopback port first, then:{R}")
        print(f"  {B}python3 decoy.py proxy --listen 0.0.0.0:<public> --backend 127.0.0.1:<real> --allow {allow}{R}")
        print(f"  {DIM}run with --observe for one tick to confirm the allow-list before going live{R}")
    elif a=="bait":
        subprocess.run([sys.executable,os.path.join(DIR,"decoy.py"),"bait"])
    else:
        subprocess.run([sys.executable,os.path.join(DIR,"decoy.py"),"selftest"])

def cmd_arsenal():
    import farm
    exps=[os.path.basename(p) for p in farm.exploits()]
    label={"zz_replay.py":"replay auto-attacker (steals enemy exploits)",
           "gen_probe.py":"generic broad-net probe (common misconfigs)",
           "aa_corpus.py":"dirty-payload corpus (traversal/LFI/SSTI/cmdi/SQLi/IDOR)"}
    print(f"{B}Attack arsenal{R}  {DIM}(the farm fires every one of these at every enemy each tick){R}")
    if not exps: print(f"  {DIM}(none){R}"); return
    for e in exps:
        import farm as _f
        acc,att,rate=_f.oracle.scores().get(e,(0,0,0.0))
        note=label.get(e,'hand-written exploit')
        if att: note+=f"   [{acc}/{att} accepted]"
        print(f"  • {GRN}{e:16}{R} {DIM}{note}{R}")

def cmd_autopwn():
    print(f"{CYN}[*] autopwn: arming auto-attack (replay + farm) against all enemy teams...{R}")
    cmd_replay("start"); cmd_farm("start")

def cmd_engage():
    print(f"{RED}{B}═══ ENGAGE: defend my box + attack everyone ═══{R}")
    print(f"{CYN}[1/8] backup{R}");            cmd_backup()
    print(f"{CYN}[2/8] harden{R}");            cmd_harden("")
    print(f"{CYN}[3/8] sentinel manifest (truth baseline){R}"); cmd_sentinel("manifest")
    print(f"{CYN}[4/8] defend (watchdog liveness){R}")
    if config.SERVICES: cmd_defend("start")
    else: print(f"{YEL}  skip: set SERVICES in config.py to enable auto-defense{R}")
    print(f"{CYN}[5/8] sentinel (truth layer + auto-heal){R}")
    if config.SERVICES: cmd_sentinel("start")
    else: print(f"{YEL}  skip: set SERVICES in config.py{R}")
    print(f"{CYN}[6/8] validate (self-oracle){R}"); cmd_validate("")
    print(f"{CYN}[7/8] replay auto-attacker (catch & replay){R}")
    if hasattr(os,"geteuid") and os.geteuid()!=0:
        print(f"{RED}{B}  ⚠ NOT ROOT — packet capture will see NOTHING.{R}")
        print(f"{YEL}  Quit, then relaunch with sudo (e.g.  sudo python3 adconsole.py){R}")
        print(f"{YEL}  Also confirm CAPTURE_IFACE in config.py is the GAME interface (check: ip -br a).{R}")
    cmd_replay("start")
    print(f"{CYN}[8/8] farm (fire arsenal at all teams){R}"); cmd_farm("start")
    print(f"{GRN}{B}[✓] engaged.{R} watch: {B}flags{R} · {B}oracle report{R} · {B}sentinel probe{R} · {B}watch{R}")

def cmd_exploits():
    import farm
    exps=farm.exploits()
    if not exps: print(f"{DIM}no exploits yet — use: analyze <svc> <host:port>{R}"); return
    print(f"{B}Exploits the farm will fire:{R}")
    for p in exps: print(f"  • {os.path.basename(p)}")

def cmd_farm(arg):
    a=(arg or "status").split()[0]
    if a=="start":
        if _running("ad/farm.py"): print(f"{YEL}farm already running{R}"); return
        import farm
        if not farm.exploits(): print(f"{YEL}no exploits yet — write one with `analyze` first.{R}"); return
        _bg("farm","farm.py")
    elif a=="stop": _stop_all()
    else:
        print(f"farm: {GRN+'RUNNING'+R if _running('ad/farm.py') else DIM+'stopped'+R}")
        total,d=store.stats(); print(f"  flags: {d['ACCEPTED']} accepted / {total} seen")

def cmd_flags():
    total,d=store.stats()
    print(f"{B}Flags{R}: {GRN}{d['ACCEPTED']} accepted{R} · {d['NEW']} queued · "
          f"{d['REJECTED']} rejected · {d['ERROR']} error · {total} total seen")

def cmd_watch():
    log=os.path.join(DIR,"logs","farm.log")
    print(f"{DIM}── live flag feed (Ctrl-C to leave) ──{R}")
    try: subprocess.run(["bash","-lc",f"touch {log}; tail -n 30 -f {log}"])
    except KeyboardInterrupt: print(f"\n{DIM}── left ──{R}")

def _profile():
    try:
        import cfg; p=cfg.PROFILE
        return p.split(":",1)[1] if p.startswith("profile:") else p
    except Exception:
        return "config.py"

def _monitoring():
    """Health of the catch-&-replay pillar: is capture alive, and is it learning?"""
    import glob, json
    running=_running("ad/replay.py")
    npcaps=len(glob.glob(os.path.join(DIR,"state","pcaps","*.pcap")))
    try:
        nrec=len(json.load(open(os.path.join(DIR,"state","recipes.json"))))
    except Exception:
        nrec=0
    iface=getattr(config,"CAPTURE_IFACE","?")
    is_root=(hasattr(os,"geteuid") and os.geteuid()==0)
    return {"running":running,"pcaps":npcaps,"recipes":nrec,"iface":iface,"root":is_root}

def cmd_status():
    """One screen: am I scoring, are my services safe, what's running."""
    total,d=store.stats()
    scoring = "RUNNING" if _running("ad/farm.py") else "stopped"
    print(f"\n{B}══ A/D STATUS ══{R}  {DIM}profile: {_profile()}{R}")
    # are we scoring?
    tick = f"{GRN}●{R}" if scoring=="RUNNING" else f"{DIM}○{R}"
    print(f"  {tick} attack   {GRN}{B}{d['ACCEPTED']} flags accepted{R}  "
          f"{DIM}({d['NEW']} queued · {d['REJECTED']} rejected · {d['ERROR']} retrying){R}")
    # which modules are landing?
    try:
        import farm as _f; sc=_f.oracle.scores()
        best=[ (n,v[0]) for n,v in sorted(sc.items(),key=lambda kv:-kv[1][0]) if v[0]][:3]
        if best: print(f"            {DIM}top guns: {', '.join(f'{n} ({c})' for n,c in best)}{R}")
    except Exception: pass
    # are my services safe?
    if config.SERVICES:
        cells=[]
        for svc in config.SERVICES:
            up=_reachable(config.MY_VULNBOX, svc["port"], t=0.4)
            cells.append(f"{(GRN if up else RED)}{svc['name']}{R}")
        guard=[n for n,p in (("sentinel","ad/sentinel.py"),("watchdog","ad/watchdog.py")) if _running(p)]
        gtag=f"{GRN}guarded by {'+'.join(guard)}{R}" if guard else f"{YEL}UNGUARDED — type go{R}"
        print(f"  {'●' if guard else '○'} defense  "+"  ".join(cells)+f"   {gtag}")
    else:
        print(f"  ○ defense  {YEL}no SERVICES set in config.py{R}")
    # catch & replay (the network-monitoring pillar)
    m=_monitoring()
    if not m["running"]:
        print(f"  ○ monitor  {DIM}off — type go to start catch-&-replay (needs sudo to sniff){R}")
    elif m["pcaps"]==0:
        warn = "run the console with sudo" if not m["root"] else f"is '{m['iface']}' the game interface?"
        print(f"  {RED}⚠ monitor  CAPTURING NOTHING on {m['iface']} — {warn}{R}")
    else:
        print(f"  {GRN}●{R} monitor  {GRN}capturing on {m['iface']}{R}  "
              f"{B}{m['recipes']} enemy exploit(s) stolen{R}  {DIM}({m['pcaps']} pcap files){R}")
    # what's running
    pieces=[n for n,p in (("farm","ad/farm.py"),("sentinel","ad/sentinel.py"),
            ("watchdog","ad/watchdog.py"),("replay","ad/replay.py")) if _running(p)]
    print(f"  {DIM}running: {', '.join(pieces) if pieces else 'nothing — type go to start'}{R}\n")

def cmd_rehearse():
    rng=os.path.join(os.path.dirname(DIR),"range")   # sibling of the kit dir; relocatable
    if not os.path.isdir(rng):
        print(f"{YEL}no practice range at {rng}{R}"); return
    print(f"{CYN}[*] starting the practice range (5 services + a scoring checker)...{R}")
    subprocess.run(["bash", os.path.join(rng,"start.sh")])
    env=dict(os.environ, AD_CONFIG_PATH=os.path.join(rng,"lab_config.py"),
             AD_STATE_DIR=os.path.join(rng,"state","kit"))   # keep rehearsal flags out of the real tally
    print(f"{CYN}[*] proving the modules against the range, then firing one tick...{R}")
    subprocess.run([sys.executable, os.path.join(DIR,"validate.py")], env=env)
    subprocess.run([sys.executable, os.path.join(DIR,"farm.py"),"--once"], env=env)
    print(f"{GRN}[✓] rehearsal done.{R} {DIM}The range is still up — score: tail -f {rng}/state/checker.log{R}")
    print(f"{DIM}stop the range: bash {rng}/stop.sh   ·   this was practice (lab profile), not your real event{R}")

# command table: name/alias -> handler. A handler takes the raw arg string (may be "").
def _handlers():
    return {
        "config": lambda a: cmd_config(),
        "check": lambda a: cmd_check(),
        "doctor": cmd_doctor,
        "go": lambda a: cmd_engage(), "engage": lambda a: cmd_engage(),
        "status": lambda a: cmd_status(),
        "rehearse": lambda a: cmd_rehearse(),
        "stop": lambda a: _stop_all(),
        "autopwn": lambda a: cmd_autopwn(), "pwn": lambda a: cmd_autopwn(),
        "harden": cmd_harden,
        "validate": cmd_validate,
        "hunt": cmd_hunt,
        "blackbox": cmd_blackbox, "bb": cmd_blackbox,
        "flow": cmd_flow,
        "bench": cmd_bench,
        "mutate": cmd_mutate,
        "heal": cmd_heal,
        "dig": cmd_dig,
        "patch": cmd_patch,
        "gameday": cmd_gameday,
        "selftest": cmd_selftest,
        "clock": cmd_clock,
        "intel": cmd_intel,
        "arsenal": cmd_arsenal_scan,
        "triage": cmd_triage,
        "recon": cmd_recon,
        "profile": cmd_profile,
        "decoy": cmd_decoy,
        "modules": lambda a: cmd_arsenal(),
        "newexploit": cmd_newexploit, "new": cmd_newexploit,
        "replay": cmd_replay,
        "defend": cmd_defend, "watchdog": cmd_defend,
        "sentinel": cmd_sentinel,
        "backup": lambda a: cmd_backup(),
        "exploits": lambda a: cmd_exploits(),
        "farm": cmd_farm,
        "flags": lambda a: cmd_flags(),
        "watch": lambda a: cmd_watch(),
    }

def _setup_readline(words):
    """History (↑/↓, persisted) + tab-completion: command names first, file paths for args.
    Degrades silently if readline is unavailable — never blocks the console."""
    try:
        import readline
    except Exception:
        return
    hist=os.path.join(DIR,"state",".ad_history")
    try:
        os.makedirs(os.path.dirname(hist),exist_ok=True)
        if os.path.exists(hist): readline.read_history_file(hist)
        readline.set_history_length(2000)
        import atexit
        atexit.register(lambda: _ignore(readline.write_history_file, hist))
    except Exception:
        pass
    opts=sorted(set(words))
    def completer(text, state):
        try:
            buf=readline.get_line_buffer()
            before=buf[:readline.get_begidx()]
            if not before.strip():                      # completing the command word
                matches=[w+" " for w in opts if w.startswith(text)]
            else:                                       # completing an argument -> file paths
                import glob
                matches=[p+("/" if os.path.isdir(p) else " ") for p in glob.glob(text+"*")]
            return matches[state] if state < len(matches) else None
        except Exception:
            return None
    try:
        readline.set_completer_delims(" \t\n")          # keep '/' in the token so paths complete
        readline.set_completer(completer)
        readline.parse_and_bind("tab: complete")
    except Exception:
        pass

def _ignore(fn, *a):
    try: fn(*a)
    except Exception: pass

def repl():
    print(BANNER)
    H=_handlers()
    _setup_readline(list(H.keys())+["help","clear","exit","quit"])
    while True:
        try: line=input(f"{RED}{B}ad{R} {B}>{R} ").strip()
        except (EOFError,KeyboardInterrupt): print(); break
        if not line: continue
        cmd,_,arg=line.partition(" "); cmd=cmd.lower()
        if cmd in ("exit","quit"): break
        if cmd=="help": print(HELP_ALL if arg.strip()=="all" else HELP); continue
        if cmd=="clear": os.system("clear"); continue
        fn=H.get(cmd)
        if not fn:
            print(f"{DIM}unknown: {cmd} (help){R}"); continue
        try:
            fn(arg)
        except KeyboardInterrupt:
            print(f"\n{YEL}(interrupted — back to prompt){R}")
        except Exception as e:
            import traceback
            print(f"{RED}[!] '{cmd}' failed: {e}{R}")
            print(f"{DIM}the console is still up — fix the input or try `help`. "
                  f"(details: {traceback.format_exc().strip().splitlines()[-1]}){R}")
    print(f"{DIM}bye. (farm/watchdog/replay keep running in the background until you `farm stop`){R}")

if __name__=="__main__":
    repl()
