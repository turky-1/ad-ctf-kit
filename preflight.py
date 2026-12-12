#!/usr/bin/env python3
"""
preflight.py — ONE command to run on game day after you fill config.py.
Green = ready. Yellow = works but check it. Red = will not work, fix before you start.

    python3 preflight.py
"""
import os, sys, re, json, time, socket, shutil, subprocess
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import cfg
config = cfg.config

DIR = os.path.dirname(os.path.realpath(__file__))

G="\033[32m"; Y="\033[33m"; Rr="\033[31m"; D="\033[2m"; Z="\033[0m"; B="\033[1m"
fails=0; warns=0
def ok(m):   print(f"  {G}✓{Z} {m}")
def warn(m): global warns; warns+=1; print(f"  {Y}!{Z} {m}")
def bad(m):  global fails; fails+=1; print(f"  {Rr}✗{Z} {m}")

def reachable(host, port, t=3):
    try: socket.create_connection((host,int(port)),timeout=t).close(); return True
    except Exception: return False

print(f"{B}── A/D preflight ──{Z}")

# tools
print(f"{B}Tools{Z}")
for t in ("tcpdump","tshark","python3"):
    (ok if shutil.which(t) else bad)(f"{t} {'found' if shutil.which(t) else 'MISSING'}")
try: import requests; ok("python 'requests' available")
except ImportError: warn("python 'requests' missing (hand-written exploits may need it: pip install requests)")

# flag + teams
print(f"{B}Flag & teams{Z}")
try: re.compile(config.FLAG_REGEX); ok(f"flag regex compiles: {config.FLAG_REGEX}")
except Exception as e: bad(f"flag regex invalid: {e}")
if config.MY_TEAM_ID in (None,0): warn(f"MY_TEAM_ID={config.MY_TEAM_ID} (0 = unset; you'd attack yourself)")
else: ok(f"MY_TEAM_ID={config.MY_TEAM_ID}")
ips=config.enemy_ips()
if ips: ok(f"{len(ips)} enemy IPs, e.g. {ips[0]}")
else: bad("no enemy IPs — set TEAM_IP_FORMAT / TEAM_IDS / MY_TEAM_ID")

# submit server
print(f"{B}Flag submission{Z}")
s=config.SUBMIT
if s["protocol"]=="forcad":
    ok("submit via ForcAD PUT /flags (see the ForcAD block below)")
elif s["protocol"]=="tcp":
    (ok if reachable(s["host"],s["port"]) else warn)(
        f"submit {s['host']}:{s['port']} (tcp) {'reachable' if reachable(s['host'],s['port']) else 'not reachable (ok if pre-game)'}")
else:
    (ok if s.get("http_url") else bad)(f"submit http_url: {s.get('http_url') or 'UNSET'}")

# capture iface
print(f"{B}Traffic replay (offense){Z}")
try:
    ifaces=[l.split(': ')[1].split('@')[0] for l in
            subprocess.run(["ip","-o","link"],capture_output=True,text=True).stdout.splitlines()]
except Exception:
    ifaces=[]
if config.CAPTURE_IFACE in ifaces: ok(f"capture iface '{config.CAPTURE_IFACE}' exists")
else: warn(f"capture iface '{config.CAPTURE_IFACE}' not in {ifaces or '?'} — set CAPTURE_IFACE")
if os.geteuid()!=0: warn("not root: run capture as  sudo python3 replay.py run  (or: ad → replay start)")

# ForcAD platform
print(f"{B}ForcAD{Z}")
url=str(getattr(config,"FORCAD_URL","")).rstrip("/")
tok=str(getattr(config,"FORCAD_TOKEN",""))
is_forcad = config.SUBMIT.get("protocol") == "forcad"
if not url or "CHANGEME" in url:
    (bad if is_forcad else warn)("FORCAD_URL not set (see API.md)")
else:
    ok(f"FORCAD_URL {url}")
    try:
        import urllib.request, json as _j
        with urllib.request.urlopen(url+"/api/v1/client/status/", timeout=5) as r:
            st=_j.loads(r.read().decode("utf-8","replace"))
        ok(f"platform reachable — phase {st.get('phase') or st.get('state')}, round {st.get('round')}")
    except Exception as e:
        warn(f"status endpoint not reachable ({e}) — ok before the briefing")
if not tok or "CHANGEME" in tok:
    (bad if is_forcad else warn)("FORCAD_TOKEN not set (X-Team-Token)")
else: ok("team token present")
if config.SUBMIT.get("protocol")!="forcad": warn("SUBMIT.protocol is not 'forcad' — this event uses it")
if config.FLAG_REGEX!=r"[A-Z0-9]{31}=": warn(f"FLAG_REGEX {config.FLAG_REGEX!r} != rules 4.1")
if int(config.TICK_SECONDS)!=60: warn(f"TICK_SECONDS={config.TICK_SECONDS} — rounds are 60s")
if int(config.SUBMIT.get("flag_lifetime_s",0))!=300: warn("flag_lifetime_s should be 300 (5 rounds)")
if getattr(config,"ALLOW_INBOUND_PROXY",False): bad("ALLOW_INBOUND_PROXY is on — rules 8.9 prohibit an inbound proxy")

# services + defense
print(f"{B}Services & defense{Z}")
if not config.SERVICES: warn("no SERVICES set — watchdog/replay filter have nothing to guard")
for svc in config.SERVICES:
    n=svc["name"]
    up=reachable(config.MY_VULNBOX,svc["port"])
    (ok if up else warn)(f"service '{n}' :{svc['port']} {'up' if up else 'not up (start it)'}")
    if (config.RESTORE_CMD or {}).get(n): ok(f"  restore cmd set for '{n}'")
    else: warn(f"  no RESTORE_CMD['{n}'] — watchdog will alert but can't auto-fix it")

# proof + deception
print(f"{B}Proof & deception{Z}")
val=os.path.join(cfg.STATE_DIR,"validation.json")
if os.path.exists(val):
    try:
        v=json.load(open(val))
        n=sum(1 for r in v.get("results",{}).values() if r.get("status")=="OK")
        age=(time.time()-v.get("when",0))/3600.0
        tot=len(v.get("results",{}))
        (ok if n else bad)(f"self-oracle: {n}/{tot} modules proven against our own box ({age:.1f}h ago)")
    except Exception:
        warn("validation.json unreadable — re-run: python3 validate.py")
else:
    warn("no self-oracle run — every exploit is unproven: python3 validate.py")
nets=getattr(config,"CHECKER_CIDRS",[]) or []
if nets: ok(f"checker allow-list: {nets}")
else: warn("CHECKER_CIDRS empty (decoy off — optional, set it if you run decoy.py)")

print(f"{B}──{Z} {G}{0 if fails else 'READY'}{Z}" if not fails else f"{B}──{Z} {Rr}{fails} blocker(s){Z}, {Y}{warns} warning(s){Z}")
print(f"  {G}0 blockers{Z}, {Y}{warns} warning(s){Z}" if not fails else "  fix the ✗ items above, then re-run.")
sys.exit(1 if fails else 0)
