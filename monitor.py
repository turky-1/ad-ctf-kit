#!/usr/bin/env python3
"""Service monitor (defense) — every tick, check each of YOUR services is up.
Alerts to the roundtable channel + stdout the moment one goes down, so you can react
within the tick. A down service = the checker can't read your flag = lost points.

  python3 monitor.py           # loop
  python3 monitor.py --once
Stop: touch ad/STOP
"""
import os, sys, time, socket, subprocess
import cfg
config = cfg.config

DIR=os.path.dirname(os.path.realpath(__file__))
STOP=os.path.join(DIR,"STOP")
CHAN_POST=os.path.join(os.path.dirname(DIR),"ai-roundtable","post.sh")

def alert(msg):
    print(f"[monitor] {msg}")
    if os.path.exists(CHAN_POST):
        try: subprocess.run(["bash",CHAN_POST,"operator",f"⚠️ DEFENSE: {msg}"],
                            timeout=8, capture_output=True)
        except Exception: pass

def check(svc):
    host=config.MY_VULNBOX; port=svc["port"]
    try:
        if svc.get("check")=="http":
            import urllib.request
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=5) as r:
                return 200 <= r.status < 500
        else:
            socket.create_connection((host, port), timeout=5).close(); return True
    except Exception:
        return False

def main():
    once="--once" in sys.argv
    if not config.SERVICES:
        print("[monitor] no SERVICES configured in config.py — nothing to watch.");
        if once: return
    last={}
    if os.path.exists(STOP): os.remove(STOP)
    while True:
        for svc in config.SERVICES:
            up=check(svc); name=svc["name"]
            if up and last.get(name) is False:
                alert(f"service '{name}' is BACK UP ✅")
            elif not up and last.get(name) in (True, None):
                alert(f"service '{name}' is DOWN ❌ (port {svc['port']}) — fix before the tick ends!")
            last[name]=up
        ok=sum(1 for s in config.SERVICES if last.get(s['name']))
        print(f"[monitor] {ok}/{len(config.SERVICES)} services up")
        if once or os.path.exists(STOP): break
        time.sleep(min(30, config.TICK_SECONDS//2 or 30))

if __name__=="__main__":
    main()
