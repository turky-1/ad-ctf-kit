#!/usr/bin/env python3
"""
watchdog.py — DEFENSE AUTOPILOT (deterministic, no AI).

A down service = the checker can't read your flag = you LOSE SLA points every tick. This
is the #1 way beginners bleed score. The watchdog checks each of YOUR services every few
seconds and, the moment one drops, AUTO-RUNS its restore command (config.RESTORE_CMD) to
bring it back inside the tick — then alerts you. It also backs up each service's files once
at the start so you can roll back if an attacker trashes them.

USAGE (on your vulnbox):
    python3 watchdog.py backup     # snapshot service dirs now (set BACKUP_PATHS in config)
    python3 watchdog.py run        # the game-day loop: check + auto-restore + alert
    python3 watchdog.py check      # one-shot status, no loop

Stop: touch ad/STOP  (or Ctrl-C).
"""
import os, sys, time, socket, subprocess, shutil
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import cfg
config = cfg.config

DIR      = os.path.dirname(os.path.realpath(__file__))
STOP     = os.path.join(DIR, "STOP")
BACKUPS  = os.path.join(cfg.STATE_DIR, "backups")
CHAN     = os.path.join(os.path.dirname(DIR), "ai-roundtable", "post.sh")
RESTORE_COOLDOWN = 20   # don't re-fire a restore more than once per this many seconds

def alert(msg):
    print(f"[watchdog] {msg}", flush=True)
    if getattr(config, "WATCHDOG_CHANNEL_ALERTS", False) and os.path.exists(CHAN):
        try:
            subprocess.run(["bash", CHAN, "watchdog", f"🛡️ DEFENSE: {msg}"],
                           timeout=8, capture_output=True)
        except Exception:
            pass

def is_up(svc):
    host = config.MY_VULNBOX
    port = svc["port"]
    try:
        if svc.get("check") == "http":
            import urllib.request
            with urllib.request.urlopen(f"http://{host}:{port}/", timeout=5) as r:
                return 200 <= r.status < 500
        socket.create_connection((host, port), timeout=5).close()
        return True
    except Exception:
        return False

def restore(name):
    cmd = (getattr(config, "RESTORE_CMD", {}) or {}).get(name)
    if not cmd:
        alert(f"'{name}' DOWN ❌ and no RESTORE_CMD set — fix it MANUALLY, now.")
        return
    alert(f"'{name}' DOWN ❌ — auto-restoring: {cmd}")
    try:
        # Detach: a restore command that backgrounds the service keeps the shell's pipes open,
        # so subprocess.run() would block until timeout and report a false "errored" every time.
        # Start it in its own session, close the pipes, and do not wait.
        subprocess.Popen(["bash", "-lc", cmd], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
        alert(f"restore of '{name}' launched (detached)")
    except Exception as e:
        alert(f"restore of '{name}' errored: {e}")

def backup():
    """Tar each path in config.BACKUP_PATHS so you can roll back a trashed service."""
    paths = getattr(config, "BACKUP_PATHS", {}) or {}
    if not paths:
        print("[watchdog] no BACKUP_PATHS set in config.py — skipping backup.")
        print('  add e.g.  BACKUP_PATHS = {"notes": "/srv/notes"}  to enable rollback.')
        return
    os.makedirs(BACKUPS, exist_ok=True)
    for name, path in paths.items():
        dest = os.path.join(BACKUPS, f"{name}.tar.gz")
        try:
            subprocess.run(["tar", "czf", dest, "-C", os.path.dirname(path) or "/",
                            os.path.basename(path)], check=True, capture_output=True)
            print(f"[watchdog] backed up '{name}' ({path}) -> {dest}")
        except Exception as e:
            print(f"[watchdog] backup of '{name}' failed: {e}")

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "backup":
        backup(); return
    if not config.SERVICES:
        print("[watchdog] no SERVICES configured in config.py — nothing to guard."); return
    once = (cmd == "check")
    if os.path.exists(STOP):
        os.remove(STOP)
    last = {}            # name -> up?
    last_restore = {}    # name -> ts of last restore attempt
    while True:
        up_count = 0
        for svc in config.SERVICES:
            name = svc["name"]
            up = is_up(svc)
            up_count += up
            if up and last.get(name) is False:
                alert(f"'{name}' is BACK UP ✅")
            elif not up:
                now = time.time()
                if now - last_restore.get(name, 0) >= RESTORE_COOLDOWN:
                    restore(name)
                    last_restore[name] = now
            last[name] = up
        print(f"[watchdog] {up_count}/{len(config.SERVICES)} services up", flush=True)
        if once or os.path.exists(STOP):
            break
        time.sleep(min(15, (config.TICK_SECONDS // 4) or 15))

if __name__ == "__main__":
    main()
