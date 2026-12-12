#!/usr/bin/env python3
"""
harden.py — DEFENSE / HARDENING pass on YOUR vulnbox (deterministic, no AI).

Point it at your box and it:
  1. BACKS UP each service's files (rollback insurance).
  2. SCANS service dirs for the weaknesses attackers hit first in A/D:
       • webshells / obvious backdoors (eval/system/exec on request input)
       • exposed secrets (.env, .git, config with passwords, *.bak/*.old/*.swp)
       • world-writable files/dirs the checker doesn't need writable
  3. AUTO-FIXES the clearly-safe ones (tighten perms on secrets, strip +w from world).
  4. REPORTS everything else for you to fix by hand (auto-patching service logic risks
     breaking the checker, so that stays your call).
  5. Reminds you to arm the watchdog (auto-restore).

    python3 harden.py            # scan + safe auto-fix + report
    python3 harden.py --scan     # scan + report only, change nothing

Findings print as [FIX] (done for you) / [WARN] (you handle it) / [OK].
"""
import os, sys, re, stat, subprocess
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import cfg
config = cfg.config

DIR = os.path.dirname(os.path.realpath(__file__))
G="\033[32m"; Y="\033[33m"; Rr="\033[31m"; C="\033[36m"; D="\033[2m"; Z="\033[0m"; B="\033[1m"
SCAN_ONLY = "--scan" in sys.argv
fixes=warns=0

def FIX(m):  global fixes; fixes+=1; print(f"  {G}[FIX]{Z}  {m}")
def WARN(m): global warns; warns+=1; print(f"  {Y}[WARN]{Z} {m}")
def OK(m):   print(f"  {D}[ok]   {m}{Z}")

# patterns for likely backdoors/webshells in source files
SHELL_RE = re.compile(
    rb"(eval|assert|system|exec|passthru|shell_exec|popen|proc_open|os\.system|subprocess\.)\s*\(\s*\$?_?(GET|POST|REQUEST|input|argv)",
    re.I)
SECRET_NAMES = re.compile(r"(^\.env$|^\.git$|\.bak$|\.old$|\.orig$|\.swp$|~$|\.sql$|id_rsa$|\.pem$)", re.I)
SRC_EXT = (".php",".py",".js",".rb",".pl",".sh",".jsp",".go")

def backup():
    paths = config.BACKUP_PATHS or config.SERVICE_DIRS or {}
    if not paths:
        WARN("no BACKUP_PATHS/SERVICE_DIRS set — can't snapshot for rollback (set them in config.py)")
        return
    dest=os.path.join(cfg.STATE_DIR,"backups"); os.makedirs(dest,exist_ok=True)
    for name,path in paths.items():
        if not os.path.exists(path): WARN(f"backup: '{name}' path {path} not found"); continue
        tgz=os.path.join(dest,f"{name}.tar.gz")
        try:
            subprocess.run(["tar","czf",tgz,"-C",os.path.dirname(path) or "/",os.path.basename(path)],
                           check=True,capture_output=True)
            OK(f"backed up '{name}' -> {tgz}")
        except Exception as e: WARN(f"backup of '{name}' failed: {e}")

def scan_dir(name, root):
    if not os.path.isdir(root):
        WARN(f"service '{name}': dir {root} not found — set SERVICE_DIRS['{name}']"); return
    print(f"{C}· scanning '{name}'  ({root}){Z}")
    for dp,dns,fns in os.walk(root):
        for fn in fns+dns:
            full=os.path.join(dp,fn)
            # exposed secrets / junk
            if SECRET_NAMES.search(fn):
                try: m=stat.S_IMODE(os.lstat(full).st_mode)
                except Exception: continue
                if m & 0o077:
                    if SCAN_ONLY: WARN(f"secret readable by others: {full} (mode {oct(m)})")
                    else:
                        try: os.chmod(full,0o600); FIX(f"tightened perms on secret: {full} -> 600")
                        except Exception as e: WARN(f"couldn't chmod {full}: {e}")
                else: OK(f"secret present but not world-readable: {full}")
                if fn in (".git",".env"):
                    WARN(f"{fn} inside webroot — make your web server DENY it (don't delete; may break build)")
        for fn in fns:
            full=os.path.join(dp,fn)
            # world-writable
            try: m=stat.S_IMODE(os.lstat(full).st_mode)
            except Exception: continue
            if m & 0o002:
                if SCAN_ONLY: WARN(f"world-writable: {full} (mode {oct(m)})")
                else:
                    try: os.chmod(full, m & ~0o002); FIX(f"removed world-write: {full}")
                    except Exception as e: WARN(f"couldn't fix perms {full}: {e}")
            # webshell / backdoor patterns in source
            if fn.lower().endswith(SRC_EXT):
                try:
                    with open(full,"rb") as f: data=f.read(200000)
                except Exception: continue
                if SHELL_RE.search(data):
                    WARN(f"possible backdoor/webshell (runs request input): {full} — REVIEW & remove by hand")

def main():
    print(f"{B}── harden: defending your vulnbox ──{Z}  {D}{'(scan only)' if SCAN_ONLY else '(scan + safe auto-fix)'}{Z}")
    print(f"{B}Backup{Z}");  backup()
    dirs = config.SERVICE_DIRS or config.BACKUP_PATHS or {}
    print(f"{B}Weakness scan{Z}")
    if not dirs: WARN("no SERVICE_DIRS set — nothing to scan. Add them in config.py.")
    for name,root in dirs.items(): scan_dir(name,root)
    print(f"{B}Defense autopilot{Z}")
    if config.SERVICES: OK("services configured — start the watchdog:  ad → defend start")
    else: WARN("no SERVICES set — watchdog can't guard anything")
    print(f"\n{B}──{Z} {G}{fixes} auto-fixed{Z}, {Y}{warns} to review{Z}. "
          f"{D}Re-run after you fix the WARNs. Then: defend start.{Z}")

if __name__=="__main__":
    main()
