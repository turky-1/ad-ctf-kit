#!/usr/bin/env python3
"""
triage.py — 30-second read on an unknown binary service.

When an A/D event ships a compiled service instead of a web app, this tells you what you are
looking at before you spend an hour on it: architecture, which protections are on, whether a
flag-printing function is still linked, which dangerous libc calls the authors used, and what
technique the binary's own shape is asking for.

    python3 triage.py ./service
    python3 triage.py ./service --run        # also start it and poke the protocol

It does not exploit anything. It answers: easy, medium or hard, and which way in.
"""
import os, re, sys, json, subprocess, argparse, shutil

DIR = os.path.dirname(os.path.realpath(__file__))


def sh(cmd, timeout=25):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return f"ERROR: {e}"


def elf_info(path):
    info = {"path": path}
    out = sh(["readelf", "-hW", path])
    m = re.search(r"Type:\s+(\S+)", out)
    info["type"] = m.group(1) if m else "?"
    m = re.search(r"Machine:\s+(.+)", out)
    info["machine"] = m.group(1).strip() if m else "?"
    info["pie"] = info["type"] == "DYN"
    info["static"] = "statically linked" in sh(["file", path])
    info["stripped"] = "not stripped" not in sh(["file", path])

    segs = sh(["readelf", "-lW", path])
    info["nx"] = not re.search(r"GNU_STACK.*RWE", segs)
    info["relro"] = "GNU_RELRO" in segs
    dyn = sh(["readelf", "-dW", path])
    info["full_relro"] = info["relro"] and ("BIND_NOW" in dyn or "NOW" in dyn)
    syms = sh(["readelf", "-sW", path]) + sh(["nm", "-D", path])
    info["canary"] = "__stack_chk_fail" in syms
    info["fortify"] = "__stack_chk_fail" in syms and "_chk" in syms
    return info


DANGER = ["gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf",
          "memcpy", "read", "recv", "system", "popen", "execve", "printf"]
WINSYM = re.compile(r"win|flag|secret|admin|shell|debug|backdoor|prize", re.I)


def symbols(path):
    """Only FUNCTIONS. A data symbol called g_flag is not a ret2win target — reporting it as
    one sends you to a `.data` address and a segfault."""
    out = sh(["nm", "-C", path], 25)
    win = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and WINSYM.search(parts[-1]) and parts[1] in "TtWw":
            win.append((parts[0], parts[-1]))
    return win


def imports(path):
    out = sh(["readelf", "-sW", path])
    found = {}
    for line in out.splitlines():
        if " UND " not in line:
            continue
        name = line.split()[-1].split("@")[0]
        if name in DANGER:
            found[name] = found.get(name, 0) + 1
    return found


def strings_of(path, limit=4000):
    out = sh(["strings", "-a", "-n", "4", path])
    lines = [l for l in out.splitlines() if l.strip()]
    keep = []
    for l in lines:
        if any(k in l.lower() for k in ("flag", "menu", "enter", "name", "note", "admin",
                                        "password", "usage", "welcome", ">", "%s", "%d")):
            keep.append(l)
    return keep[:60]


def verdict(info, wins, imp):
    easy, notes, shortcut = [], [], []
    if not info["pie"]:
        easy.append("no PIE — absolute addresses, ret2win is a straight jump")
    else:
        notes.append("PIE on — you need a leak before you can jump anywhere")
    if not info["canary"]:
        easy.append("no stack canary — overflow straight into the return address")
    else:
        notes.append("canary — leak it first, or overflow a heap/format-string path")
    if not info["nx"]:
        easy.append("NX off — stack is executable, shellcode works")
    else:
        notes.append("NX on — ROP/ret2libc instead of shellcode")
    if wins:
        shortcut.append(f"flag function still linked: {wins[0][1]} — ret2win is the target")
    if info["full_relro"]:
        notes.append("full RELRO — GOT is read-only")
    if len(easy) >= 2:
        lvl = "EASY"
    elif easy or shortcut:
        lvl = "MEDIUM"
    else:
        lvl = "HARD"
    return lvl, easy + shortcut, notes


def run_probe(path):
    """Start it, look at the protocol, feed one long line, report what happens."""
    try:
        p = subprocess.run([path], input=b"1\n" + b"A" * 120 + b"\n", capture_output=True,
                           timeout=6, cwd=os.path.dirname(os.path.abspath(path)) or ".")
        out = (p.stdout or b"").decode("latin-1", "replace")
        err = (p.stderr or b"").decode("latin-1", "replace")
        crashed = p.returncode < 0 or "core" in err.lower()
        return {"returncode": p.returncode, "stdout": out[:400], "stderr": err[:200],
                "crash_on_long_input": crashed}
    except subprocess.TimeoutExpired:
        return {"timeout": True, "note": "still running after 6s — probably waiting on a menu"}
    except Exception as e:
        return {"error": str(e)}


def main():
    ap = argparse.ArgumentParser(description="triage an unknown binary service")
    ap.add_argument("path")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not os.path.exists(a.path):
        print(f"no such file: {a.path}")
        return 2

    info = elf_info(a.path)
    wins = symbols(a.path)
    imp = imports(a.path)
    level, easy, notes = verdict(info, wins, imp)
    strs = strings_of(a.path)

    if a.json:
        print(json.dumps({"info": info, "wins": wins, "imports": imp,
                          "verdict": level, "easy": easy, "blockers": notes,
                          "strings": strs}, indent=2))
        return 0

    print(f"\n  {a.path}")
    print(f"  {info['machine']}   {'static' if info['static'] else 'dynamic'}   "
          f"{'stripped' if info['stripped'] else 'not stripped'}\n")
    print("  PROTECTIONS")
    print(f"    PIE        {'on' if info['pie'] else 'OFF'}")
    print(f"    canary     {'on' if info['canary'] else 'OFF'}")
    print(f"    NX         {'on' if info['nx'] else 'OFF (exec stack)'}")
    print(f"    RELRO      {'full' if info['full_relro'] else ('partial' if info['relro'] else 'off')}")
    print(f"\n  VERDICT: {level}")
    for e in easy:
        print(f"    + {e}")
    for n in notes:
        print(f"    - {n}")
    if wins:
        print("\n  INTERESTING SYMBOLS")
        for addr, name in wins[:6]:
            print(f"    {addr}  {name}")
    if imp:
        print("\n  DANGEROUS IMPORTS")
        for k, v in sorted(imp.items(), key=lambda kv: -kv[1]):
            print(f"    {k:10} x{v}")
    if strs:
        print("\n  PROTOCOL HINTS")
        for s in strs[:18]:
            print(f"    | {s[:76]}")
    if a.run:
        print("\n  LIVE PROBE")
        r = run_probe(a.path)
        for k, v in r.items():
            print(f"    {k}: {str(v)[:200]}")
    print("\n  NEXT: strings -a | grep -i flag · nm | grep -i win · "
          "run it under gdb, send 200 bytes, read the crash\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
