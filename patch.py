#!/usr/bin/env python3
"""
patch.py — close the hole without breaking the service, and prove both.

"The service must keep working" is the rule that makes patching scary. So make the machine hold
it: apply a minimal, conservative fix, re-hit the endpoint the patch touched with a benign
request, and **revert automatically** if the endpoint stops answering.

    python3 patch.py <service-dir>                  # show the diff, change nothing
    python3 patch.py <service-dir> --apply          # patch, verify, keep or revert
    python3 patch.py <service-dir> --apply --revert # put it back

The fix it applies is deliberately the smallest one that works for path traversal: resolve the
attacker's value to a basename, so `../flag.txt` becomes `flag.txt` and the route keeps serving
normal files. It refuses anything it cannot patch safely — a wrong patch costs SLA every tick.

Verification is route-level, not a generic ping: it asks the route the patch touched for a
benign file and requires a non-empty 200.
"""
import os, re, sys, time, shutil, argparse, socket, subprocess

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import cfg
config = cfg.config
import hunt


def http(host, port, path, timeout=4.0):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                   f"Connection: close\r\n\r\n").encode("latin-1", "replace"))
        buf = b""
        while len(buf) < 262144:
            d = s.recv(8192)
            if not d:
                break
            buf += d
        s.close()
        txt = buf.decode("latin-1", errors="replace")
        m = re.match(r"HTTP/\d\.\d\s+(\d{3})", txt)
        return (int(m.group(1)) if m else 0), txt
    except Exception:
        return 0, ""


def find_assignment(path, param):
    """The line that turns a request parameter into a local: `name = q.get("file")`."""
    rx = re.compile(r"^(\s*)(\w+)\s*=\s*.*[\w.\]]*\.get\(\s*[\"']" + re.escape(param) + r"[\"']")
    for i, line in enumerate(open(path, encoding="utf-8", errors="replace").read().splitlines()):
        m = rx.match(line)
        if m:
            return i, m.group(2), m.group(1)
    return None


def plan(root):
    """Pick the top traversal finding and work out the one-line fix."""
    findings = [f for f in hunt.scan(root) if f["class"] == "traversal" and f["param"]]
    if not findings:
        return None
    for f in findings:
        p = os.path.join(root, f["file"])
        a = find_assignment(p, f["param"])
        if not a:
            continue
        line_no, var, indent = a
        fix = f"{indent}{var} = os.path.basename({var})"
        src = open(p, encoding="utf-8", errors="replace").read().splitlines()
        already = len(src) > line_no + 1 and src[line_no + 1].strip() == fix.strip()
        return {"finding": f, "path": p, "line": line_no, "var": var,
                "indent": indent, "fix": fix, "already": already}
    return None


def show(pl):
    f = pl["finding"]
    src = open(pl["path"], encoding="utf-8", errors="replace").read().splitlines()
    print(f"\n  {f['file']}:{f['line']}  {f['class']}  {f['route']}?{f['param']}")
    print(f"  patch {pl['path']}:{pl['line']+1}")
    print(f"  - {src[pl['line']]}")
    print(f"  + {src[pl['line']]}")
    print(f"  + {pl['fix']}")


def verify(host, port, route, param, benign):
    """Route-level proof: the endpoint the patch touched still serves a normal file."""
    path = f"{route}?{param}={benign}"
    st, raw = http(host, port, path)
    body = raw.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in raw else ""
    ok = st == 200 and len(body.strip()) > 0 and "denied" not in body.lower()
    return ok, path, st, body[:60]


def listener_pid(port):
    """Who owns the listening socket. If this does not change after a 'restart', the patch is
    on disk but the old process is still answering — and verification would pass against
    vulnerable code."""
    try:
        out = subprocess.run(["ss", "-ltnp"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return None
    for line in out.splitlines():
        if f":{port} " in line and "pid=" in line:
            m = re.search(r"pid=(\d+)", line)
            return int(m.group(1)) if m else None
    return None


def _restart(cmd, wait=2.0):
    if not cmd:
        return False
    import subprocess
    try:
        subprocess.run(cmd, shell=True, timeout=30, capture_output=True)
    except Exception:
        pass
    time.sleep(wait)
    return True


def main():
    ap = argparse.ArgumentParser(description="patch a traversal safely, with auto-revert")
    ap.add_argument("root")
    ap.add_argument("--at", default="127.0.0.1:5001", help="where the service runs (verify)")
    ap.add_argument("--benign", default="", help="a normal file the route should still serve")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--revert", action="store_true", help="restore every .bak in the dir")
    ap.add_argument("--check", action="store_true",
                    help="verify after a manual restart; revert automatically on failure")
    ap.add_argument("--restart", default="", help="command to restart the service, e.g. 'systemctl restart notes'")
    a = ap.parse_args()

    host, _, port = a.at.rpartition(":")
    port = int(port) if port else 80
    if not host:
        host, port = a.at, 80

    if a.revert:
        n = 0
        for dp, _dns, fns in os.walk(a.root):
            for f in fns:
                if f.endswith(".bak"):
                    src = os.path.join(dp, f)
                    shutil.copy(src, src[:-4])
                    os.remove(src)
                    print(f"  reverted {os.path.relpath(src[:-4], a.root)}")
                    n += 1
        print(f"  {n} file(s) reverted")
        return 0

    pl = plan(a.root)

    def benign_value():
        if a.benign:
            return a.benign
        for cand in ("data/price.txt", "price.txt", "index.html", "readme.txt"):
            if os.path.exists(os.path.join(a.root, cand)):
                return os.path.basename(cand)
        return "index.html"

    def do_check(pl):
        route, param = pl["finding"]["route"], pl["finding"]["param"]
        ok, path, st, body = verify(host, port, route, param, benign_value())
        print(f"  verify: GET {path} -> {st or 'no answer'}  "
              f"{'alive: ' + repr(body) if ok else 'BROKEN'}")
        return ok

    if a.check:
        if not pl:
            print("[patch] cannot locate the finding to verify — is the patch already in place?")
            return 2
        if do_check(pl):
            print("  kept.")
            return 0
        print("  BROKEN after the patch — reverting")
        n = 0
        for dp, _dns, fns in os.walk(a.root):
            for f in fns:
                if f.endswith(".bak"):
                    shutil.copy(os.path.join(dp, f), os.path.join(dp, f[:-4]))
                    print(f"  reverted {os.path.relpath(f[:-4], a.root)}")
                    n += 1
        _restart(a.restart)
        print(f"  {n} file(s) reverted — the service is back")
        return 1

    if not pl:
        print(f"[patch] no safely-patchable traversal in {a.root}")
        return 2

    if pl.get("already"):
        print(f"[patch] {os.path.relpath(pl['path'], a.root)} is already patched — nothing to do")
        return 0
    show(pl)
    if not a.apply:
        print("\n  dry run — re-run with --apply to patch and verify")
        return 0

    # pre-flight: prove the endpoint works BEFORE touching it
    if not do_check(pl):
        print("  refusing: the route is not answering now, so a failure could not be attributed"
              " to the patch")
        return 3

    bak = pl["path"] + ".bak"
    shutil.copy(pl["path"], bak)
    src = open(pl["path"], encoding="utf-8", errors="replace").read().splitlines()
    src.insert(pl["line"] + 1, pl["fix"])
    tmp = pl["path"] + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(src) + "\n")
    os.replace(tmp, pl["path"])
    print(f"  applied one line (backup {os.path.basename(bak)})")

    if a.restart:
        pid_before = listener_pid(port)
        _restart(a.restart)
        pid_after = listener_pid(port)
        if pid_before is not None and pid_after == pid_before:
            print(f"  restart did NOT take effect (still pid {pid_after}) — reverting")
            shutil.copy(bak, pl["path"])
            return 1
        print(f"  restarted (pid {pid_before} -> {pid_after})")
        if do_check(pl):
            print("  kept. the exploit should now fail — check with: validate")
            return 0
        print("  BROKEN after restart — reverting")
        shutil.copy(bak, pl["path"])
        _restart(a.restart)
        print("  reverted; the service is back to its previous state")
        return 1
    print("  restart the service, then run:")
    print(f"    patch.py {a.root} --check --at {a.at} --restart '<your restart command>'")
    return 0


if __name__ == "__main__":
    sys.exit(main())
