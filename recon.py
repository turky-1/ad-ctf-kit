#!/usr/bin/env python3
"""
recon.py — build the service inventory from YOUR OWN vulnbox.

If the organizers tell you nothing about the services, it does not matter: you are root on the
box that runs them. Every service you defend is a listening socket, an executable, a working
directory and a source tree — all readable by you. This reconstructs the inventory they did
not hand you, and emits the `config.SERVICES` block plus the `hunt.py` command per service.

    sudo python3 recon.py                # full inventory
    sudo python3 recon.py --json         # machine output
    sudo python3 recon.py --install SVC  # also write the snippet into config.py? no — prints it

Read-only. It never starts, stops, patches or writes to a service. Output goes to
state/services.json (plus the console).

Two branches:
  • shell on the box   -> this file: ports, pids, sources, flag paths, languages
  • network only       -> arsenal.py discover <ip> / triage.py <binary> from the outside
"""
import os, re, sys, json, glob, argparse, subprocess
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import cfg

DIR = os.path.dirname(os.path.realpath(__file__))
STATE = cfg.STATE_DIR


def sh(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception:
        return ""


# ── sockets -> processes ────────────────────────────────────────────────────
def listening():
    """[(port, inode)] from /proc/net/tcp*, no root required."""
    out = []
    for name in ("tcp", "tcp6"):
        try:
            lines = open(f"/proc/net/{name}").read().splitlines()[1:]
        except Exception:
            continue
        for line in lines:
            f = line.split()
            if len(f) < 10 or f[3] != "0A":          # 0A = LISTEN
                continue
            port = int(f[1].split(":")[1], 16)
            out.append((port, f[9]))
    return out


def pid_for_inode(inode):
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        fd = f"/proc/{pid}/fd"
        try:
            for f in os.listdir(fd):
                try:
                    if os.readlink(os.path.join(fd, f)) == f"socket:[{inode}]":
                        return int(pid)
                except OSError:
                    continue
        except (PermissionError, FileNotFoundError):
            continue
    return None


def proc_info(pid):
    d = {}
    try:
        d["exe"] = os.readlink(f"/proc/{pid}/exe")
    except Exception:
        d["exe"] = ""
    try:
        d["cwd"] = os.readlink(f"/proc/{pid}/cwd")
    except Exception:
        d["cwd"] = ""
    try:
        d["cmd"] = open(f"/proc/{pid}/cmdline").read().replace("\0", " ").strip()
    except Exception:
        d["cmd"] = ""
    try:
        d["cgroup"] = open(f"/proc/{pid}/cgroup").read().strip()
    except Exception:
        d["cgroup"] = ""
    return d


# ── language + source ──────────────────────────────────────────────────────
def language(info):
    e = (info.get("exe") or "").lower()
    c = (info.get("cmd") or "").lower()
    if "python" in e or "python" in c:
        return "python"
    if "php" in e or "php" in c:
        return "php"
    if "node" in e or "node" in c:
        return "node"
    if "java" in e or "java" in c:
        return "java"
    if "ruby" in e or "ruby" in c:
        return "ruby"
    if e.endswith(("/sh", "/bash")):
        return "shell"
    return "binary"


EXT = {"python": (".py",), "php": (".php",), "node": (".js", ".ts"),
       "java": (".jar", ".java"), "ruby": (".rb",), "shell": (".sh",), "binary": ()}


def source_tree(info, lang):
    """Best guess at the directory the author actually edited."""
    cwd = info.get("cwd") or ""
    exe = info.get("exe") or ""
    for base in dict.fromkeys([cwd, os.path.dirname(exe)]):
        if not base or not os.path.isdir(base) or base.startswith(("/usr", "/lib", "/bin", "/sbin")):
            continue
        # bounded walk: a recursive glob over a home directory can run for minutes, and this
        # is a T+0 tool. Depth 3, stop at the first 40 matches.
        files = []
        exts = EXT.get(lang, ())
        root_depth = base.rstrip("/").count("/")
        for dp, dns, fns in os.walk(base):
            if dp.count("/") - root_depth >= 3:
                dns[:] = []
            dns[:] = [d for d in dns if d not in (".git", "__pycache__", "node_modules",
                                                  ".cache", "Downloads", ".local", ".npm")]
            for fn in fns:
                if fn.endswith(exts):
                    files.append(os.path.join(dp, fn))
                    if len(files) >= 40:
                        break
            if len(files) >= 40:
                break
        if files:
            return base, sorted({os.path.relpath(f, base) for f in files})[:12]
    return cwd, []


# ── flags ──────────────────────────────────────────────────────────────────
def flag_candidates(info, srcroot):
    out = []
    for base in dict.fromkeys([info.get("cwd") or "", srcroot or ""]):
        if not base or not os.path.isdir(base):
            continue
        for pat in ("flag*", "*.flag", "*flag*"):
            for f in glob.glob(os.path.join(base, pat))[:10]:
                if os.path.isfile(f):
                    out.append(f)
    for p in ("/flag", "/flag.txt"):
        if os.path.isfile(p):
            out.append(p)
    return list(dict.fromkeys(out))


def _shape_regex(v):
    """Run-length the character classes so the result is a usable regex, not a literal."""
    out, i = [], 0
    while i < len(v):
        c = v[i]
        cls = "A-Z" if c.isupper() else "a-z" if c.islower() else "0-9" if c.isdigit() else None
        if cls is None:
            out.append(re.escape(c)); i += 1; continue
        j = i
        while j < len(v) and v[j].isupper() == c.isupper() and v[j].islower() == c.islower() \
                and v[j].isdigit() == c.isdigit():
            j += 1
        out.append(f"[{cls}]{{{j-i}}}" if j - i > 1 else f"[{cls}]")
        i = j
    return "".join(out)


def flag_shape(path):
    """Read OUR OWN flag and infer the format — nobody has to tell us the regex."""
    try:
        v = open(path, "rb").read(256).decode("latin-1").strip().splitlines()[0].strip()
    except Exception:
        return None, None
    return v[:64], _shape_regex(v)


# ── main ───────────────────────────────────────────────────────────────────
def build():
    services = []
    for port, inode in listening():
        pid = pid_for_inode(inode)
        if pid is None:
            services.append({"port": port, "pid": None, "lang": "?", "cwd": "", "src": [],
                             "cmd": "", "flags": []})
            continue
        info = proc_info(pid)
        lang = language(info)
        root, files = source_tree(info, lang)
        flags = flag_candidates(info, root)
        services.append({"port": port, "pid": pid, "lang": lang, "cwd": info.get("cwd"),
                         "src": files, "cmd": info.get("cmd"),
                         "flags": flags, "root": root})
    # dedupe by port, drop our own tooling
    seen, out = set(), []
    for s in sorted(services, key=lambda x: x["port"]):
        if s["port"] in seen:
            continue
        if any(k in (s.get("cmd") or "") for k in ("ad/", "dsh", "node ", "python3 -m http")):
            pass                                   # keep, but they will look obvious
        seen.add(s["port"]); out.append(s)
    return out


def main():
    ap = argparse.ArgumentParser(description="reconstruct the service inventory from our own box")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--all", action="store_true", help="include 127.0.0.1-only listeners")
    a = ap.parse_args()

    services = build()
    if not a.json:
        print(f"\n  {len(services)} listening service(s) on this box\n")
        print(f"  {'PORT':>5}  {'PID':>6}  {'LANG':7}  {'FLAG PATH':34}  SOURCE")
        for s in services:
            fl = s["flags"][0] if s["flags"] else ""
            src = ", ".join(s["src"][:2]) if s["src"] else (s["cwd"] or "")
            print(f"  {s['port']:>5}  {str(s['pid'] or '-'):>6}  {s['lang']:7}  {fl[:34]:34}  {src[:40]}")

    sample_flag, shape = (None, None)
    for s in services:
        for f in s["flags"]:
            sample_flag, shape = flag_shape(f)
            if sample_flag:
                break
        if sample_flag:
            break

    if sample_flag and not a.json:
        print(f"\n  a flag on OUR box: {sample_flag}")
        print(f"  inferred shape:    {shape}")
        print(f"  -> FLAG_REGEX candidate: r\"{shape}\"")

    block = "SERVICES = [\n" + "".join(
        f'    {{"name": "svc{s["port"]}", "port": {s["port"]}, '
        f'"check": "{"http" if s["lang"] in ("python","php","node","java","ruby") else "tcp"}"}},\n'
        for s in services) + "]\n"

    if not a.json:
        print("\n  config.py:")
        for line in block.rstrip().splitlines():
            print("  " + line)
        print("\n  next, per service:")
        for s in services:
            root = s.get("root") or s.get("cwd") or ""
            if not root or root in ("/", os.path.expanduser("~")):
                print(f'    # port {s["port"]}: no source tree found (binary? run triage.py)')
                if s.get("exe"):
                    print(f'    python3 triage.py "{s["exe"]}"')
            else:
                print(f'    python3 hunt.py scan "{root}"   # port {s["port"]}')
        if any(s["pid"] is None for s in services):
            print("\n  note: a listener had no readable pid — run this with sudo for the full map")
    else:
        print(json.dumps({"services": services,
                          "flag_sample": sample_flag, "flag_shape": shape,
                          "config": block}, indent=2))

    os.makedirs(STATE, exist_ok=True)
    with open(os.path.join(STATE, "services.json"), "w") as f:
        json.dump({"services": services, "flag_sample": sample_flag,
                   "flag_shape": shape, "config": block}, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
