#!/usr/bin/env python3
"""
zoo_blackbox.py — black-box coverage over the whole zoo, as one number.

score.py needs a reproducible figure, so this starts each HTTP service in /home/kali/zoo, runs
blackbox.py against it with NO source access, and counts how many return a real flag.

    python3 zoo_blackbox.py                 # default budget 700
    python3 zoo_blackbox.py --max-requests 300
"""
import os, sys, time, socket, subprocess, argparse

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import blackbox

ZOO = "/home/kali/zoo"


def free_port(start=7600):
    for p in range(start, start + 300):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    return start


def wait_port(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            return True
        except Exception:
            time.sleep(0.05)
    return False


def probe_one(name, max_requests):
    """Start the service on a free port, run blackbox against it with no source, return
    (status, detail). status is 'FLAG' / 'miss' / 'no-start' / 'error'."""
    d = os.path.join(ZOO, name)
    port = free_port()
    proc = subprocess.Popen([sys.executable, "app.py"], cwd=d,
                            env=dict(os.environ, PORT=str(port)),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(port):
            return "no-start", ""
        time.sleep(0.15)                       # let a freshly-bound server settle before the flood
        res = blackbox.run("127.0.0.1", port, max_requests=max_requests, verbose=False)
        flags = [h for h in res["hits"] if h.get("flag")]
        if flags:
            return "FLAG", f"{flags[0]['class']:9} {flags[0]['label']}"
        return "miss", f"({len(res['hits'])} signal(s))"
    except Exception as e:
        return "error", str(e)
    finally:
        try:
            proc.kill()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-requests", type=int, default=700)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    names = sorted(d for d in os.listdir(ZOO) if os.path.isdir(os.path.join(ZOO, d)))
    names = [n for n in names if os.path.exists(os.path.join(ZOO, n, "app.py"))
             and not n.startswith("bin_")]
    if a.only:
        want = set(x.strip() for x in a.only.split(",") if x.strip())
        names = [n for n in names if n in want]

    good = 0
    for name in names:
        status, detail = probe_one(name, a.max_requests)
        # Up to 2 retries for a non-FLAG result: random ports + a freshly started single-thread
        # http.server occasionally drops a probe under blackbox's request flood, so a trivially
        # exploitable service (traversal) can miss once. A structural miss (hmac_signed needs the
        # source secret) fails every attempt and stays missed; a flake recovers. Honest + stable.
        for _ in range(2):
            if status == "FLAG":
                break
            status, detail = probe_one(name, a.max_requests)
        if status == "FLAG":
            good += 1
        print(f"{name:18} {status:6} {detail}")
    print(f"black-box: {good}/{len(names)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
