#!/usr/bin/env python3
"""
clock.py — learn the checker's tick from your own wire, and submit just after the rotation.

A flag is worth the same to whoever submits it first. The checker plants a new one on a fixed
period, and its reads of your flag are on your own interface. Fit the period and phase, then
fire the farm a second after the boundary instead of a random fraction into the tick.

    python3 clock.py --pcap state/pcaps            # report period / phase / next boundary
    python3 clock.py --times 1,21,41.3,61.1        # fit a list of timestamps (self-test)
    python3 clock.py --pcap state/pcaps --wait     # block until the next boundary

    farm --once --align                            # farm waits for the boundary first

It never blocks longer than half a tick, and with too few samples it refuses rather than
guessing — a wrong phase is worse than no alignment.
"""
import os, sys, glob, time, json, statistics, argparse

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import cfg
config = cfg.config
import replay

try:
    import re
    FLAG_RE = re.compile(config.FLAG_REGEX)
except Exception:
    import re
    FLAG_RE = re.compile(r"[A-Z0-9]{31}=")

STATE = os.path.join(cfg.STATE_DIR, "clock.json")


def fit(times, min_samples=4):
    """timestamps -> {period, phase, last, next, confidence}. Median of deltas, outliers
    dropped, and a refusal when the evidence is too thin."""
    ts = sorted(float(t) for t in times)
    if len(ts) < min_samples:
        return {"ok": False, "reason": f"need {min_samples}+ samples, have {len(ts)}"}
    deltas = [b - a for a, b in zip(ts, ts[1:]) if b > a]
    if not deltas:
        return {"ok": False, "reason": "no positive deltas"}
    med = statistics.median(deltas)
    kept = [d for d in deltas if 0.5 * med <= d <= 1.5 * med]
    if len(kept) < 2:
        return {"ok": False, "reason": "timing too irregular to fit"}
    period = statistics.median(kept)
    conf = len(kept) / len(deltas)
    last = ts[-1]
    phase = last % period
    return {"ok": True, "period": round(period, 3), "phase": round(phase, 3),
            "last": round(last, 3), "next": round(last + period, 3),
            "confidence": round(conf, 2), "samples": len(ts)}


def times_from_pcap(pcapdir):
    """When did a flag leave us? Those are the checker's reads, one per rotation."""
    out = []
    for pcap in sorted(glob.glob(os.path.join(pcapdir, "*.pcap"))):
        for pkt in replay._tshark(pcap, "http.response",
                                  ["frame.time_epoch", "http.file_data"]):
            L = pkt.get("_source", {}).get("layers", {})
            body = replay._unhex(replay._get(L, "http.file_data") or "")
            if body and FLAG_RE.search(body.decode("latin-1")):
                t = replay._get(L, "frame.time_epoch")
                if t:
                    out.append(float(t))
        for pkt in replay._tshark(pcap, "tcp.payload",
                                  ["frame.time_epoch", "tcp.payload"]):
            L = pkt.get("_source", {}).get("layers", {})
            b = replay._unhex(replay._get(L, "tcp.payload") or b"")
            if b and FLAG_RE.search(b.decode("latin-1")):
                t = replay._get(L, "frame.time_epoch")
                if t:
                    out.append(float(t))
    return sorted(set(out))


def wait_next(fitres, max_wait=None):
    """Sleep until just after the next boundary. Returns seconds slept, or 0."""
    if not fitres.get("ok"):
        return 0
    now = time.time()
    period = fitres["period"]
    nextb = fitres["next"]
    if nextb < now:                          # jump, do not iterate: a stale fit is millions
        nextb += (int((now - nextb) // period) + 1) * period
    target = nextb + 1.0                     # a second after rotation: fresh, not racing
    wait = target - now
    if wait <= 0:
        return 0.0
    if max_wait is not None:
        wait = min(wait, max_wait)
    time.sleep(wait)
    return wait


def save(fitres):
    try:
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        with open(STATE, "w") as f:
            json.dump({"fit": fitres, "at": time.time()}, f)
    except Exception:
        pass


def load():
    try:
        with open(STATE) as f:
            d = json.load(f)
        return d.get("fit")
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser(description="fit the checker's tick and align to it")
    ap.add_argument("--pcap", default=os.path.join(cfg.STATE_DIR, "pcaps"))
    ap.add_argument("--times", default="", help="comma-separated timestamps (self-test)")
    ap.add_argument("--wait", action="store_true", help="sleep until the next boundary")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if a.times:
        ts = [float(x) for x in a.times.split(",") if x.strip()]
    else:
        ts = times_from_pcap(a.pcap)
    res = fit(ts)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        if not res.get("ok"):
            print(f"clock: {res.get('reason')} (samples={len(ts)})")
        else:
            print(f"clock: period {res['period']}s  phase {res['phase']}s  "
                  f"confidence {res['confidence']}  samples {res['samples']}")
            if time.time() - res["next"] > 2 * res["period"]:
                print(f"       fit is stale (last sample {time.time()-res['last']:.0f}s ago)"
                      f" — rerun during the game")
            else:
                left = (res["next"] - time.time()) % res["period"]
                print(f"       next rotation in {left:.1f}s")
    if res.get("ok"):
        save(res)
    if a.wait and res.get("ok"):
        slept = wait_next(res, max_wait=0.5 * float(config.TICK_SECONDS))
        print(f"       waited {slept:.1f}s for the boundary")
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
