#!/usr/bin/env python3
"""
oracle.py — GROUND TRUTH for the farm (deterministic, no AI).

The kit's worst measured bug: submitter.classify() used substring regexes in the wrong order,
so "invalid flag" matched `valid` and "NOK" matched `ok` — every rejection was recorded as an
ACCEPTED flag. You would run a two-day event staring at a score you invented, unable to tell
which module was actually landing.

This module replaces it:
  • classify() is token/word based, reject-before-accept, and defaults to ERROR. Unknown is
    never silently a win.
  • a per-(module, team) ledger is kept, so the farm can order its tick by what is landing
    instead of by filename.

    python3 oracle.py test                 # run the regression table (must print no FAIL)
    python3 oracle.py report               # accept-rate per module × team
    python3 oracle.py reset                # wipe the ledger

Per-game override in config.py (exact tokens, not substrings):
    SUBMIT_ACCEPT = ["accepted", "correct"]
    SUBMIT_REJECT = ["invalid", "nok"]
    SUBMIT_DUP    = ["duplicate"]
"""
import os, re, sys, time, json, sqlite3

DIR = os.path.dirname(os.path.realpath(__file__))
try:
    import cfg as _cfg                     # state lives next to the active config (profile-isolated)
    _STATE = _cfg.STATE_DIR
except Exception:
    _STATE = os.environ.get("AD_STATE_DIR") or os.path.join(DIR, "state")
DB  = os.path.join(_STATE, "oracle.db")

try:
    import cfg
    config = cfg.config
except Exception:
    config = None

# Defaults match the common gameservers (enowars/faust/saarctf families). config.py wins.
ACCEPT = ["accepted", "accept", "correct", "congrat", "congratulations", "valid",
          "ok", "yep", "success", "successful", "flag"]
REJECT = ["invalid", "wrong", "unknown", "nok", "denied", "reject", "rejected",
          "incorrect", "bad", "fail", "failed", "error", "nope", "no"]
DUP    = ["duplicate", "dup", "already", "resubmit", "resubmitted"]
OWN    = ["own", "yours", "self"]
STALE  = ["expired", "stale", "late", "old", "timeout", "timedout"]

if config is not None:
    ACCEPT = list(getattr(config, "SUBMIT_ACCEPT", ACCEPT))
    REJECT = list(getattr(config, "SUBMIT_REJECT", REJECT))
    DUP    = list(getattr(config, "SUBMIT_DUP", DUP))

_WORD = re.compile(r"[a-z]+")
_NUM  = re.compile(r"^\s*([+-])\s*(\d+)")


def classify(resp):
    """Map a gameserver reply to NEW/ACCEPTED/REJECTED/DUP/ERROR. Reject-before-accept."""
    if resp is None:
        return "ERROR"
    s = str(resp).strip()
    if not s:
        return "ERROR"
    low = s.lower()
    toks = set(_WORD.findall(low))

    # "your own flag" precedes everything: it is a rejection that also means you wasted a slot
    if toks & set(OWN) and ("flag" in toks or "own" in toks):
        return "REJECTED"
    if toks & set(DUP):
        return "DUP"
    if toks & set(STALE):
        return "REJECTED"

    # leading +/-N verdicts (some gameservers answer "-1" / "+3 points")
    m = _NUM.match(low)
    if m:
        return "ACCEPTED" if m.group(1) == "+" else "REJECTED"

    # reject set first — the old code matched ACCEPT substrings first and that was the bug
    if toks & set(REJECT):
        return "REJECTED"
    if toks & set(ACCEPT):
        return "ACCEPTED"

    # Unknown wording: fall back to the calibrated rejection sample, if we have one.
    own = own_response()
    if own and _norm(s) == own:
        return "REJECTED"
    # A response that names the flag but matches nothing is not a win. Never guess.
    return "ERROR"


# ── auto-calibration ────────────────────────────────────────────────────────
# You cannot know a gameserver's wording in advance, and a zero-experience operator will not
# be watching. So learn it: submit ONE flag that is definitely ours (the gameserver rejects
# it), remember the exact reply, and treat any later unknown reply that matches it as a
# rejection. That is a differential verdict with no vocabulary required.
CALIB = os.path.join(_STATE, "verdict_own.json")
_OWN = {"loaded": False, "norm": None}


def _norm(resp):
    return re.sub(r"\s+", " ", str(resp or "").strip().lower())[:200]


def own_response():
    if not _OWN["loaded"]:
        _OWN["loaded"] = True
        try:
            with open(CALIB) as f:
                _OWN["norm"] = json.load(f).get("norm")
        except Exception:
            _OWN["norm"] = None
    return _OWN["norm"]


def calibrate(flag):
    """Submit one known-own flag; save the gameserver's exact rejection wording."""
    import submitter
    s = config.SUBMIT
    proto = s.get("protocol")
    try:
        if proto == "forcad":
            res = submitter._submit_forcad([flag])
        elif proto == "http":
            res = _submit_http_safe(flag)
        else:
            res = submitter._submit_tcp([flag])
    except Exception as e:
        return {"error": str(e)[:120]}
    resp = res.get(flag, "")
    if not resp or str(resp).startswith("ERROR"):
        return {"error": resp or "no response"}
    d = {"norm": _norm(resp), "raw": str(resp)[:200], "when": time.time()}
    os.makedirs(os.path.dirname(CALIB), exist_ok=True)
    with open(CALIB, "w") as f:
        json.dump(d, f, indent=2)
    _OWN.update(loaded=True, norm=d["norm"])
    return d


def _submit_http_safe(flag):
    import submitter
    return submitter._submit_http([flag])


# ── ledger ───────────────────────────────────────────────────────────────────
def _connect():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    c = sqlite3.connect(DB, timeout=10)
    c.execute("""CREATE TABLE IF NOT EXISTS ledger(
        exploit TEXT NOT NULL, team TEXT NOT NULL,
        attempts INTEGER DEFAULT 0, accepted INTEGER DEFAULT 0,
        dup INTEGER DEFAULT 0, rejected INTEGER DEFAULT 0,
        last_ok REAL DEFAULT 0, last_at REAL DEFAULT 0,
        PRIMARY KEY(exploit, team))""")
    return c


def record(exploit, team, status):
    """Update one (module, team) row from a submission verdict."""
    if not exploit or not team:
        return
    c = _connect()
    c.execute("""INSERT OR IGNORE INTO ledger(exploit,team) VALUES(?,?)""", (exploit, team))
    col = {"ACCEPTED": "accepted", "DUP": "dup", "REJECTED": "rejected"}.get(status)
    c.execute("UPDATE ledger SET attempts=attempts+1, last_at=? WHERE exploit=? AND team=?",
              (time.time(), exploit, team))
    if col:
        c.execute(f"UPDATE ledger SET {col}={col}+1 WHERE exploit=? AND team=?", (exploit, team))
    if status == "ACCEPTED":
        c.execute("UPDATE ledger SET last_ok=? WHERE exploit=? AND team=?",
                  (time.time(), exploit, team))
    c.commit(); c.close()


def scores():
    """exploit -> (accepted, attempts, score). Score is Laplace-smoothed."""
    out = {}
    try:
        c = _connect()
        rows = c.execute("""SELECT exploit, SUM(accepted), SUM(attempts) FROM ledger
                            GROUP BY exploit""").fetchall()
        c.close()
    except Exception:
        return out
    for name, acc, att in rows:
        acc = acc or 0; att = att or 0
        out[name] = (acc, att, (acc + 0.1) / (att + 1.0))
    return out


def order(exploits):
    """Order modules for the tick: proven first, unknown next, dead last."""
    sc = scores()
    return sorted(exploits, key=lambda p: (sc.get(os.path.basename(p), (0, 0, 0.1))[2],
                                           sc.get(os.path.basename(p), (0, 0, 0))[1]),
                  reverse=True)


def team_stats():
    """team -> (accepted, attempts, rejected)."""
    out = {}
    try:
        c = _connect()
        rows = c.execute("""SELECT team, SUM(accepted), SUM(attempts), SUM(rejected)
                            FROM ledger GROUP BY team""").fetchall()
        c.close()
    except Exception:
        return out
    for t, a, n, r in rows:
        out[t] = (a or 0, n or 0, r or 0)
    return out


def quarantined_teams(min_attempts=None, min_rejects=None):
    """A team whose flags never get accepted is either broken or feeding us fakes — which is
    exactly the trick we run against them. Stop spending submit quota on it and keep attacking
    it for a real one. Recovers automatically the moment any flag from it is accepted."""
    min_attempts = min_attempts or getattr(config, "QUARANTINE_MIN_ATTEMPTS", 6) if config else (min_attempts or 6)
    min_rejects = min_rejects or getattr(config, "QUARANTINE_MIN_REJECTS", 6) if config else (min_rejects or 6)
    return {t for t, (a, n, r) in team_stats().items()
            if a == 0 and r >= min_rejects and n >= min_attempts}


def quarantined_pairs(min_attempts=None, min_rejects=None):
    """Per-(exploit,team) version of quarantine, and the one the submitter uses. An exploit whose
    flags for ONE team never verify is grabbing fakes/garbage for that team — stop spending quota
    on that pair. Scoping it to the pair (not the whole team) is deliberate: a DIFFERENT, working
    exploit against the same team keeps submitting and can land a real flag, which lifts the
    quarantine. A per-team drop would also discard the good exploit's real flags, so the team could
    never get an acceptance and would stay quarantined forever."""
    ma = min_attempts or (getattr(config, "QUARANTINE_MIN_ATTEMPTS", 6) if config else 6)
    mr = min_rejects or (getattr(config, "QUARANTINE_MIN_REJECTS", 6) if config else 6)
    out = set()
    try:
        c = _connect()
        rows = c.execute("SELECT exploit,team,accepted,attempts,rejected FROM ledger").fetchall()
        c.close()
    except Exception:
        return out
    for ex, tg, a, n, r in rows:
        if (a or 0) == 0 and (r or 0) >= mr and (n or 0) >= ma:
            out.add((ex, tg))
    return out


def report():
    sc = scores()
    if not sc:
        print("no submissions recorded yet.")
        return
    print(f"{'ACCEPT':>7} {'TRIES':>6} {'RATE':>6}  MODULE")
    for name, (acc, att, score) in sorted(sc.items(), key=lambda kv: kv[1][2], reverse=True):
        print(f"{acc:>7} {att:>6} {score*100:>5.0f}%  {name}")


# ── regression table ─────────────────────────────────────────────────────────
CASES = [
    ("Accepted", "ACCEPTED"), ("ACCEPTED\n", "ACCEPTED"), ("ok", "ACCEPTED"),
    ("correct!", "ACCEPTED"), ("+3 points", "ACCEPTED"), ("valid flag", "ACCEPTED"),
    ("NOK", "REJECTED"), ("invalid flag", "REJECTED"), ("flag is invalid", "REJECTED"),
    ("WRONG", "REJECTED"), ("unknown flag", "REJECTED"), ("-1", "REJECTED"),
    ("already submitted", "DUP"), ("duplicate", "DUP"),
    ("your own flag", "REJECTED"), ("own flag", "REJECTED"),
    ("token expired", "REJECTED"), ("too old", "REJECTED"),
    ("", "ERROR"), (None, "ERROR"), ("hmm", "ERROR"),
]


def self_test():
    bad = 0
    for resp, want in CASES:
        got = classify(resp)
        flag = "ok  " if got == want else "FAIL"
        if got != want:
            bad += 1
        print(f"  {flag} {str(resp)[:24]!r:26} -> {got:9} (want {want})")
    print(f"\n{len(CASES)-bad}/{len(CASES)} cases pass")
    return 1 if bad else 0


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "test"
    if cmd == "test":
        return self_test()
    if cmd == "report":
        report(); return 0
    if cmd == "reset":
        try: os.remove(DB)
        except FileNotFoundError: pass
        print("ledger wiped."); return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
