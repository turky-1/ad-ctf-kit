#!/usr/bin/env python3
"""
targets.py — who may we attack, and in what order.

Two rules and one formula decide this, and none of them is obvious:

  • Rules 2.3/3.3: during preparation only the NPC team may be attacked. The farm must not fire
    at opponents because a human clicked start early. The guard is here, not in the operator.
  • Rules 4.7: NPC flags are accepted but earn nothing — never spend a tick on them in scoring.
  • Rules 5.2: price = 50*sqrt(H)/(1+exp((sqrt(A)-sqrt(V))*ln(ln(H))/12)). With inflation on
    the attacker gains the PRICE. Worked through: as the owner's FP (V) grows relative to yours
    (A), the exponent goes negative and the price rises toward 50*sqrt(H) ~ 158 at H=10. So a
    flag from a team AHEAD of you is worth far more than one from a team already behind — and
    taking it off the leader also costs them the most. Attack the top of the board first.

    python3 targets.py            # show the order and why
    python3 targets.py --all      # ignore the phase guard (for inspection only)

Falls back to config.enemy_ips() whenever the platform cannot be read — never silently returns
an empty list, because an empty list looks exactly like "we are doing fine".
"""
import os, sys, json, math, time, urllib.request, urllib.error

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import cfg
config = cfg.config

STATE = cfg.STATE_DIR
_cache = {}


def _get(path, timeout=8):
    url = getattr(config, "FORCAD_URL", "").rstrip("/") + path
    if not url.startswith("http") or "CHANGEME" in url:
        return None
    try:
        req = urllib.request.Request(url, method="GET")
        req.add_header("Accept", "application/json")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


def _cached(key, ttl, fn):
    now = time.time()
    hit = _cache.get(key)
    if hit and now - hit[0] < ttl:
        return hit[1]
    val = fn()
    _cache[key] = (now, val)
    return val


def teams():
    """[{id, ip, name, kind}] — from forcad sync, refetched if missing."""
    def load():
        path = os.path.join(STATE, "teams.json")
        try:
            if time.time() - os.path.getmtime(path) < getattr(config, "TEAMS_TTL_S", 600):
                with open(path) as f:
                    return json.load(f)
        except Exception:
            pass
        data = _get("/api/v1/client/teams/")
        if data is None:
            return []
        rows = data if isinstance(data, list) else (data.get("teams") or [])
        out = [{"id": t.get("id"), "ip": t.get("ip"), "name": t.get("name"),
                "kind": t.get("kind", "team")} for t in rows if isinstance(t, dict)]
        try:
            os.makedirs(STATE, exist_ok=True)
            with open(os.path.join(STATE, "teams.json"), "w") as f:
                json.dump(out, f, indent=1)
        except Exception:
            pass
        return out
    return _cached("teams", 300, load)


def status():
    return _cached("status", 10, lambda: _get("/api/v1/client/status/") or {})


def scoreboard():
    return _cached("sb", 30, lambda: _get("/api/v1/client/scoreboard/") or {})


def current_round():
    st = status() or {}
    r = st.get("round") or st.get("current_round")
    try:
        return int(r)
    except Exception:
        return None


def phase_open():
    """Round < 61 means preparation: only the NPC may be attacked (rules 2.3)."""
    r = current_round()
    if r is None:
        return True                      # cannot read it; do not silently disarm
    return r >= 61


def nfc_ips():
    return [t["ip"] for t in teams() if t.get("kind") == "npc" and t.get("ip")]


def _fp_by_team():
    """id -> total FP, parsed leniently from whatever the scoreboard returns."""
    sb = scoreboard()
    rows = sb if isinstance(sb, list) else (sb.get("teams") or sb.get("standings") or [])
    out = {}
    for t in rows if isinstance(rows, list) else []:
        if not isinstance(t, dict):
            continue
        tid = t.get("id") or t.get("team_id") or t.get("team")
        fp = t.get("fp") or t.get("score") or t.get("points")
        if fp is None and isinstance(t.get("services"), dict):
            tot = 0.0
            for sv in t["services"].values():
                if isinstance(sv, dict):
                    tot += float(sv.get("fp") or sv.get("score") or 0)
            fp = tot
        try:
            out[str(tid)] = float(fp)
        except Exception:
            continue
    return out


def _id_by_ip():
    return {t["ip"]: str(t.get("id")) for t in teams() if t.get("ip")}


def price(A, V, H=10.0):
    """Rules 5.2, verbatim. Inflation on means the attacker gains this."""
    return 50.0 * math.sqrt(H) / (1.0 + math.exp((math.sqrt(A) - math.sqrt(V))
                                                  * math.log(math.log(H)) / 12.0))


def ordered(ignore_phase=False):
    enemies = list(config.enemy_ips())
    if not getattr(config, "ENFORCE_PHASES", True) or ignore_phase:
        return enemies
    if not phase_open():
        return nfc_ips()      # preparation: the NPC only, even if it is not a listed enemy
    npc = set(nfc_ips())
    enemies = [ip for ip in enemies if ip not in npc]   # rules 4.7: NPC flags earn nothing
    fp = _fp_by_team()
    idbyip = _id_by_ip()
    my_id = str(getattr(config, "MY_TEAM_ID", ""))
    A = fp.get(my_id, 2500.0)
    def value(ip):
        v = fp.get(idbyip.get(ip, ""), 2500.0)
        return price(A, v)
    return sorted(enemies, key=lambda ip: -value(ip))


def main():
    ignore = "--all" in sys.argv
    r = current_round()
    print(f"round: {r}   phase open: {phase_open()}")
    ts = teams()
    print(f"teams: {len(ts)}  npc: {nfc_ips()}")
    order = ordered(ignore)
    print(f"\nattack order (highest expected gain first; "
          f"{'phase guard ignored' if ignore else 'phase-guarded'}):")
    fp = _fp_by_team(); idbyip = _id_by_ip(); my_id = str(getattr(config, 'MY_TEAM_ID',''))
    A = fp.get(my_id, 2500.0)
    for ip in order:
        v = fp.get(idbyip.get(ip, ""), 2500.0)
        print(f"  {ip:16} owner FP {v:7.1f}  -> price {price(A, v):6.1f}")
    if not order:
        print("  (none) — during preparation this is correct; the NPC is the only legal target")
    return 0


if __name__ == "__main__":
    sys.exit(main())
