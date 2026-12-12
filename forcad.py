#!/usr/bin/env python3
"""
forcad.py — the platform client for this event (ForcAD, ructf_http).

The rules gave us the real interface, so the kit talks to it directly:

    forcad sync        # teams -> state/teams.json (ip, id, kind); the NPC team is flagged
    forcad attack      # GET /api/v1/client/attack_data/ -> where each flag id lives
    forcad status      # phase + round, so you know whether you are allowed to attack
    forcad scoreboard  # FP and SLA per team per service
    forcad rules       # the game's own settings (inflation, FP start, volatility)

Everything is read-only: this never submits. Submission is submitter.py's job.
"""
import os, sys, json, argparse, urllib.request, urllib.error

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import cfg
config = cfg.config

STATE = cfg.STATE_DIR


def _get(path, timeout=10):
    url = getattr(config, "FORCAD_URL", "").rstrip("/") + path
    if not url.startswith("http") or "CHANGEME" in url:
        raise SystemExit("[forcad] FORCAD_URL is not set in config.py")
    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", "application/json")
    tok = getattr(config, "FORCAD_TOKEN", "")
    if tok and "CHANGEME" not in tok:
        req.add_header("X-Team-Token", tok)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raise SystemExit(f"[forcad] {path} -> HTTP {e.code}")
    except Exception as e:
        raise SystemExit(f"[forcad] {path} -> {e}")


def _save(name, data):
    os.makedirs(STATE, exist_ok=True)
    p = os.path.join(STATE, name)
    with open(p, "w") as f:
        json.dump(data, f, indent=1)
    return p


def cmd_teams():
    data = _get("/api/v1/client/teams/")
    teams = data if isinstance(data, list) else data.get("teams") or []
    rows = []
    for t in teams:
        rows.append({"id": t.get("id"), "ip": t.get("ip"), "name": t.get("name"),
                     "kind": t.get("kind", "team")})
    _save("teams.json", rows)
    print(f"{'ID':>3}  {'IP':16} {'KIND':6}  NAME")
    for r in sorted(rows, key=lambda x: (str(x["id"]))):
        print(f"{str(r['id']):>3}  {str(r['ip'] or '-'):16} {r['kind']:6}  {r['name']}")
    npc = [r for r in rows if r["kind"] == "npc"]
    if npc:
        print(f"\nNPC team: {npc[0]['name']} at {npc[0]['ip']} — its flags are accepted but "
              f"earn nothing (rules 4.7)")
    ips = [r["ip"] for r in rows if r["kind"] != "npc" and r["ip"]]
    print(f"\n{len(ips)} scored opponent(s). Set TEAM_IDS/TEAM_IP_FORMAT from the list above,")
    print(f"or keep TEAM_IP_FORMAT and just verify the IPs match.")
    return 0


def cmd_attack():
    data = _get("/api/v1/client/attack_data/")
    p = _save("attack_data.json", data)
    keys = list(data.keys())[:5] if isinstance(data, dict) else []
    print(f"attack data saved to {os.path.basename(p)}")
    print(f"top-level keys look like: {keys}")
    if isinstance(data, dict) and keys:
        sample = data[keys[0]]
        if isinstance(sample, dict):
            svc = list(sample.keys())[:3]
            print(f"inside {keys[0]}: services {svc}")
            for s in svc[:2]:
                print(f"  {s}: {str(sample[s])[:120]}")
    print("\nthe farm reads this automatically when FLAG_IDS_URL is set to "
          f"{getattr(config,'FORCAD_URL','')}/api/v1/client/attack_data/")
    return 0


def cmd_status():
    data = _get("/api/v1/client/status/")
    phase = data.get("phase") or data.get("state")
    rnd = data.get("round") or data.get("current_round")
    print(f"phase: {phase}   round: {rnd}   raw: {json.dumps(data)[:200]}")
    return 0


def cmd_scoreboard():
    data = _get("/api/v1/client/scoreboard/")
    _save("scoreboard.json", data)
    if isinstance(data, dict):
        teams = data.get("teams") or data.get("standings") or []
    else:
        teams = data
    for t in (teams if isinstance(teams, list) else [])[:20]:
        name = t.get("name") or t.get("team") or t.get("id")
        print(f"  {name}: {json.dumps(t)[:180]}")
    return 0


def cmd_rules():
    data = _get("/api/v1/rules")
    _save("rules.json", data)
    print(json.dumps(data, indent=1)[:2000])
    return 0


def cmd_probe():
    """Run the whole contract against the real platform, once, the moment the URL exists.
    This is the command that turns 'never spoken to the real ForcAD' into 'verified'."""
    import submitter, oracle
    ok = True
    try:
        st = _get("/api/v1/client/status/")
        print(f"  ✓ status   {st}")
    except SystemExit as e:
        print(f"  ✗ status   {e}"); ok = False
    try:
        ts = _get("/api/v1/client/teams/")
        rows = ts if isinstance(ts, list) else ts.get("teams") or []
        npc = [t for t in rows if isinstance(t, dict) and t.get("kind") == "npc"]
        print(f"  ✓ teams    {len(rows)} team(s), npc={[t.get('name') for t in npc]}")
        _save("teams.json", [{"id": t.get("id"), "ip": t.get("ip"), "name": t.get("name"),
                              "kind": t.get("kind", "team")} for t in rows if isinstance(t, dict)])
    except SystemExit as e:
        print(f"  ✗ teams    {e}"); ok = False
    try:
        ad = _get("/api/v1/client/attack_data/")
        k = list(ad)[:3] if isinstance(ad, dict) else "not a dict"
        print(f"  ✓ attack   keys={k}")
        if isinstance(ad, dict) and k:
            print(f"             sample: {json.dumps(ad[k[0]])[:120]}")
    except SystemExit as e:
        print(f"  ✗ attack   {e}"); ok = False
    if "--submit" in sys.argv:
        test = "PROBEPROBEPROBEPROBEPROBEPROBEP="
        test = test[:31] + "="
        res = submitter._submit_forcad([test])
        msg = res.get(test, "")
        print(f"  {'✓' if oracle.classify(msg) != 'ERROR' else '✗'} submit   raw={msg!r} "
              f"classified={oracle.classify(msg)}")
        ok = ok and oracle.classify(msg) != "ERROR"
    else:
        print("  · submit   skipped (add --submit to send one flag and see the raw verdict)")
    print(f"\n  {'contract looks right' if ok else 'SOMETHING DOES NOT MATCH — read the ✗ lines'}")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="ForcAD platform client")
    ap.add_argument("cmd", choices=["sync", "teams", "attack", "status", "scoreboard", "rules", "probe"])
    ap.add_argument("--submit", action="store_true", help="probe: send one test flag and show the verdict")
    a = ap.parse_args()
    return {"sync": cmd_teams, "teams": cmd_teams, "attack": cmd_attack,
            "status": cmd_status, "scoreboard": cmd_scoreboard, "rules": cmd_rules,
            "probe": cmd_probe}[a.cmd]()


if __name__ == "__main__":
    sys.exit(main())
