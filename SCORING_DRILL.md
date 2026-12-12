# SCORING DRILL — does detection become points?

Detection is not scoring. This is the end-to-end path, run against the real ForcAD protocol
(local mock) and the five practice-range services.

```
$ forcad.py probe --submit
  ✓ status   {'phase': 'scoring', 'round': 100}
  ✓ teams    4 team(s), npc=['npc']
  ✓ attack   keys=['1', '2']   sample: {"notes": ["id-aaa", "id-bbb"]}
  ✓ submit   raw='accepted' classified=ACCEPTED
  contract looks right

$ farm.py --once            # tick 1
  9 exploits fired across the range
  captured 4 new | submitted 4 (4 accepted) | totals ACCEPTED=149 NEW=0

$ farm.py --once            # tick 2
  captured 0 new | submitted 0 (0 accepted) | totals ACCEPTED=149 NEW=0
```

## What this proves

1. **Attack → capture → submit → accepted** works through the real `PUT /flags` contract, not a
   stand-in: raw `accepted`, classified ACCEPTED.
2. **Dedupe holds.** A second tick re-fires the same exploits, captures the same flags, and
   submits **zero** — no quota burned on repeats, which is the failure mode that gets teams
   rate-limited at exactly the wrong moment.
3. **Pacing is well inside the budget.** Four flags in a tick is 4% of a 100-flag batch; the
   submitter's `min_interval_s` was never approached.
4. **The validate gate works in anger**: three exploits that failed their self-oracle were
   skipped rather than fired at an enemy (`aa_corpus`, `auto_svc_ret2win`, `gen_probe`).

## What it does not prove

- The mock is not ForcAD. Field names, error bodies and rate-limit behaviour at 300 tickets are
  still unverified; `forcad probe --submit` at T+0 is the only real check.
- Four capturable flags is a small sample; a real round has ~5 services × N teams.
- Catch-and-replay (flags observed on the wire) was exercised in an earlier soak, not here.

Recorded because "it scores" is a claim that should carry evidence, and this is the evidence.
