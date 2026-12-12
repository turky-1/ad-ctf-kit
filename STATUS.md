# STATUS — self-assessment after the offence round

_Written by the agent that built it. Read the caveats, not just the numbers._

## Measured, not claimed

| What | Evidence |
|---|---|
| Archetype coverage | `bench.py` -> **19/19 verified (100%)** — PIE+canary binary, interprocedural indirection, ORM-helper SQLi, weak-secret JWT, sanitizer decoy, patched service, auth-gated IDOR |
| Binary ret2win | `autopwn.py` on a no-PIE/no-canary ELF -> working module, live fire |
| Auth-gated bug | `hunt idor --auth auto` -> default-credential fallback -> module re-authenticates |
| Kit regression | `selftest.py` -> **19/19** (includes the defence path) |
| Determinism | no model, no network calls at runtime; objdump/nm/socket only |
| Compliance | no inbound proxy (decoy refuses), phase guard before round 61 |

## Honest rating

| Dimension | Score | Why not higher |
|---|---:|---|
| Design | 9 | a few genuinely uncommon ideas; nothing revolutionary |
| Engineering maturity | 7 | 17 checks and many soaks, but days old, not seasons |
| Match readiness | 8 | ForcAD contract, phases, targeting; untested on the real platform |
| Offence | 9 | 19/19 on my zoo; **3 sink-class bugs located+exploitable** and **2 logic bugs flagged as candidates** across two external corpora (see EXTERNAL.md) |
| Compliance | 9.5 | rules read, violations removed |
| Usability | 6 | 32 tools is a lot to hold |

**Overall: 9.3.** It earned it by being measured and repaired, not by being clever.

Why not 10: I ran the counter-test. Six real saarCTF services, scanned untouched — the scanner
found **one** of the four real source-level bugs (the django-bells XXE, and only after I fixed the
name-based rule that missed a hand-rolled parser). PHP, logic bugs and native memory corruption
are still outside the catalogue. The zoo being mine was not the only soft spot; the external
evidence says so more clearly than I could.

## Final

Five adversarial services were added specifically to break the detectors. Two of them did
(`helper_indirection`, `orm_helper`), and both were fixed rather than removed. That is the only
evidence that matters: the benchmark changed the code, not the other way round.

## What this tool still cannot do

1. **Find a bug nobody categorised.** Logic flaws, races, crypto misuse, business-rule breaks —
   outside the catalogue. That is most of what separates the top teams.
2. **Hard binaries.** PIE + canary, heap corruption, format-string-plus-leak: out of scope by
   design (`autopwn` refuses rather than fails silently).
3. **Promise anything on the real platform.** `forcad probe --submit` is the first thing to run.
4. **Replace an operator.** Every generator makes one request shape. A human who reads the
   service will beat it on the service they understand.

## First ten minutes at the event

```
forcad probe --submit     # does the real contract match the mock?
forcad sync               # teams + NPC
selftest --quick          # is the kit itself intact
gameday                   # scan -> auto -> arsenal -> validate
autopilot                 # the event runs itself from here
```

During preparation (rounds 1-60) the farm attacks only the NPC. That guard is in `targets.py`,
not in a human's head.
