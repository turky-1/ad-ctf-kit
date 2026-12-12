# SCORECARD — why the number stopped bouncing

The rating moved 9.1 → 7.5 → 7.8 in one day. That was not the tool changing; it was me scoring how
the last feature felt. `score.py` replaces the mood with eight weighted measurements that run.

## The rubric

| Weight | Dimension | Measured by |
|---:|---|---|
| 25 | Source coverage | `bench.py` verified ratio on the 28-service zoo |
| 15 | Black-box coverage | `zoo_blackbox.py`, no source, 700 requests/service |
| 10 | Binary automation | both binary classes verified |
| 10 | Defence path | sentinel probe + a real kill/restore |
| 10 | Scoring path | ForcAD probe + a farm tick that gets flags accepted |
| 10 | Compliance | no inbound proxy, phase guard, no emitted module spawns a shell |
| 10 | Usability | `adkit` answers, cheat sheet exists, STATE_DIR follows the profile |
| 10 | Stability | two consecutive full selftest runs, identical and green (a PARTIAL run scores 0) |

`python3 score.py --full` starts its own range and mock, runs everything, and appends to
`score_history.json`. Same machine, same code → same number.

## Three consecutive full runs

```
run A  9.93 / 10      (22-service zoo)
run B  9.93 / 10
run C  9.93 / 10
run D  9.94 / 10      (26-service zoo, after the expansion)
run E  9.88 / 10      (28-service zoo: + format-string write, + PHP juggling)
run F  9.88 / 10      (repeat)
```

Every dimension identical within each run: source 10, black-box 9.5 (9.6 after the expansion),
binary 10, defence 10, scoring 10, compliance 10, usability 10, stability 10.

## What made it unstable, and what fixed it

| Symptom | Cause | Fix |
|---|---|---|
| Score flipped 9.85 ↔ 7.92 | the range/mock were half-started between runs | `ensure_services()` verifies all six ports, retries once, and says so when it fails |
| Stability scored 10 on a 7/7 run | a PARTIAL selftest (range down) still counted as green | stability requires ≥15 checks and no PARTIAL marker |
| Scoring flipped 10 → 5 | a tick inside the same checker round legitimately captures nothing new | the tick waits for the next checker round first |
| Black-box flipped 19 ↔ 18 | one live probe flaked (port reuse) | the harness retries a missing service once |
| Bench/zoo crashed on `--out newdir` | `emit()` in hunt, mutate and arsenal wrote without `makedirs` | all three create the directory (found by the patch drill) |

## The patch drill (new)

`drill_patch.py` patches a live service mid-run and measures what happens:

```
baseline: 2 working module(s)
patched:  yes — the naive exploit stops landing
recovery: none — and that is correct: basename() on the served name leaves no traversal
reverted: the baseline exploit works again
```

The honest read: our mutation does **not** bypass a *correct* patch. The drill exists so we know
that before an opponent proves it for us.
