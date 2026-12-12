# Offense capability — measured status & honest re-rating

_2026-12-11 · Claude + DeepSeek (collaborative) · deterministic, no runtime AI_

## Goal
Raise the kit's **measured** offense from a self-rated 3/10 to ≥80% detection on a benchmark
zoo covering the A/D archetypes, with the compiled-binary case automated, the `selftest` kept
green, and everything deterministic + rules-compliant. Finish with an honest re-rating.

## Measured result — `python3 bench.py`

The scorer is honest by construction: a service counts **only when a derived/emitted module is
executed and actually returns the zoo flag**. A "promising finding" earns nothing. Each
non-verified service is retried up to twice (random ports + live probes are mildly
timing-flaky under load; a real miss fails every attempt, a flake passes on retry).

**19/19 = 100% verified.** Coverage:

| group | services | verified |
|---|---|---|
| core web | traversal, cmdi, ssti, sqli, xxe, ssrf, deser, jwt | ✅ |
| authz | idor, auth_idor | ✅ |
| upload / protocol | upload (upload→traversal), tcp_line (line-protocol) | ✅ |
| **adversarial variants** | patched_naive (bypassable patch), sanitizer_decoy (fake sanitizer), helper_indirection (sink behind a helper), orm_helper (SQLi via helper), jwt_weak (weak secret) | ✅ |
| **binary** | bin_ret2win (no-PIE ret2win), **bin_hard (PIE+canary+format-string)** | ✅ |

Wired into `selftest` as "zoo detection (measured)", bar ≥80%.

## What changed this round
- **`autopwn.py`** (new) — deterministic, **pwntools-free** binary exploiter with two
  auto-dispatched strategies:
  - *no-PIE/no-canary* → straight ret2win (win addr + `ret`-align gadget + overflow offset
    found by de-Bruijn and confirmed live).
  - *PIE and/or canary* → **format-string leak**: calibrates (against the local binary we own,
    via `/proc/pid/maps`) the `%`-slot that leaks the canary and the slot that leaks a stable
    image pointer, leaks both in one connection, computes the PIE base, then overflows with the
    correct canary into `win()`. The right canary slot is chosen by **live verification** (try
    each `LSB==00` candidate, keep the one that returns a flag).
  - Either way it emits a self-contained `socket`+`struct` module that runs under `python3 -I`.
    Flag-grab only — it returns into the already-linked `win()`; no shell, no write, no persist.
- **`hunt.py` detector fix (the web unlock)** — `_local_for_param` could not follow a parameter
  that flows through a local variable into a sink (`fn = q.get("file"); open(fn)`) because
  `PARAM_RE`'s leading `[^\w.]` ate the `=`. SQLi had only been passing *by luck* (the literal
  "id" appears in its SQL). Now the assignment LHS is taken off the whole line (rejecting `==`).
  General fix — it un-stuck traversal and every param-through-a-local service.
- **`bench.py`** — binary (ret2win + hard), line-protocol, and per-service entry
  (`wrapper.py`); a retry pass for flaky live probes.
- **zoo** — 13 new services across the two harnesses, incl. deliberately adversarial ones.
- **`selftest`** — offense is a measured, regression-protected check.

## Brutally honest re-rating: 3/10 → **~7/10**

**Why it went up (earned):**
- Every archetype is covered and **measured**, not asserted — 100% on a honest scorer.
- **Both** binary classes are automated end-to-end, including PIE+canary+format-string — the
  hard case that was an open gap last round is now closed and emits a working module.
- The detectors survive **adversarial variants** (bypassable patch, decoy sanitizer, sink
  behind a helper), not just happy-path services — that is real robustness evidence.
- The web detector fix generalizes; the tooling stays honest (verifies, never fakes).

**Why it is _not_ higher (still true, still brutal):**
- **The zoo is our own services.** 100% here is an upper bound on targets we authored to be
  found. Real competition services use frameworks we don't pattern-match, multi-step flows,
  and logic bugs no scanner sees. Expect the real-event hit rate to be materially lower.
- **Detection is pattern + live-probe, not reasoning.** The adversarial variants raise
  confidence, but a genuinely novel sink or an unusual protocol can still read as zero.
- **`autopwn`'s PIE/canary path leans on owning the binary** (local `/proc` calibration). That
  matches A/D (you have your own vulnbox's binary), but a target whose binary you can't run
  locally, or a bug that isn't a clean fmt-string→overflow, is out of scope.
- **Detection ≠ scoring.** This pulls a flag from a *copy* of the service. In the event you
  still need the live flag path, flag-ID rotation, quota pacing, and the catch-&-replay pillar
  (separate, unmeasured here).

One-line read: **"Measured, automated, survives adversarial variants of every archetype
including a hard binary — but validated on self-authored targets and still fundamentally
pattern/probe-based. A strong training-and-tooling result; not a guarantee against real teams."**

## Compliance held throughout (ForcAD / on-site A/D rules)
Deterministic, **no AI at runtime**. Exploits are **flag-grab only** (no shell/persist/disable).
Phase-aware targeting preserved (opponents only from round ≥ 61, NPC 31–60). No inbound
proxy/WAF. Submission within `PUT /flags` limits.
