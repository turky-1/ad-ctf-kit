# ONE PAGE — what to do at T+0

You have ten minutes and a clock. Two entrypoints:

- **`adkit`** — the checklist, in order. Use this at T+0.
- **`ad`** — the interactive console, when you want to poke at something by hand
  (`adkit repl` opens it too).

## First (in this order)

| # | Command | What it tells you | If it fails |
|---|---|---|---|
| 1 | `adkit probe` | the real ForcAD contract matches the mock | edit `config.py` URL/token; re-run |
| 2 | `adkit status` | phase + round | platform down? wait; keep rehearsing |
| 3 | `adkit test` | the kit is intact (quick selftest) | fix before firing — a broken kit wastes rounds |
| 4 | `adkit start` | scan → auto → validate → first tick | read the output; it names the failing step |
| 5 | `adkit event` | autopilot for the rest | it heals, revalidates and submits alone |

`adkit score` runs the reproducible scorecard if you need to know whether the kit is intact
beyond the quick test. It takes ~20 minutes; you do not need it during the event.

## The rules that matter

- **Rounds 1–60: NPC only.** The farm enforces it; don't fight `targets.py`.
- **No inbound proxy / WAF.** `decoy.py` refuses by design (rule 8.9).
- **No AI on competition tasks.** Nothing in the kit calls a model.
- **Exploits are flag-grab only.** No shells, no persistence, no disabling services.
- **Attack from the laptop**, not the vulnbox (rule 3.6).

## If something breaks

| Symptom | Do this |
|---|---|
| a service is down | `watchdog` restores it — verify `RESTORE_CMD` is set in `config.py` |
| the checker fails but the port is open | `sentinel.py probe` — it tests the *scorable* path, not the socket |
| an exploit stopped landing | the enemy patched: `mutate` regenerates variants; `heal` re-proves |
| we are losing flags fast | `intel.py` — it reads inbound attacks and queues the patch |
| unsure what exists | `blackbox.py --at <host>:<port>` finds sinks with no source at all |

## What is actually strong

traversal, cmdi, ssti, sqli, xxe, ssrf, deser, JWT (alg=none + weak secret), idor, upload,
line-protocol, ret2win and PIE+canary binaries, and two-step auth flows (HMAC / CSRF).
Measured: 22/22 with source, 14/20 without.

## What is not

logic and crypto bugs (flagged, not weaponised), native memory past ret2win, black-box auth
(login/IDOR), and anything with a bespoke handshake. Expect those to need you.
