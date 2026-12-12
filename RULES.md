# RULES — the A/D event (from the organizer rules + ForcAD API)

This replaces the earlier guesswork. Read the clauses; they change what the kit may do.

---

## The one that decides your event

**Clause 7.4** — the only permitted AI tool is **AI Mode in Google Search, signed out**.
**Clause 8.1** — no AI services outside that, **no local models, no AI agents, no MCP**.
**Clause 8.2** — no paid or signed-in AI, no proxies to reach it.

Penalty for using prohibited AI on a competition task: **team disqualification** (section 9,
"Prohibited AI or external computing resources… Examples include a local model, an AI agent,
MCP or an external server").

**This kit is pre-event preparation only.** Nothing in it calls a model at runtime, which is
what makes it legal to run — but *you* may not run an assistant, an agent, or me during the
match. Prepare with it now; compete with the scripts.

## What changed in the kit because of the rules

| Rule | Effect |
|---|---|
| 4.1 flag format `[A-Z0-9]{31}=` | `FLAG_REGEX` set |
| 4.2 flags live 5 rounds | `flag_lifetime_s = 300` |
| 4.3/4.4 `PUT /flags`, `X-Team-Token`, ≤100/batch, 200/s burst 400 | new `forcad` submitter, 429 `Retry-After` handling |
| 2.1 rounds are 60s | `TICK_SECONDS = 60` |
| 4.7 NPC flags score nothing | `forcad sync` marks the NPC team |
| **8.9 no inbound proxy/WAF, no blocking inbound traffic** | **`decoy.py` is disabled** — it refuses to run unless `ALLOW_INBOUND_PROXY = True`, which is not legal here |
| 6.2 no signature-blocking patches | patches must fix the logic (`patch.py` rewrites the join, does not filter strings) |
| 3.6 attacks only from participants' computers | the farm/submitter run on your laptop, **never on the vulnbox** |
| 8.9 passive monitoring is allowed | `replay.py` capture runs on the vulnbox and only watches |
| 8.5 no DoS | no flooding, no zip bombs; the kit's sweeps stay ordinary requests |
| 8.6 organisers' infrastructure is off-limits | the submitter only PUTs flags; nothing attacks ForcAD |
| 8.7 no persistence on opponents | exploits only read flags |
| 7.1 patching and rebuilding allowed | `patch.py` + `sentinel.py` are legal |

## Deployment split (rule 3.6)

```
LAPTOP                     VULNBOX
------                     -------
farm / submitter           replay.py capture (passive, 8.9)
hunt / arsenal / dig       watchdog.py / sentinel.py
mutate / heal              patch.py / harden.py
autopilot (offense half)
```

Attacks leave the laptop. The vulnbox only watches traffic and keeps services alive.

## Phase timeline (rules 2.1, 2.3)

| Phase | Rounds | Minutes | You may |
|---|---|---|---|
| Familiarisation | — | 30 | read services via their UI; no SSH; self-attack allowed |
| Preparation | — | 30 | SSH in, patch; attack **only the NPC** team |
| Scoring | 61–360 | 300 | attack opponents, submit flags |

ForcAD is reset at the start of scoring: test flags and points are cleared, your patches stay.

## Still worth asking the organisers, in writing

1. Will external internet access be restricted to an allowlist (Appendix 2)? If so, get the
   package mirrors you need pre-approved.
2. Is the flag-receiver host reachable from the laptop network, or only from the vulnbox?
3. Are scored opponent IPs published before round 61?
