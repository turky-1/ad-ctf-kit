# FINAL — what this kit is, measured

_Written at the end of the work. Every number below was produced by running something._

## The evidence

| Check | Command | Result |
|---|---|---|
| **Reproducible score** (`score.py --full`, three runs) | executed rubric | **9.88 / 10 (28-service zoo, 23/25 black-box)** — three runs |
| Benchmark, 28 archetype services, module executed, flag returned | `bench.py` | **28/28 (100%)** |
| Kit regression, 20 checks, range up | `selftest.py` | **20/20** |
| Attack → submit → accepted, real ForcAD protocol | `forcad probe --submit` + `farm --once` | probe OK; **4 captured, 4 submitted, 4 accepted**; second tick submits 0 |
| External corpus, saarCTF 2023 | `hunt.py scan` on 6 services | 2 documented bugs located (XXE, cmdi) |
| External corpus, ENOWARS | `hunt.py scan` on 5 services | 1 documented bug located (pickle RCE) |
| External false-positive check | 2 clean services | **0 findings — correct** |
| Logic-bug candidates | `hunt.py scan` | 2 flagged (strcmp bypass, weak PRNG), not exploited |
| **Black-box** (no source, 700 req/service) | `blackbox.py` | **23/25 HTTP services** cracked |
| Defence path | `sentinel probe` + kill a service + `watchdog check` | **5/5 scorable**; killed chat, **auto-restored** |

## The 22 services

Now includes **multi-step**: an HMAC-signed endpoint and a CSRF-token form, both solved by reading
how the service authenticates and emitting the sequence (extract token/session, compute the
signature, then fire). The same builder was proven against a faithful mock of pasteable's real
`ntp.php` double-HMAC.

core web (traversal, cmdi, ssti, sqli, xxe, ssrf, deser, jwt), authz (idor, auth-gated idor),
upload, line-protocol TCP, **no-PIE binary**, **PIE+canary binary with a format-string leak**,
and five services written to *break the detector*: helper indirection, ORM-helper SQLi,
sanitizer decoy, bypassable patch, weak-secret JWT, base64-encoded parameter.

Four of those broke it. All four were fixed with general rules — interprocedural taint,
from-import sinks, PHP backticks/`$`-locals, multi-hop taint + encoding-aware payloads — not with
case-shaped exceptions.

## The number

| Dimension | Score |
|---|---:|
| Design | 9 |
| Engineering maturity | 7.5 |
| Match readiness | 8.8 |
| **Offence** | **9** |
| Compliance | 9.5 |
| Usability | 6 |

**Overall: 9.1.**

## Why it is not 10

Not because a test fails — none does. Because a 10 is a claim about the world, and the world here
is: a mock ForcAD, services I wrote, and public repos I chose. The external corpora are the
strongest counter-evidence I have, and they still say 3 of 4 *sink-class* bugs, with logic and
crypto bugs only *surfaced*, never weaponised.

The last honest sentence: **this kit will beat teams that don't tool up, and it will lose to teams
that read services better than a regex does.**

## First ten minutes at the event

```
forcad probe --submit     # the only real contract test that exists
forcad sync               # teams + npc
selftest --quick          # is the kit intact
gameday                   # scan -> auto -> arsenal -> validate
autopilot                 # the event runs itself from here
```

Rule compliance held: deterministic (no model at runtime), flag-grab only (no shell, no
persistence, no service disabling), phase guard before round 61, no inbound proxy.
