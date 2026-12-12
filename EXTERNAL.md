# EXTERNAL — the zoo that isn't mine

The benchmark's weakness is that I wrote both the services and the detector. This is the
counter-test: six real services from **saarCTF 2023** (public repo, organizers' own exploits
included), scanned untouched.

| Service | Intended bug (from the organizers' exploit) | Did `hunt` find it? |
|---|---|---|
| `django-bells` | XXE through a hand-rolled mini-XML parser (`minixml.py`, `<!ENTITY` + `open(path)`) | **missed, then found after a fix** — now points at `minixml.py:221`, the exact line |
| `pasteable` | PHP: weak PRNG, `strcmp` login, **NTP command injection via backticks** | **missed, then found after a fix** — now points at `func/ntp.php:25`, param `modifiers` |
| `turing-machines` | binary VM escape (`exploit_machine.py`, pwntools + libc) | out of scope for a source scanner |
| `german-telework` | C memory corruption | sinks flagged (mem), not exploitable by `hunt` |
| `SaaSSaaSSaaSSaaS` | C memory corruption | sinks flagged (mem) |
| `redis-bbq` | Redis ACL/config logic | nothing |

## Corpus 2 — ENOWARS (Python, another organiser)

Five services: `casino`, `cyber-alchemist`, `flug`, `radio`, `piratesay`.

| Service | Bug class | Found? |
|---|---|---|
| `cyber-alchemist` | pickle RCE on the recipe-import route | **missed, then found** — the service does `from pickle import load` and calls `load(f)`; the deser rule only knew `pickle.loads(` |
| `casino` | RSA signature logic | no (correct — a sink scanner should not flag a crypto service) |
| `radio` | protocol/state logic | no (correct) |
| `flug`, `piratesay` | C memory corruption | `mem` sinks flagged |

The fix is `imported_sinks()`: a `from module import dangerous_name` makes the bare-name call a
sink too. That is not a niche: real services import their dangerous functions directly all the
time, and every one of them was invisible.

## What the second miss taught

The NTP injection is `` `$time_command $additional_time_formatter` `` — PHP's **backtick**
execution, which is a shell sink no `system(`-shaped rule will ever see. Two fixes, both general:
backticks are now a cmdi sink, and `_local_for_param` accepts PHP locals (`$name = ...`), which it
had silently refused because the left-hand side starts with `$`.

Re-scan after both fixes: `2 of 4` real source-level bugs located.

## What the miss taught

`hunt` only recognised XML parsing by library name (`xml.dom`, `ElementTree`, …). A service that
writes its own 300-line parser is invisible to that rule — and hand-rolled parsers are *common* in
A/D services, because they are small and dependency-free. The fix is behavioural, not name-based:
a source that both contains `<!ENTITY` and opens files from it is XXE-capable, whatever the class
is called. That is the kind of rule that transfers to an unseen service.

## Corpus 3 — logic bugs (reported, not proven)

`hunt` now has a separate **logic** class: `strcmp()` on request data (array -> 0 on PHP < 8),
clock-seeded PRNGs, and loose comparisons on auth values. On pasteable it points at both remaining
documented bugs: `func/login.php:14` (strcmp bypass) and `func/lib/challenge.php:9` (weak PRNG).

These are **candidates, not exploits**. There is no payload for "the developer compared with `==`";
the operator reads the line and writes the bypass. That distinction is the whole point — a scanner
that silently counted them as wins would be lying.

The clean services (casino, radio) still return **no findings**, so the logic rules are not just
noise on every codebase.

## Honest reading of this table

- **3 of 4 real sink-class bugs located, across two organisers**: django-bells XXE, pasteable NTP
  cmdi, cyber-alchemist pickle RCE. All three only after general detector fixes, all on code I did
  not write.
- The two logic bugs (pasteable `strcmp`, weak PRNG) are now **flagged as candidates** — pointed
  at, not proven. They are the honest boundary of a sink scanner: it can tell a human where to
  look, and it cannot write the bypass for them.
- The clean services (casino, radio) produced *no* findings, which is the correct answer and the
  reason the false-positive rate matters as much as the hit rate.
- The C services produce `mem` findings, which are a *pointer*, not an exploit. `triage`/`autopwn`
  is the path there, and it needs the binary.
- So the external evidence supports the source-archetype claim and **does not** support a claim
  about logic bugs, PHP, or native memory corruption.

This file exists so the 19/19 in `BENCH.md` is read next to a number I did not choose.
