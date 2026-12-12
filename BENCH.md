# BENCH — measured offence, not vibes

`bench.py` starts every deliberately vulnerable service in `/home/kali/zoo`, runs the real
detectors against it, then **executes the emitted module** and checks it returns the flag. No
credit for a promising finding.

```
SERVICE    BUG                FIND MOD  VERIFIED
auth_idor  authorization         0   1       YES   (login required, default creds)
bin_ret2win binary-ret2win       1   1       YES   (autopwn: ELF -> working exploit)
cmdi       cmdi                  1   1       YES
deser      deserialization       1   1       YES
idor       authorization         0   1       YES
jwt        jwt-none              0   1       YES
sqli       sqli                  1   1       YES
ssrf       ssrf                  1   1       YES
ssti       ssti                  1   1       YES
tcp_line   line-protocol         1   1       YES
upload     upload-traversal      1   1       YES
xxe        xxe                   0   1       YES

verified 28/28  (100%)
```

## Format-string write (native, beyond ret2win)

`bin_fmtwrite` is the third binary class: no overflow at all — a `printf(buf)` used as an **arbitrary
write**. `fmtwrite.py` finds which `%N$p` echoes the buffer, takes a GOT entry for a function the
program calls *after* the printf, and rewrites it with a linked `win()`.

The detail that costs an hour if you have not seen it: a pointer is eight bytes. Writing the low
four with two `%hn` leaves the libc high half in place, so the jump goes to `0x00007fff00401186`
and segfaults. The payload zeroes the upper four bytes with two `%hn` at count zero first, then
writes the low half. Measured: `GOT[puts] -> win  flag ZOO...`.

## PHP type juggling (a logic bug, weaponised)

`php_juggling` is a real PHP 8 service that compares `md5(input) == md5(secret)`. The comparison is
loose, so two digests starting with `0e` are equal numbers. hunt's logic class now carries the
request parameter, and the payloads include the magic-hash list and the `param[]=` array form.

    ✓ FLAG via juggling 240610708  /index.php?password  (index.php:4)

That is the first item off the "logic bugs are flagged, never weaponised" list. It is one rule, for
one bug family (PHP loose comparison) — not a solver.

## Multi-step round (the decisive one)

Two services refuse a single request by design:

| Case | What it requires | Result |
|---|---|---|
| `hmac_signed` | every read carries `HMAC(secret, filename)`, secret in the source | **solved** — hunt reads the secret, computes the signature, emits a 1-step flow |
| `csrf_form` | POST-only, needs the CSRF token from the form page and its session cookie | **solved** — 2-step flow: GET form -> extract token + cookie -> POST payload |

That is the capability gap I called decisive: the tool no longer fires one request shape and gives
up when the service asks for something first. It now *reads how the service authenticates* and
answers it.

The same builder handles PHP's double-HMAC-with-nonce (`hash_hmac` twice), and it was proven
against a faithful mock of **pasteable's real `ntp.php`**: secret from `config.php`, nested
HMAC, signed `;cat flag.txt` payload, flag returned.

## Adversarial round (added after the first 100%)

Three services were written specifically to break our own detectors:

| Case | What it does to the scanner | Result |
|---|---|---|
| `helper_indirection` | sink lives in a helper; taint arrives as a function argument | **broke it** — fixed with interprocedural call-site tracing |
| `sanitizer_decoy` | runs `sanitize()` and discards the result | passed — the raw value reaches the sink |
| `patched_naive` | blocks `../` and `..%2f` in the raw URL | passed — the encoded spelling wins |
| `orm_helper` | SQL assembled in the handler, executed in a helper | **broke it** — fixed: the sqli sink now matches a variable query and the taint is traced through an expression argument |
| `jwt_weak` | HS256 signed with a guessable secret, alg=none rejected | **broke it** — fixed: hunt now tries a weak-secret list and signs the token itself |
| `b64_param` | the path arrives base64-encoded and is decoded before the filesystem | **broke it** — fixed: multi-hop taint (`f -> raw -> name`) plus encoding-aware payloads |

## The hardened case

`bin_hard` — PIE + canary + NX, a format-string echo and a stack overflow. `autopwn_hard.py`
analyses it correctly (PIE/canary detected, overflow offset 264, the `%p` probe leaks the stack)
but the PIE-base recovery from the leaked pointer does not resolve, so the chain never fires.
`bin_hard` is **solved** now. The fix was subtle: the calibration labelled each leaked pointer
against the *segment* that contained it, not the file's load base, so every derived base was off
by exactly one page and the chain fired into nothing. Reading the lowest mapping for the file
fixed it — the ret2win then landed on the first attempt.

## The zero-to-hundred path

Baseline when the benchmark was first run: **0/6**, and later **11/12**, then **12/12**. Every
jump came from a defect the benchmark exposed, not from a new idea:

1. **The emitter was broken for every module.** A double-escape meant the generated file held a
   literal newline inside a string — every exploit the generator wrote died with `SyntaxError`.
   The generators had never been executed end-to-end.
2. **The authenticated template was missing entirely.** A later splice deleted `TEMPLATE_AUTH`,
   so every login-gated finding crashed in `emit`. Authenticated bugs were unrunnable.
3. **Payload classes did not exist** for deserialisation, XXE, SSRF or JWT — sinks were
   recognised, probe lists were empty.
4. **Param-less classes were dropped** before probing: XXE and JWT don't read a named parameter.
5. **SQLi assumed three columns.** Replaced with a UNION subquery that does not care.
6. **XXE only sent `file://`**; some parsers take the SYSTEM identifier literally, so the bare
   path is sent too.
7. **No default-credential fallback.** A service with a login and no signup is usually
   `admin:admin`; `hunt` now tries a short list and bakes the working pair into the module.

## The binary (autopwn)

`autopwn.py` does the whole archetype from the ELF alone: protections from `readelf`, the win
function from `nm`, the overflow offset from the `lea -0xNN(%rbp)` that feeds `read`, a menu
preamble guessed from a small set, and a module emitted only after a live fire returns the flag.
It refuses PIE or canary binaries instead of pretending.

## Honest limits of this number

- **The zoo is ours**, written by the same hands as the detector. 100% here is the floor a
  benchmark can tell you, not the ceiling of the world. On an unseen service I would expect
  materially less — the bugs are the same classes, but they hide behind sessions, parsers and
  indirection.
- It covers **source-based HTTP bugs plus one easy binary**. Hardened binaries (PIE + canary +
  RELRO), heap bugs, race conditions and pure logic bugs are outside it.
- Each service is small and reachable. Real ones are not.
