# BLACKBOX — when nobody gave you the source

Every other part of this kit reads source. That is its largest assumption. `blackbox.py` walks in
from the outside: fingerprint, crawl, guess parameters, fire payload families, and accept a hit
**only** on a distinctive signal — a flag, `root:x:0:0:`, `uid=`, `49`, or a SQL syntax error.

## Measured

| Mode | Coverage |
|---|---|
| With source (`hunt` + bench) | **22/22 on the zoo** |
| Black-box (`blackbox.py`, no source) | **14/20 HTTP services** (700 requests each; cmdi needs the larger budget) |

The gap is the honest answer to "will it compete against teams who read services": without source,
coverage drops roughly from 100% to two thirds.

## What black-box still finds

traversal (5 variants incl. base64-encoded), cmdi, ssti, sqli (error + UNION), xxe (two entity
forms), deserialisation (pickle), JWT (alg=none and weak HS256), and it survives patches and
sanitizer decoys because it never trusted the source that lied about them.

## What it cannot find, and why that is structural

| Miss | Why |
|---|---|
| `auth_idor` | needs a login; no default-credential attempt yet |
| `idor` | authorization bugs are the *absence* of a check — no signal to detect |
| `csrf_form` | needs the token flow, which requires reading how the page issues it |
| `hmac_signed` | the signing secret lives in the source; black-box cannot guess it |
| `ssrf` | it proves server-side fetch (`root:x`) but cannot know the target's flag path |
| `cmdi` | found — but only at a 700-request budget; at 260 the sweep dies before it reaches the route |
| `tcp_line` | not HTTP — the line-protocol branch is a separate path |

## The lesson that is worth more than the number

The two misses that matter most (`csrf_form`, `hmac_signed`) are exactly the two the *source* path
just learned to solve with `flow.py`. That is the design: **source for the gates, black-box for the
sinks.** Neither alone is enough, and now the kit knows which one it is using.
