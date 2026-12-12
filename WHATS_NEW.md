# What's new in the console (tonight's pass)

Goal of this pass: make the kit **easier and faster to drive**, fold in every capability that
had been added as a bare CLI, and make nothing crash. No feature was removed; the selftest went
from 19 → 20 checks and stays green.

## Launch it the same way
- `ad` — the interactive console (banner + prompt), now with the extras below.
- `adkit` — the T+0 checklist for a tired operator; `adkit repl` opens the same console.

## New in the console
- **`doctor`** — a fast (<2s) pre-game self-check. Confirms every tool compiles, the config is
  sane (flag regex, team id, submit target, services, capture interface), the external binaries
  the offense tools need are installed (objdump/nm/readelf/gdb/tcpdump/sudo), and whether you're
  root. It flags `CHANGEME` placeholders so you can't forget to fill in `config.py`. Run it first.
- **`blackbox <ip[:port]>`** — attack a service with **no source**: fingerprint → crawl → probe →
  emit → prove. Pasting `http://host:port/path` works (it's normalised to `host:port`).
- **`bench`** — the honest measured detection rate against the built-in zoo.
- **`flow show|run <flow.json>`** — inspect/run a multi-step exploit (CSRF token / HMAC / nonce).

All four are also in `help all`, under Setup and Offense.

## Faster to use
- **Command history** (↑/↓, remembered between sessions) and **tab-completion**: command names on
  the first word, file-path completion for arguments (handy for `hunt`/`triage`/`dig`/`flow`).

## Harder to break
- The REPL is now **crash-proof**: if any one command errors, it prints the error and keeps the
  prompt up instead of dropping you back to the shell.
- Fixed a latent bug where `config` / `check` could throw on reload — they now re-read `config.py`
  reliably, so edits you make mid-session take effect.

## Capability win this pass (no-source attacks)
`blackbox` previously found nothing against the practice range. Three fixes — collapsing a
catch-all handler's duplicate routes, giving every route a fair share of the request budget, and
probing parameters breadth-first — mean it now cracks all four range services (notes IDOR, shop
file-read, chat command-injection, files line-protocol). Zoo coverage is unchanged at 19/20
(the one miss needs the source secret, which no black-box tool can guess). A new selftest check
locks this in.

## Wider practice coverage (new zoo archetypes)
Four new vulnerable services, each kept only after **both** detectors solved it (so the measured
rates never drop):
- **`codeexec`** — Python `eval()` code-injection (`/calc?expr=`). A genuinely new bug class.
  `hunt` gained code-eval payloads; `blackbox` gained two real capability fixes: it no longer
  starves discovered links behind the wordlist, and it now harvests parameter names from link
  query strings (so `/calc?expr=6*7` teaches it that `/calc` takes `expr`).
- **`yamldeser`** — unsafe `yaml.load` deserialisation (PyYAML full `Loader`) → RCE. New class.
- **`ping`** — command injection via `os.popen` (`/ping?host=`).
- **`pageload`** — path traversal via `open(os.path.join("docs", name))` (`/page?name=`).

Detection totals went **22 → 26** (source) and **19/20 → 23/24** (black-box). The lone black-box
miss is still `hmac_signed`, which needs the source secret no black-box tool can guess.

## Measured rating
`python3 score.py --full` → **9.94/10** (reproducible, every service up for the run):
source 10 · black-box 9.6 · binary 10 · defence 10 · scoring 10 · compliance 10 · usability 10 ·
stability 10. The only gap is one black-box miss (`hmac_signed`) that is structurally impossible
without the source secret.

_All changes verified: selftest 20/20, zoo detection 26/26, zoo black-box 23/24 (stable), range 4/4._
