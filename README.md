# A/D Kit — Attack/Defense day-one playbook (no-AI edition)

**No AI runs during the match.** Everything here is deterministic automation you start once
and let run. The three engines:

- **replay** — the auto-attacker. Sniffs enemies attacking *your* box, learns the exploits
  they used, and fires them back at everyone. Scores for you without you finding a bug.
- **watchdog** — the auto-defender. Restarts/restores your services the instant one drops,
  so you keep SLA points.
- **farm** — the tick loop. Runs every exploit (the replay one, plus any you hand-write) ×
  every enemy team, dedups flags, and submits them.

Launch the console with `ad` → type `mode ad` if it starts in jeopardy mode.

```
ad/
  config.py        ← FILL THIS IN on day one (flag regex, team IPs, submit endpoint, services)
  preflight.py     ← one go/no-go check after you fill config  →  python3 preflight.py
  replay.py        ← AUTO-ATTACKER: capture enemy exploits off your wire → recipes
                     (HTTP, single-blob raw TCP, and ordered stateful exchanges)
  selftest.py      ← one command that tests the whole kit and says pass/fail
  bench.py         ← MEASURED offence: runs the detectors on /home/kali/zoo, executes what they
                     emit, reports a detection rate (see BENCH.md)
  gameday.py       ← T+0 in one command: scan, prove, blind-pass, validate (~17s)
  autopilot.py     ← UNATTENDED OPERATOR: one process runs the whole event
  hunt.py          ← SOURCE -> EXPLOIT: scan your own copy, probe it live, emit modules
  arsenal.py       ← BLIND ARSENAL: unknown service -> fingerprint archetype -> exploit pack
  triage.py        ← 30-second read on a compiled service: protections, win()s, imports
  recon.py         ← build the service inventory from OUR OWN box when nobody told us
  heal.py          ← SELF-HEALING: revive dead modules, patch what is still open
  mutate.py        ← a dead exploit is a question: re-spell it until it lands again
  dig.py           ← storage archaeology: dump every reachable flag, stale ones included
  intel.py         ← what the field is firing at us, ranked, mapped to our source
  patchsim.py      ← predict the patch, keep the spelling that survives it
  clock.py         ← fit the checker's tick; `farm --align` submits on the boundary
  patch.py         ← fix a traversal safely: verify the route, auto-revert if it breaks
  validate.py      ← SELF-ORACLE: prove every module against YOUR own vulnbox
  oracle.py        ← GROUND TRUTH: real verdict parsing + per-module accept ledger
  decoy.py         ← checker fingerprint; serve shape-valid decoy flags to everyone else
  watchdog.py      ← AUTO-DEFENDER: auto-restore a downed service + backups
  farm.py          ← tick loop: every exploit × every enemy team → capture → submit
  submitter.py     ← sends flags to the gameserver (tcp or http), records verdicts
  store.py         ← sqlite dedup (each flag submitted once)
  exploits/
    _template.py   ← the exploit contract (read this if you hand-write one)
    aa_corpus.py   ← dirty-payload net: traversal/LFI/SSTI/cmdi/SQLi/IDOR/header bypass
    zz_replay.py   ← fires replay's learned recipes — HTTP *and* raw-TCP, with live
                      flag-id rotation (fed from FLAG_IDS_URL each tick). Leave it.
    gen_probe.py   ← generic broad-net misconfig probe (leave it)
    <name>.py      ← optional exploits YOU write by hand (farm runs every non-_ file)
```

## This event: ForcAD (ructf_http)

`config.py` is pre-set for it: `FLAG_REGEX = [A-Z0-9]{31}=`, `TICK_SECONDS = 60`,
`flag_lifetime_s = 300`, `SUBMIT.protocol = "forcad"`. Fill `FORCAD_URL` and `FORCAD_TOKEN`,
then `forcad sync` to load teams (the NPC team is marked), `forcad status` for the phase.

See `RULES.md` for the clauses that constrain the kit — including the AI prohibition and the
inbound-proxy ban that disables `decoy.py`.

## Unattended mode (one command)
If you have no crew and the event is autonomous, this is the whole interface:

```
sudo nohup python3 autopilot.py > logs/autopilot.out 2>&1 &
python3 autopilot.py status     # STATE/STATUS.txt: accepted flags, best module, health
python3 autopilot.py stop
```

It gates the config, backs up, scans, proves every module, calibrates the verdict parser,
supervises watchdog + sniffer, runs the tick loop, and re-validates every 15 min. Details and
the limits: **`RUNBOOK.md` §0**.

## Rehearsal profile (practice without touching the real config)

`AD_CONFIG_PATH` switches the **whole tree** — the parent process, the watchdog and sentinel
children, the `validate.py` subprocess, and every exploit run — to a different config file:

```
AD_CONFIG_PATH=/home/kali/lab/lab_config.py python3 autopilot.py
AD_CONFIG_PATH=/home/kali/lab/lab_config.py ad          # `profile` shows what is active
```

The variable is inherited by every subprocess, which is the point. A profile that only applies
to one process is worse than no profile: it silently rehearses against the wrong config.

## Game-day flow (manual, do this in order)
1. **Fill `config.py`** from the rules page: `FLAG_REGEX`, `TEAM_IP_FORMAT`+`TEAM_IDS`+`MY_TEAM_ID`,
   the `SUBMIT` block, `TICK_SECONDS`, your `SERVICES`, `CAPTURE_IFACE`, and (for defense)
   `RESTORE_CMD` + optional `BACKUP_PATHS`.
2. `python3 preflight.py` — green = ready; fix any red.
3. `ad` → `mode ad` → `backup` (snapshot your services so you can roll back).
4. `defend start` — watchdog now auto-restores any service that drops.
5. `validate` — fires every module at your own box; a module that can't steal from YOU can't
   steal from them, and the farm now skips anything that failed.
6. `replay start` — asks for your sudo password once (sniffing needs root), then it learns
   enemy exploits automatically. `replay show` lists what it has learned.
7. `farm start` — every tick fires everything (replay recipes + any hand-written exploit) at
   all teams and submits captured flags.
8. Watch: `flags` (accepted), `oracle report` (which module is actually landing), `decoy bait`
   (who is scraping us), `watch` (live farm log), `replay show` (learned exploits).

Full game-day order and the traps: **`RUNBOOK.md`**.

That's the whole loop — three `start`s and you're scoring on both attack and defense.

## Optional: hand-writing your own exploit (the one manual, no-AI task)
`newexploit notes` scaffolds `exploits/notes.py` from the contract. You fill in `exploit(ip)`
to pull a flag, print it to stdout. The farm fires it automatically next tick. (Me helping you
write it *now, before the event* is fine; me writing it *during* the match is the banned part.)

Contract: `python3 -I notes.py <TARGET_IP> [<flag-id>]` → print each flag to stdout, finish
under `EXPLOIT_TIMEOUT`, no hardcoded IP, don't crash.

## Tuning the submitter
Verdict parsing lives in `oracle.py`: whole-word tokens, reject-before-accept, default
`ERROR`. `python3 oracle.py test` runs the regression table (21 cases) — it must print no
`FAIL`. The first time you submit a real flag, glance at the reply and set
`SUBMIT_ACCEPT` / `SUBMIT_REJECT` / `SUBMIT_DUP` in `config.py`. Never go back to substrings:
the old table read `invalid` as `valid` and `NOK` as `ok`, so every rejection counted as a win.

## Making enemy scrapes worthless (`decoy.py`)
The checker is the only peer that should ever receive a real flag. `python3 decoy.py learn`
reads your own capture and tells you who did — that is your allow-list. Then:

```
python3 decoy.py proxy --listen 0.0.0.0:9000 --backend 127.0.0.1:9001 --allow 10.10.0.0/24
```

Everyone outside the allow-list gets a same-length, shape-valid decoy. Their farm spends
quota on flags that were never real. It **refuses to start with an empty allow-list**, because
decoying the checker is a self-inflicted zero.

## Rules of engagement
- Attack **only** the competition team IP range (`config.enemy_ips()`), nothing else.
- Submitting **real captured** flags every tick is the game — not "brute-forcing submission"
  (that means guessing). Honor the gameserver rate limit (`SUBMIT.min_interval_s`).
- Patches/restores must not break the service — the checker has to keep reading your flag.
- **No AI during the match.** Prep with AI, compete with scripts.

## Stop everything
`farm stop` (also stops watchdog + replay), or `touch ad/STOP`.
