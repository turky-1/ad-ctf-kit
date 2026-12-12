# RUNBOOK — how this kit is supposed to win an Attack/Defense event

No tool wins a game on its own. What wins is a proven exploit per service, fired every tick,
plus a box that never fails a check. This is the order of operations that gets you there.

---

## 0.00 This event's clock

| Phase | Length | What you may do |
|---|---|---|
| Familiarisation | 30 min | read services through their UI, no SSH, self-attack allowed |
| Preparation | 30 min | SSH in, patch, rebuild; attack **only the NPC team** |
| Scoring | 300 rounds x 60 s | attack opponents, submit flags |

ForcAD resets when scoring starts: test flags and points are cleared, your patches stay.
Flags live **5 rounds** (300 s). NPC flags are accepted but score nothing.

Rule 7.4: the only AI permitted is Google Search AI Mode, signed out. **An agent, a local model
or an assistant on a competition task is a team disqualification.** Prepare with this kit now;
during the match you run the scripts and nothing else.

Run `selftest --with-range` first. Thirteen checks, exit 0 = green.

## 0. The one command (unattended)

If you are alone and the event is autonomous, you are not going to run `flags` and
`oracle report` every two minutes for forty-eight hours. So don't. Run:

```
python3 autopilot.py
```

One process owns the whole event:

| It does | Why |
|---|---|
| config gate | refuses to start if `MY_TEAM_ID` is not in `TEAM_IDS` (attacking yourself) or `SERVICES` is empty (defending nothing) |
| backup -> harden **scan** -> validate | proof before contact; harden never auto-fixes unless you turn it on |
| verdict calibration | submits one known-own flag once to learn the gameserver's reject wording, so an unknown reply can never be read as a win |
| supervises watchdog + sniffer | restarts a dead child, 5 times per 15 min, then marks it DEGRADED instead of crash-looping |
| tick loop | fires every proven module at every enemy, submits **on capture** instead of at end of tick |
| re-validate every 15 min | a module you add at T+2h gets proof and joins the tick automatically |
| `state/STATUS.txt` | the only file you need to read: ACCEPTED count, best module, children, self-oracle age |

```bash
python3 autopilot.py status     # are we winning? (read-only)
python3 autopilot.py stop       # clean shutdown of everything
python3 autopilot.py selftest   # config gate + supervisor check, no game traffic
touch ad/STOP                   # the universal kill switch
```

Run it with `sudo` (the sniffer needs root) and `nohup` it:

```
sudo nohup python3 autopilot.py > logs/autopilot.out 2>&1 &
```

**What it cannot do for you:** it cannot invent an exploit. If `validate` says 0/3 proven,
autopilot keeps running and keeps defending, but your offense is `gen_probe` and `aa_corpus`
hoping the field left something open. The number that decides your placement is how many
modules return `OK` on your own box.

---

## 0.1 What the scoreboard is actually made of

Typical weighting: **attack flags + defense SLA + sometimes first blood/bonus.** Two
consequences that decide most games:

1. **SLA is uncapped.** A service that fails checks for 40 ticks costs more than any single
   exploit earns. Losing your own flag is also losing *the* flag that enemies could have
   taken, so a dead service is a double loss.
2. **Attack is capped by the field.** You can only steal what other teams are running, and
   everyone defends the same services. The delta comes from *coverage* (a module for every
   service) and *reliability* (it works on the first tick and keeps working).

Ranked levers, highest first:

| # | Lever | Kit support |
|---|-------|-------------|
| 1 | Never fail a check | `watchdog.py`, `harden.py`, decoy allow-list |
| 2 | One proven module per service | `validate.py` + `exploits/` |
| 3 | Fire it at every team, every tick, fast | `farm.py` + `oracle.py` ordering |
| 4 | Steal whatever the field is using | `replay.py` + `zz_replay.py` |
| 5 | Make their scrapes worthless | `decoy.py` |

---

## 1. Six hours, and the order that matters

The format gives you the service source at T+0 and scores you for six hours. There is no
preparation window, so the whole plan is inside the clock:

| Clock | Do | Why |
|---|---|---|
| **T+0–15** | fill `config.py`, `check`, `backup`, `harden scan` | nothing else works until the config is right |
| **T+0–1** | `gameday` | scan + auto + arsenal + validate in one command (~17s) |
| **T+0–30** | `hunt.py scan` every service dir | this is "read your own copy and find the bugs", automated |
| **T+0–30** | `arsenal.py discover/attack <enemy-ip>` | source late or binary-only? fingerprint the archetype and fire its classic bug |
| **T+15–60** | `hunt.py auto <dir> --at 127.0.0.1:<port>` per service, then `validate` | turns a found bug into a module the farm will fire |
| **T+30–90** | `decoy.py learn`, then arm `autopilot` | the event now runs itself |
| **T+60–180** | patch the findings, one at a time, with `sentinel.py probe` after each | "you got attacked less" scores, and it is pure mechanics |
| **T+180–300** | hand-work the services the hunter could not crack | the only remaining upside |
| **T+300–360** | stop changing things | late breakage costs more SLA than any patch gains |

### The one ordering rule

**Find → prove → arm → THEN patch.** Patching your copy does nothing to anyone else's — they
run the unpatched original, so your exploit keeps working while theirs stops working against
you. But if you patch first and break your service, you lose the free points *and* your own
exploit still has to be written. So the exploit lands first, the patch second.

### Five services changes the math

A five-service vulnbox is five separate chances to lose and five separate chances to score:

- **Defense is 5x exposed.** Every unpatched service leaks `1/5` of your defense every round,
  and every checker failure costs the same as a win earns. Patch all five before you perfect
  any one exploit.
- **Offense is 5x the surface.** Six hours divided by five services is ~70 minutes each. Spend
  the first 20 on all five (scan + patch), then pour the rest into the two or three that look
  crackable and treat the rest as "defend only".
- **The tick has a budget.** Modules × teams × timeout has to fit inside `TICK_SECONDS`:

  ```
  python3 farm.py --plan
  ```

  Five services × three modules each × nine teams is 170 tasks. At `MAX_PARALLEL=30` and
  `EXPLOIT_TIMEOUT=20` that is six rounds of twenty seconds — the entire tick, before anything
  goes wrong. Keep `EXPLOIT_TIMEOUT <= TICK_SECONDS / rounds` (8–10s in practice) or raise
  `MAX_PARALLEL`; the validate gate is what stops dead modules eating those slots.

### If the source is late, or the service is a binary

`arsenal.py` is the blind layer: it sweeps the enemy IP, classifies each service (HTTP,
line-protocol, TLS), guesses the archetype from the routes, and fires that archetype's classic
bug — IDOR, command injection, SSTI, SSRF, XXE, JWT none, default creds. It emits a module for
anything that lands. `hunt.py` is sharper once you have source; `arsenal.py` works without it.

### Stateful raw TCP

A banner-first or challenge/response service breaks a one-blob replay. `replay.py` now harvests
the **ordered exchange** — every message, with direction — and marks the token a client answer
echoed from the server. On replay it reads the new challenge and substitutes the new token.
Verified against a nonce service: the naive replay returns nothing, the ordered one returns the
flag on a *different* nonce each run.

### Rehearse the whole thing before the event

You do not want the first run of `autopilot` to be the real thing. Point it at a lab profile:

```
AD_CONFIG_PATH=/home/kali/lab/lab_config.py python3 autopilot.py --ticks 3
```

The profile drives the parent, the watchdog, sentinel, `validate.py` and every exploit run —
that is what makes it a rehearsal rather than a demo. Fake the gameserver with a socket that
answers `Accepted`, stand up the service on loopback, and you can run the entire six-hour
pipeline in ten minutes.

### The part that doesn't need hacking skill

Two of the three scoring levers are mechanical, and they are worth as much as theft:

1. **Stay up.** `autopilot` + `sentinel` + watchdog. A service that fails forty checks costs
   more than any single flag.
2. **Get attacked less.** `hunt.py patch <dir>` returns the exact file:line and the fix for
   every sink it found. Patch one, restart, probe, keep or revert. That is it — no exploit
   development required, and every bug you close is one the whole field can no longer use
   against you.

A first-timer can place without ever writing an exploit: patch everything the hunter finds,
never break a check, and let the auto-generated modules take flags during the gap.

## 2. T+0 — the first twenty minutes (in this order)

```
ad
config            # every field from the rules page
check             # 0 blockers, or fix them
backup            # manifest + tarball of service files
harden scan       # REVIEW the output first — see §5 for the perms trap
validate          # self-oracle; gate must be green for modules you trust
replay start      # needs root; learns enemy exploits off your wire
farm start
```

After the first tick, when your pcap has data:

```
python3 decoy.py learn          # who received a real flag from us? (= the checker)
```

Put those addresses in `CHECKER_CIDRS`, run `decoy.py proxy ... --observe` for one tick to
confirm nothing legitimate is being caught, then go live.

---

## 3. Every tick (60–180 s, while the farm runs)

| Command | Question it answers |
|---|---|
| `flags` | is the accepted count actually rising? |
| `oracle report` | **which module is landing?** kill anything at 0/3 |
| `decoy bait` | who is scraping us, and how much |
| `watch` | is a module erroring or timing out |
| `replay show` | has the field taught us anything new yet |

The one habit that separates the top of the board from the middle: **act on `oracle report`.**
A module that has not produced a single accepted flag in three ticks is dead weight. Spend
that time improving the one that is working, or find the bug in the service nobody else has.

---

## 4. The five moves that actually decide placement

1. **Self-oracle every module.** If it can't steal from your own box, it can't steal from
   theirs. This is the single highest-value thing in this kit.
0. **`hunt.py` first.** The service source is in your hands at T+0. `scan` turns it into a
   map, `auto` turns the map into modules, `patch` turns it into defense. It is the same
   file doing both jobs — that is the whole trick of this format.
2. **Treat replay as a bonus, not a plan.** It only learns after someone attacks *you*, and
   good teams don't rerun a losing exploit. It is free upside; it is not coverage.
3. **Decoy the checker.** Fingerprint the checker by source address and serve shape-valid
   garbage to everyone else. An enemy farm burns quota, rate limit and tick time on flags
   that were never real — and never notices, because the decoy is stable per real flag.
4. **Patch your own service at tick 1, carefully.** Every exploit that doesn't work against
   you is a flag you keep. But never patch in a way that breaks the checker — test the read
   path after every change.
5. **Spread.** One flag per team per tick is table stakes. The winners hit every team every
   tick with something that works, and spend the spare cycles on the service nobody cracked.

---

## 4.35 Self-healing (for an operator with no crew)

`autopilot` runs `heal` every `HEAL_EVERY_TICKS` (5). It closes three loops without asking:

- **offense** — a module with an empty streak of 2+ is mutated against that enemy and re-armed
  as a new file (the farm picks it up next tick).
- **defense** — a service the exploit still walks through gets the safe patch, a real restart
  verified by pid change, and a route-level check; it reverts if either fails.
- **poison** — teams that only return rejects are quarantined by `oracle` on the submit path.

Verified on the range: a patch blocking `;` and `|` killed `auto_chat_cmdi`; after three empty
ticks heal fired 16 mutants, found `$(cat …)`, and re-armed it. Separately, a still-vulnerable
shop was patched, restarted (pid 174977 → 175082), verified, and kept — checker stayed 5/5.

## 4.4 When your exploit dies

It dies because someone patched the string they saw in a writeup. Do not drop the module —
re-spell it:

```
mutate <exploit.py> --at <enemy-ip>
mutate --failed --at <enemy-ip>     # every module the gate dropped
```

It re-encodes the path (`%2f`, `%2e%2e`, double-encode, `....//`, `..;/`, null byte, parameter
pollution), fires each spelling, and writes a new module for any that still lands. Verified
against a realistic naive patch (`"../" in path or "..%2f" in path`): the original returned
nothing, `%2e%2e%2Fflag.txt` returned the flag.

## 4.6 Reading the field

`intel` turns the capture around: instead of learning what to fire, it reports what is being
fired at you, how often, and which attacks **worked**.

```
intel --pcap state/pcaps --root /srv/notes
HITS STOLE  FAMILY               PATCH AT
  42     7  GET /note/#          no sink matched — likely authz/logic
  12     0  GET /download?file   app.py:22  (traversal)
```

Rows with `STOLE > 0` are costing you points right now. That is your patch queue, in order.

`dig` is the other direction: dump everything the service can reach — notes, backups, logs,
sqlite — and keep every flag-shaped string. Old flags often still verify, so one read can be
worth several ticks.

## 4.5 Playing dirty, within the rules

Top teams run a modified S4DFarm. Its advantage is scale and speed, not cleverness, and it has
one dependency you can attack: **it believes whatever looks like a flag.**

- **Decoy, multiplied and unique** (`decoy.py`, `DECOY_MULT`, `DECOY_UNIQUE`). Fingerprint the
  checker by source address; every other peer gets shape-valid fakes. One real flag becomes
  four, and the fakes change on every scrape — so their farm cannot deduplicate them. Each
  scrape costs them four submit slots and four units of rate limit for values that can never
  be accepted. A deterministic decoy costs them nothing after the first submission; this is
  why uniqueness matters.
- **Quarantine the poisoners** (`oracle.quarantined_teams`). When an enemy feeds you fakes,
  your own farm would burn quota submitting them. After 6 rejects with 0 accepts from a team,
  stop submitting its flags and keep attacking it for a real one. It lifts automatically the
  moment anything from that team is accepted.
- **Fair scheduling** (`store.unsubmitted_fair`). A single noisy source cannot starve the real
  flags out of the submit queue.

They will run the same tricks on you. That is why the ledger records accept rate per
(module, team) and not just a total: the scoreboard lie is the oldest attack in this game.

## 5. The traps that cost teams the game

- **`harden.py` auto-fix.** It removes world-write from files. If the *checker* writes
  through that permission, you break the check. Run `harden scan` and read it before you let
  it fix anything.
- **Restoring an old snapshot mid-game.** The checker plants a new flag every tick. Rolling
  the service back to a T-0 tarball restores the *data path* to an older state and can fail
  the next check. Restore code, not the flag store.
- **Decoy with a bad allow-list.** If the checker's address isn't allowed, it gets a decoy
  and you fail every check. `--observe` first, always. The proxy refuses to start with an
  empty allow-list for exactly this reason.
- **Trusting a verdict parser.** The original `classify()` read `"invalid"` as `valid` and
  `"NOK"` as `ok`, so every rejection was recorded as a win. `oracle.py` is word-based,
  reject-first, and defaults to `ERROR`. Tune `SUBMIT_ACCEPT`/`SUBMIT_REJECT` from your first
  real reply.

---

## 6. Hard truths

- **Nothing guarantees a win.** Other teams run tools too, and the field is the field. What
  this buys you is the boring part done right: proven coverage, real measurements, a box
  that stays up, and enemies farming flags that don't exist.
- **Everything here is aimed at `config.enemy_ips()`.** Targeting anything outside the game
  network is a disqualification, not a win.
- **The AI ban is real.** That is why every step above is a script you run, not a model you
  ask. Prep with this kit; compete with the scripts.
