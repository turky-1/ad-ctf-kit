#!/usr/bin/env python3
"""
A/D event configuration. Search this file for "FILL" and "CHANGEME" — those are the only
values you must set before the event. Everything marked FILL comes from the organizers'
rules / network page, or from logging into your vulnbox.

MUST FILL before you start (the rest have safe defaults):
  1. TEAM_IP_FORMAT + TEAM_IDS + MY_TEAM_ID   — who you attack        (empty = attack nobody)
  2. SUBMIT host + port (+ auth)              — where flags go in
  3. SERVICES                                 — what you defend        (from your vulnbox)
  4. FLAG_REGEX                               — confirm it matches the rules (default is common)
  5. CAPTURE_IFACE                            — your game interface    (currently "eth0")

After filling: run  `ad` → `check`  (or `python3 preflight.py`). Green = ready.
"""

# ── Q5  FLAG FORMAT ───────────────────────────────────────────────────────────
# Organizer answer → the exact flag pattern. MOST A/D games use 31 chars + '='.
FLAG_REGEX = r"[A-Z0-9]{31}="   # rules 4.1 — 31 chars A-Z0-9 then '='

# ── Q7  TEAMS (who you attack) ────────────────────────────────────────────────
# How a team id becomes its Vulnbox IP, every team id, and YOUR id (skipped).
# ── FORCAD (ructf_http platform) ─────────────────────────────────────────────
# Rules 4.3/4.4: PUT /flags, bare JSON array, X-Team-Token header, <=100 flags per request,
# 200 flags/s per team with a burst of 400. Flags live 5 rounds (rules 4.2).
FORCAD_URL   = "http://CHANGEME"      # e.g. "http://10.10.0.1"  (no trailing slash)
FORCAD_TOKEN = "CHANGEME"             # your team token, issued before the start

TEAM_IP_FORMAT = "CHANGEME.{id}"        # Q7: REPLACE — opponent IP scheme, e.g. "10.60.{id}.1"
TEAM_IDS       = []                      # Q7: FILL — all team ids, e.g. list(range(1, 11))  (empty = farm attacks nobody)
MY_TEAM_ID     = 0                       # Q7: FILL — YOUR id, never attacked  (0 = not set)

# ── Q6  GAMESERVER FLAG SUBMISSION ────────────────────────────────────────────
# protocol "tcp" = connect + send one flag per line; "http" = POST to an API.
SUBMIT = {
    "protocol": "forcad",         # "forcad" (this event) | "tcp" | "http"
    "host": "CHANGEME",           # Q6: FILL — submission server host
    "port": 31337,                # Q6: FILL — submission port
    "auth_line": "",              # Q6: TCP line sent on connect (token/team), or ""
    "http_url": "",               # Q6: HTTP endpoint, e.g. "http://10.10.0.1/flags"
    "http_header": "",            # Q6: HTTP auth header, e.g. "X-Team-Token: abc123"
    "http_field": "flags",        # Q6: JSON field holding the flag list
    "batch_size": 100,            # ForcAD: >100 rejects the WHOLE request
    "min_interval_s": 0.5,        # ForcAD: 200 flags/s, burst 400 — 100/batch is well inside
    "flag_lifetime_s": 300,       # rules 4.2: 5 rounds x 60s = 300s         # flags stay valid this long; older unsubmitted ones are
                                  # marked EXPIRED and never sent (0 = disabled). Set this to
                                  # (flag lifetime in ticks) × TICK_SECONDS from the rules.
}

# ── Q8  FLAG-IDS / ATTACK INFO (optional) ─────────────────────────────────────
# Endpoint that lists where the current flag lives (ids/usernames). "" disables.
FLAG_IDS_URL = (FORCAD_URL.rstrip("/") + "/api/v1/client/attack_data/"
                if "CHANGEME" not in FORCAD_URL else "")   # ForcAD attack_data

# ── Q3 / Q9  YOUR SERVICES (what you defend) ──────────────────────────────────
# From the Vulnbox (Q3). monitor.py uses these to alert if a service drops (Q9 SLA).
MY_VULNBOX = "127.0.0.1"          # Q3: your Vulnbox IP (where checks run)
SERVICES = [
    # {"name": "notes",   "port": 5000, "check": "http"},   # Q3: one per service
    # {"name": "banking", "port": 9000, "check": "tcp"},
]

# ── Q4  TIMING / PARALLELISM ──────────────────────────────────────────────────
TICK_SECONDS     = 60             # ForcAD: one round is 60 seconds (rules 2.1)
EXPLOIT_TIMEOUT  = 20             # keep < tick; kills a slow exploit run
MAX_PARALLEL     = 30             # concurrent exploit runs

# ── TRAFFIC REPLAY (auto-attacker: steal other teams' exploits off your wire) ──
# replay.py sniffs traffic to YOUR services, spots requests whose reply contained a
# flag, and re-fires those same requests at every enemy. No AI, pure automation.
CAPTURE_IFACE   = "eth0"          # the game-network interface (preflight lists options)
CAPTURE_SECONDS = 30              # rotate a new pcap this often
HARVEST_EVERY   = 20              # re-scan pcaps for new flag-stealing requests this often
PCAP_KEEP       = 40              # how many recent pcaps to keep (older ones pruned)

# ── DEFENSE WATCHDOG (auto-restore a downed service to protect SLA) ────────────
# watchdog.py snapshots each service at game start and restarts/restores it if it drops.
# Give the shell command that (re)starts each service by name; "" disables auto-restore
# for that service (watchdog will still alert). Example: "docker restart notes".
RESTORE_CMD = {
    # "notes":   "docker restart notes",
    # "banking": "systemctl restart banking",
}
# Paths to snapshot at game start so you can roll a trashed service back (watchdog backup).
BACKUP_PATHS = {
    # "notes": "/srv/notes",
}
# Where each service's files live on your vulnbox — harden.py scans these for weaknesses
# (webshells, exposed secrets, bad perms). Usually the same as BACKUP_PATHS.
SERVICE_DIRS = {
    # "notes": "/srv/notes",
}


# ── GROUND TRUTH (oracle.py) ─────────────────────────────────────────────────
# Exact tokens your gameserver uses. NOT regexes — oracle.classify() matches whole words,
# which is what stops "invalid" being read as `valid` and "NOK" as `ok`. Tune after your
# first real submission.
SUBMIT_ACCEPT = ["accepted", "correct", "valid", "ok"]
SUBMIT_REJECT = ["invalid", "wrong", "unknown", "nok", "denied", "rejected"]
SUBMIT_DUP    = ["duplicate", "already", "resubmit"]

# ── EXPLOIT PROOF (validate.py) ──────────────────────────────────────────────
# validate.py fires every module at YOUR vulnbox. If a module can't pull a flag out of the
# box you defend, it can't pull one out of an enemy's. With the gate on, farm.py skips a
# module that validated EMPTY/ERROR/TIMEOUT instead of burning a tick on it.
VALIDATE_GATE      = True
VALIDATE_MAX_AGE_S = 6 * 3600

# ── CHECKER FINGERPRINT (decoy.py) ───────────────────────────────────────────
# The ONLY peers that may receive a real flag. `python3 decoy.py learn` fills this from
# your own capture — the checker is the periodic peer that keeps asking for the flag.
CHECKER_CIDRS = []      # e.g. ["10.10.0.0/24"]

# ── COMPLIANCE ───────────────────────────────────────────────────────────────
# Rules 8.9 forbids blocking or filtering inbound competition traffic with a proxy or WAF.
# decoy.py is an inbound proxy, so it is OFF and refuses to start unless you knowingly set this.
# It is not part of the game-day flow for this event.
ALLOW_INBOUND_PROXY = False

# How nasty the decoy is. A deterministic decoy can be deduplicated by the attacker's farm
# after one submission, so it costs them nothing. Unique + multiplied costs them a submit
# slot and a rate-limit unit every single time they scrape you.
DECOY_UNIQUE = True
DECOY_MULT   = 4        # one real flag -> N shape-valid fakes per response

# Stop spending submit quota on a team that never verifies (it is feeding us fakes).
QUARANTINE = True
QUARANTINE_MIN_ATTEMPTS = 6
QUARANTINE_MIN_REJECTS   = 6

# ── AUTOPILOT (autopilot.py) ─────────────────────────────────────────────────
# The unattended operator. Run ONE command for the whole event: `python3 autopilot.py`.
ENFORCE_PHASES = True    # rules 2.3: before round 61 only the NPC may be attacked
SCOREBOARD_ORDER = True  # rules 5.2: attack the highest expected-gain team first
CALIBRATE_ON_START = True    # submit one known-own flag once, to learn the reject wording
AUTOPILOT_HARDEN_FIX = False # False = harden scans and reports only. Safe. Leave it False.
AUTOPILOT_REVALIDATE_S = 900
HEAL_EVERY_TICKS = 5     # self-heal pass: revive dead modules, patch what is still open
HEAL_MIN_STREAK = 2      # a module is "dead" after this many empty ticks in a row
HEAL_MAX_PER_MODULE = 2  # stop re-mutating a module after this many heals (file growth guard) # re-run the self-oracle this often (catches modules added late)

# ── SENTINEL (sentinel.py) — the TRUTH layer for defense ─────────────────────
# watchdog.py answers "is the socket open?". Sentinel answers the only question that scores:
# "can the checker read our flag RIGHT NOW?" For each service give a PROBE whose EXIT CODE 0
# means scorable — best is the game's OWN published checker. "" => sentinel falls back to a
# read-back (http: GET must be 2xx/3xx, never 4xx/5xx — already stricter than watchdog's
# is_up; tcp: connect + optional send/expect). Set the real checker when you can.
SENTINEL_PROBE = {
    # "notes": "python3 /home/kali/ad/checkers/notes.py {ip} {port}",   # exit 0 = scorable
}
SENTINEL_SEND   = {}    # optional per-service tcp probe bytes, e.g. {"banking": "PING\n"}
SENTINEL_EXPECT = {}    # optional substring the tcp reply must contain, e.g. {"banking":"PONG"}
# Files under SERVICE_DIRS that hold LIVE STATE (DBs, uploads, the checker's planted flags).
# Sentinel NEVER restores these — rolling them back to tick-0 re-fails the checker. Globs are
# matched against each file's path relative to its service dir. Everything else = restorable code.
SENTINEL_DATA_GLOBS = ["*.db", "*.sqlite", "*.sqlite3", "data/*", "uploads/*", "*.log", "db/*"]
SENTINEL_MAX_FAILS  = 5                 # consecutive failed restore cycles -> stop, escalate
SENTINEL_BACKOFF    = [5, 10, 20, 40, 60]   # seconds between restore attempts (then holds)

# ── derived helpers ──────────────────────────────────────────────────────────
def enemy_ips():
    return [TEAM_IP_FORMAT.format(id=i) for i in TEAM_IDS if i != MY_TEAM_ID]

def service_ports():
    return [s["port"] for s in SERVICES if s.get("port")]
