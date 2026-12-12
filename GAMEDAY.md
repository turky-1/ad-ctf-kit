# A/D GAME-DAY RUNBOOK

You're solo and AI is banned during the match. Follow this top to bottom.
Read it during the match with:  `cat /home/kali/ad/GAMEDAY.md`

THIS COMPETITION HAS TWO SCORING PILLARS (per the seniors) -- the kit does both:
    1. THE FARM         = auto-fire exploits at every team, submit flags     -> farm.py
    2. NETWORK MONITORING = watch YOUR traffic, catch the exploit an enemy
       (catch & replay)    used on you, and fire it back at everyone         -> replay.py
    `go` starts BOTH. `status` shows BOTH (an "attack" line and a "monitor" line).

The whole thing in six lines:
    (before)   edit config.py  ->  check
    (T-0)      go
    (during)   status            <- repeat; watch the ATTACK and MONITOR lines
    (watch)    watch             <- optional live flag feed (Ctrl-C leaves, doesn't stop attack)
    (trouble)  stop -> go
    (end)      stop

LAUNCH WITH SUDO -- capture (the monitoring pillar) needs root:   sudo ad
Run the kit ON the vulnbox (the machine enemy attacks land on), or monitoring sees nothing.

--------------------------------------------------------------------------
## BEFORE the match (~15-30 min before, calmly)

1. Open two terminals: one for the `ad` console, one to edit files.

2. Fill in /home/kali/ad/config.py  (the ONLY real thinking step; organizers give you all of it):
     FLAG_REGEX       flag pattern, e.g. [A-Z0-9]{31}=         (rules page)
     TEAM_IP_FORMAT   e.g. "10.60.{id}.1"                      (network/topology page)
     TEAM_IDS         all team numbers, e.g. [1,2,3,...]       (teams/scoreboard page)
     MY_TEAM_ID       YOUR team number                         (your team info)
     SUBMIT block     tcp host+port OR http url + token/header (submission/checker page)
     SERVICES         name + port + check type per service     (seen once you log into your box)
     FLAG_IDS_URL     flag-id feed URL if the event has one    (attack-info/flag-ids page)
     CAPTURE_IFACE    the GAME network interface, e.g. eth0    (find it: ip -br a  -> the one
                        -- NOT lo (that's local only)             with your team's game IP)

3. In the console, type:  check
   It's a go/no-go: can it reach submit, is the regex sane, are enemies set.
   Fix anything red. DO NOT PROCEED until check is happy.

--------------------------------------------------------------------------
## AT THE START WHISTLE (T-0)

4. One command:   go

   go = backup services + arm defense (watchdog + sentinel) + auto-attack every
   enemy with every PROVEN weapon, every tick. You are now scoring AND defended.
   go only attacks the teams listed in config.py -- it cannot wander off-scope.

--------------------------------------------------------------------------
## DURING the match (glance, don't fiddle)

5. Every few minutes:   status
     attack   -> is "accepted" climbing? good, leave it.
     defense  -> all service names GREEN? any RED = that service is down (see trouble).
     monitor  -> MUST say "capturing on <iface> ... N exploit(s) stolen".
                 If it says "CAPTURING NOTHING" -> you're not root OR CAPTURE_IFACE is wrong.
                 Fix: stop, relaunch with `sudo ad`, check CAPTURE_IFACE, go again.
     running  -> should say: farm, sentinel, watchdog, replay

   (You can also list stolen exploits any time:  python3 replay.py show)

6. Optional live feed:   watch     (Ctrl-C leaves the viewer; attack keeps running)

That's 90% of the match: go once, then status now and then.

--------------------------------------------------------------------------
## IF SOMETHING GOES WRONG

- A service is RED in status
    watchdog/sentinel is already trying to fix it. Wait 30-60s, re-check.
    Still red? You have the source + a backup in /home/kali/ad/ -- restore or
    restart that service by hand.

- accepted stops climbing / flags getting rejected
    Flags may have rotated or the submit token is off. Re-check the SUBMIT block
    in config.py. Some rejected (expired flags) is normal; ALL rejected = config problem.

- You wrote a new exploit mid-match
    Drop it in /home/kali/ad/exploits/ -- the farm picks it up next tick.
    Prove it first with `validate` if you have a second.

- Everything's on fire
    stop   then   go

--------------------------------------------------------------------------
## AT THE END

7.  stop        (shuts down farm, defense, capture)

--------------------------------------------------------------------------
## PRACTICE ANY TIME (safe, walled off from your real scoreboard)

    rehearse    boots a fake 5-service range, proves the weapons, fires one tick.
                Practice flags go to range/state/kit -- they NEVER touch your real tally.
                Stop the range afterwards:  bash /home/kali/range/stop.sh

Full command list in the console:  help all
