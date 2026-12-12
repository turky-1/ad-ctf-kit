#!/usr/bin/env python3
"""Flag store — SQLite dedup so a flag is submitted at most once, with its status."""
import sqlite3, os, time

try:
    import cfg as _cfg                     # state lives next to the active config (profile-isolated)
    _STATE = _cfg.STATE_DIR
except Exception:
    _STATE = os.environ.get("AD_STATE_DIR") or os.path.join(os.path.dirname(os.path.realpath(__file__)), "state")
DB = os.path.join(_STATE, "flags.db")

def _c():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    c = sqlite3.connect(DB, timeout=10)
    c.execute("""CREATE TABLE IF NOT EXISTS flags(
        flag TEXT PRIMARY KEY,
        status TEXT DEFAULT 'NEW',      -- NEW | ACCEPTED | REJECTED | DUP | ERROR | EXPIRED
        exploit TEXT, target TEXT,
        first_seen REAL, submitted_at REAL, response TEXT)""")
    try:
        c.execute("ALTER TABLE flags ADD COLUMN tries INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    return c

def expire(lifetime_s):
    """Mark NEW flags older than lifetime_s as EXPIRED so we never waste a submission on
    them. Returns how many were expired. No-op if lifetime_s is falsy."""
    if not lifetime_s:
        return 0
    c=_c(); cur=c.execute(
        "UPDATE flags SET status='EXPIRED' WHERE status='NEW' AND first_seen < ?",
        (time.time()-lifetime_s,))
    n=cur.rowcount; c.commit(); c.close(); return n

def add(flags, exploit="", target=""):
    """Insert newly captured flags (ignored if already seen). Returns count of NEW ones."""
    c=_c(); n=0
    for f in flags:
        try:
            c.execute("INSERT INTO flags(flag,exploit,target,first_seen) VALUES(?,?,?,?)",
                      (f, exploit, target, time.time())); n+=1
        except sqlite3.IntegrityError:
            pass
    c.commit(); c.close(); return n

def unsubmitted(limit=100):
    c=_c(); rows=[r[0] for r in c.execute(
        "SELECT flag FROM flags WHERE status='NEW' ORDER BY first_seen LIMIT ?", (limit,))]
    c.close(); return rows

def unsubmitted_fair(limit=100):
    """Like unsubmitted(), but round-robin across (exploit,target) groups instead of pure FIFO.
    A single noisy source — e.g. an enemy planting fake flag-shaped strings in its responses so
    our exploits harvest junk — then can't monopolise the submission quota and starve real flags.
    Within each group, oldest first. (DestructiveFarm's fair-batching idea, reimplemented.)"""
    c=_c(); rows=c.execute(
        "SELECT flag,exploit,target FROM flags WHERE status='NEW' ORDER BY first_seen").fetchall()
    c.close()
    groups=[]
    index={}
    for flag,ex,tg in rows:
        k=(ex,tg)
        if k not in index:
            index[k]=len(groups); groups.append([])
        groups[index[k]].append(flag)
    out=[]; i=0
    while len(out)<limit and any(groups):
        g=groups[i % len(groups)]
        if g: out.append(g.pop(0))
        i+=1
    return out[:limit]

MAX_TRIES = 3

def mark(flag, status, response=""):
    """Record a verdict. An ERROR is a *transport* failure, not a verdict: put the flag back
    to NEW and retry, up to MAX_TRIES. Previously one gameserver timeout discarded a whole
    batch forever, because 'unsubmitted' only ever reads status='NEW'."""
    c=_c()
    if status == "ERROR":
        c.execute("UPDATE flags SET tries=COALESCE(tries,0)+1 WHERE flag=?", (flag,))
        row=c.execute("SELECT tries FROM flags WHERE flag=?", (flag,)).fetchone()
        tries=row[0] if row and row[0] is not None else MAX_TRIES
        status = "NEW" if tries < MAX_TRIES else "ERROR"
    c.execute("UPDATE flags SET status=?, submitted_at=?, response=? WHERE flag=?",
              (status, time.time(), response[:200], flag)); c.commit(); c.close()

def get_meta(flag):
    """(exploit, target) that produced this flag — used to score modules in oracle.py."""
    c=_c(); row=c.execute("SELECT exploit,target FROM flags WHERE flag=?", (flag,)).fetchone()
    c.close(); return tuple(row) if row else ("","")

def stats():
    c=_c(); d={k:0 for k in ("NEW","ACCEPTED","REJECTED","DUP","ERROR","EXPIRED")}
    for status,n in c.execute("SELECT status,COUNT(*) FROM flags GROUP BY status"):
        d[status]=n
    total=sum(d.values()); c.close(); return total, d
