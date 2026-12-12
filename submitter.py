#!/usr/bin/env python3
"""Flag submitter — sends captured flags to the gameserver and records the verdict.
Supports TCP (netcat-style) and HTTP. Parses common accept/reject keywords; tweak
RESPONSE_RULES once you see your gameserver's real replies."""
import socket, time, json, urllib.request, re
import cfg
config = cfg.config
import store, oracle

# Verdict parsing lives in oracle.py: whole-word tokens, reject-before-accept, default ERROR.
# The old substring table read "invalid" as `valid` and "NOK" as `ok`, so every rejection was
# recorded as ACCEPTED. Per-game tuning: config.SUBMIT_ACCEPT / SUBMIT_REJECT / SUBMIT_DUP.
def classify(resp):
    return oracle.classify(resp)

def _submit_tcp(flags):
    s=config.SUBMIT; out={}
    try:
        sock=socket.create_connection((s["host"], s["port"]), timeout=10)
        sock.settimeout(10)
        if s.get("auth_line"):
            sock.sendall((s["auth_line"]+"\n").encode())
            time.sleep(0.2); _drain(sock)
        for f in flags:
            sock.sendall((f+"\n").encode())
            resp=_readline(sock)
            out[f]=resp
        sock.close()
    except Exception as e:
        for f in flags: out.setdefault(f, f"ERROR: {e}")
    return out

def _submit_http(flags):
    s=config.SUBMIT; out={}
    try:
        body=json.dumps({s.get("http_field","flags"): flags}).encode()
        req=urllib.request.Request(s["http_url"], data=body, method="POST")
        req.add_header("Content-Type","application/json")
        if s.get("http_header") and ":" in s["http_header"]:
            k,v=s["http_header"].split(":",1); req.add_header(k.strip(), v.strip())
        with urllib.request.urlopen(req, timeout=10) as r:
            data=r.read().decode("utf-8","replace")
        # Expect a JSON list of {flag,msg} or a text blob; be lenient.
        try:
            for item in json.loads(data):
                out[item.get("flag")]=str(item.get("msg") or item.get("status") or "")
        except Exception:
            for f in flags: out[f]=data
    except Exception as e:
        for f in flags: out.setdefault(f, f"ERROR: {e}")
    return out

def _parse_forcad_response(data, flags):
    """Tolerant of the shapes a receiver may use: a bare list of {flag,msg}, a list of strings
    in submission order, or a dict wrapping either under flags/results/data. A contract we
    cannot see must not become a silent zero."""
    out = {}
    items = data
    if isinstance(data, dict):
        for k in ("flags", "results", "data", "verdicts"):
            if isinstance(data.get(k), list):
                items = data[k]
                break
        else:
            # {flag: msg}
            if all(isinstance(v, (str, dict)) for v in data.values()):
                for f, v in data.items():
                    msg = v if isinstance(v, str) else (v.get("msg") or v.get("status") or "")
                    out[f] = str(msg)
                return out
    if isinstance(items, list):
        for i, item in enumerate(items):
            if isinstance(item, dict):
                f = item.get("flag") or (flags[i] if i < len(flags) else None)
                msg = (item.get("msg") or item.get("message") or item.get("status")
                       or item.get("result") or "")
                if f:
                    out[f] = str(msg)
            elif isinstance(item, str) and i < len(flags):
                out[flags[i]] = item
    return out


def _forcad_request(url, token, flags, timeout=15):
    import urllib.error
    body = json.dumps(flags).encode()
    req = urllib.request.Request(url, data=body, method="PUT")
    # send every common token header; receivers ignore the ones they do not use
    req.add_header("X-Team-Token", token)
    req.add_header("X-Token", token)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _submit_forcad(flags):
    """PUT /flags with backoff. 429 -> honour Retry-After and split the batch; 5xx -> retry;
    a shape we do not recognise is parsed leniently rather than thrown away."""
    import urllib.error
    out = {}
    url = getattr(config, "FORCAD_URL", "").rstrip("/") + "/flags"
    token = getattr(config, "FORCAD_TOKEN", "")
    if not url.startswith("http") or not token or "CHANGEME" in token:
        for f in flags:
            out[f] = "ERROR: FORCAD_URL/FORCAD_TOKEN not set"
        return out

    pending = list(flags)
    for attempt in range(3):
        if not pending:
            break
        try:
            data = _forcad_request(url, token, pending)
            out.update(_parse_forcad_response(data, pending))
            pending = []
            break
        except urllib.error.HTTPError as e:
            if e.code == 429:
                try:
                    wait = float(e.headers.get("Retry-After") or 1)
                except Exception:
                    wait = 1.0
                wait = min(wait, 10.0)
                print(f"[submit] 429 — waiting {wait:.1f}s then splitting the batch")
                time.sleep(wait)
                if len(pending) > 1 and attempt == 0:
                    half = len(pending) // 2
                    try:
                        d1 = _forcad_request(url, token, pending[:half])
                        out.update(_parse_forcad_response(d1, pending[:half]))
                    except Exception:
                        pass
                    pending = pending[half:]
                    continue
                continue
            if 500 <= e.code < 600 and attempt < 2:
                time.sleep(1 + attempt)
                continue
            for f in pending:
                out[f] = f"ERROR: HTTP {e.code}"
            pending = []
            break
        except Exception as e:
            if attempt < 2:
                time.sleep(1 + attempt)
                continue
            for f in pending:
                out[f] = f"ERROR: {e}"
            pending = []
            break
    for f in pending:
        out[f] = "ERROR: gave up after retries"
    for f in flags:
        out.setdefault(f, "ERROR: no verdict in response")
    return out


def _readline(sock):
    buf=b""
    try:
        while b"\n" not in buf and len(buf)<4096:
            ch=sock.recv(1)
            if not ch: break
            buf+=ch
    except Exception: pass
    return buf.decode("utf-8","replace").strip()

def _drain(sock):
    try:
        sock.recv(4096)
    except Exception: pass

def submit_all():
    """Submit all unsubmitted flags in batches; record each verdict. Returns (sent, accepted)."""
    s=config.SUBMIT; sent=acc=0
    expired=store.expire(s.get("flag_lifetime_s",0))
    if expired: print(f"[submit] {expired} flag(s) expired (older than {s['flag_lifetime_s']}s) — skipped")
    attempted=set()
    bad = oracle.quarantined_pairs() if getattr(config, "QUARANTINE", True) else set()
    dropped = 0
    while True:
        batch=[f for f in store.unsubmitted_fair(s.get("batch_size",100)) if f not in attempted]
        if not batch: break
        if bad:
            keep=[]
            for f in batch:
                ex,tg=store.get_meta(f)
                if (ex,tg) in bad:
                    store.mark(f,"EXPIRED","quarantined: this exploit's flags for this team never verify")
                    dropped+=1
                else:
                    keep.append(f)
            batch=keep
            if not batch: continue
        attempted.update(batch)
        if s["protocol"] == "forcad":
            results = _submit_forcad(batch)
        elif s["protocol"] == "http":
            results = _submit_http(batch)
        else:
            results = _submit_tcp(batch)
        for f in batch:
            resp=results.get(f,"ERROR: no response")
            st=classify(resp)
            store.mark(f, st, resp); sent+=1; acc+= (st=="ACCEPTED")
            ex,tg=store.get_meta(f)
            oracle.record(ex,tg,st)
        time.sleep(s.get("min_interval_s",5))
    if dropped:
        print(f"[submit] dropped {dropped} flag(s) from quarantined (exploit,team) pair(s) {sorted(bad)} "
              f"— no quota spent on values that never verify")
    return sent, acc

if __name__=="__main__":
    sent,acc=submit_all()
    total,d=store.stats()
    print(f"submitted {sent} this run, {acc} accepted. totals: {d}")
