#!/usr/bin/env python3
"""
patchsim.py — predict the patch, keep the variant that survives it.

When your exploit dies, it is because someone added a check. You have their source, so you know
what a hurried team writes: block the string, block the encoding, add a regex, maybe do it
properly. So score your spellings against those checks *before* it happens and keep the ones
that survive.

    python3 patchsim.py exploits/auto_shop_traversal.py
    python3 patchsim.py --path '/download?file=../flag.txt'

It reads the request out of the module, generates the same encodings `mutate` fires, then runs
each one through the patch predicates below and prints a survival matrix. The last column is
honest: a correct `realpath` check cannot be spelled around, so if they do it properly you move
on instead of wasting the tick.

Pure computation. It fires nothing.
"""
import os, re, sys, ast, argparse, urllib.parse

DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, DIR)
import mutate

PATH_RE = re.compile(r"^\s*(?:PATH|path) = (.*)$", re.M)


def patch_predicates():
    """What teams actually write, in rough order of skill. Each is a function of the raw
    request path (and, where it matters, its decoded query value)."""
    def value(path):
        if "?" not in path:
            return path
        q = path.split("?", 1)[1]
        kv = [p for p in q.split("&") if "=" in p]
        return urllib.parse.unquote(kv[-1].split("=", 1)[1]) if kv else ""

    return [
        ("lit ../",     lambda p: "../" in p),
        ("any ..",      lambda p: ".." in p),
        ("..%2f",       lambda p: "..%2f" in p.lower()),
        ("%2e%2e",      lambda p: "%2e%2e" in p.lower()),
        ("regex",       lambda p: re.search(r"\.\.[/\\]", p) is not None),
        ("charset",     lambda p: not re.fullmatch(r"[\w.\- ]*", value(p))),
        ("realpath",    lambda p: True),
    ]


def load_path(module=None, path=None):
    if path:
        return path
    if not module:
        return None
    try:
        src = open(module).read()
    except Exception:
        return None
    m = PATH_RE.search(src)
    if not m:
        return None
    try:
        return ast.literal_eval(m.group(1).strip())
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser(description="which spellings survive which patches")
    ap.add_argument("module", nargs="?")
    ap.add_argument("--path", default="")
    ap.add_argument("--top", type=int, default=12)
    a = ap.parse_args()

    base = load_path(a.module, a.path)
    if not base:
        print("need a module with a PATH line, or --path '<request>'")
        return 2

    variants = [("original", base)] + mutate.path_variants(base)
    # dedupe, keep order
    seen, rows = set(), []
    for label, p in variants:
        if p in seen:
            continue
        seen.add(p)
        rows.append((label, p))

    preds = patch_predicates()
    print(f"\nrequest: {base}\n")
    head = " ".join(f"{name:>10}" for name, _ in preds)
    print(f"{'variant':22} {head}")
    print("-" * (23 + 11 * len(preds)))

    scored = []
    for label, p in rows:
        marks = []
        survived = 0
        for name, pred in preds:
            blocked = pred(p)
            if not blocked:
                survived += 1
            marks.append(f"{'BLOCK' if blocked else 'pass':>10}")
        scored.append((survived, label, p))
        print(f"{label[:22]:22} " + " ".join(marks))

    final = preds[-1][0]
    scored.sort(key=lambda x: -x[0])
    best = [s for s in scored if s[0] == scored[0][0]]
    print(f"\nsurvives the most patches ({scored[0][0]}/{len(preds)}):")
    for survived, label, p in best[:6]:
        print(f"  {label:22} {p}")
    print(f"\nnote: '{final}' blocks every spelling above. If the other team actually fixes the "
          f"bug instead of blocking strings, no encoding saves this route — move to another "
          f"sink or another service.")
    print("\nkeep the top spelling ready — this is the one `mutate` will find for you:")
    for survived, label, p in best[:1]:
        print(f"  {label:22} {p}")
    print(f"  (it is in the request set mutate fires, so recovering is automatic if they patch)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
