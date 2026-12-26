"""Runs network cases against network.py. Usage: python check_network.py network-cases.json [more cases for the same network]
network-cases-new.json holds situations that network.py still gets wrong. See plan/05-network.md, section 12."""
import copy, json, sys
from answers import NAMES, Unread
from network import Net, ways_in, inside, show_ports
import ipsets as ip


def apply(world, change):
    for op, path, *val in change:
        *up, last = path.split("/")
        at = world
        for k in up:
            at = at[int(k)] if isinstance(at, list) else at[k]
        if op == "unread":
            at[int(last) if isinstance(at, list) else last] = Unread("the call for " + path, path)
        elif op == "append":
            (at[int(last)] if isinstance(at, list) else at[last]).append(copy.deepcopy(val[0]))
        elif op == "remove":
            del at[int(last) if isinstance(at, list) else last]
        else:
            at[int(last) if isinstance(at, list) else last] = copy.deepcopy(val[0])
    return world


def run(data):
    bad = 0
    for c in data["cases"]:
        try: errs = judge(data["base"], c)
        except Exception as e: errs = [f"crashes with {type(e).__name__} {e}"]
        if errs:
            bad += 1
            print("BAD ", c["id"], c["ref"], c["title"], "| expected", c["expect"], c.get("ports", ""), "| got", "; ".join(errs)[:260])
    print(len(data["cases"]), "cases, wrong:", bad)


def judge(base, c):
    net = Net(**apply(copy.deepcopy(base), c["change"]))
    who, to = c["ask"].split(" to ")
    errs = []
    if who == "internet":
        doors, ans = ways_in(net, to)
        open_ = [d for d in doors if d.answer.value == ans.value and d.ports]
        ports = sorted({f"{p} {a}" if a == b else f"{p} {a}-{b}" for d in open_ for p, a, b, _ in d.ports}) if ans.name == "allowed" else None
        if "ports" in c and ports != c["ports"]: errs.append(f"ports {ports}")
        if "sources" in c:
            n = max(ip.size(s) for d in open_ for *_, s in d.ports) if open_ else 0
            want = ip.size(ip.INTERNET4) if c["sources"] == "internet" else c["sources"]
            if n != want: errs.append(f"sources {n}")
        unsure = sum(d.answer.name == "unknown" for d in doors)
        if "unknown_doors" in c and unsure != c["unknown_doors"]: errs.append(f"unknown doors {unsure}")
        maybe = sorted({f"{p} {a}" for d in doors for p, a, *_ in getattr(d, "maybe", ())})
        if "maybe" in c and maybe != c["maybe"]: errs.append(f"maybe {maybe}")
        if c.get("latent") and not all(d.latent for d in open_): errs.append("not marked as stopped")
        if "blind" in c and any(m.blind for m in ans.missing) != c["blind"]: errs.append("blind mark wrong")
    else:
        ans = inside(net, who, to, None)
    if ans.name != c["expect"]: errs.append(f"{ans.name}: {ans.because or ans.missing}")
    return errs


data = json.load(open(sys.argv[1]))
if len(sys.argv) > 2: data["cases"] = json.load(open(sys.argv[2]))["cases"]
run(data)
