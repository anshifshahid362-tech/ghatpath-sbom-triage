import io, json, csv, contextlib
from datetime import date, timedelta
from urllib.parse import unquote
with contextlib.redirect_stdout(io.StringIO()):
    from holes import ver, fix_for, norm, feed, assets, read_csv

PLAN = date(2026, 12, 1)

def score(vec):                                   # CVSS 3.1
    if not vec: return None
    m = dict(x.split(":") for x in vec.split("/")[1:])
    c = m["S"] == "C"
    cia = {"H": .56, "L": .22, "N": 0}
    iss = 1 - (1-cia[m["C"]]) * (1-cia[m["I"]]) * (1-cia[m["A"]])
    imp = 7.52*(iss-.029) - 3.25*(iss-.02)**15 if c else 6.42*iss
    pr = {"N": .85, "L": .68 if c else .62, "H": .5 if c else .27}[m["PR"]]
    exp = 8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]] * {"L": .77, "H": .44}[m["AC"]] * pr * {"N": .85, "R": .62}[m["UI"]]
    if imp <= 0: return 0.0
    n = round(min((1.08 if c else 1) * (imp+exp), 10) * 100000)
    return n/100000 if n % 10000 == 0 else (n//10000 + 1)/10

def cells(path): return read_csv(path)
exploited, maturity = cells("advisories/exploited.csv"), cells("advisories/exploit_maturity.csv")
tickets = cells("tickets/tickets_last_quarter.csv")
releases = cells("registry/releases.csv")
advs = {a["id"]: a for a in feed}

def group(i):
    ids = {i, *advs[i].get("aliases", [])}
    for a in feed:
        if ids & {a["id"], *a.get("aliases", [])}:
            ids |= {a["id"], *a.get("aliases", [])}
    return ids

def vex_safe(app, ids, part, version):
    import os
    path = f"vex/{app}.vex.json"
    if not os.path.exists(path):
        return False
    with open(path, encoding="utf-8") as f:
        statements = json.load(f)["statements"]
    ok = {"component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
          "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}
    for s in statements:
        if s["vulnerability"]["name"] not in ids or s["status"] != "not_affected" or s.get("justification") not in ok:
            continue
        for p in s.get("products", []):
            for sub in p.get("subcomponents", []):
                purl = unquote(sub.get("@id", "")).split("?")[0]
                name, _, v = purl.split("/", 1)[-1].rpartition("@")
                if norm(name) == norm(part) and v.lstrip("v") == version.lstrip("v"):
                    return True

def target(eco_pkg, version):
    found = []
    for r in releases:
        col = {k.lower(): x for k, x in r.items()}
        name = col.get("name") or col.get("package") or col.get("component")
        if not name or norm(name) != norm(eco_pkg): continue
        v = col["version"]
        try:
            if ver(v)[1] < 1 or ver(v) <= ver(version): continue
            if any(fix_for(v, a["ranges"]) for adv in feed if not adv.get("withdrawn")
                   for a in adv["affected"] if norm(a["package"]["name"]) == norm(eco_pkg)):
                continue
        except ValueError:
            continue
        found.append(v)
    return min(found, key=ver) if found else "none"

best = {}
for h in read_csv("holes.csv"):
    app, part, v = h["app"], h["part"], h["version"]
    if not v: continue
    ids, adv, asset = group(h["warning"]), advs[h["warning"]], assets[app]
    if vex_safe(app, ids, part, v):
        print("VEX: safe ->", app, part, v); continue
    s = score(next((x["score"] for x in adv.get("severity", [])), None))
    band = "high" if s is None else "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
    active = any(ids & set(r.values()) and r["date_added"] <= str(PLAN) for r in exploited)
    poc = any(ids & set(r.values()) and r["maturity"] == "poc" for r in maturity)
    exp = asset["exposure"]
    out = exp in ("internet", "partner")
    if active: p = 1 if out or band == "critical" else 2
    elif (poc and exp == "internet" and band in ("critical", "high")) or (band == "critical" and out): p = 2
    elif band in ("critical", "high") or poc: p = 3
    else: p = 4
    if asset["criticality"] == "mission-critical" and p >= 3: p -= 1
    start = PLAN
    t = next((t for t in tickets if t["app"] == app and norm(t["component"]) == norm(part) and t["advisory_id"] in ids), None)
    if t and t["status"] == "open": start = date.fromisoformat(t["opened_on"])
    if t and t["status"] == "risk_accepted":
        if t["exception_until"] >= str(PLAN): continue
    due = start + timedelta(days={1: 7, 2: 30, 3: 90, 4: 180}[p])
    row = (p, due, -(s or 0), app, part, v, asset["owner_team"])
    k = (app, part, v)
    if k not in best or row < best[k]: best[k] = row

with open("top5.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["program", "part", "now", "update_to", "who", "priority", "until"])
    for p, due, _, app, part, v, team in sorted(best.values())[:5]:
        row = [app, part, v, target(part, v), team, f"P{p}", due]
        w.writerow(row); print(*row, sep=" | ")