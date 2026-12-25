import json, csv, re
from versions import key

def ver(v):
    m = re.fullmatch(r"(.*?)\.(post|dev)(\d+)", v)
    if m:
        base, kind, n = m.groups()
        rank = 2 if kind == "post" else -1    # post sabse naya, dev sabse purana
        return (ver(base)[0], rank, [(0, int(n), "")])
    return key(re.sub(r"(\d)(a|b|rc)(\d+)$", r"\1-\2.\3", v))

def norm(n):                      # pyreg mein A_b, a.b, a-b ek hi naam hain
    return re.sub(r"[-_.]+", "-", n.lower())

def walk(parts):
    for p in parts:
        yield p
        yield from walk(p.get("components", []))

def fix_for(version, ranges):     # hole ho to fixed version lautao
    for r in ranges:
        bad, start = False, None
        for e in r["events"]:
            if "introduced" in e:
                start = e["introduced"]
                bad = start == "0" or ver(version) >= ver(start)
            elif "fixed" in e:
                if bad and ver(version) < ver(e["fixed"]):
                    return e["fixed"]
                bad = False
            elif "last_affected" in e:
                if bad and ver(version) <= ver(e["last_affected"]):
                    return "no fix listed"
                bad = False
        if bad:
            return "no fix listed"

def read_csv(path):
    with open(path, encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

with open("advisories/opa-feed.json", encoding="utf-8") as f:
    feed = json.load(f)["advisories"]
used = {cell.strip() for row in read_csv("advisories/exploited.csv") for cell in row.values() if cell}
assets = {row["app"]: row for row in read_csv("assets.csv")}

holes = []
for app in ["booking-web", "booking-api"]:
    with open(f"sboms/{app}.cdx.json", encoding="utf-8") as f:
        parts = list(walk(json.load(f)["components"]))
    for p in parts:
        eco = p.get("purl", "").split("/")[0].replace("pkg:", "")
        name = (p["group"] + "/" if p.get("group") else "") + p["name"]
        for adv in feed:
            if adv.get("withdrawn"):          # wapas li hui chetavni
                continue
            for a in adv["affected"]:
                pk = a["package"]
                if pk["ecosystem"] != eco or norm(pk["name"]) != norm(name):
                    continue
                v = p.get("version")
                try:
                    fix = fix_for(v, a.get("ranges", [])) if v else "UNKNOWN: no version"
                except ValueError:
                    fix = "CHECK BY HAND"
                if fix:
                    ids = {adv["id"], *adv.get("aliases", [])}
                    holes.append({"app": app, "part": name, "version": v, "warning": adv["id"],
                                  "fixed": fix, "exploited": "yes" if ids & used else "no",
                                  "exposure": assets[app]["exposure"], "team": assets[app]["owner_team"]})

# step 6: pehle exploited, phir internet wale
holes.sort(key=lambda h: (h["exploited"] != "yes",
                          not any(w in h["exposure"].lower() for w in ("internet", "public"))))

for h in holes:
    print(*h.values(), sep=" | ")
print("Total holes:", len(holes))
if holes:
    with open("holes.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, holes[0].keys())
        w.writeheader()
        w.writerows(holes)