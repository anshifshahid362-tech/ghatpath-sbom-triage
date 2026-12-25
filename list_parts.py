import json

def show(parts):
    for p in parts:
        print(p["name"], p.get("version", "VERSION MISSING"))
        show(p.get("components", []))   # andar wala dabba

for app in ["booking-web", "booking-api"]:
    print("\n=====", app, "=====")
    with open(f"sboms/{app}.cdx.json", encoding="utf-8") as f:
        show(json.load(f)["components"])