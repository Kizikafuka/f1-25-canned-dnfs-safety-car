"""Write db/dnf.json from the game database: the per-race DNF counts, one `set` per track variant and level.
usage: python make_ops.py <gamedatabases.2025.bin> [swofty-ref tools dir]

The game keeps one row per track in canned_events.Per-race DNFs (stock: minimum 0-2, maximum 3). When a race loads
it rolls random(minimum .. maximum) DNFs (scaled by the race-length table, which the native part can set to 1.0).
Each level is an op group gated with "when", so the "game" level leaves the database alone.
"""
import json, os, sys
sys.path.insert(0, sys.argv[2] if len(sys.argv) > 2 else r"D:\02 Games\Mods\F1\Script\swofty-ref\tools")
import gamedb

recs = {r.key: r for r in gamedb.read(open(sys.argv[1], "rb").read())}


def val(p):
    r = recs.get(gamedb.fnv1a64(p.encode()))
    return None if r is None else r.value.decode("utf-8", "replace")


TABLE, ROW = "canned_events.Per-race DNFs", "Per-race DNF"
LEVELS = {"some": (1, 2), "often": (2, 4), "many": (4, 7), "chaos": (6, 10)}   # (minimum, maximum) per race

ops = []
for level, (mn, mx) in LEVELS.items():
    for i in range(int(val(f"{TABLE}._{ROW}_instancecount_") or 0)):
        base = f"{TABLE}.{ROW}_{i}"
        for field, v in (("Failures.minimum", mn), ("Failures.maximum", mx)):
            if val(f"{base}.{field}") is not None:
                ops.append({"op": "set", "select": base, "field": field, "value": str(v), "when": {"dnfs": level}})
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "db", "dnf.json")
json.dump({"schema_version": 1, "ops": ops}, open(out, "w", encoding="utf-8", newline="\n"), indent=1)
print(f"{len(ops)} ops -> {os.path.normpath(out)}")
