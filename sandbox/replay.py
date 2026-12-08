"""Replay a Sandbox capture through every rule with the test harness.

Usage: python sandbox/replay.py sandbox/out/<run>
Reads events.jsonl and timeline.json from the run folder, writes results.json there, prints a summary.
Exit code 1 if any rule matched anything (a false positive on everyday activity).
"""
import importlib.util, json, pathlib, sys
from datetime import datetime

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("harness", ROOT / "tests" / "test_rules.py")
assert spec and spec.loader, "tests/test_rules.py not found"
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)


def when(text):
    """Parse Sysmon 'YYYY-MM-DD HH:MM:SS.fff' and .NET round-trip 'YYYY-MM-DDTHH:MM:SS.fffffffZ' as naive UTC."""
    text = text.rstrip("Z").replace("T", " ")
    head, _, frac = text.partition(".")
    return datetime.strptime(f"{head}.{(frac + '000000')[:6]}", "%Y-%m-%d %H:%M:%S.%f")


def replay(run):
    events = [json.loads(l) for l in (run / "events.jsonl").read_text(encoding="utf-8-sig").splitlines() if l.strip()]
    tl = json.loads((run / "timeline.json").read_text(encoding="utf-8-sig"))
    run_start = when(tl["run_start"])
    spans = [(w["workload"], when(w["start"]), when(w["end"])) for w in tl["workloads"]]

    def label(e):
        t = when(e["UtcTime"])
        if t < run_start:
            return "setup (Sysmon install, downloads)"
        return next((name for name, s, f in spans if s <= t <= f), "between workloads")

    for e in events:
        e["_workload"] = label(e)
    by_id = {1: [e for e in events if e["EventID"] == 1], 11: [e for e in events if e["EventID"] == 11]}

    hits = []
    for rule in harness.RULES:
        subset = by_id[11] if rule.parent.name == "file_event" else by_id[1]
        for e in harness.matching_events(rule, subset):
            hits.append({"rule": rule.stem, "workload": e["_workload"],
                         "event": {k: v for k, v in e.items() if not k.startswith("_")}})

    names = ["setup (Sysmon install, downloads)"] + [n for n, _, _ in spans] + ["between workloads"]
    status = {w["workload"]: w for w in tl["workloads"]}
    rows = []
    for n in names:
        w = status.get(n, {})
        rows.append({
            "workload": n,
            "status": w.get("status", "-"),
            "seconds": round((when(w["end"]) - when(w["start"])).total_seconds()) if w else None,
            "process_events": sum(e["_workload"] == n for e in by_id[1]),
            "file_events": sum(e["_workload"] == n for e in by_id[11]),
            "rule_hits": sum(h["workload"] == n for h in hits),
        })
    return {"run": run.name, "rules": [r.stem for r in harness.RULES],
            "totals": {"process_events": len(by_id[1]), "file_events": len(by_id[11]), "rule_hits": len(hits)},
            "workloads": rows, "hits": hits}


if __name__ == "__main__":
    run = pathlib.Path(sys.argv[1])
    res = replay(run)
    (run / "results.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(f"{'workload':48} {'status':7} {'secs':>5} {'proc':>6} {'file':>7} {'hits':>5}")
    for r in res["workloads"]:
        print(f"{r['workload'][:48]:48} {r['status']:7} {'' if r['seconds'] is None else r['seconds']:>5} {r['process_events']:>6} {r['file_events']:>7} {r['rule_hits']:>5}")
    t = res["totals"]
    print(f"\nTOTAL: {t['process_events']} process events, {t['file_events']} file events, {t['rule_hits']} rule hits")
    for h in res["hits"]:
        e = h["event"]
        print(f"  HIT {h['rule']} during '{h['workload']}': {(e.get('CommandLine') or e.get('TargetFilename'))[:150]}")
    sys.exit(1 if res["hits"] else 0)
