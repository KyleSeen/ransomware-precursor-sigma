"""sandbox/replay.py credits every rule hit to the workload that was running when it happened."""
import importlib.util
import json
from datetime import datetime, timedelta

from test_rules import FIXTURES, ROOT, load

spec = importlib.util.spec_from_file_location("replay", ROOT / "sandbox" / "replay.py")
assert spec and spec.loader
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)

T0 = datetime(2026, 1, 1, 12, 0, 0)


def sysmon_time(s):  # Sysmon's UtcTime: 2026-01-01 12:00:15.000
    return (T0 + timedelta(seconds=s)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def dotnet_time(s):  # PowerShell's round-trip 'o' format: 2026-01-01T12:00:10.0000000Z
    return (T0 + timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")


def test_hits_land_in_the_workload_they_happened_in(tmp_path):
    benign = [e for p in sorted(FIXTURES.glob("*/benign.jsonl")) for e in load(p)]
    attacks = [e for p in sorted(FIXTURES.glob("*/positive/*.jsonl")) for e in load(p)]
    events = [{**e, "UtcTime": sysmon_time(5)} for e in benign[:3]]       # before the run: setup
    events += [{**e, "UtcTime": sysmon_time(15)} for e in benign]         # during "everyday"
    events += [{**e, "UtcTime": sysmon_time(25)} for e in attacks]        # during "attack"
    (tmp_path / "events.jsonl").write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    (tmp_path / "timeline.json").write_text(json.dumps({"run_start": dotnet_time(10), "workloads": [
        {"workload": "everyday", "start": dotnet_time(10), "end": dotnet_time(20), "status": "ok"},
        {"workload": "attack", "start": dotnet_time(20), "end": dotnet_time(30), "status": "ok"},
    ]}), encoding="utf-8")

    res = replay.replay(tmp_path)
    rows = {r["workload"]: r for r in res["workloads"]}

    assert rows["setup (Sysmon install, downloads)"]["process_events"] + rows["setup (Sysmon install, downloads)"]["file_events"] == 3
    assert rows["everyday"]["rule_hits"] == 0
    assert rows["attack"]["rule_hits"] == res["totals"]["rule_hits"] == len(attacks)
