"""A stand-in child for supervisor tests: records how it was started, then reports."""

import json
import os
import signal
import sys
import time

record_path = os.environ.get("STUB_RECORD") or sys.argv[-1]
line = sys.stdin.readline()
handoff = json.loads(line)
with open(record_path, "w") as fh:
    json.dump(
        {
            "argv": sys.argv,
            "env": dict(os.environ),
            "handoff_keys": sorted(handoff),
            "run_id": handoff["run_id"],
            "token_len": len(handoff["runner_token"]),
            "has_key": bool(handoff["provider_key"]),
        },
        fh,
    )
mode = handoff["spec"].get("stub_mode", "ok")
if mode == "wait_cancel":
    cancelled = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *a: cancelled.update(flag=True))
    for _ in range(200):
        if cancelled["flag"]:
            break
        time.sleep(0.05)
    print(json.dumps({"posted": 0, "expected": 1, "cancelled": cancelled["flag"]}), flush=True)
    sys.exit(3)
if mode == "crash":
    sys.exit(2)
print(json.dumps({"posted": 1, "expected": 1, "cancelled": False}), flush=True)
