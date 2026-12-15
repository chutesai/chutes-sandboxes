#!/bin/bash
# AutomationBench grader (Harbor shared verifier; runs in the agent's container after the agent
# ends). tests/check.py scores the final world with upstream's rubric, unchanged, and writes
# /logs/verifier/reward.json. A final world that cannot be read is an executor fault: check.py
# writes no reward and exits 1, so the trial has no reward rather than a scored 0.
set -u
mkdir -p /logs/verifier
exec /usr/local/bin/python3 -I -B /tests/check.py --grading /tests/grading.json
