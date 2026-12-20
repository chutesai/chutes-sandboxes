#!/bin/bash
# SWE-bench Verified, graded by SWE-bench 4.1.0 and scored twice.
#
# The grader has already applied the candidate's patch to /testbed with 4.1.0's sequence
# (git apply --verbose, git apply --verbose --reject, patch --batch --fuzz=5 -p1 -i) and left it
# at /tmp/chutes/patch.diff. This script runs 4.1.0's own eval script (/tests/eval.sh, the bytes
# of make_test_spec(instance).eval_script) twice, each as 4.1.0's run_instance does: as root,
# /bin/bash /eval.sh with stdout and stderr together, bounded by 4.1.0's default 1,800 s. The
# second run starts from a copy of /testbed taken after the patch was applied and before the
# first run, so both runs grade the same tree. grade41.py then applies 4.1.0's get_eval_report to
# each run's output; the task is resolved only when both runs are. An empty patch is not run
# (4.1.0 skips empty predictions).
#
# The patch's code runs as root in this VM before grading (4.1.0's own harness reads the log
# outside the container). Before it runs, the grading files (grade41.py, the vendored 4.1.0
# grading code, config.json, eval.sh and its digest) are copied to their own directory, made
# read-only and their digest kept in this shell; grading uses those copies and is refused
# (reward 0, grade_state grader_changed) when their digest differs after the runs.
set -u
OUT=/logs/verifier
PATCH=/tmp/chutes/patch.diff
SNAP=/var/tmp/chutes-swev-testbed
GRADE=/var/lib/chutes-swev-grade
EVAL_TIMEOUT=1800
mkdir -p "$OUT"
rm -rf "$GRADE" && mkdir -p "$GRADE"
cp -a /tests/grade41.py /tests/swebench41 /tests/config.json /tests/eval.sh /tests/eval41.sha256 "$GRADE"/
chmod -R a-w "$GRADE"
digest() { (cd "$GRADE" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum); }
BEFORE=$(digest)
if [ -s "$PATCH" ]; then
  rm -rf "$SNAP"
  if ! cp -a /testbed "$SNAP"; then
    echo "copy-failed" > "$OUT/eval_state.1"
    echo "copy-failed" > "$OUT/eval_state.2"
  else
    for k in 1 2; do
      if [ "$k" = 2 ]; then
        rm -rf /testbed && cp -a "$SNAP" /testbed || { echo "restore-failed" > "$OUT/eval_state.2"; break; }
      fi
      # A fresh copy for each run: the patch's code ran as root in the run before.
      rm -f /eval.sh
      if ! cp "$GRADE/eval.sh" /eval.sh; then echo "copy-failed" > "$OUT/eval_state.$k"; continue; fi
      timeout -k 30 "$EVAL_TIMEOUT" /bin/bash /eval.sh > "$OUT/test_output.$k.txt" 2>&1
      rc=$?
      if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
        printf '\n\nTimeout error: %s seconds exceeded.' "$EVAL_TIMEOUT" >> "$OUT/test_output.$k.txt"
        echo "timeout" > "$OUT/eval_state.$k"
      else
        echo "rc=$rc" > "$OUT/eval_state.$k"
      fi
    done
  fi
fi
# Nothing the runs wrote stands for the verdict: grade41.py writes it from the outputs.
rm -f "$OUT/reward.json" "$OUT/reward.txt" "$OUT/report.json"
if [ "$(digest)" != "$BEFORE" ]; then
  echo "grader_changed" > "$OUT/grade_state"
  echo '{"reward": 0}' > "$OUT/reward.json"
  exit 1
fi
# A fresh /parser.py (uv keys the parser environment by that path); no copy, no grading.
rm -rf /parser.py
if ! cp "$GRADE/grade41.py" /parser.py; then
  echo "parser-copy-failed" > "$OUT/grade_state"
  echo '{"reward": 0}' > "$OUT/reward.json"
  exit 1
fi
export PATH="/root/.local/bin:$PATH" SWEV_TESTS_DIR="$GRADE"
cd / && uv run parser.py
code=$?
# grade41.py writes reward.json; a crash before it did is a 0.
[ -s "$OUT/reward.json" ] || echo '{"reward": 0}' > "$OUT/reward.json"
exit "$code"
