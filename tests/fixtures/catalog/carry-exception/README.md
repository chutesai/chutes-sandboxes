# Carry exception: terminal-bench-2-1 mteb-leaderboard

The real case behind the carry record's per-task exceptions (`tests/unit/test_generate.py`,
`test_carry_exception_mteb_leaderboards_real_case`).

The task was admitted on pin set v2 (console oracle run, reward 1,000,000). On pin set v3 the live
re-check ran it again with the same agent image, plans and tree. The grading
step's podman reported "database or disk is full" in the sandbox's 8 GiB tmpfs, because the oracle's
unpinned clone of embeddings-benchmark/results had grown upstream. The record is class `failed`,
detail codes `harness_error` x2, no reward and no install record. The difference is upstream
drift: the carry holds for the cohort except this task, which the current
cohort alone decides.

Pin sets and lines are copied byte for byte from the recorded runs. They carry no key, token
or credential. The pin sets are the documents `GET /v1/pins` served; their `statements` are public
release signatures. The candidate and task list entries are trimmed from the real files, as listed
below.

| File | What it is | sha256 |
|---|---|---|
| `pin-set-v2.json` | Pin set v2 as `GET /v1/pins` served it | `eaad8c8e9d9d9483bc6c4fb316dd004cf90e48fc2c3ec92e33d7f31588c6bdb1` |
| `pin-set-v3.json` | Pin set v3 as the stack's read-back served it | `51104ac994eec982f643e300066cfd900e7d38f5d55d10042dff018d56fc679d` |
| `evidence.jsonl` | The v2 accepting line of the set's admission run (`sandbox:0e7804eb-…`, runtime pin set v2) | `f1b793e271ce2e5859365e2f751107b3ce042044c53e665111b4f72bc044b698` |
| `records.jsonl` | Line 1: the v2 trial record (the admission run's; completed, 1,000,000). Line 2: the v3 trial record (the re-check's; failed, no reward) | `6d99573230fd3279d74d458b2c9d921a9ac90292897d3e90435bf3d5bd9fc2f0` |
| `candidate.json` | Candidate catalog `098a2e50…`, trimmed to its terminal-bench-2-1 set holding only mteb-leaderboard; values unchanged | `6864c58b627241990b4c26f95441e98375f3e84d961eb3a56d0df6945ba2b2b9` |
| `installed.json` | Task list `a20f01d4…` (the base list catalog sequence 3 was generated on), trimmed to its terminal-bench-2-1 set (no coverage block) | `15b8e333f5405befd29c645b5a8be9700704a9e6399ca04297cd27dec97392cf` |
