#!/bin/bash
# AutomationBench ships no reference solution: every upstream task has "answer": "" and there is
# no gold action sequence. This file is not an oracle. It probes the task's tool executor the way
# the hosted agent calls it: one api_search, and one api_fetch GET of a URL that no simulated app
# serves (upstream's 404 reply; nothing in the world changes). It exits 0 when both answer;
# graded afterwards, the task scores 0.
set -euo pipefail
search=$(ab call api_search '{"query": "list messages", "top_k": 1}')
case "$search" in
  '{"results": ['*) ;;
  *) echo "probe: unexpected api_search reply" >&2; exit 1 ;;
esac
fetch=$(ab call api_fetch '{"method": "GET", "url": "https://api.example.invalid/probe"}')
case "$fetch" in
  *'"code": 404'*) ;;
  *) echo "probe: unexpected api_fetch reply" >&2; exit 1 ;;
esac
echo "probe: the executor answered api_search and api_fetch"
