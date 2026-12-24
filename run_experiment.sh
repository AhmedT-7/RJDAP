#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
NAME="${1:-required}"
REPEATS="${2:-5}"
if [ "$(id -u)" -eq 0 ]; then
  python3 -m tests.run_scenarios "$NAME" --repeats "$REPEATS" --out my_results
else
  unshare -rn python3 -m tests.run_scenarios "$NAME" --repeats "$REPEATS" --out my_results
fi
python3 -m tests.analyzer --results my_results
