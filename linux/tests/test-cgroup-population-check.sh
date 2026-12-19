#!/usr/bin/env bash
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/foxgate"

# cgroupfs pseudo-files report st_size=0 even when reads return process IDs.
# Keep this source-level regression assertion so a future change cannot
# reintroduce a size-based emptiness check.
if grep -Eq '\[\[ -s \$CGROUP/cgroup\.procs \]\]' "$script"; then
    echo "foxgate remove must not use file size to detect cgroup processes" >&2
    exit 1
fi

grep -Fq '[[ -n $(<"$CGROUP/cgroup.procs") ]]' "$script" || {
    echo "foxgate remove must inspect cgroup.procs contents" >&2
    exit 1
}

echo "cgroup process detection regression check: PASS"
