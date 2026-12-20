#!/usr/bin/env bash
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/foxgate"

# A cgroup pseudo-file must be read, not tested by stat size.
if grep -Eq '\[\[ -s \$CGROUP/cgroup\.procs \]\]' "$script"; then
    echo "foxgate remove must not use file size to detect cgroup processes" >&2
    exit 1
fi

# A failed read must stop removal rather than being interpreted as an empty list.
grep -Fq 'if ! processes=$(cat -- "$CGROUP/cgroup.procs"); then' "$script" || {
    echo "foxgate remove must fail closed when cgroup.procs cannot be read" >&2
    exit 1
}
grep -Fq 'if [[ -n $processes ]]; then' "$script" || {
    echo "foxgate remove must refuse to detach while processes remain" >&2
    exit 1
}

echo "cgroup process detection regression check: PASS"
