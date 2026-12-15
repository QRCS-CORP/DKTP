#!/usr/bin/env bash
set -euo pipefail
if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo "Usage: bash scripts/run-linux.sh /absolute/path/to/QSC/Source/QSC /absolute/output [ALL|profile]" >&2
    exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
qsc="$(cd "$1" && pwd)"
mkdir -p "$2"
out="$(cd "$2" && pwd)"
profile="${3:-ALL}"
ulimit -s 8192
cmake -S "$root" -B "$out" -DCMAKE_BUILD_TYPE=Release -DQSC_SOURCE_DIR="$qsc" -DDKTP_PROFILE="$profile"
cmake --build "$out" --parallel 2
ctest --test-dir "$out" --no-tests=error -V -j1
