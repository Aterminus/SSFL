#!/bin/sh
# SPDX-FileCopyrightText: 2026 Yo-yo-ooo
# SPDX-License-Identifier: MIT
# Host-side SSFL probe build + static ELF checks, mirroring the CI "probe" job.
# Usage: tests/run_probe_checks.sh [output-binary]
set -eu
cd "$(dirname "$0")/.."
OUT=${1:-/tmp/ssfl_probe}

gcc -nostdlib -static -no-pie -fno-stack-protector -fno-builtin -O2 \
  -I include -o "$OUT" tests/ssfl_probe.c

export LC_ALL=C
readelf -h "$OUT" | grep -q 'Type:[[:space:]]*EXEC'
if readelf -l "$OUT" | grep -q INTERP; then
  echo "unexpected PT_INTERP in static probe"
  exit 1
fi
if readelf -d "$OUT" 2>/dev/null | grep -q NEEDED; then
  echo "unexpected NEEDED in static probe"
  exit 1
fi
echo "probe checks OK: $OUT"
