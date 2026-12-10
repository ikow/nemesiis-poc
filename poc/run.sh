#!/usr/bin/env bash
# NemesIIS (CVE-2026-142748) PoC runner
# Requirements:
#   - Python 3.8+
#   - Target IIS server with ASP.NET on .NET Framework
#
# Usage: ./run.sh <target_origin> [physical_depth]

set -euo pipefail

TARGET="${1:?Usage: ./run.sh <target_url> [depth]}"
DEPTH="${2:-8}"

echo "=== Environment ==="
python3 --version
echo

echo "=== Running NemesIIS Check ==="
python3 "$(dirname "$0")/nemesiis_check.py" --target "$TARGET" --depth "$DEPTH"
