#!/usr/bin/env bash
# Zero-IDA QA verification script — requires NO IDA Pro installation or license.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$DIR/../.." && pwd)"
PYTHONPATH="$REPO/server" python3 -m pi_ida.cli verify "$DIR/claim_ledger.json" \
  --binary "$DIR/stateful_router.stripped" \
  --root "$DIR" \
  --audit "$DIR/var/audit.jsonl" \
  --sandbox
