#!/usr/bin/env bash
# A manual run of release-tag must be validate-only: an image is published from a tag and from
# nothing else. Fails unless the workflow has a workflow_dispatch trigger, passes
# `push: ${{ github.event_name != 'workflow_dispatch' }}` (false on a dispatch), and never passes
# `version` (which would replace the ref-derived tags).
set -euo pipefail
f="${1:-.github/workflows/release-tag.yaml}"
grep -q '^  workflow_dispatch:' "$f" || { echo "$f: no workflow_dispatch trigger"; exit 1; }
grep -qF "push: \${{ github.event_name != 'workflow_dispatch' }}" "$f" \
  || { echo "$f: push must be false on workflow_dispatch"; exit 1; }
if grep -qE '^ +version:' "$f"; then echo "$f: must not pass version"; exit 1; fi
echo "release-tag: a dispatch is validate-only"
