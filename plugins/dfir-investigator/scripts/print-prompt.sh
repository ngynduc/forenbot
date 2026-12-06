#!/usr/bin/env bash
# Print AGENTS.md and every SKILL.md as one text, for harnesses that only take
# a system prompt or a context file. Usage: scripts/print-prompt.sh > dfir.md
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cat "$root/AGENTS.md"
for skill in "$root"/skills/*/SKILL.md; do
  printf '\n\n'
  cat "$skill"
done
