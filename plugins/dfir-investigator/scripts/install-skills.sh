#!/usr/bin/env bash
# Link this plugin's skills into a skills directory for harnesses that load
# Agent Skills from a folder (Codex, Gemini CLI, Cursor, OpenCode, Claude Code ...).
# Usage: scripts/install-skills.sh [target-dir]   (default: ~/.agents/skills)
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="${1:-$HOME/.agents/skills}"
mkdir -p "$target"
for skill in "$root"/skills/*/; do
  name="$(basename "$skill")"
  if [ -e "$target/$name" ] && [ ! -L "$target/$name" ]; then
    echo "skip $name: $target/$name exists and is not a link" >&2
    continue
  fi
  ln -sfn "${skill%/}" "$target/$name"
  echo "linked $name -> $target/$name"
done
