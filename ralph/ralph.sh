#!/usr/bin/env bash
# Ralph loop: run Claude Code headless against a work order until its verify command passes.
#   ./ralph/ralph.sh specs/work-orders/001-fraud-ip-detection.md [max_iterations]
# Needs the `claude` CLI (Claude Code) on PATH. Permissions: by default Claude may edit
# files and run docker/go/curl/make/scripts in this folder; override with RALPH_CLAUDE_FLAGS.
set -euo pipefail
cd "$(dirname "$0")/.."
wo=${1:?usage: ralph.sh <work-order.md> [max_iterations]}
[ -f "$wo" ] || { echo "no such work order: $wo"; exit 2; }
fm() { sed -n '/^---$/,/^---$/p' "$wo" | sed -n "s/^$1:[[:space:]]*\([^#]*\).*/\1/p" | sed 's/[[:space:]]*$//'; }
id=$(fm id); verify=$(fm verify); max=${2:-$(fm max_iterations)}; max=${max:-10}
[ -n "$verify" ] || { echo "work order has no 'verify:' in its front matter"; exit 2; }
progress="specs/progress/${id:-$(basename "$wo" .md)}.md"
mkdir -p specs/progress; touch "$progress"
if [ -n "${RALPH_CLAUDE_FLAGS:-}" ]; then read -ra flags <<< "$RALPH_CLAUDE_FLAGS"
else flags=(--permission-mode acceptEdits --allowedTools "Bash(docker:*)" "Bash(go:*)" "Bash(curl:*)" "Bash(make:*)"
            "Bash(./scripts/*)" "Bash(bash scripts/*)" "Bash(jq:*)" Read Edit Write Glob Grep); fi
prompt=$(sed -e "s#{{WORK_ORDER}}#$wo#" -e "s#{{PROGRESS}}#$progress#" ralph/PROMPT.md)

for i in $(seq 1 "$max"); do
  echo "=== Ralph iteration $i/$max  ($(date '+%F %T'))  work order: $wo"
  claude -p "$prompt" "${flags[@]}" 2>&1 | tee -a "specs/progress/${id}.claude.log" || true
  echo "--- verify: $verify"
  if bash -c "$verify"; then
    echo "=== verify passed after $i iteration(s)"; echo "$(date '+%F %T') verify passed (iteration $i)" >> "$progress"; exit 0
  fi
  tail -n 1 "$progress" | grep -q '^COMPLETE' && { echo "agent says COMPLETE but verify fails; continuing"; sed -i '$d' "$progress"; }
done
echo "=== stopped after $max iterations; verify still failing. See $progress"; exit 1
