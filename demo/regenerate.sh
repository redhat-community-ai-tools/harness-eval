#!/bin/sh
# Re-create demo/results. Run from anywhere:
#   sh demo/regenerate.sh
# Uses the published CLI through uvx. To use another build:
#   HARNESS_EVAL="uv run harness-eval" sh demo/regenerate.sh
set -u
cd "$(dirname "$0")" || exit 1
CLI="${HARNESS_EVAL:-uvx harness-eval@8.1.0}"

# The attack examples ship zipped (see README.md). Extract them for this run
# and remove them again afterwards, unless they were already there.
extracted=""
if [ ! -d skills/quick-setup ] || [ ! -d setups/06-hidden-instructions ]; then
  python3 -m zipfile -e attack-examples.zip . || exit 1
  extracted=1
fi

rm -rf results
mkdir -p results
summary=results/SUMMARY.md
{
  echo "# Results"
  echo
  echo "What each command reports on each example. Made by \`regenerate.sh\`."
  echo
  echo "| Example | Command | Result | Saved output |"
  echo "|---|---|---|---|"
} > "$summary"

# The run time and the git commit change on every run; keep the saved files stable.
# Some messages print absolute paths; make them relative to demo/.
stable() {
  sed -i.bak -e 's/^Duration: [0-9.]*s/Duration: 0.0s/' -e 's/Revision: [0-9a-f]*/Revision: (your git commit)/' \
    -e "s|$(pwd)/||g" "$1" && rm -f "$1.bak"
}

# lint <path> <name> [extra flag]
lint() {
  out="results/$2.lint.txt"
  $CLI harness-lint "$1" ${3:-} > "$out" 2>/dev/null
  stable "$out"
  result=$(grep '^Summary:' "$out" | sed 's/^Summary: //')
  echo "| $1 | \`harness-lint${3:+ $3}\` | $result | [$2.lint.txt]($2.lint.txt) |" >> "$summary"
}

# security <path> <name>
security() {
  out="results/$2.security.txt"
  $CLI harness-security "$1" > "$out" 2>/dev/null
  stable "$out"
  risk=$(grep '^Risk Assessment:' "$out" | sed 's/^Risk Assessment: //')
  counts=$(grep '^Errors:' "$out" | sed 's/Errors: \([0-9]*\) | Warnings: \([0-9]*\)/\1 errors, \2 warnings/')
  echo "| $1 | \`harness-security\` | $risk, $counts | [$2.security.txt]($2.security.txt) |" >> "$summary"
}

lint setups/01-clean 01-clean
security setups/01-clean 01-clean
lint setups/02-silent-typos 02-silent-typos --all
lint setups/03-messy-skills 03-messy-skills
security setups/04-leaky-skill 04-leaky-skill
security setups/05-risky-settings 05-risky-settings
security setups/06-hidden-instructions 06-hidden-instructions
lint setups/07-huge-skill 07-huge-skill
lint setups/08-circular-skills 08-circular-skills
lint setups/09-missing-files 09-missing-files --all
security setups/10-risky-mcp 10-risky-mcp
lint skills/commit-message skill-commit-message
security skills/commit-message skill-commit-message
lint skills/quick-setup skill-quick-setup
security skills/quick-setup skill-quick-setup
lint setups/07-huge-skill/.claude/skills/api-guide skill-api-guide
security setups/07-huge-skill/.claude/skills/api-guide skill-api-guide
cat "$summary"

if [ -n "$extracted" ]; then
  rm -rf skills/quick-setup setups/06-hidden-instructions
fi
