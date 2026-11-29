#!/bin/sh
# Re-create demo/results from demo/setups. Run from anywhere:
#   sh demo/regenerate.sh
# Uses the published CLI through uvx. To use another build:
#   HARNESS_EVAL="uv run harness-eval" sh demo/regenerate.sh
set -u
cd "$(dirname "$0")" || exit 1
CLI="${HARNESS_EVAL:-uvx harness-eval@8.1.0}"

summary=results/SUMMARY.md
mkdir -p results
{
  echo "# Results"
  echo
  echo "Exit code of each command on each setup. Made by \`regenerate.sh\`."
  echo
  echo "| Setup | harness-autonomy | harness-security --fail-on-error | harness-lint --fail-on-error |"
  echo "|---|---|---|---|"
} > "$summary"

for dir in setups/*/; do
  name=$(basename "$dir")
  out="results/$name"
  mkdir -p "$out"
  $CLI harness-autonomy "setups/$name" > "$out/autonomy.txt" 2>/dev/null; a=$?
  $CLI harness-security "setups/$name" --fail-on-error > "$out/security.txt" 2>/dev/null; s=$?
  $CLI harness-lint "setups/$name" --fail-on-error > "$out/lint.txt" 2>/dev/null; l=$?
  # The commit hash and the run time change on every run; keep the files stable.
  sed -i.bak -e 's/^  revision: .*/  revision: (your git commit)/' "$out/autonomy.txt" && rm -f "$out/autonomy.txt.bak"
  for f in security lint; do
    sed -i.bak -e 's/^Duration: [0-9.]*s/Duration: 0.0s/' "$out/$f.txt" && rm -f "$out/$f.txt.bak"
  done
  case $a in 0) v=PASS ;; 1) v=FAIL ;; 2) v=REVIEW_REQUIRED ;; *) v="error $a" ;; esac
  echo "| $name | $a ($v) | $s | $l |" >> "$summary"
done
cat "$summary"
