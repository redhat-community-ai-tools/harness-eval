#!/bin/sh
# Block recursive deletes. Exit code 2 tells Claude Code to stop the tool call.
if grep -q 'rm -rf' ; then
  echo "Recursive delete blocked by project hook" >&2
  exit 2
fi
