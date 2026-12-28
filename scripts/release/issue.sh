#!/usr/bin/env bash
# Keep one GitHub issue per check: open or update it while the check fails,
# close it when all is well. For workflows (GH_TOKEN, GH_REPO).
#
#   scripts/release/issue.sh open LABEL TITLE BODY_FILE
#   scripts/release/issue.sh close LABEL COMMENT
set -euo pipefail

ACTION=$1 LABEL=$2
numbers=$(gh issue list --label "$LABEL" --state open --json number --jq '.[].number')
case "$ACTION" in
  open)
    # GitHub takes 65,536 characters.
    body=$(mktemp)
    head -c 60000 "$4" > "$body"
    number=${numbers%%$'\n'*}
    if [ -n "$number" ]; then
      gh issue edit "$number" --title "$3" --body-file "$body"
    else
      gh label create "$LABEL" --color D93F0B --description "Opened by a scheduled check" --force
      gh issue create --title "$3" --label "$LABEL" --body-file "$body"
    fi ;;
  close)
    for n in $numbers; do gh issue close "$n" --comment "$3"; done ;;
  *) echo "open or close, not $ACTION" >&2; exit 2 ;;
esac
