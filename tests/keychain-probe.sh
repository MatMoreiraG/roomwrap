#!/bin/bash
# Can a command inside roomwrap reach the Keychain, under the options roomia gives a called
# agent on macOS? Uses a throwaway keychain with made-up items, no real login.
set -u
RW="$PWD/target/debug/roomwrap"
H=$(cd "$HOME" && pwd -P)
KC="$H/Library/Keychains/roomia-probe.keychain-db"
mkdir -p "$H/Library/Keychains"
security create-keychain -p probe "$KC"
security unlock-keychain -p probe "$KC"
security set-keychain-settings "$KC"
security list-keychains -d user -s "$KC" $(security list-keychains -d user | tr -d '"')
security default-keychain -d user -s "$KC"
# An item made by the security tool (trusts it, as a CLI's own login does) and one that
# trusts no app.
security add-generic-password -a "$USER" -s roomia-probe-open -w not-a-secret "$KC"
security add-generic-password -a "$USER" -s roomia-probe-locked -w not-a-secret -T "" "$KC"

t() { perl -e 'alarm shift; exec @ARGV' 20 "$@"; }
read_item() { echo "/usr/bin/security find-generic-password -a $USER -s $1 -w"; }
run() {
  local name=$1; shift
  out=$(t "$@" 2>&1); code=$?
  printf '%-44s exit=%-3s %s\n' "$name" "$code" "$(echo "$out" | tr '\n' ' ' | cut -c1-160)"
}
ROOMIA=(--profile roomia --ro-bind "$H" "$H" --tmpfs "$H/Library/Keychains")
NOHIDE=(--profile roomia --ro-bind "$H" "$H")

echo "== results"
run "roomia options, open item"            "$RW" "${ROOMIA[@]}" -- $(read_item roomia-probe-open)
run "folder shown + share-desktop, write"  "$RW" --share-desktop "${NOHIDE[@]}" -- /usr/bin/security add-generic-password -a "$USER" -s roomia-probe-new -w not-a-secret
run "no sandbox, read what sandbox wrote"  $(read_item roomia-probe-new)
run "roomia options, write"                "$RW" "${ROOMIA[@]}" -- /usr/bin/security add-generic-password -a "$USER" -s roomia-probe-new2 -w not-a-secret
run "no sandbox, read second write"        $(read_item roomia-probe-new2)

echo "== sandbox denials"
sleep 2
log show --last 5m --style compact --predicate 'eventMessage CONTAINS "Sandbox:"' 2>/dev/null \
  | grep -o -E 'deny\(1\) [a-z*-]+ [^ ]+' | sort | uniq -c | sort -rn | head -40
security delete-keychain "$KC"
