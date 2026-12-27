#!/bin/bash
# Does Claude Code use or write a login file in its own config folder when, inside roomwrap
# with the options roomia gives a called agent, it can't reach the Keychain? Every login here
# is invented.
set -u
RW="$PWD/target/debug/roomwrap"
H=$(cd "$HOME" && pwd -P)
npm install -g --silent @anthropic-ai/claude-code@2.1.358 >/dev/null 2>&1
CLAUDE=$(cd "$(npm root -g)/@anthropic-ai/claude-code/bin" && pwd -P)/claude.exe
"$CLAUDE" --version
# Claude's own temporary folder, which it makes under /tmp whatever TMPDIR says.
CT=/private/tmp/claude-$(id -u); mkdir -p "$CT"

# A throwaway default keychain, empty, so the runs outside the sandbox have one that works.
KC="$H/Library/Keychains/probe.keychain-db"
security create-keychain -p probe "$KC"; security unlock-keychain -p probe "$KC"; security set-keychain-settings "$KC"
security list-keychains -d user -s "$KC"; security default-keychain -d user -s "$KC"

fake() {  # an invented login, valid for an hour
  local exp=$(( ($(date +%s) + 3600) * 1000 ))
  printf '{"claudeAiOauth":{"accessToken":"sk-ant-oat01-%s","refreshToken":"sk-ant-ort01-%s","expiresAt":%s,"scopes":["user:inference","user:profile"],"subscriptionType":"pro"}}' \
    "INVENTED-not-a-real-token-0000000000000000000000000000000000000000" "INVENTED-not-a-real-token-1111111111111111111111" "$exp" > "$1/.credentials.json"
}
limit() {  # run "$@" for at most 60 s, output to $OUT
  "$@" > "$OUT" 2>&1 & local p=$!
  for _ in $(seq 60); do kill -0 $p 2>/dev/null || break; sleep 1; done
  kill -9 $p 2>/dev/null; pkill -9 -f claude.exe 2>/dev/null; wait $p 2>/dev/null; echo "exit=$?"
}
case_run() {  # name, sandboxed (yes/no), with file (yes/no)
  local name=$1 sandboxed=$2 file=$3
  local A="$H/probe-$name"; rm -rf "$A"; mkdir -p "$A/tmp" "$A/work"; A=$(cd "$A" && pwd -P)
  [ "$file" = yes ] && fake "$A" && before=$(shasum "$A/.credentials.json" | cut -c1-12)
  OUT="$A.out"
  local env=(env CLAUDE_CONFIG_DIR="$A" TMPDIR="$A/tmp/" CLAUDE_CODE_TMPDIR="$A/tmp" HOME="$H")
  local cmd=("$CLAUDE" -p "say hi" --max-turns 1)
  echo "== $name (sandboxed=$sandboxed, invented login file=$file)"
  if [ "$sandboxed" = yes ]; then
    (cd "$A/work" && limit "$RW" --profile roomia --ro-bind "$H" "$H" --tmpfs "$H/Library/Keychains" \
      --bind "$A" "$A" --chdir "$A/work" -- "${env[@]}" "${cmd[@]}")
  else
    (cd "$A/work" && limit "${env[@]}" "${cmd[@]}")
  fi
  head -c 400 "$OUT" | tr '\n' ' ' | sed 's/sk-ant-[a-z0-9]*-[A-Za-z0-9-]*/[token]/g'; echo
  echo "files: $(cd "$A" && ls -A | grep -v -E '^(tmp|work)$' | tr '\n' ' ')"
  [ -f "$A/.credentials.json" ] && echo "login file $( [ "$file" = yes ] && [ "$(shasum "$A/.credentials.json" | cut -c1-12)" = "$before" ] && echo unchanged || echo new-or-changed)"
  echo "keychain items: $(security dump-keychain "$KC" 2>/dev/null | grep -o '"svce"<blob>="[^"]*"' | sort -u | tr '\n' ' ')"
}
# Every file call of the sandboxed Claude, to find what the denied fchmod is on.
sudo fs_usage -w -f filesys claude.exe > /tmp/fs.log 2>&1 & FS=$!
sleep 2
case_run in-sandbox-no-file   yes no
case_run in-sandbox-with-file yes yes
sleep 1; sudo kill $FS 2>/dev/null; sleep 1
echo "== fchmod and chmod calls"
sed -E 's/ +/ /g' /tmp/fs.log > /tmp/fs2.log; grep -E 'fchmod|chmod|fchown' /tmp/fs2.log | sed -E 's/ +/ /g' | cut -c1-220 | head -20
echo "== the main process's calls before its failed fchmod"
pid=$(grep -E 'fchmod F=[0-9]+ \[ ?1\]' /tmp/fs2.log | head -1 | grep -o 'claude.exe\.[0-9]*' | cut -d. -f2)
fail=$(grep -n -E 'fchmod F=[0-9]+ \[ ?1\]' /tmp/fs2.log | head -1 | cut -d: -f1)
[ -n "$fail" ] && head -n "$fail" /tmp/fs2.log | grep "claude.exe.$pid" | grep -v -E 'stat64|getattrlist|lstat|access' | tail -25 | sed -E 's/ +/ /g' | cut -c1-240
echo "== failed calls"
grep -E '\[ *1\]|EPERM|\[ *13\]' /tmp/fs.log | sed -E 's/ +/ /g' | cut -c1-220 | head -25


echo "== sandbox denials from claude"
sleep 2
log show --last 3m --style compact --predicate 'eventMessage CONTAINS "Sandbox:" AND eventMessage CONTAINS "claude"' 2>/dev/null \
  | grep -o -E 'deny\(1\) [a-z*-]+ [^ ]+' | sort | uniq -c | sort -rn | head -30
security delete-keychain "$KC"
