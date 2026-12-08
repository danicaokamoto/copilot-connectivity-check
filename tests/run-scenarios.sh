#!/usr/bin/env bash
# Runs the diagnostic scripts through simulated network failures and checks that each
# report names the right root cause and never leaks proxy credentials.
# Needs python3, openssl and curl; also tests the PowerShell script when pwsh is on PATH.
set -u
cd "$(dirname "$0")/.."
OUT=$(mktemp -d)
python3 tests/fake_proxy.py tunnel --port 8801 --block '*.githubcopilot.com' >/dev/null 2>&1 & P1=$!
python3 tests/fake_proxy.py auth --port 8802 >/dev/null 2>&1 & P2=$!
python3 tests/fake_proxy.py mitm --port 8803 >/dev/null 2>&1 & P3=$!
trap 'kill $P1 $P2 $P3 2>/dev/null; rm -rf "$OUT"' EXIT
sleep 3

# name|proxy|expected text in the Findings section
SCENARIOS=(
  "blocked|http://127.0.0.1:8801|Proxy refused CONNECT (HTTP 403)"
  "auth|http://user:s3cret@127.0.0.1:8802|Proxy requires authentication (HTTP 407)"
  "tls-inspection|http://127.0.0.1:8803|likely TLS inspection"
  "dead-proxy|http://127.0.0.1:9|proxy unreachable"
  "dns||DNS lookup failed"
)
fail=0
run() {
  local tool="$1" name="$2" proxy="$3" expect="$4" f="$OUT/$1-$2.md" extra=()
  [ "$name" = dns ] && extra=(no-such-tenant-xyz-123)
  if [ "$tool" = bash ]; then
    bash docs/scripts/copilot-check.sh ${proxy:+--proxy "$proxy"} -o "$f" ${extra[@]+"${extra[@]}"} >/dev/null 2>&1
  else
    pwsh -NoProfile -File docs/scripts/copilot-check.ps1 ${proxy:+-Proxy "$proxy"} -OutputFile "$f" ${extra[@]+"${extra[@]}"} >/dev/null 2>&1
  fi
  if sed -n '/^## Findings/,/^## Environment/p' "$f" | grep -qF "$expect" && ! grep -q s3cret "$f"; then
    echo "ok   $tool $name"
  else
    echo "FAIL $tool $name (expected: $expect)"
    sed -n '/^## Findings/,/^## Environment/p' "$f" 2>/dev/null
    fail=1
  fi
}
tools=(bash)
command -v pwsh >/dev/null && tools+=(pwsh)
for t in "${tools[@]}"; do
  for s in "${SCENARIOS[@]}"; do
    IFS='|' read -r n p e <<<"$s"
    run "$t" "$n" "$p" "$e"
  done
done
exit $fail
