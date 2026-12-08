#!/usr/bin/env bash
# Copilot Connectivity Check - local diagnostics for macOS and Linux.
# Prints a Markdown report to stdout. Nothing is uploaded.
# Usage: bash copilot-check.sh [GHE_SUBDOMAIN] > copilot-report.md
# Honors HTTPS_PROXY / https_proxy / NO_PROXY like most developer tools.

set -u
TIMEOUT=10
GHE_SUB="${1:-}"

HOSTS=(
  github.com
  api.github.com
  github.githubassets.com
  avatars.githubusercontent.com
  api.githubcopilot.com
  api.individual.githubcopilot.com
  api.business.githubcopilot.com
  api.enterprise.githubcopilot.com
  copilot-proxy.githubusercontent.com
  origin-tracker.githubusercontent.com
  collector.github.com
  copilot-telemetry.githubusercontent.com
  default.exp-tas.com
)
if [ -n "$GHE_SUB" ]; then
  if ! printf '%s' "$GHE_SUB" | grep -Eq '^[A-Za-z0-9-]+$'; then
    echo "Invalid GHE.com subdomain: $GHE_SUB" >&2; exit 2
  fi
  HOSTS+=("$GHE_SUB.ghe.com" "api.$GHE_SUB.ghe.com" "copilot-proxy.$GHE_SUB.ghe.com")
fi

have() { command -v "$1" >/dev/null 2>&1; }

if ! have curl; then
  echo "curl is required but was not found." >&2; exit 1
fi

resolve() {
  local h="$1" ip=""
  if have dig; then ip=$(dig +short "$h" A 2>/dev/null | grep -E '^[0-9.]+$' | head -n1)
  elif have getent; then ip=$(getent ahostsv4 "$h" 2>/dev/null | awk 'NR==1{print $1}')
  elif have host; then ip=$(host -t A "$h" 2>/dev/null | awk '/has address/{print $4; exit}')
  elif have nslookup; then ip=$(nslookup "$h" 2>/dev/null | awk '/^Address: /{print $2}' | grep -E '^[0-9.]+$' | head -n1)
  fi
  printf '%s' "${ip:-}"
}

cert_issuer() {
  local h="$1"
  have openssl || { printf 'n/a (openssl missing)'; return; }
  local out
  out=$(echo | timeout_cmd openssl s_client -connect "$h:443" -servername "$h" 2>/dev/null \
        | openssl x509 -noout -issuer 2>/dev/null | sed 's/^issuer= *//')
  printf '%s' "${out:-unavailable}"
}

timeout_cmd() {
  if have timeout; then timeout "$TIMEOUT" "$@"
  elif have gtimeout; then gtimeout "$TIMEOUT" "$@"
  else "$@"; fi
}

esc() { printf '%s' "$1" | sed 's/|/\\|/g'; }

echo "# Copilot Connectivity Check - local report"
echo
echo "- Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "- OS: $(uname -srm)"
echo "- curl: $(curl --version | head -n1 | awk '{print $2}')"
echo
echo "## Proxy settings"
echo
for v in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy; do
  val="$(printenv "$v" || true)"
  # Hide credentials embedded in proxy URLs.
  [ -n "$val" ] && echo "- \`$v\` = \`$(printf '%s' "$val" | sed -E 's#//[^/@]*@#//***@#')\`"
done
if [ "$(uname -s)" = "Darwin" ] && have scutil; then
  sys=$(scutil --proxy 2>/dev/null | awk '/HTTPSEnable|HTTPSProxy|HTTPSPort|ProxyAutoConfigEnable|ProxyAutoConfigURLString/{$1=$1;print}')
  [ -n "$sys" ] && { echo "- macOS system proxy:"; printf '%s\n' "$sys" | sed 's/^/  - /'; }
fi
echo "- If none are listed, no proxy environment variables are set."
echo
echo "## Endpoint checks"
echo
echo "| Host | DNS (IPv4) | HTTPS | Connect ms | TLS ms | Certificate issuer |"
echo "|---|---|---|---|---|---|"

fail=0
for h in "${HOSTS[@]}"; do
  ip=$(resolve "$h")
  res=$(curl -sS -o /dev/null --max-time "$TIMEOUT" -w '%{http_code} %{time_connect} %{time_appconnect}' "https://$h/" 2>&1)
  rc=$?
  if [ $rc -eq 0 ]; then
    read -r code tc ta <<<"$res"
    https="OK (HTTP $code)"
    tcms=$(awk -v t="$tc" 'BEGIN{printf "%d", t*1000}')
    tams=$(awk -v t="$ta" 'BEGIN{printf "%d", t*1000}')
  else
    https="FAILED: $(printf '%s' "$res" | tail -n1 | cut -c1-80)"
    tcms="-"; tams="-"; fail=$((fail+1))
  fi
  issuer=$(cert_issuer "$h")
  echo "| $h | ${ip:-not resolved} | $(esc "$https") | $tcms | $tams | $(esc "$issuer") |"
done

echo
echo "## Summary"
echo
if [ $fail -eq 0 ]; then
  echo "All ${#HOSTS[@]} hosts were reachable over HTTPS."
else
  echo "$fail of ${#HOSTS[@]} hosts failed. Share this report with your network administrator."
fi
echo
echo "Tip: a certificate issuer that is not a public CA (for example your company name or a security product)"
echo "usually means TLS inspection is in use. See https://docs.github.com/en/copilot/how-tos/configure-personal-settings/configure-network-settings"
