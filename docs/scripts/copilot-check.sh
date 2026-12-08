#!/usr/bin/env bash
# Copilot Connectivity Check - local diagnostics for macOS and Linux.
#
# Writes a Markdown report (default: ./copilot-connectivity-report.md) and prints it.
# Nothing is uploaded. Only HTTPS GET requests are made to the hosts listed below.
#
# Usage:
#   bash copilot-check.sh [--ghe SUBDOMAIN] [--proxy URL] [--output FILE]
#
# Proxy: uses HTTPS_PROXY / https_proxy / NO_PROXY like most developer tools,
# or --proxy to test a specific proxy. Use the same proxy your editor uses.

set -u
VERSION="2.0.0"
TIMEOUT=15
GHE_SUB=""
PROXY_ARG=""
OUT="copilot-connectivity-report.md"

while [ $# -gt 0 ]; do
  case "$1" in
    --ghe) GHE_SUB="${2:-}"; shift 2 ;;
    --proxy) PROXY_ARG="${2:-}"; shift 2 ;;
    -o|--output) OUT="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 2 ;;
    *) GHE_SUB="$1"; shift ;;
  esac
done

if [ -n "$GHE_SUB" ] && ! printf '%s' "$GHE_SUB" | grep -Eq '^[A-Za-z0-9-]+$'; then
  echo "Invalid GHE.com subdomain: $GHE_SUB" >&2; exit 2
fi
command -v curl >/dev/null 2>&1 || { echo "curl is required but was not found." >&2; exit 1; }

# name|url|expect   expect: "ping" = must return HTTP 200, "any" = any HTTP response means reachable
CHECKS=(
  "github.com|https://github.com/login|any"
  "api.github.com|https://api.github.com/|any"
  "github.githubassets.com|https://github.githubassets.com/|any"
  "avatars.githubusercontent.com|https://avatars.githubusercontent.com/|any"
  "api.githubcopilot.com|https://api.githubcopilot.com/_ping|ping"
  "api.individual.githubcopilot.com|https://api.individual.githubcopilot.com/_ping|ping"
  "api.business.githubcopilot.com|https://api.business.githubcopilot.com/_ping|ping"
  "api.enterprise.githubcopilot.com|https://api.enterprise.githubcopilot.com/_ping|ping"
  "copilot-proxy.githubusercontent.com|https://copilot-proxy.githubusercontent.com/_ping|ping"
  "origin-tracker.githubusercontent.com|https://origin-tracker.githubusercontent.com/_ping|ping"
  "copilot-telemetry.githubusercontent.com|https://copilot-telemetry.githubusercontent.com/_ping|ping"
  "collector.github.com|https://collector.github.com/|any"
  "default.exp-tas.com|https://default.exp-tas.com/|any"
)
if [ -n "$GHE_SUB" ]; then
  CHECKS+=(
    "$GHE_SUB.ghe.com|https://$GHE_SUB.ghe.com/login|any"
    "api.$GHE_SUB.ghe.com|https://api.$GHE_SUB.ghe.com/|any"
    "copilot-proxy.$GHE_SUB.ghe.com|https://copilot-proxy.$GHE_SUB.ghe.com/_ping|any"
  )
fi

have() { command -v "$1" >/dev/null 2>&1; }
redact() { printf '%s' "$1" | sed -E 's#(//)[^/@[:space:]]*@#\1***@#g'; }
cell() { printf '%s' "$1" | tr '\n' ' ' | sed 's/|/\\|/g'; }

PROXY="${PROXY_ARG:-${HTTPS_PROXY:-${https_proxy:-}}}"
CURL_PROXY=()
[ -n "$PROXY_ARG" ] && CURL_PROXY=(--proxy "$PROXY_ARG")

SEP=$'\037'
TMP=$(mktemp -d 2>/dev/null || mktemp -d -t ccc)
trap 'rm -rf "$TMP"' EXIT

resolve_all() {
  local h="$1" ips=""
  if have getent; then ips=$(getent ahosts "$h" 2>/dev/null | awk '{print $1}' | sort -u)
  elif have dscacheutil; then ips=$(dscacheutil -q host -a name "$h" 2>/dev/null | awk '/_address:/{print $2}' | sort -u)
  elif have dig; then ips=$( (dig +short "$h" A; dig +short "$h" AAAA) 2>/dev/null | grep -E '^[0-9a-fA-F:.]+$' | sort -u)
  fi
  printf '%s' "$ips" | head -n 4 | paste -sd ',' - | sed 's/,/, /g'
}

classify() {
  # args: curl_exit http_code http_connect expect
  local rc="$1" code="$2" conn="$3" expect="$4"
  if [ "$rc" = 0 ]; then
    if [ "$expect" = ping ] && [ "$code" != 200 ]; then echo "WARN|Unexpected HTTP $code (expected 200)"; else echo "PASS|OK"; fi
    return
  fi
  case "$conn" in
    407) echo "FAIL|Proxy requires authentication (HTTP 407)"; return ;;
    403) echo "FAIL|Proxy refused CONNECT (HTTP 403) - likely blocked by proxy policy"; return ;;
    000|0|""|2??) ;;
    *) echo "FAIL|Proxy refused CONNECT (HTTP $conn)"; return ;;
  esac
  case "$rc" in
    5) echo "FAIL|Could not resolve proxy host" ;;
    6) echo "FAIL|DNS lookup failed" ;;
    7) if [ -n "$PROXY" ]; then echo "FAIL|Could not connect (proxy unreachable or connection refused)"; else echo "FAIL|TCP connection refused/blocked"; fi ;;
    28) echo "FAIL|Timed out after ${TIMEOUT}s" ;;
    35) echo "FAIL|TLS handshake failed (connection reset or TLS blocked)" ;;
    51|60|77|83|90|91) echo "FAIL|TLS certificate not trusted - likely TLS inspection" ;;
    52|56) echo "FAIL|Connection reset or closed by network device" ;;
    *) echo "FAIL|curl error $rc" ;;
  esac
}

timeout_cmd() {
  if have timeout; then timeout "$TIMEOUT" "$@"; elif have gtimeout; then gtimeout "$TIMEOUT" "$@"; else "$@"; fi
}

issuer_of() {
  # Certificate issuer as seen through the same path (proxy or direct) the real request used.
  local url="$1" certs issuer=""
  certs=$(curl -sk -o /dev/null --max-time "$TIMEOUT" ${CURL_PROXY[@]+"${CURL_PROXY[@]}"} -w '%{certs}' "$url" 2>/dev/null) || true
  issuer=$(printf '%s\n' "$certs" | awk -F'Issuer:' '/^Issuer:/{sub(/^ */,"",$2); print $2; exit}')
  if [ -z "$issuer" ] && have openssl; then
    local host pargs=() hp
    host=$(printf '%s' "$url" | sed -E 's#https://([^/]+).*#\1#')
    if [ -n "$PROXY" ]; then
      case "$PROXY" in https://*) printf '%s' unavailable; return ;; esac
      hp=$(printf '%s' "$PROXY" | sed -E 's#^[a-z]+://##; s#^[^@]*@##; s#/.*$##')
      pargs=(-proxy "$hp")
    fi
    issuer=$( (echo | timeout_cmd openssl s_client ${pargs[@]+"${pargs[@]}"} -connect "$host:443" -servername "$host" 2>/dev/null) \
      | openssl x509 -noout -issuer 2>/dev/null | sed 's/^issuer= *//')
  fi
  printf '%s' "${issuer:-unavailable}"
}

is_public_ca() {
  printf '%s' "$1" | grep -Eqi "Sectigo|DigiCert|Let's Encrypt|Microsoft|GlobalSign|Amazon|Google Trust|Entrust|GoDaddy|ISRG|Baltimore|USERTrust|Comodo"
}

run_checks() {
  local i=0
  : > "$TMP/results"
  for entry in "${CHECKS[@]}"; do
    i=$((i+1))
    IFS='|' read -r name url expect <<<"$entry"
    local hdr="$TMP/h$i" err="$TMP/e$i" out rc
    out=$(curl -sS -o /dev/null -D "$hdr" --max-time "$TIMEOUT" ${CURL_PROXY[@]+"${CURL_PROXY[@]}"} \
      -w '%{http_code}\t%{http_connect}\t%{time_namelookup}\t%{time_connect}\t%{time_appconnect}\t%{time_total}\t%{remote_ip}' \
      "$url" 2>"$err")
    rc=$?
    local code conn tdns tcon ttls ttot rip
    IFS=$'\t' read -r code conn tdns tcon ttls ttot rip <<<"$out"
    local ms; ms=$(awk -v t="${ttot:-0}" 'BEGIN{printf "%d", t*1000}')
    local timings; timings=$(awk -v a="${tdns:-0}" -v b="${tcon:-0}" -v c="${ttls:-0}" -v d="${ttot:-0}" \
      'BEGIN{printf "dns %d / connect %d / tls %d / total %d", a*1000, b*1000, c*1000, d*1000}')
    local cls status detail
    cls=$(classify "$rc" "$code" "$conn" "$expect"); status=${cls%%|*}; detail=${cls#*|}
    local reqid; reqid=$(grep -i '^x-github-request-id:' "$hdr" 2>/dev/null | tail -n1 | cut -d' ' -f2 | tr -d '\r')
    local errmsg; errmsg=$(grep -E '^curl: \([0-9]+\)' "$err" | head -n1 | sed -E 's/^curl: \([0-9]+\) //')
    [ -n "$errmsg" ] || errmsg=$(head -n1 "$err")
    local issuer; issuer=$(issuer_of "$url")
    local ips; ips=$(resolve_all "$name")
    if [ "$status" != FAIL ] && [ "$issuer" != unavailable ] && ! is_public_ca "$issuer"; then
      status=WARN; detail="Certificate issued by a non-public CA - TLS inspection in use"
    fi
    if [ "$status" = FAIL ] && [ "$rc" != 6 ] && [ "$rc" != 5 ] && [ "$issuer" != unavailable ] && ! is_public_ca "$issuer"; then
      detail="$detail (issuer: $issuer)"
    fi
    printf "%s$SEP%s$SEP%s$SEP%s$SEP%s$SEP%s$SEP%s$SEP%s$SEP%s$SEP%s$SEP%s$SEP%s$SEP%s\n" \
      "$name" "$url" "$status" "$detail" "${code:-000}" "${conn:-000}" "$rc" "$errmsg" "$ms" "$timings" "${rip:-}" "${ips:-not resolved}" "${reqid:-}" >> "$TMP/results"
    printf '%s\n' "$issuer" > "$TMP/issuer$i"
  done
}

findings() {
  local fails warns
  fails=$(awk -F"$SEP" '$3=="FAIL"' "$TMP/results")
  warns=$(awk -F"$SEP" '$3=="WARN"' "$TMP/results")
  if [ -z "$fails" ] && [ -z "$warns" ]; then
    echo "- No problems detected. All hosts were reachable through $( [ -n "$PROXY" ] && echo "proxy \`$(redact "$PROXY")\`" || echo "a direct connection")."
    return
  fi
  # Group identical diagnoses so the root cause is obvious.
  printf '%s\n%s\n' "$fails" "$warns" | awk -F"$SEP" 'NF{d=$4; sub(/ \(issuer:.*/, "", d); k=$3"\t"d; hosts[k]=hosts[k] (hosts[k]?", ":"") $1; n[k]++} END{for(k in hosts){split(k,a,"\t"); printf "- **%s** - %s (%d): %s\n", a[1], a[2], n[k], hosts[k]}}' | sort
  case "$fails$warns" in
    *"authentication (HTTP 407)"*)
      case "$PROXY" in
        *@*) echo "  - Next step: the proxy rejected the credentials in the proxy URL. Check the username/password (URL-encode special characters) or ask IT whether Kerberos/NTLM is required. Copilot supports Basic and Kerberos proxy authentication." ;;
        *) echo "  - Next step: set proxy credentials (for example \`HTTPS_PROXY=http://USER:PASSWORD@proxy:port\`) or ask IT how to authenticate. Copilot supports Basic and Kerberos proxy authentication." ;;
      esac ;;
  esac
  case "$fails$warns" in
    *"HTTP 403"*) echo "  - Next step: ask your network team to allow the blocked hosts: https://docs.github.com/en/copilot/reference/copilot-allowlist-reference" ;;
  esac
  case "$fails$warns" in
    *"TLS inspection"*) echo "  - Next step: install the inspection CA in the OS trust store or ask IT to exempt these hosts: https://docs.github.com/en/copilot/how-tos/troubleshoot-copilot/troubleshoot-network-errors#troubleshooting-certificate-related-errors" ;;
  esac
  case "$fails" in
    *"proxy unreachable"*|*"resolve proxy"*) echo "  - Next step: the proxy \`$(redact "$PROXY")\` could not be reached. Check the proxy address and port." ;;
  esac
  case "$fails" in
    *"DNS lookup failed"*) echo "  - Next step: these names did not resolve. Check DNS/VPN settings, or the GHE.com subdomain if one was given." ;;
  esac
}

environment() {
  echo "| Item | Value |"
  echo "|---|---|"
  echo "| OS | $(cell "$(uname -srm)")$( [ "$(uname -s)" = Darwin ] && have sw_vers && printf ' (macOS %s)' "$(sw_vers -productVersion)") |"
  [ -r /etc/os-release ] && echo "| Distribution | $(cell "$(. /etc/os-release; printf '%s' "${PRETTY_NAME:-}")") |"
  echo "| curl | $(cell "$(curl --version | head -n1)") |"
  have openssl && echo "| openssl | $(cell "$(openssl version 2>/dev/null)") |"
  echo "| Proxy used by this test | $( [ -n "$PROXY" ] && printf '`%s`' "$(redact "$PROXY")" || echo "none (direct)") |"
  local v val
  for v in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY NO_PROXY no_proxy \
           NODE_EXTRA_CA_CERTS NODE_TLS_REJECT_UNAUTHORIZED NODE_OPTIONS SSL_CERT_FILE SSL_CERT_DIR REQUESTS_CA_BUNDLE CURL_CA_BUNDLE GH_HOST; do
    val=$(printenv "$v" 2>/dev/null) || continue
    echo "| \`$v\` | \`$(cell "$(redact "$val")")\` |"
  done
  if [ "$(uname -s)" = Darwin ] && have scutil; then
    local sys; sys=$(scutil --proxy 2>/dev/null | awk '/HTTPSEnable|HTTPSProxy|HTTPSPort|ProxyAutoConfigEnable|ProxyAutoConfigURLString|ProxyAutoDiscoveryEnable/{$1=$1; printf "%s; ", $0}')
    echo "| macOS system proxy | $(cell "${sys:-none}") |"
    local dns; dns=$(scutil --dns 2>/dev/null | awk '/nameserver\[[0-9]+\]/{print $3}' | sort -u | head -n 4 | paste -sd ',' -)
    echo "| DNS servers | ${dns:-unknown} |"
  elif [ -r /etc/resolv.conf ]; then
    echo "| DNS servers | $(awk '/^nameserver/{print $2}' /etc/resolv.conf | head -n 4 | paste -sd ',' -) |"
  fi
}

proxy_warnings() {
  case "$PROXY" in https://*) echo "- **WARN** - Proxy URL starts with \`https://\`, which GitHub Copilot does not support. Use \`http://\`." ;; esac
  if [ "$(printenv NODE_TLS_REJECT_UNAUTHORIZED 2>/dev/null)" = "0" ]; then
    echo "- **WARN** - \`NODE_TLS_REJECT_UNAUTHORIZED=0\` disables certificate checks for Node.js tools. This is insecure."
  fi
  if [ -z "$PROXY" ] && [ "$(uname -s)" = Darwin ] && scutil --proxy 2>/dev/null | grep -Eq '(HTTPSEnable|ProxyAutoConfigEnable) : 1'; then
    echo "- **WARN** - A macOS system proxy/PAC is configured but \`HTTPS_PROXY\` is not set, so this test used a direct connection. Re-run with \`--proxy http://HOST:PORT\` to test through the proxy your editor uses."
  fi
}

report() {
  local total fail warn
  total=$(wc -l < "$TMP/results" | tr -d ' ')
  fail=$(awk -F"$SEP" '$3=="FAIL"' "$TMP/results" | wc -l | tr -d ' ')
  warn=$(awk -F"$SEP" '$3=="WARN"' "$TMP/results" | wc -l | tr -d ' ')

  echo "# Copilot Connectivity Check - local report"
  echo
  echo "- Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ) (local time $(date +'%Y-%m-%d %H:%M %z'))"
  echo "- Tool: copilot-check.sh v$VERSION (https://github.com/danicaokamoto/copilot-connectivity-check)"
  echo "- Result: **$((total-fail-warn)) passed, $warn warnings, $fail failed** out of $total checks"
  echo
  echo "## Findings"
  echo
  findings
  proxy_warnings
  echo
  echo "## Environment"
  echo
  environment
  echo
  echo "## Endpoint results"
  echo
  echo "| Host | Result | Detail | HTTP | Time ms | x-github-request-id | Certificate issuer |"
  echo "|---|---|---|---|---|---|---|"
  local i=0
  while IFS="$SEP" read -r name url status detail code conn rc errmsg ms timings rip ips reqid; do
    i=$((i+1))
    echo "| $name | **$status** | $(cell "$detail") | $code | $ms | ${reqid:--} | $(cell "$(cat "$TMP/issuer$i")") |"
  done < "$TMP/results"

  if [ "$fail" -gt 0 ] || [ "$warn" -gt 0 ]; then
    echo
    echo "## Details for failed and warning checks"
    i=0
    while IFS="$SEP" read -r name url status detail code conn rc errmsg ms timings rip ips reqid; do
      i=$((i+1))
      [ "$status" = PASS ] && continue
      echo
      echo "### $name ($status)"
      echo
      echo "- URL: $url"
      echo "- Diagnosis: $detail"
      echo "- curl exit code: $rc${errmsg:+ - \`$(cell "$errmsg")\`}"
      echo "- HTTP status: $code; proxy CONNECT status: $conn"
      echo "- Local DNS: ${ips}; connected to: ${rip:-n/a}"
      echo "- Timings (ms): $timings"
      echo "- Certificate issuer: $(cat "$TMP/issuer$i")"
      echo
      echo '<details><summary>curl --verbose output</summary>'
      echo
      echo '```text'
      curl -sS -v -o /dev/null --max-time "$TIMEOUT" ${CURL_PROXY[@]+"${CURL_PROXY[@]}"} "$url" 2>&1 \
        | grep -Ev '^[<>] (cookie|set-cookie|authorization|proxy-authorization):' -i \
        | grep -Ev '^\{ \[|^\} \[' \
        | sed -E 's#(//)[^/@[:space:]]*@#\1***@#g' | head -n 60
      echo '```'
      echo
      echo '</details>'
    done < "$TMP/results"
  fi
  echo
  echo "---"
  echo "Share this file with your network team or GitHub Support. It contains no passwords or tokens (proxy credentials are masked)."
}

echo "Running $((${#CHECKS[@]})) checks (this takes up to a minute)..." >&2
run_checks
report | tee "$OUT"
echo >&2
echo "Report saved to: $OUT" >&2
