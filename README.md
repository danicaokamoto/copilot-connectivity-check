# Copilot Connectivity Check

A free, no-login tool to check whether your network can reach the services GitHub Copilot needs.

**Use it here:** https://danicaokamoto.github.io/copilot-connectivity-check/

## What it does

1. **Browser check** – tests HTTPS reachability to the hosts in the [Copilot allowlist reference](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference), filtered by Copilot plan, with optional GHE.com (data residency) hosts. Results can be copied or downloaded as Markdown/JSON. Everything runs in your browser; nothing is sent anywhere else.
2. **Optional local scripts** – find out *why* a host fails. Each failure is classified as proxy block (CONNECT 403), proxy authentication (407), TLS inspection (with the inspecting CA's name), unreachable proxy, DNS failure, timeout or connection reset. The certificate issuer is read through the same proxy path as the request.

| Platform | Script | Run |
|---|---|---|
| macOS / Linux | [`copilot-check.sh`](docs/scripts/copilot-check.sh) | `bash copilot-check.sh` |
| Windows | [`copilot-check.ps1`](docs/scripts/copilot-check.ps1) | `powershell -ExecutionPolicy Bypass -File .\copilot-check.ps1` |

Options: `--proxy URL` / `-Proxy URL` to test a specific proxy (otherwise `HTTPS_PROXY`, or the Windows system proxy, is used), `--ghe SUBDOMAIN` / `-GheSubdomain SUBDOMAIN` for GHE.com data-residency hosts, and `-o FILE` / `-OutputFile FILE`.

The report is saved to `copilot-connectivity-report.md` and contains:

- **Findings** – failures grouped by root cause, with a next step and docs link
- **Environment** – OS, curl/OpenSSL or PowerShell/.NET versions, proxy and CA-related environment variables (credentials masked), system proxy/PAC/WinHTTP settings and DNS servers
- **Endpoint results** – result, HTTP status, timing, `x-github-request-id` (lets GitHub trace the request server-side) and certificate issuer per host
- **Details** for each failure – error codes, proxy CONNECT status, DNS answers, timings, certificate chain errors and redacted `curl --verbose` output

## Limitations

Browsers hide DNS, certificate, and HTTP status details for cross-site requests and use the browser's proxy—not your editor's. A passing browser check does not guarantee your IDE or the Copilot CLI can connect; use the local scripts for that.

## Development

The site is static (`docs/`) and served by GitHub Pages from the `main` branch. Open `docs/index.html` locally or run `python3 -m http.server -d docs`.

`tests/run-scenarios.sh` runs both scripts through a fake corporate proxy (`tests/fake_proxy.py`: CONNECT block, 407 auth, TLS inspection) plus dead-proxy and DNS failures, and checks each report names the right cause and never leaks credentials. CI runs it on every push.

## Disclaimer

Community project, not affiliated with or endorsed by GitHub. MIT licensed.
