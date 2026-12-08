# Copilot Connectivity Check

A free, no-login tool to check whether your network can reach the services GitHub Copilot needs.

**Use it here:** https://danicaokamoto.github.io/copilot-connectivity-check/

## What it does

1. **Browser check** – tests HTTPS reachability to the hosts in the [Copilot allowlist reference](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference), filtered by Copilot plan, with optional GHE.com (data residency) hosts. Results can be copied or downloaded as Markdown/JSON. Everything runs in your browser; nothing is sent anywhere else.
2. **Optional local scripts** – deeper checks the browser cannot do: DNS resolution, TCP/TLS timing, certificate issuer (to spot TLS inspection), and proxy settings.

| Platform | Script | Run |
|---|---|---|
| macOS / Linux | [`copilot-check.sh`](docs/scripts/copilot-check.sh) | `bash copilot-check.sh > copilot-report.md` |
| Windows | [`copilot-check.ps1`](docs/scripts/copilot-check.ps1) | `powershell -ExecutionPolicy Bypass -File .\copilot-check.ps1 > copilot-report.md` |

Pass a GHE.com subdomain as the first argument (`bash copilot-check.sh octocorp`) or `-GheSubdomain octocorp` to include data-residency hosts.

## Limitations

Browsers hide DNS, certificate, and HTTP status details for cross-site requests and use the browser's proxy—not your editor's. A passing browser check does not guarantee your IDE or the Copilot CLI can connect; use the local scripts for that.

## Development

The site is static (`docs/`) and served by GitHub Pages from the `main` branch. Open `docs/index.html` locally or run `python3 -m http.server -d docs`.

## Disclaimer

Community project, not affiliated with or endorsed by GitHub. MIT licensed.
