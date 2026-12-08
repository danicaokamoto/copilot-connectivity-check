<#
.SYNOPSIS
  Copilot Connectivity Check - local diagnostics for Windows (also works in PowerShell 7 on macOS/Linux).
.DESCRIPTION
  Prints a Markdown report to stdout. Nothing is uploaded.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\copilot-check.ps1 > copilot-report.md
.EXAMPLE
  .\copilot-check.ps1 -GheSubdomain octocorp
#>
param(
  [ValidatePattern('^[A-Za-z0-9-]*$')]
  [string]$GheSubdomain = "",
  [int]$TimeoutSeconds = 10
)

$ErrorActionPreference = 'Continue'
$hosts = @(
  'github.com', 'api.github.com', 'github.githubassets.com', 'avatars.githubusercontent.com',
  'api.githubcopilot.com', 'api.individual.githubcopilot.com', 'api.business.githubcopilot.com',
  'api.enterprise.githubcopilot.com', 'copilot-proxy.githubusercontent.com',
  'origin-tracker.githubusercontent.com', 'collector.github.com',
  'copilot-telemetry.githubusercontent.com', 'default.exp-tas.com'
)
if ($GheSubdomain) {
  $hosts += @("$GheSubdomain.ghe.com", "api.$GheSubdomain.ghe.com", "copilot-proxy.$GheSubdomain.ghe.com")
}

function Hide-Credentials([string]$value) { return ($value -replace '//[^/@]*@', '//***@') }
function Esc([string]$s) { return ($s -replace '\|', '\|') }

function Resolve-Host([string]$name) {
  try {
    $ip = [System.Net.Dns]::GetHostAddresses($name) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
    if ($ip) { return $ip.ToString() }
  } catch {}
  return 'not resolved'
}

function Get-TlsInfo([string]$name) {
  $client = New-Object System.Net.Sockets.TcpClient
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  try {
    $task = $client.ConnectAsync($name, 443)
    if (-not $task.Wait($TimeoutSeconds * 1000)) { return @{ Ok = $false; Error = 'TCP connect timed out' } }
    $connectMs = $sw.ElapsedMilliseconds
    $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, { $true })
    $ssl.AuthenticateAsClient($name)
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
    $tlsMs = $sw.ElapsedMilliseconds
    $ssl.Dispose()
    return @{ Ok = $true; ConnectMs = $connectMs; TlsMs = $tlsMs; Issuer = $cert.Issuer }
  } catch {
    return @{ Ok = $false; Error = $_.Exception.GetBaseException().Message }
  } finally {
    $client.Dispose()
  }
}

function Test-Https([string]$name) {
  try {
    $resp = Invoke-WebRequest -Uri "https://$name/" -UseBasicParsing -TimeoutSec $TimeoutSeconds -MaximumRedirection 0 -ErrorAction Stop
    return "OK (HTTP $($resp.StatusCode))"
  } catch {
    $r = $_.Exception.Response
    if ($r) { return "OK (HTTP $([int]$r.StatusCode))" }
    return "FAILED: $($_.Exception.GetBaseException().Message)"
  }
}

"# Copilot Connectivity Check - local report"
""
"- Date: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
"- OS: $([System.Environment]::OSVersion.VersionString)"
"- PowerShell: $($PSVersionTable.PSVersion)"
""
"## Proxy settings"
""
foreach ($v in 'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY') {
  $val = [Environment]::GetEnvironmentVariable($v)
  if ($val) { "- ``$v`` = ``$(Hide-Credentials $val)``" }
}
if ($IsWindows -or $env:OS -eq 'Windows_NT') {
  try {
    $ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    "- Windows user proxy enabled: $([bool]$ie.ProxyEnable)"
    if ($ie.ProxyServer) { "- Windows user proxy server: ``$(Hide-Credentials $ie.ProxyServer)``" }
    if ($ie.AutoConfigURL) { "- PAC script: ``$($ie.AutoConfigURL)``" }
  } catch {}
  $winhttp = (netsh winhttp show proxy 2>$null) -join ' '
  if ($winhttp) { "- WinHTTP: $(($winhttp -replace '\s+', ' ').Trim())" }
}
"- If none are listed, no proxy environment variables are set."
""
"## Endpoint checks"
""
"| Host | DNS (IPv4) | HTTPS | Connect ms | TLS ms | Certificate issuer |"
"|---|---|---|---|---|---|"

$failed = 0
foreach ($h in $hosts) {
  $ip = Resolve-Host $h
  $https = Test-Https $h
  if ($https -like 'FAILED*') { $failed++ }
  $tls = Get-TlsInfo $h
  if ($tls.Ok) {
    "| $h | $ip | $(Esc $https) | $($tls.ConnectMs) | $($tls.TlsMs) | $(Esc $tls.Issuer) |"
  } else {
    "| $h | $ip | $(Esc $https) | - | - | $(Esc ('direct TLS failed: ' + $tls.Error)) |"
  }
}

""
"## Summary"
""
if ($failed -eq 0) { "All $($hosts.Count) hosts were reachable over HTTPS." }
else { "$failed of $($hosts.Count) hosts failed. Share this report with your network administrator." }
""
"Tip: the certificate issuer column uses a direct connection. If it fails while HTTPS succeeds, traffic is likely going through a proxy."
"An issuer that is not a public CA usually means TLS inspection is in use. See https://docs.github.com/en/copilot/how-tos/configure-personal-settings/configure-network-settings"
