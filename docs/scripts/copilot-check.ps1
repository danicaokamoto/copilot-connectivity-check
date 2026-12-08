<#
.SYNOPSIS
  Copilot Connectivity Check - local diagnostics for Windows (also runs in PowerShell 7 on macOS/Linux).
.DESCRIPTION
  Writes a Markdown report (default: .\copilot-connectivity-report.md) and prints it.
  Nothing is uploaded. Only HTTPS GET requests are made to the hosts listed below.
  By default it uses the same system/environment proxy that .NET applications use.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\copilot-check.ps1
.EXAMPLE
  .\copilot-check.ps1 -GheSubdomain octocorp -Proxy http://proxy.example.com:8080
#>
param(
  [Parameter(Position = 0)]
  [ValidatePattern('^[A-Za-z0-9-]*$')]
  [string]$GheSubdomain = "",
  [string]$Proxy = "",
  [string]$OutputFile = "copilot-connectivity-report.md",
  [int]$TimeoutSeconds = 15
)

$ErrorActionPreference = 'Continue'
$Version = '2.0.0'
$IsWin = ($env:OS -eq 'Windows_NT')
$IsDesktop = ($PSVersionTable.PSEdition -ne 'Core')

if ($IsDesktop) {
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
}

# name|url|expect   expect: ping = must return HTTP 200, any = any HTTP response means reachable
$checks = @(
  'github.com|https://github.com/login|any'
  'api.github.com|https://api.github.com/|any'
  'github.githubassets.com|https://github.githubassets.com/|any'
  'avatars.githubusercontent.com|https://avatars.githubusercontent.com/|any'
  'api.githubcopilot.com|https://api.githubcopilot.com/_ping|ping'
  'api.individual.githubcopilot.com|https://api.individual.githubcopilot.com/_ping|ping'
  'api.business.githubcopilot.com|https://api.business.githubcopilot.com/_ping|ping'
  'api.enterprise.githubcopilot.com|https://api.enterprise.githubcopilot.com/_ping|ping'
  'copilot-proxy.githubusercontent.com|https://copilot-proxy.githubusercontent.com/_ping|ping'
  'origin-tracker.githubusercontent.com|https://origin-tracker.githubusercontent.com/_ping|ping'
  'copilot-telemetry.githubusercontent.com|https://copilot-telemetry.githubusercontent.com/_ping|ping'
  'collector.github.com|https://collector.github.com/|any'
  'default.exp-tas.com|https://default.exp-tas.com/|any'
)
if ($GheSubdomain) {
  $checks += @(
    "$GheSubdomain.ghe.com|https://$GheSubdomain.ghe.com/login|any"
    "api.$GheSubdomain.ghe.com|https://api.$GheSubdomain.ghe.com/|any"
    "copilot-proxy.$GheSubdomain.ghe.com|https://copilot-proxy.$GheSubdomain.ghe.com/_ping|any"
  )
}

function Hide-Credentials([string]$value) { if (-not $value) { return $value }; return ($value -replace '//[^/@\s]*@', '//***@') }
function Cell([string]$s) { if ($null -eq $s) { return '' }; return (($s -replace '[\r\n]+', ' ') -replace '\|', '\|') }
function Test-PublicCa([string]$issuer) {
  return $issuer -match "Sectigo|DigiCert|Let's Encrypt|Microsoft|GlobalSign|Amazon|Google Trust|Entrust|GoDaddy|ISRG|Baltimore|USERTrust|Comodo"
}

# Probe helper: makes one request through the real proxy path and records the server
# certificate issuer, certificate errors, HTTP status, request ID and the exception chain.
$probeSource = @'
using System;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Diagnostics;
using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;

public class CccProbeResult {
  public int Status;
  public string Issuer;
  public string CertErrors;
  public string RequestId;
  public string Error;
  public string ErrorType;
  public string SocketError;
  public long Ms;
}

public static class CccProbe {
  public static CccProbeResult Probe(string url, string proxy, int timeoutSec) {
    var r = new CccProbeResult();
    var handler = new HttpClientHandler();
    handler.AllowAutoRedirect = false;
    if (!String.IsNullOrEmpty(proxy)) {
      var u = new Uri(proxy);
      var wp = new WebProxy(new Uri(u.GetLeftPart(UriPartial.Authority)));
      if (!String.IsNullOrEmpty(u.UserInfo)) {
        var parts = u.UserInfo.Split(new char[] { ':' }, 2);
        wp.Credentials = new NetworkCredential(Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : "");
      }
      handler.Proxy = wp;
      handler.UseProxy = true;
    }
    handler.ServerCertificateCustomValidationCallback = delegate (HttpRequestMessage m, X509Certificate2 cert, X509Chain chain, SslPolicyErrors errors) {
      if (cert != null) { r.Issuer = cert.Issuer; }
      if (errors != SslPolicyErrors.None) {
        var list = new List<string>();
        list.Add(errors.ToString());
        if (chain != null) { foreach (var s in chain.ChainStatus) { list.Add(s.Status.ToString() + ": " + (s.StatusInformation ?? "").Trim()); } }
        r.CertErrors = String.Join("; ", list.ToArray());
      }
      return errors == SslPolicyErrors.None;
    };
    var sw = Stopwatch.StartNew();
    using (var client = new HttpClient(handler)) {
      client.Timeout = TimeSpan.FromSeconds(timeoutSec);
      client.DefaultRequestHeaders.UserAgent.ParseAdd("copilot-connectivity-check/2.0");
      try {
        using (var resp = client.GetAsync(url).Result) {
          r.Status = (int)resp.StatusCode;
          IEnumerable<string> vals;
          if (resp.Headers.TryGetValues("x-github-request-id", out vals)) { foreach (var v in vals) { r.RequestId = v; } }
        }
      } catch (Exception ex) {
        Exception e = ex;
        if (e is AggregateException && e.InnerException != null) { e = e.InnerException; }
        var msgs = new List<string>();
        Exception cur = e;
        while (cur != null) {
          msgs.Add(cur.GetType().Name + ": " + cur.Message);
          var se = cur as SocketException;
          if (se != null) { r.SocketError = se.SocketErrorCode.ToString(); }
          var we = cur as WebException;
          if (we != null && we.Response is HttpWebResponse) { r.Status = (int)((HttpWebResponse)we.Response).StatusCode; }
          cur = cur.InnerException;
        }
        r.ErrorType = e.GetType().Name;
        r.Error = String.Join(" -> ", msgs.ToArray());
      }
    }
    r.Ms = sw.ElapsedMilliseconds;
    return r;
  }
}
'@

$probeAvailable = $true
try {
  if (-not ('CccProbe' -as [type])) {
    if ($IsDesktop) { Add-Type -TypeDefinition $probeSource -ReferencedAssemblies 'System.Net.Http', 'System.dll' -ErrorAction Stop }
    else { Add-Type -TypeDefinition $probeSource -ErrorAction Stop }
  }
} catch {
  $probeAvailable = $false
  $probeError = $_.Exception.Message
}

function Get-ProxyFor([string]$url) {
  if ($Proxy) { return $Proxy }
  try {
    $u = [Uri]$url
    if ($IsDesktop) { $p = [System.Net.WebRequest]::DefaultWebProxy.GetProxy($u) }
    else { $p = [System.Net.Http.HttpClient]::DefaultProxy.GetProxy($u) }
    if ($p -and $p.Host -ne $u.Host) { return $p.AbsoluteUri.TrimEnd('/') }
  } catch {}
  return ''
}

function Resolve-All([string]$name) {
  try {
    $ips = [System.Net.Dns]::GetHostAddresses($name) | ForEach-Object { $_.ToString() } | Select-Object -Unique -First 4
    if ($ips) { return ($ips -join ', ') }
  } catch {}
  return 'not resolved'
}

function Get-Classification($r, [string]$expect, [string]$proxyUsed) {
  if (-not $r.Error) {
    if ($r.Status -eq 407) { return 'FAIL', 'Proxy requires authentication (HTTP 407)' }
    if ($expect -eq 'ping' -and $r.Status -ne 200) { return 'WARN', "Unexpected HTTP $($r.Status) (expected 200)" }
    return 'PASS', 'OK'
  }
  $e = $r.Error
  if ($e -match "status code '(\d+)'" -or $e -match '\((\d{3})\) ?Proxy' -or $r.Status -eq 407) {
    $c = if ($Matches -and $Matches[1]) { $Matches[1] } else { "$($r.Status)" }
    if ($c -eq '407' -or $e -match 'Proxy Authentication Required') { return 'FAIL', 'Proxy requires authentication (HTTP 407)' }
    if ($c -eq '403') { return 'FAIL', 'Proxy refused CONNECT (HTTP 403) - likely blocked by proxy policy' }
    return 'FAIL', "Proxy refused CONNECT (HTTP $c)"
  }
  if ($e -match 'Proxy Authentication Required') { return 'FAIL', 'Proxy requires authentication (HTTP 407)' }
  if ($r.CertErrors -or $e -match 'certificate|AuthenticationException|trust relationship') {
    if ($r.CertErrors -match 'RemoteCertificateNameMismatch' -and $r.CertErrors -notmatch 'ChainErrors') { return 'FAIL', 'TLS certificate name mismatch' }
    return 'FAIL', 'TLS certificate not trusted - likely TLS inspection'
  }
  if ($r.ErrorType -match 'TaskCanceled|OperationCanceled|Timeout' -or $r.SocketError -eq 'TimedOut' -or $e -match 'timed out|timeout') { return 'FAIL', "Timed out after ${TimeoutSeconds}s" }
  if ($r.SocketError -in @('HostNotFound', 'NoData', 'TryAgain') -or $e -match 'No such host|nodename nor servname|Name or service not known|could not be resolved|remote name could not be resolved') {
    if ($proxyUsed -and $e -match 'proxy') { return 'FAIL', 'Could not resolve proxy host' }
    return 'FAIL', 'DNS lookup failed'
  }
  if ($r.SocketError -eq 'ConnectionRefused' -or $e -match 'actively refused|Connection refused|Unable to connect') {
    if ($proxyUsed) { return 'FAIL', 'Could not connect (proxy unreachable or connection refused)' }
    return 'FAIL', 'TCP connection refused/blocked'
  }
  if ($r.SocketError -in @('ConnectionReset', 'ConnectionAborted', 'Shutdown') -or $e -match 'forcibly closed|reset by peer|unexpected EOF|connection was closed') {
    return 'FAIL', 'Connection reset or closed by network device'
  }
  return 'FAIL', "Request failed ($($r.ErrorType))"
}

function Invoke-Check([string]$name, [string]$url, [string]$expect) {
  $proxyUsed = Get-ProxyFor $url
  if ($probeAvailable) {
    $r = [CccProbe]::Probe($url, $Proxy, $TimeoutSeconds)
  } else {
    $r = [pscustomobject]@{ Status = 0; Issuer = $null; CertErrors = $null; RequestId = $null; Error = $null; ErrorType = $null; SocketError = $null; Ms = 0 }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $iwr = @{ Uri = $url; UseBasicParsing = $true; TimeoutSec = $TimeoutSeconds; MaximumRedirection = 0; ErrorAction = 'Stop' }
    if ($Proxy) { $iwr.Proxy = $Proxy }
    try { $resp = Invoke-WebRequest @iwr; $r.Status = [int]$resp.StatusCode; $r.RequestId = "$($resp.Headers['x-github-request-id'])" }
    catch {
      if ($_.Exception.Response) { $r.Status = [int]$_.Exception.Response.StatusCode }
      else { $b = $_.Exception.GetBaseException(); $r.Error = "$($b.GetType().Name): $($b.Message)"; $r.ErrorType = $b.GetType().Name }
    }
    $r.Ms = $sw.ElapsedMilliseconds
  }
  $status, $detail = Get-Classification $r $expect $proxyUsed
  $issuer = if ($r.Issuer) { $r.Issuer } else { 'unavailable' }
  if ($status -ne 'FAIL' -and $r.Issuer -and -not (Test-PublicCa $r.Issuer)) {
    $status = 'WARN'; $detail = 'Certificate issued by a non-public CA - TLS inspection in use'
  }
  return [pscustomobject]@{
    Name = $name; Url = $url; Status = $status; Detail = $detail; Http = $r.Status; Ms = $r.Ms
    RequestId = $r.RequestId; Issuer = $issuer; CertErrors = $r.CertErrors; Error = $r.Error
    SocketError = $r.SocketError; Dns = (Resolve-All $name); ProxyUsed = $proxyUsed
  }
}

function Get-CurlVerbose([string]$url, [string]$proxyUsed) {
  $curl = Get-Command curl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $curl) { $curl = Get-Command curl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 }
  if (-not $curl) { return @('curl not available') }
  $a = @('-sS', '-v', '-o', [IO.Path]::GetTempFileName(), '--max-time', "$TimeoutSeconds")
  if ($proxyUsed) { $a += @('--proxy', $proxyUsed) }
  $a += $url
  $out = & $curl.Source @a 2>&1 | ForEach-Object { "$_" }
  return $out | Where-Object { $_ -notmatch '^[<>] (cookie|set-cookie|authorization|proxy-authorization):' -and $_ -notmatch '^[{}] \[' } |
    ForEach-Object { Hide-Credentials $_ } | Select-Object -First 60
}

Write-Host "Running $($checks.Count) checks (this takes up to a minute)..."
$results = @()
foreach ($c in $checks) {
  $name, $url, $expect = $c -split '\|'
  $results += Invoke-Check $name $url $expect
}

$proxyEnv = @('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'NO_PROXY', 'no_proxy') |
  ForEach-Object { [Environment]::GetEnvironmentVariable($_) } | Where-Object { $_ } | Select-Object -First 1
$effectiveProxy = if ($Proxy) { $Proxy } else { ($results | Where-Object { $_.ProxyUsed } | Select-Object -First 1).ProxyUsed }

$lines = New-Object System.Collections.Generic.List[string]
function Add([string]$s = '') { $lines.Add($s) }

$fail = @($results | Where-Object Status -eq 'FAIL').Count
$warn = @($results | Where-Object Status -eq 'WARN').Count
$total = $results.Count
$now = Get-Date

Add '# Copilot Connectivity Check - local report'
Add
Add "- Generated: $($now.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) (local time $($now.ToString('yyyy-MM-dd HH:mm zzz')))"
Add "- Tool: copilot-check.ps1 v$Version (https://github.com/danicaokamoto/copilot-connectivity-check)"
Add "- Result: **$($total - $fail - $warn) passed, $warn warnings, $fail failed** out of $total checks"
Add
Add '## Findings'
Add
$problems = @($results | Where-Object Status -ne 'PASS')
if ($problems.Count -eq 0) {
  $via = if ($effectiveProxy) { "proxy ``$(Hide-Credentials $effectiveProxy)``" } else { 'a direct connection' }
  Add "- No problems detected. All hosts were reachable through $via."
} else {
  $problems | Group-Object Status, Detail | Sort-Object Name | ForEach-Object {
    $g = $_.Group
    Add "- **$($g[0].Status)** - $($g[0].Detail) ($($g.Count)): $(($g | ForEach-Object Name) -join ', ')"
  }
  $all = ($problems | ForEach-Object Detail) -join "`n"
  if ($all -match 'HTTP 407') {
    if ($effectiveProxy -match '//[^/]*@') { Add '  - Next step: the proxy rejected the credentials in the proxy URL. Check the username/password (URL-encode special characters) or ask IT whether Kerberos/NTLM is required. Copilot supports Basic and Kerberos proxy authentication.' }
    else { Add '  - Next step: the proxy requires authentication. Set credentials (for example `HTTPS_PROXY=http://USER:PASSWORD@proxy:port`) or ask IT how to authenticate. Copilot supports Basic and Kerberos proxy authentication.' }
  }
  if ($all -match 'HTTP 403') { Add '  - Next step: ask your network team to allow the blocked hosts: https://docs.github.com/en/copilot/reference/copilot-allowlist-reference' }
  if ($all -match 'TLS inspection') { Add '  - Next step: install the inspection CA in the Windows/OS trust store or ask IT to exempt these hosts: https://docs.github.com/en/copilot/how-tos/troubleshoot-copilot/troubleshoot-network-errors#troubleshooting-certificate-related-errors' }
  if ($all -match 'proxy unreachable|resolve proxy') { Add "  - Next step: the proxy ``$(Hide-Credentials $effectiveProxy)`` could not be reached. Check the proxy address and port." }
  if ($all -match 'DNS lookup failed') { Add '  - Next step: these names did not resolve. Check DNS/VPN settings, or the GHE.com subdomain if one was given.' }
}
if ("$Proxy$proxyEnv" -match '^https://' -or $effectiveProxy -match '^https://') { Add '- **WARN** - Proxy URL starts with `https://`, which GitHub Copilot does not support. Use `http://`.' }
if ($env:NODE_TLS_REJECT_UNAUTHORIZED -eq '0') { Add '- **WARN** - `NODE_TLS_REJECT_UNAUTHORIZED=0` disables certificate checks for Node.js tools. This is insecure.' }
if (-not $probeAvailable) { Add "- **INFO** - Detailed probe unavailable ($(Cell $probeError)); certificate issuer could not be captured." }

Add
Add '## Environment'
Add
Add '| Item | Value |'
Add '|---|---|'
$osDesc = try { [System.Runtime.InteropServices.RuntimeInformation]::OSDescription } catch { [Environment]::OSVersion.VersionString }
$fw = try { [System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription } catch { "CLR $([Environment]::Version)" }
Add "| OS | $(Cell $osDesc) |"
Add "| PowerShell | $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition)) |"
Add "| .NET | $(Cell $fw) |"
$curlCmd = Get-Command curl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $curlCmd) { $curlCmd = Get-Command curl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 }
if ($curlCmd) { Add "| curl | $(Cell ((& $curlCmd.Source --version 2>$null | Select-Object -First 1))) |" }
Add "| Proxy used by this test | $(if ($effectiveProxy) { '`' + (Hide-Credentials $effectiveProxy) + '`' } else { 'none (direct)' }) |"
foreach ($v in 'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'NO_PROXY', 'no_proxy', 'NODE_EXTRA_CA_CERTS', 'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_OPTIONS', 'SSL_CERT_FILE', 'GH_HOST') {
  $val = [Environment]::GetEnvironmentVariable($v)
  if ($val) { Add "| ``$v`` | ``$(Cell (Hide-Credentials $val))`` |" }
}
if ($IsWin) {
  try {
    $ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    Add "| Windows user proxy | enabled=$([bool]$ie.ProxyEnable); server=$(Cell (Hide-Credentials $ie.ProxyServer)); bypass=$(Cell $ie.ProxyOverride) |"
    if ($ie.AutoConfigURL) { Add "| PAC script | ``$(Cell $ie.AutoConfigURL)`` |" }
  } catch {}
  $winhttp = ((netsh winhttp show proxy 2>$null) -join ' ') -replace '\s+', ' '
  if ($winhttp) { Add "| WinHTTP proxy | $(Cell $winhttp.Trim()) |" }
  try {
    $dns = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique -First 4
    Add "| DNS servers | $($dns -join ', ') |"
  } catch {}
} elseif (Test-Path /etc/resolv.conf) {
  $dns = Get-Content /etc/resolv.conf | Where-Object { $_ -match '^nameserver' } | ForEach-Object { ($_ -split '\s+')[1] } | Select-Object -First 4
  Add "| DNS servers | $($dns -join ', ') |"
}

Add
Add '## Endpoint results'
Add
Add '| Host | Result | Detail | HTTP | Time ms | x-github-request-id | Certificate issuer |'
Add '|---|---|---|---|---|---|---|'
foreach ($r in $results) {
  $rid = if ($r.RequestId) { $r.RequestId } else { '-' }
  Add "| $($r.Name) | **$($r.Status)** | $(Cell $r.Detail) | $($r.Http) | $($r.Ms) | $rid | $(Cell $r.Issuer) |"
}

if ($problems.Count -gt 0) {
  Add
  Add '## Details for failed and warning checks'
  foreach ($r in $problems) {
    Add
    Add "### $($r.Name) ($($r.Status))"
    Add
    Add "- URL: $($r.Url)"
    Add "- Diagnosis: $($r.Detail)"
    Add "- Proxy for this URL: $(if ($r.ProxyUsed) { '`' + (Hide-Credentials $r.ProxyUsed) + '`' } else { 'none (direct)' })"
    if ($r.Error) { Add "- .NET error: ``$(Cell (Hide-Credentials $r.Error))``" }
    if ($r.SocketError) { Add "- Socket error: $($r.SocketError)" }
    Add "- HTTP status: $($r.Http); time: $($r.Ms) ms"
    Add "- Local DNS: $($r.Dns)"
    Add "- Certificate issuer: $(Cell $r.Issuer)"
    if ($r.CertErrors) { Add "- Certificate errors: $(Cell $r.CertErrors)" }
    Add
    Add '<details><summary>curl --verbose output</summary>'
    Add
    Add '```text'
    foreach ($l in (Get-CurlVerbose $r.Url $r.ProxyUsed)) { Add $l }
    Add '```'
    Add
    Add '</details>'
  }
}
Add
Add '---'
Add 'Share this file with your network team or GitHub Support. It contains no passwords or tokens (proxy credentials are masked).'

$outPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
[IO.File]::WriteAllLines($outPath, $lines, (New-Object System.Text.UTF8Encoding($false)))
$lines | ForEach-Object { Write-Output $_ }
Write-Host ""
Write-Host "Report saved to: $outPath"
