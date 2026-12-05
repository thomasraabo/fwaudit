<#
fwaudit collector for Windows. Nothing to install: uses the PowerShell built into Windows (5.1 or 7).

Fetches the configuration and policy hit counts from a FortiGate via its REST API and sends them to fwaudit.
Run it on your own laptop while you are on the customer's network or VPN. The API token never leaves
your laptop: only the config (with secrets encrypted as on the device) and the hit counts are sent.

How to run:
  Right-click the file and choose "Run with PowerShell". You will be asked for the details.
  Or from a PowerShell window:
    powershell -ExecutionPolicy Bypass -File .\fwaudit-collect.ps1 -FgtHost 10.0.0.1 -Customer "Customer Ltd"
    ... -SaveOnly       save the files locally instead of uploading them
    ... -Insecure       accept the FortiGate's self-signed certificate

Token: taken from the environment variable FGT_TOKEN, otherwise you are asked (input is hidden).
Create a REST API admin with a read-only profile and trusted host = your IP (see the README).
#>
param(
    [string]$FgtHost,
    [string]$Customer,
    [string]$Consultant = $env:USERNAME,
    [string]$Server = "https://fwaudit.kloevevej46.dk",
    [switch]$SaveOnly,
    [switch]$Insecure
)

$ErrorActionPreference = "Stop"
$interactive = -not $FgtHost

function Stop-Collector([string]$msg) {
    Write-Host ""
    Write-Host $msg -ForegroundColor Red
    if ($interactive) { [void](Read-Host "Press Enter to close") }
    exit 1
}

Write-Host "fwaudit collector" -ForegroundColor Cyan
if (-not $FgtHost) { $FgtHost = Read-Host "FortiGate IP or name (optionally with :port)" }
if (-not $FgtHost) { Stop-Collector "No FortiGate given." }
if ($interactive -and -not $Customer) { $Customer = Read-Host "Customer name for the report (optional)" }
if ($interactive -and -not $Insecure) {
    $a = Read-Host "Does the FortiGate use a self-signed certificate? (y/N)"
    if ($a -match '^[yYjJ]') { $Insecure = $true }
}
if ($interactive -and -not $SaveOnly) {
    $a = Read-Host "Upload to $Server? Answer n to only save the files locally (Y/n)"
    if ($a -match '^[nN]') { $SaveOnly = $true }
}

$token = $env:FGT_TOKEN
if (-not $token) {
    $sec = Read-Host "FortiGate API token" -AsSecureString
    $token = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
}
if (-not $token) { Stop-Collector "No API token given." }

# TLS 1.2 for Windows PowerShell 5.1; certificate check off only when asked for
$isPs7 = $PSVersionTable.PSVersion.Major -ge 6
if (-not $isPs7) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if ($Insecure) {
        # A scriptblock callback fails on .NET worker threads, so use a small compiled one
        if (-not ("FwauditTrustAll" -as [type])) {
            Add-Type -TypeDefinition @"
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class FwauditTrustAll {
    public static bool Accept(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; }
    public static void Enable() { ServicePointManager.ServerCertificateValidationCallback = Accept; }
    public static void Disable() { ServicePointManager.ServerCertificateValidationCallback = null; }
}
"@
        }
        [FwauditTrustAll]::Enable()
    }
}
$extra = @{ UseBasicParsing = $true }
if ($isPs7 -and $Insecure) { $extra.SkipCertificateCheck = $true }
$auth = @{ Authorization = "Bearer $token" }

function Get-Fgt([string]$path, [string]$method = "GET", [string]$body = $null, [switch]$Soft) {
    $p = @{ Uri = "https://$FgtHost$path"; Headers = $auth; Method = $method; TimeoutSec = 120 } + $extra
    if ($body) { $p.Body = $body; $p.ContentType = "application/json" }
    try {
        $r = Invoke-WebRequest @p
        # The leading comma stops PowerShell from unrolling the byte array
        if ($r.RawContentStream) { return , $r.RawContentStream.ToArray() }
        return , [Text.Encoding]::UTF8.GetBytes($r.Content)
    } catch {
        if ($Soft) { return $null }
        $resp = $_.Exception.Response
        if ($resp) {
            $code = [int]$resp.StatusCode
            if ($code -eq 405 -or $code -eq 404) { throw "retry" }
            if ($code -eq 401) { Stop-Collector "The FortiGate rejected the token (401). Check the token and the trusted host on the API admin." }
            if ($code -eq 403) { Stop-Collector "The FortiGate denied access (403) to $path. The API profile is missing read permission." }
            Stop-Collector "The FortiGate answered $code on $path."
        }
        $m = $_.Exception.Message
        if ($m -match "trust relationship|certificate|SSL") {
            Stop-Collector "The certificate could not be verified. Run again and answer y to the self-signed question (or use -Insecure)."
        }
        Stop-Collector "Could not connect to ${FgtHost}: $m"
    }
}

Write-Host "Fetching config from $FgtHost ..."
try {
    $conf = Get-Fgt "/api/v2/monitor/system/config/backup?scope=global"
} catch {
    # FortiOS 7.6+ uses POST with JSON; older versions use GET with query parameters
    $conf = Get-Fgt "/api/v2/monitor/system/config/backup" "POST" '{"destination":"file","scope":"global"}'
}
$head = [Text.Encoding]::ASCII.GetString($conf, 0, [Math]::Min(40, $conf.Length)).TrimStart()
if (-not ($head.StartsWith("#config-version") -or $head.StartsWith("config "))) {
    Stop-Collector "The answer does not look like a FortiGate config. Check the API profile (sysgrp read)."
}

Write-Host "Fetching hit counts ..."
$hits = Get-Fgt "/api/v2/monitor/firewall/policy?global=1" -Soft
if (-not $hits) { Write-Host "  Warning: no hit counts. Continuing without them." -ForegroundColor Yellow }
$token = $null; $auth = $null

$stamp = Get-Date -Format "yyyyMMdd-HHmm"
$safe = $FgtHost -replace '[:/\\]', '_'

if ($SaveOnly) {
    $dir = Join-Path ([Environment]::GetFolderPath("UserProfile")) "Downloads"
    if (-not (Test-Path $dir)) { $dir = (Get-Location).Path }
    $cf = Join-Path $dir "$safe-$stamp.conf"
    [IO.File]::WriteAllBytes($cf, $conf)
    Write-Host "Saved: $cf"
    if ($hits) {
        $hf = Join-Path $dir "$safe-$stamp-hitcounts.json"
        [IO.File]::WriteAllBytes($hf, $hits)
        Write-Host "Saved: $hf"
    }
    Write-Host "Upload the files at $Server"
    if ($interactive) { [void](Read-Host "Press Enter to close") }
    exit 0
}

# Build a multipart/form-data body by hand (works in PowerShell 5.1 and 7)
$boundary = [Guid]::NewGuid().ToString("N")
$ms = New-Object IO.MemoryStream
function Add-Text([string]$s) { $b = [Text.Encoding]::UTF8.GetBytes($s); $ms.Write($b, 0, $b.Length) }
function Add-Field([string]$name, [string]$value) {
    Add-Text "--$boundary`r`nContent-Disposition: form-data; name=`"$name`"`r`n`r`n$value`r`n"
}
function Add-File([string]$name, [string]$filename, [byte[]]$data) {
    Add-Text "--$boundary`r`nContent-Disposition: form-data; name=`"$name`"; filename=`"$filename`"`r`nContent-Type: application/octet-stream`r`n`r`n"
    $ms.Write($data, 0, $data.Length)
    Add-Text "`r`n"
}
Add-Field "customer" $Customer
Add-Field "consultant" $Consultant
Add-File "config" "$safe.conf" $conf
if ($hits) { Add-File "hits" "$safe-hitcounts.json" $hits }
Add-Text "--$boundary--`r`n"

Write-Host "Sending to $Server ..."
if (-not $isPs7 -and $Insecure) { [FwauditTrustAll]::Disable() }  # verify the fwaudit server normally
try {
    $r = Invoke-WebRequest -Uri ($Server.TrimEnd("/") + "/api/upload") -Method POST -Body $ms.ToArray() `
        -ContentType "multipart/form-data; boundary=$boundary" -UseBasicParsing -TimeoutSec 120 `
        -Headers @{ "User-Agent" = "fwaudit-collect-ps/1.0" }
    $res = $r.Content | ConvertFrom-Json
} catch {
    Stop-Collector "Upload to $Server failed: $($_.Exception.Message)"
}
$url = $Server.TrimEnd("/") + $res.url
Write-Host ""
Write-Host "Report ready (valid for 60 minutes):" -ForegroundColor Green
Write-Host "  $url"
if ($interactive) {
    try { Start-Process $url } catch {}
    [void](Read-Host "Press Enter to close")
}
