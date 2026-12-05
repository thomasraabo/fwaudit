<#
fwaudit collector for Windows. Nothing to install: uses the PowerShell built into Windows (5.1 or 7).

Fetches the configuration and policy hit counts from a FortiGate via its REST API and sends them to fwaudit.
Run it on your own laptop while you are on the customer's network or VPN. Your login never leaves your
laptop: it is only sent to the FortiGate. Only the config (with secrets encrypted as on the device) and
the hit counts are sent to fwaudit.

How to run:
  Easiest: download fwaudit-collect.cmd from the fwaudit front page and double-click it. It contains this
  script and runs it without being blocked by the Windows execution policy.
  Windows blocks ".\fwaudit-collect.ps1" by default, so run this file with -ExecutionPolicy Bypass:
    powershell -ExecutionPolicy Bypass -File .\fwaudit-collect.ps1 -FgtHost 10.0.0.1 -Customer "Customer Ltd"
    ... -SaveOnly       save the files locally instead of uploading them
    ... -Insecure       accept the FortiGate's self-signed certificate
    ... -User admin     log in with an admin account (you are asked for the password)

Login: either an admin username and password (like the web GUI; a read-only admin is enough), or an
API token from the environment variable FGT_TOKEN or typed in. Input of secrets is hidden. For scripted
use the password can come from the environment variable FGT_PASSWORD.
The collector logs out of the FortiGate again when it is done.
#>
param(
    [string]$FgtHost,
    [string]$Customer,
    [string]$Consultant = $env:USERNAME,
    [string]$Server = "https://fwaudit.kloevevej46.dk",
    [string]$User,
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
    $a = Read-Host "Upload the result to ${Server}? Answer n to only save the files locally (Y/n)"
    if ($a -match '^[nN]') { $SaveOnly = $true }
}

function Read-Secret([string]$prompt) {
    $sec = Read-Host $prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

$token = $env:FGT_TOKEN
$password = $null
if (-not $token -and -not $User -and $interactive) {
    $User = Read-Host "FortiGate admin username (leave empty to use an API token instead)"
}
if ($User) {
    $password = $env:FGT_PASSWORD
    if (-not $password) { $password = Read-Secret "Password for $User" }
    if (-not $password) { Stop-Collector "No password given." }
} elseif (-not $token) {
    $token = Read-Secret "FortiGate API token"
    if (-not $token) { Stop-Collector "No API token given." }
}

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
function Test-Port([string]$h, [int]$port) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $r = $c.BeginConnect($h, $port, $null, $null)
        return ($r.AsyncWaitHandle.WaitOne(3000) -and $c.Connected)
    } catch { return $false } finally { $c.Close() }
}

# Many FortiGates run the web GUI (and the REST API) on another port than 443 (admin-sport).
# If no port was given and 443 does not answer, find it: port 80 usually redirects to the right one.
if ($FgtHost -notmatch ':\d+$' -and -not (Test-Port $FgtHost 443)) {
    $found = $null
    try {
        $rq = [Net.HttpWebRequest]::Create("http://$FgtHost/")
        $rq.AllowAutoRedirect = $false
        $rq.Timeout = 5000
        $rs = $rq.GetResponse()
        $loc = $rs.Headers["Location"]
        $rs.Close()
    } catch {
        $loc = $null
        if ($_.Exception.InnerException.Response) { $loc = $_.Exception.InnerException.Response.Headers["Location"] }
    }
    if ($loc -match '^https://[^/:]+:(\d+)') { $found = [int]$Matches[1] }
    if (-not $found) { foreach ($p in 8443, 4443, 10443) { if (Test-Port $FgtHost $p) { $found = $p; break } } }
    if (-not $found) {
        Stop-Collector "Could not reach $FgtHost on port 443, 8443, 4443 or 10443. Check that https is allowed on the interface you connect to (set allowaccess), or give the port: ${FgtHost}:<port>"
    }
    Write-Host "Port 443 does not answer. Using the web GUI port $found." -ForegroundColor Yellow
    $FgtHost = "${FgtHost}:$found"
}

$extra = @{ UseBasicParsing = $true }
if ($isPs7 -and $Insecure) { $extra.SkipCertificateCheck = $true }
$auth = @{}
$ws = $null
if ($token) { $auth.Authorization = "Bearer $token" }

function Get-Fgt([string]$path, [string]$method = "GET", [string]$body = $null, [switch]$Soft) {
    $p = @{ Uri = "https://$FgtHost$path"; Headers = $auth; Method = $method; TimeoutSec = 120 } + $extra
    if ($ws) { $p.WebSession = $ws }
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
            if ($code -eq 401) {
                if ($ws) { Stop-Collector "The FortiGate did not accept the login session (401). Try an API token instead." }
                Stop-Collector "The FortiGate rejected the token (401). Check the token and the trusted host on the API admin."
            }
            if ($code -eq 403) { Stop-Collector "The FortiGate denied access (403) to $path. The API profile is missing read permission." }
            Stop-Collector "The FortiGate answered $code on $path."
        }
        $m = $_.Exception.Message
        if ($m -match "trust relationship|certificate|SSL") {
            Stop-Collector "The certificate could not be verified. Run again and answer y to the self-signed question (or use -Insecure)."
        }
        Stop-Collector "Could not connect to ${FgtHost}: $m. Check the web GUI port (give it as host:port) and that https is allowed on the interface."
    }
}

function Send-Login([string]$path, [string]$body, [string]$type) {
    # Returns @{ Code = <http status>; Body = <text> }, also for 4xx answers
    $p = @{ Uri = "https://$FgtHost$path"; Method = "POST"; Body = $body; WebSession = $script:ws
            ContentType = $type; TimeoutSec = 60 } + $extra
    try {
        $r = Invoke-WebRequest @p
        return @{ Code = [int]$r.StatusCode; Body = "$($r.Content)" }
    } catch {
        $resp = $_.Exception.Response
        if ($resp) {
            $text = "$($_.ErrorDetails.Message)"
            if (-not $text) {
                try { $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd() } catch {}
            }
            return @{ Code = [int]$resp.StatusCode; Body = $text }
        }
        $m = $_.Exception.Message
        if ($m -match "trust relationship|certificate|SSL") {
            Stop-Collector "The certificate could not be verified. Run again and answer y to the self-signed question (or use -Insecure)."
        }
        Stop-Collector "Could not log in to ${FgtHost}: $m. Check the web GUI port (give it as host:port) and that https is allowed on the interface."
    }
}

function Get-Csrf {
    $c = $script:ws.Cookies.GetCookies("https://$FgtHost") |
        Where-Object { ($_.Name -like "ccsrf_token*" -or $_.Name -like "ccsrftoken*") -and $_.Value.Trim('"') } |
        Select-Object -First 1
    if ($c) { $script:auth = @{ "X-CSRFTOKEN" = $c.Value.Trim('"') } } else { $script:auth = @{} }
}

function Connect-Fgt {
    # Same login as the web GUI. FortiOS 7.6 and later: POST /api/v2/authentication with JSON.
    # Older versions: POST /logincheck with a form. Both give a session cookie and a CSRF token.
    $script:ws = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $script:loginStyle = "new"
    $json = @{ username = $User; password = $password; ack_pre_disclaimer = $true } | ConvertTo-Json -Compress
    $r = Send-Login "/api/v2/authentication" $json "application/json"
    $msg = $null; $err = $null
    try { $o = $r.Body | ConvertFrom-Json; $msg = $o.status_message; $err = $o.error_message } catch {}
    if ($msg -eq "LOGIN_ACCEPT_POST_LOGIN_DISCLAIMER") {
        $r = Send-Login "/api/v2/authentication" '{"ack_post_disclaimer":true}' "application/json"
        try { $o = $r.Body | ConvertFrom-Json; $msg = $o.status_message; $err = $o.error_message } catch {}
    }
    if (-not $msg) {
        # No JSON answer: an older FortiOS without the new login API
        $script:loginStyle = "old"
        $body = "ajax=1&username=" + [Uri]::EscapeDataString($User) + "&secretkey=" + [Uri]::EscapeDataString($password)
        $r = Send-Login "/logincheck" $body "application/x-www-form-urlencoded"
        $a = $r.Body.Trim()
        if ($a.StartsWith("1")) { $msg = "LOGIN_SUCCESS" }
        elseif ($a.StartsWith("2")) { $msg = "LOGIN_FAILED"; $err = "LOCKED_OUT" }
        elseif ($a.StartsWith("3")) { $msg = "LOGIN_TFA" }
        else { $msg = "LOGIN_FAILED" }
    }
    switch ($msg) {
        "LOGIN_SUCCESS" { Get-Csrf; return }
        "LOGIN_TFA" { Stop-Collector "This admin uses two-factor authentication. Run again and use an API token instead." }
        "LOGIN_CHANGE_PWD_NEEDED" { Stop-Collector "The FortiGate wants a new password for $User. Log in to the web GUI once and change it, then run again." }
    }
    if ($err -eq "LOCKED_OUT") { Stop-Collector "The admin account is locked out after too many attempts. Wait and try again." }
    if ($err -eq "FORBIDDEN") { Stop-Collector "The FortiGate does not allow $User to log in from this PC (trusted hosts)." }
    Stop-Collector "Login failed: wrong username or password, or this PC is not in the admin's trusted hosts. ($msg$(if ($err) { " / $err" }))"
}

function Disconnect-Fgt {
    if (-not $script:ws) { return }
    try {
        if ($script:loginStyle -eq "new") {
            [void](Invoke-WebRequest -Uri "https://$FgtHost/api/v2/authentication" -Method DELETE -WebSession $script:ws -Headers $script:auth -TimeoutSec 20 @extra)
        } else {
            [void](Invoke-WebRequest -Uri "https://$FgtHost/logout" -Method POST -WebSession $script:ws -Headers $script:auth -TimeoutSec 20 @extra)
        }
    } catch {}
    $script:ws = $null
}

if ($User) {
    Write-Host "Logging in to $FgtHost as $User ..."
    Connect-Fgt
    $password = $null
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

# Live Wi-Fi and switch status (only what the monitor API offers; fwaudit drops client MACs, IPs and names)
Write-Host "Fetching live Wi-Fi and switch status ..."
function Get-Json([string]$path) {
    $b = Get-Fgt $path -Soft
    if (-not $b) { return "null" }
    $t = [Text.Encoding]::UTF8.GetString($b).Trim()
    if ($t.StartsWith("{") -or $t.StartsWith("[")) { return $t }
    return "null"
}
$ap = Get-Json "/api/v2/monitor/wifi/managed_ap"
$cl = Get-Json "/api/v2/monitor/wifi/client"
$rg = Get-Json "/api/v2/monitor/wifi/rogue_ap"
$sw = Get-Json "/api/v2/monitor/switch-controller/managed-switch/status"
if ($sw -eq "null") { $sw = Get-Json "/api/v2/monitor/switch-controller/managed-switch" }
$live = $null
if (($ap, $cl, $rg, $sw) -ne "null") {
    $live = [Text.Encoding]::UTF8.GetBytes('{"collector":"fwaudit-ps","collected":"' + (Get-Date -Format "yyyy-MM-dd HH:mm") +
        '","wifi_managed_ap":' + $ap + ',"wifi_client":' + $cl + ',"wifi_rogue_ap":' + $rg + ',"switch_status":' + $sw + '}')
} else {
    Write-Host "  No managed FortiAPs or FortiSwitches answered. Continuing without live data." -ForegroundColor Yellow
}
Disconnect-Fgt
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
    if ($live) {
        $lf = Join-Path $dir "$safe-$stamp-live.json"
        [IO.File]::WriteAllBytes($lf, $live)
        Write-Host "Saved: $lf"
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
if ($live) { Add-File "runtime" "$safe-live.json" $live }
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
