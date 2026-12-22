<#
.SYNOPSIS
Fills the Detection Engineering Lab dashboard in a local Splunk with this repo's test events.

.DESCRIPTION
Installs the app if it is missing, creates the indexes the searches read, sends the events in
events.jsonl with their times moved into the last seven days, runs every saved search once and
counts the alerts. Works in Windows PowerShell 5.1 and PowerShell 7.

It talks to 127.0.0.1 only. The password is asked for and never written anywhere. The token it needs
to send events is deleted at the end.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\load_test_events.ps1
#>
[CmdletBinding()]
param(
    # Splunk's management port
    [int]$Port = 8089,
    # Splunk administrator. Asked for when left out.
    [Management.Automation.PSCredential]$Credential
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$App = 'detection_engineering_lab'
$ReplayHost = 'detection-lab-replay'
$SourceIndexes = 'windows', 'azure', 'o365', 'aws'
$TokenName = 'detection_lab_loader'
$Period = @{ earliest_time = '-7d'; latest_time = 'now' }

$Api = "https://127.0.0.1:$Port"
$AppPath = "/servicesNS/nobody/$App"
$HecPath = '/servicesNS/nobody/splunk_httpinput/data/inputs/http'
$Package = Join-Path (Split-Path $PSScriptRoot) "$App.tgz"
$Invariant = [Globalization.CultureInfo]::InvariantCulture

# A new Splunk signs its own certificate, so the check has to be off. Only for this computer.
$Tls = @{ UseBasicParsing = $true }
if ($PSVersionTable.PSVersion.Major -ge 6) {
    $Tls = @{ SkipCertificateCheck = $true; SkipHeaderValidation = $true; NoProxy = $true }
}
else {
    if (-not ('LoopbackCertificate' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class LoopbackCertificate {
    static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        HttpWebRequest request = sender as HttpWebRequest;
        return errors == SslPolicyErrors.None || (request != null && request.RequestUri.IsLoopback);
    }
    public static void Trust() { ServicePointManager.ServerCertificateValidationCallback = Check; }
}
'@
    }
    [LoopbackCertificate]::Trust()
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

function Invoke-Splunk {
    param([string]$Method, [string]$Path, $Body = @{}, [string]$Key = $script:SessionKey, [string]$Base = $Api)
    $request = @{ Method = $Method; Uri = "$Base$Path"; TimeoutSec = 120 }
    if ($Key) { $request.Headers = @{ Authorization = "Splunk $Key" } }
    if ($Body -is [byte[]]) {
        $request.Body = $Body
        $request.ContentType = 'application/json'
    }
    elseif ($Method -eq 'Post') { $request.Body = $Body + @{ output_mode = 'json' } }
    else { $request.Uri += $(if ($Path.Contains('?')) { '&' } else { '?' }) + 'output_mode=json' }
    Invoke-RestMethod @request @Tls
}

function Get-Status($ErrorRecord) {
    # 0 when nothing answered
    $response = $ErrorRecord.Exception.Response
    if ($response) { [int]$response.StatusCode } else { 0 }
}

function Test-Splunk([string]$Path) {
    try { $null = Invoke-Splunk Get $Path; $true }
    catch { if ((Get-Status $_) -eq 404) { $false } else { throw } }
}

function Wait-Until([int]$Seconds, [scriptblock]$Condition) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $pause = 100
    do {
        if (& $Condition) { return $true }
        Start-Sleep -Milliseconds $pause
        $pause = [Math]::Min($pause * 2, 2000)
    } while ((Get-Date) -lt $deadline)
    $false
}

function Connect-Splunk {
    $login = @{ username = $Credential.UserName; password = $Credential.GetNetworkCredential().Password }
    $script:SessionKey = (Invoke-Splunk Post '/services/auth/login' $login -Key '').sessionKey
}

function Search-Splunk([string]$Query) {
    (Invoke-Splunk Post "$AppPath/search/jobs" ($Period + @{ search = $Query; exec_mode = 'oneshot'; count = 0 })).results
}

function Get-ReplayCount {
    $where = ($SourceIndexes | ForEach-Object { "index=$_" }) -join ' OR '
    [int](Search-Splunk "search ($where) host=$ReplayHost | stats count").count
}

function Install-LabApp {
    # The Splunk service may not be allowed to read a user's folder. It can read this one.
    $shared = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) "$App.tgz"
    Copy-Item $Package $shared -Force
    try {
        $null = Invoke-Splunk Post '/services/apps/local' @{ name = $shared; filename = 'true' }
    }
    catch {
        throw "Splunk did not take the app. In Splunk, open Apps > Manage Apps > Install app from file, " +
        "choose $Package, restart Splunk if it asks, and run this again. Splunk said: $_"
    }
    finally { Remove-Item $shared -Force }

    Write-Host '      Restarting Splunk. This can take a few minutes.'
    $before = (Invoke-Splunk Get '/services/server/info').entry[0].content.startup_time
    $null = Invoke-Splunk Post '/services/server/control/restart'
    $script:WentDown = $false
    $back = Wait-Until 600 {
        try {
            Connect-Splunk
            $started = (Invoke-Splunk Get '/services/server/info').entry[0].content.startup_time
            $script:WentDown -or $started -ne $before
        }
        catch { $script:WentDown = $true; $false }
    }
    if (-not $back) { throw 'Splunk did not come back after the restart. Start it and run this again.' }
}

function Send-Event([string[]]$Lines) {
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000
    $timed = foreach ($line in $Lines) {
        $offset = [regex]::Match($line, '^\{"time":(-[\d.]+)').Groups[1]
        $time = ($now + [double]::Parse($offset.Value, $Invariant)).ToString('0.000', $Invariant)
        '{"time":' + $time + $line.Substring($offset.Index + $offset.Length)
    }
    $body = [Text.Encoding]::UTF8.GetBytes($timed -join "`n")

    $collector = (Invoke-Splunk Get "$HecPath/http").entry[0].content
    $wasOff = "$($collector.disabled)" -in '1', 'true'
    $scheme = if ("$($collector.enableSSL)" -in '0', 'false') { 'http' } else { 'https' }
    if (Test-Splunk "$HecPath/$TokenName") { $null = Invoke-Splunk Delete "$HecPath/$TokenName" }
    try {
        if ($wasOff) { $null = Invoke-Splunk Post "$HecPath/http/enable" }
        $token = (Invoke-Splunk Post $HecPath @{ name = $TokenName }).entry[0].content.token
        # The collector needs a moment to open its port and learn the token. Until then nothing is stored,
        # so trying again cannot load an event twice.
        $sent = Wait-Until 60 {
            try {
                $null = Invoke-Splunk Post '/services/collector/event' $body -Key $token `
                    -Base "${scheme}://127.0.0.1:$($collector.port)"
                $true
            }
            catch {
                if ((Get-Status $_) -in 0, 401, 403, 503) { $script:LastError = $_; $false } else { throw }
            }
        }
        if (-not $sent) { throw "The HTTP Event Collector did not accept the events: $script:LastError" }
    }
    finally {
        if (Test-Splunk "$HecPath/$TokenName") { $null = Invoke-Splunk Delete "$HecPath/$TokenName" }
        if ($wasOff) { $null = Invoke-Splunk Post "$HecPath/http/disable" }
    }
}

function Invoke-SavedSearch([string]$Title) {
    # Same search and same alert action as the hourly run, over the whole week at once.
    $run = @{ trigger_actions = 1; 'dispatch.earliest_time' = '-7d'; 'dispatch.latest_time' = 'now' }
    $path = "$AppPath/saved/searches/$([Uri]::EscapeDataString($Title))/dispatch"
    $job = '/services/search/jobs/' + [Uri]::EscapeDataString((Invoke-Splunk Post $path $run).sid)
    $done = Wait-Until 120 {
        $script:State = (Invoke-Splunk Get $job).entry[0].content
        $script:State.dispatchState -in 'DONE', 'FAILED'
    }
    if (-not $done -or $script:State.dispatchState -eq 'FAILED') {
        Write-Warning "$Title did not finish: $($script:State.messages | ConvertTo-Json -Compress)"
    }
}

# ---------------------------------------------------------------------------------------------------

$events = [IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'events.jsonl'))
$expected = (Get-Content (Join-Path $PSScriptRoot 'expected_alerts.json') -Raw | ConvertFrom-Json).PSObject.Properties

Write-Host '[1/5] Signing in to Splunk on this computer'
if (-not $Credential) {
    $user = Read-Host '      Splunk user name'
    $Credential = [Management.Automation.PSCredential]::new($user, (Read-Host '      Password' -AsSecureString))
}
try { Connect-Splunk }
catch {
    switch (Get-Status $_) {
        0 { throw "Nothing answers on $Api. Is Splunk running? ($_)" }
        401 { throw 'Splunk did not accept that user name and password.' }
        default { throw }
    }
}

Write-Host '[2/5] Checking the app and the indexes'
if (-not (Test-Splunk "/services/apps/local/$App")) { Install-LabApp }
foreach ($index in $SourceIndexes + 'detections') {
    if (-not (Test-Splunk "/services/data/indexes/$index")) {
        $null = Invoke-Splunk Post '/servicesNS/nobody/search/data/indexes' @{ name = $index }
        Write-Host "      Created index $index"
    }
}

$before = Get-ReplayCount
if ($before -ge $events.Count) {
    Write-Host '[3/5] The test events are already there, so none are sent again'
}
else {
    Write-Host "[3/5] Sending $($events.Count) test events"
    Send-Event $events
    if (-not (Wait-Until 120 { (Get-ReplayCount) -ge $before + $events.Count })) {
        throw "Only $((Get-ReplayCount) - $before) of $($events.Count) events can be searched after two minutes."
    }
}

Write-Host "[4/5] Running $(@($expected).Count) detections over the last 7 days"
foreach ($rule in $expected) { Invoke-SavedSearch $rule.Name }

Write-Host '[5/5] Counting alerts'
$script:Missing = @()
$complete = Wait-Until 60 {
    $found = @{}
    Search-Splunk 'search `detections` | stats count BY search_name' | ForEach-Object { $found[$_.search_name] = [int]$_.count }
    $script:Missing = @($expected | Where-Object { $found[$_.Name] -lt $_.Value })
    $script:Found = $found
    $script:Missing.Count -eq 0
}
$expected | ForEach-Object {
    [pscustomobject]@{ Detection = $_.Name; Alerts = [int]$script:Found[$_.Name]; Expected = $_.Value }
} | Format-Table -AutoSize | Out-String -Width 120 | Write-Host

if (-not $complete) {
    Write-Warning "$($script:Missing.Count) detections raised fewer alerts than their test events should."
    exit 1
}
Write-Host 'Done. Open the dashboard: http://localhost:8000/en-US/app/detection_engineering_lab/detection_overview'
