<#
.SYNOPSIS
  Lightweight Windows Event Log shipper for Mini-SIEM.
  Forwards key security telemetry (4625 failed logon, 4624 logon, 4648 explicit creds,
  4672 special privs, 7045 new service, 4104 PowerShell script block) over HTTPS using
  a scoped `ingest`-only API key, with a persistent bookmark file.

.EXAMPLE
  $env:SIEM_URL = "https://siem.example.com"
  $env:SIEM_API_KEY = "msiem_YOUR_INGEST_KEY"
  .\ship_win_events.ps1
#>
param(
  [string]$SiemUrl = $env:SIEM_URL,
  [string]$ApiKey = $env:SIEM_API_KEY,
  [int]$PollSeconds = 15,
  [string]$StateFile = "$PSScriptRoot\win_shipper_state.json",
  [switch]$RunOnce
)

$ErrorActionPreference = "Stop"

if (-not $SiemUrl -or -not $ApiKey) {
  throw "Set SIEM_URL and SIEM_API_KEY (scoped ingest key) via env vars or parameters."
}

$Endpoint = ($SiemUrl.TrimEnd("/")) + "/api/ingest/event"
$Headers = @{
  "Authorization" = "Bearer $ApiKey"
  "Content-Type"  = "application/json"
}

$LastTime = (Get-Date).ToUniversalTime().AddMinutes(-5)
if (Test-Path $StateFile) {
  try {
    $Saved = Get-Content $StateFile -Raw | ConvertFrom-Json
    if ($Saved.last_utc) { $LastTime = [DateTime]::Parse($Saved.last_utc).ToUniversalTime() }
  } catch { }
}

function Convert-WinEventToSiem {
  param($Ev)
  $Xml = [xml]$Ev.ToXml()
  $Data = @{}
  foreach ($node in $Xml.Event.EventData.Data) {
    if ($node.Name) { $Data[$node.Name] = [string]$node.'#text' }
  }

  $Base = @{
    timestamp    = $Ev.TimeCreated.ToUniversalTime().ToString("o")
    source_type  = "windows"
    host         = $Ev.MachineName
    event_action = "win_event_$($Ev.Id)"
    outcome      = "unknown"
    severity     = "info"
    src_ip       = if ($Data["IpAddress"] -and $Data["IpAddress"] -ne "-") { $Data["IpAddress"] } else { $null }
    user         = if ($Data["TargetUserName"] -and $Data["TargetUserName"] -ne "-") { $Data["TargetUserName"] } else { $Data["SubjectUserName"] }
    message      = ($Ev.Message -replace "\r?\n", " ").Substring(0, [Math]::Min(400, ($Ev.Message -replace "\r?\n", " ").Length))
    raw          = "EventID=$($Ev.Id) Provider=$($Ev.ProviderName) Host=$($Ev.MachineName)"
    metadata     = @{
      event_id   = $Ev.Id
      provider   = $Ev.ProviderName
      log_name   = $Ev.LogName
      logon_type = $Data["LogonType"]
      service    = $Data["ServiceName"]
      image_path = $Data["ImagePath"]
      script     = if ($Data["ScriptBlockText"]) { $Data["ScriptBlockText"].Substring(0, [Math]::Min(800, $Data["ScriptBlockText"].Length)) } else { $null }
    }
  }

  switch ($Ev.Id) {
    4625 { $Base.event_action = "win_logon_failed"; $Base.outcome = "failure"; $Base.severity = "low" }
    4624 { $Base.event_action = "win_logon_success"; $Base.outcome = "success"; $Base.severity = "info" }
    4648 { $Base.event_action = "win_explicit_creds"; $Base.outcome = "success"; $Base.severity = "low" }
    4672 { $Base.event_action = "win_special_privileges"; $Base.outcome = "success"; $Base.severity = "low" }
    7045 { $Base.event_action = "win_service_installed"; $Base.outcome = "alert"; $Base.severity = "medium" }
    4104 { $Base.event_action = "win_powershell_script"; $Base.outcome = "unknown"; $Base.severity = "low" }
  }
  return $Base
}

$Queries = @(
  @{ LogName = "Security"; Ids = @(4625, 4624, 4648, 4672) },
  @{ LogName = "System"; Ids = @(7045) },
  @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Ids = @(4104) }
)

Write-Host "[win-shipper] Forwarding Windows events since $($LastTime.ToString('o')) -> $Endpoint"

do {
  $Newest = $LastTime
  $Batch = @()

  foreach ($q in $Queries) {
    try {
      $Events = Get-WinEvent -FilterHashtable @{
        LogName   = $q.LogName
        Id        = $q.Ids
        StartTime = $LastTime.AddSeconds(1)
      } -ErrorAction SilentlyContinue
      foreach ($ev in $Events) {
        $Batch += Convert-WinEventToSiem $ev
        $Ts = $ev.TimeCreated.ToUniversalTime()
        if ($Ts -gt $Newest) { $Newest = $Ts }
      }
    } catch {
      # Skip logs unavailable to current user privileges (e.g. non-admin Security log)
    }
  }

  if ($Batch.Count -gt 0) {
    $Json = $Batch | ConvertTo-Json -Depth 6 -Compress
    if ($Batch.Count -eq 1) { $Json = "[$Json]" }
    try {
      Invoke-RestMethod -Uri $Endpoint -Method Post -Headers $Headers -Body $Json -TimeoutSec 10 | Out-Null
      Write-Host "[win-shipper] Sent $($Batch.Count) event(s)."
      $LastTime = $Newest
      @{ last_utc = $LastTime.ToString("o") } | ConvertTo-Json | Set-Content -Path $StateFile -Encoding UTF8
    } catch {
      Write-Warning "[win-shipper] Delivery failed: $($_.Exception.Message)"
    }
  }

  if (-not $RunOnce) { Start-Sleep -Seconds $PollSeconds }
} while (-not $RunOnce)
