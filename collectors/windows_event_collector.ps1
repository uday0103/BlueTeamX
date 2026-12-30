# BlueTeamX Windows Event Collector
# Run in an elevated PowerShell session. Set BLUETEAMX_API_KEY in the process
# environment; never hard-code the key in this file.

$ErrorActionPreference = "Stop"
$ApiBase = if ($env:BLUETEAMX_API_URL) { $env:BLUETEAMX_API_URL.TrimEnd("/") } else { "https://blueteamx-api.onrender.com" }
$ApiKey = $env:BLUETEAMX_API_KEY
$LookbackMinutes = if ($env:BLUETEAMX_LOOKBACK_MINUTES) { [int]$env:BLUETEAMX_LOOKBACK_MINUTES } else { 10 }
$BatchSize = 100

if ([string]::IsNullOrWhiteSpace($ApiKey)) {
    throw "BLUETEAMX_API_KEY is not set. Set it in this PowerShell process before running the collector."
}
if ($LookbackMinutes -lt 1 -or $LookbackMinutes -gt 1440) {
    throw "BLUETEAMX_LOOKBACK_MINUTES must be between 1 and 1440."
}

$Since = (Get-Date).AddMinutes(-$LookbackMinutes)
$HostName = $env:COMPUTERNAME

function Get-EventData {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Record)
    $xml = [xml]$Record.ToXml()
    $data = @{}
    foreach ($item in $xml.Event.EventData.Data) {
        if ($item.Name) { $data[[string]$item.Name] = [string]$item.'#text' }
    }
    return $data
}

function Convert-ToBlueTeamXEvent {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Record, [string]$Channel)

    $data = Get-EventData -Record $Record
    $eventType = "windows_event"
    $source = "windows"
    $username = $data["TargetUserName"]
    $processName = $data["NewProcessName"]
    $commandLine = $data["CommandLine"]
    $sourceIp = $data["IpAddress"]
    $destinationIp = $null

    if ($Channel -eq "Microsoft-Windows-Sysmon/Operational") {
        $source = "sysmon"
        switch ($Record.Id) {
            1 {
                $eventType = "process_creation"
                $processName = $data["Image"]
                $commandLine = $data["CommandLine"]
                $username = $data["User"]
            }
            3 {
                $eventType = "connection_attempt"
                $processName = $data["Image"]
                $sourceIp = $data["SourceIp"]
                $destinationIp = $data["DestinationIp"]
                $username = $data["User"]
            }
            22 {
                $eventType = "dns_query"
                $processName = $data["Image"]
                $username = $data["User"]
            }
            default { $eventType = "sysmon_event_$($Record.Id)" }
        }
    } else {
        switch ($Record.Id) {
            4625 { $eventType = "authentication_failure"; $username = $data["TargetUserName"] }
            4624 { $eventType = "authentication_success"; $username = $data["TargetUserName"] }
            4688 { $eventType = "process_creation"; $username = $data["SubjectUserName"] }
            { $_ -in 4728, 4732, 4756 } {
                $eventType = "user_added_to_admin_group"
                $username = $data["MemberName"]
            }
        }
    }

    $event = @{
        event_id = "$($Record.MachineName)-$($Record.LogName)-$($Record.RecordId)"
        timestamp = $Record.TimeCreated.ToUniversalTime().ToString("o")
        source = $source
        event_type = $eventType
        host = $HostName
        data_origin = "real"
        details = @{
            provider = $Record.ProviderName
            event_code = $Record.Id
            channel = $Record.LogName
            record_id = $Record.RecordId
            event_data = $data
        }
    }

    if ($username -and $username -notin @("-", "SYSTEM", "ANONYMOUS LOGON")) { $event.username = $username }
    if ($processName) { $event.process_name = $processName }
    if ($commandLine) { $event.command_line = $commandLine }
    if ($data["QueryName"]) { $event.domain = $data["QueryName"] }

    $parsed = [System.Net.IPAddress]::None
    if ($sourceIp -and [System.Net.IPAddress]::TryParse($sourceIp, [ref]$parsed)) { $event.source_ip = $sourceIp }
    if ($destinationIp -and [System.Net.IPAddress]::TryParse($destinationIp, [ref]$parsed)) { $event.destination_ip = $destinationIp }

    return $event
}

$records = @()
$channels = @(
    @{ Name = "Security"; Source = "windows"; Ids = @(4625, 4624, 4688, 4728, 4732, 4756) },
    @{ Name = "Microsoft-Windows-Sysmon/Operational"; Source = "sysmon"; Ids = @(1, 3, 22) }
)

foreach ($channel in $channels) {
    try {
        $found = Get-WinEvent -FilterHashtable @{
            LogName = $channel.Name
            Id = $channel.Ids
            StartTime = $Since
        } -ErrorAction Stop
        foreach ($record in $found) {
            $records += ,(Convert-ToBlueTeamXEvent -Record $record -Channel $channel.Name)
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike "*NoMatchingEventsFound*") {
            Write-Warning "Could not read $($channel.Name): $($_.Exception.Message)"
        }
    }
}

if ($records.Count -eq 0) {
    Write-Output "No matching Windows/Sysmon events found in the last $LookbackMinutes minutes."
    exit 0
}

$headers = @{ "X-API-Key" = $ApiKey; "Content-Type" = "application/json" }
$sent = 0
$duplicates = 0
foreach ($record in $records) {
    $body = ConvertTo-Json -InputObject $record -Depth 12
    try {
        Invoke-RestMethod -Method Post -Uri "$ApiBase/api/v1/events/single" -Headers $headers -Body $body -TimeoutSec 30 | Out-Null
        $sent++
    } catch {
        $status = $null
        if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
        if ($status -eq 409) {
            $duplicates++
            continue
        }
        throw
    }
}
Write-Output "Submitted $sent Windows/Sysmon events; skipped $duplicates previously ingested records."
