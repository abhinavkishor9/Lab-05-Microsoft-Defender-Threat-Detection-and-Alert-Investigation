
# Lab 05 – Troubleshooting Notes

## 1. Overview

This document records practical considerations encountered during Microsoft Defender threat-detection and alert investigation.

The lab used PowerShell 7.7.0 and the Windows Defender Operational event log. The investigation was read-only and did not modify Defender settings.

## 2. No output from Get-MpThreatDetection

### Observation

The command:

```powershell
Get-MpThreatDetection |
    Format-List *
```

returned no displayed records.

### Interpretation

No threat-detection records were returned by the cmdlet during this collection.

This does not prove that the endpoint has never experienced a threat. It only describes the records returned at the time of the query.

### Follow-up check

```powershell
Get-MpThreatDetection -ErrorAction Stop
```

If an error is returned, record the complete error separately from the no-record result.

## 3. No output from Event ID 1116

### Observation

The Event ID 1116 query returned no displayed records.

### Possible explanations

- No matching detection records were available to the query.
- Relevant events may not be present in the available log history.
- An event-log access or query issue may need to be ruled out.

The lab query used `-ErrorAction SilentlyContinue`, which suppresses non-terminating error messages. Therefore, an empty display should not automatically be treated as proof that the query completed without any issue.

### Diagnostic query

Run without suppressing errors:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Windows Defender/Operational"
    Id      = 1116
} -MaxEvents 50 -ErrorAction Stop
```

Use a `try/catch` block when you need to distinguish a no-record result from an actual query error:

```powershell
try {
    $Events = Get-WinEvent -FilterHashtable @{
        LogName = "Microsoft-Windows-Windows Defender/Operational"
        Id      = 1116
    } -MaxEvents 50 -ErrorAction Stop

    if ($null -eq $Events) {
        Write-Host "No matching Event ID 1116 records returned."
    }
    else {
        $Events |
            Select-Object TimeCreated, Id, ProviderName, Message |
            Format-List
    }
}
catch {
    Write-Host "Event query failed:"
    Write-Host $_.Exception.Message
}
```

## 4. No output from Event IDs 1117, 1118, and 1119

### Observation

The response-event and remediation-failure queries displayed no records.

### Interpretation

The collection did not establish a Defender response action or a remediation failure.

Do not interpret the absence of these events as proof that every threat was successfully remediated. There was also no corresponding detection event returned in this collection.

### Diagnostic query

Run each event category independently if you need to isolate a query issue:

```powershell
$EventIDs = 1117, 1118, 1119

foreach ($EventID in $EventIDs) {
    Write-Host "`nChecking Event ID $EventID"

    try {
        $Events = Get-WinEvent -FilterHashtable @{
            LogName = "Microsoft-Windows-Windows Defender/Operational"
            Id      = $EventID
        } -MaxEvents 20 -ErrorAction Stop

        if ($null -eq $Events) {
            Write-Host "No matching records returned."
        }
        else {
            $Events |
                Select-Object TimeCreated, Id, Message |
                Format-List
        }
    }
    catch {
        Write-Host "Query error: $($_.Exception.Message)"
    }
}
```

## 5. Defender Operational log verification

### Observation

The event log query returned:

```text
LogName     : Microsoft-Windows-Windows Defender/Operational
IsEnabled   : True
RecordCount : 3291
```

### Interpretation

The log was enabled and reported 3,291 records.

The record count includes records across the log, not just threat detections. It must not be treated as a malware-detection count.

### Verification command

```powershell
Get-WinEvent -ListLog "Microsoft-Windows-Windows Defender/Operational" |
    Format-List LogName, IsEnabled, RecordCount, MaximumSizeInBytes, LogMode
```

If a query fails, capture its full error message before changing permissions or log configuration.

## 6. Interpreting Event ID 5007

### Observation

The latest 30 Event ID 5007 records showed changes involving:

- `ToastOrSsoTrigger`
- `WdConfigHash`
- `Features\EcsConfigs`
- `Features\Controls`

### Important distinction

Event ID 5007 documents a configuration change. Its message includes a warning that an unexpected change should be reviewed, but the message does not identify the cause.

A configuration-change event does not independently prove:

- Malware execution.
- Tamper activity.
- Disabled antivirus protection.
- Malicious user activity.
- A compromised endpoint.

### Investigation approach

For an unexpected configuration change, preserve:

1. The full event message.
2. The event timestamp.
3. The old and new values.
4. The relevant configuration path.
5. Any available surrounding Defender events.
6. Corroborating process and account telemetry, where available.

Do not assign meaning to internal hexadecimal values or configuration names without supporting documentation.

## 7. Understanding SxS Passive Mode

### Observation

Defender reported:

```text
AMServiceEnabled          : True
AMRunningMode             : SxS Passive Mode
AntivirusEnabled          : True
RealTimeProtectionEnabled : False
BehaviorMonitorEnabled    : False
IoavProtectionEnabled     : False
NISEnabled                : False
```

### Interpretation

Service availability and operating mode are separate observations.

The `True` values for `AMServiceEnabled` and `AntivirusEnabled` do not establish that Defender real-time protection was active. The reported operating mode was passive, and multiple protection properties were `False`.

This is an important limitation when interpreting the lack of threat-detection events.

Do not enable or disable another antivirus product or change Defender's operating mode just to generate a detection for this lab.

## 8. Empty evidence files

### Observation

The collection commands used `Out-File` after querying event records.

When a query returns no objects, the corresponding output file may be created without event content.

### Verification

```powershell
$Files = @(
    "$BasePath\evidence\threat-detection-records.txt",
    "$BasePath\logs\threat-detection-events-1116.txt",
    "$BasePath\logs\threat-action-events-1117.txt",
    "$BasePath\logs\remediation-failure-events.txt",
    "$BasePath\logs\defender-configuration-events-5007.txt",
    "$BasePath\analysis\defender-event-timeline.txt"
)

foreach ($File in $Files) {
    if (Test-Path $File) {
        Get-Item $File |
            Select-Object FullName, Length, LastWriteTime
    }
    else {
        Write-Host "Missing file: $File"
    }
}
```

A zero-byte file is not automatically evidence of a failed save. Check the original query output and any errors before interpreting it.

## 9. Query time range and event limits

The event queries used `-MaxEvents` without an explicit `StartTime` or `EndTime`.

For Event ID 5007, the command requested the latest 30 matching records. It did not retrieve every configuration-change event in the log.

For other event categories, the query requested up to 50 matching records.

When investigating a specific period, define a time range explicitly:

```powershell
$StartTime = Get-Date "2026-12-08 00:00:00"
$EndTime   = Get-Date "2026-12-08 07:00:00"

Get-WinEvent -FilterHashtable @{
    LogName   = "Microsoft-Windows-Windows Defender/Operational"
    Id        = 5007
    StartTime = $StartTime
    EndTime   = $EndTime
} -ErrorAction Stop |
    Select-Object TimeCreated, Id, Message |
    Format-List
```

Use the time range appropriate to the investigation. Do not assume that the latest 30 records represent the entire event history.

## 10. Troubleshooting principles

- Verify that the event log exists and is enabled.
- Distinguish no matching records from a query error.
- Avoid suppressing errors during diagnostic checks.
- Check the event query's time range and maximum event count.
- Preserve full event messages and timestamps.
- Treat configuration changes as investigation leads, not automatic indicators of compromise.
- Consider the endpoint's actual protection mode before drawing conclusions from missing detection events.
- Do not change security controls simply to make a lab query return data.

## 11. Lab outcome

The queries executed and the evidence files were written. The main limitation was the lack of returned threat-detection and response records. Event ID 5007 provided configuration-change telemetry for further contextual investigation.

No security configuration changes were made during troubleshooting.
