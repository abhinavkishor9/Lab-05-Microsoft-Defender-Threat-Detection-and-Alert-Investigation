
# Lab 05 – Investigation Notes

## 1. Investigation details

| Field | Details |
|---|---|
| Lab | Lab 05 – Microsoft Defender Threat Detection and Alert Investigation |
| Date | 08 December 2026 |
| Hostname | `DESKTOP-9MMM37V` |
| Username | `Dell` |
| PowerShell | 7.7.0 |
| Event log | `Microsoft-Windows-Windows Defender/Operational` |
| Collection approach | Read-only PowerShell investigation |

The objective was to examine available Microsoft Defender threat-detection, response, remediation-failure, and configuration-change telemetry.

No protection settings were changed, and no test malware or suspicious payload was executed.

## 2. System information

The host information was collected and saved to:

`evidence/system-information.txt`

Observed values:

```text
Hostname: DESKTOP-9MMM37V
Username: Dell
PowerShell Version: 7.7.0
Collection Time: 2026-12-08 06:55:02
```

This establishes the host and collection context for the investigation.

## 3. Defender protection status

The current protection status was retrieved using:

```powershell
Get-MpComputerStatus |
    Select-Object `
        AMServiceEnabled,
        AMRunningMode,
        AntivirusEnabled,
        RealTimeProtectionEnabled,
        BehaviorMonitorEnabled,
        IoavProtectionEnabled,
        NISEnabled,
        IsTamperProtected,
        AntivirusSignatureVersion,
        AntivirusSignatureLastUpdated |
    Format-List
```

### Observed results

| Property | Value |
|---|---|
| AMServiceEnabled | True |
| AMRunningMode | SxS Passive Mode |
| AntivirusEnabled | True |
| RealTimeProtectionEnabled | False |
| BehaviorMonitorEnabled | False |
| IoavProtectionEnabled | False |
| NISEnabled | False |
| IsTamperProtected | True |
| AntivirusSignatureVersion | 1.463.656.0 |
| AntivirusSignatureLastUpdated | 07-12-2026 21:32:10 |

Evidence file:

`evidence/defender-protection-status.txt`

### Interpretation

Defender reported that its service was enabled and its operating mode was `SxS Passive Mode`.

Although `AntivirusEnabled` and `AMServiceEnabled` were `True`, real-time protection, behavior monitoring, IOAV protection, and network inspection were reported as `False`.

These properties must be considered together. The results do not support a conclusion that Defender was actively providing real-time antivirus protection during this collection.

Tamper protection was reported as enabled.

## 4. Threat-detection records

The following command was used:

```powershell
Get-MpThreatDetection |
    Format-List *
```

No records were displayed.

The output was saved to:

`evidence/threat-detection-records.txt`

### Interpretation

No threat-detection records were returned by `Get-MpThreatDetection` during this collection.

This is a statement about the results available from the command at that time. It is not proof that the endpoint has never experienced a threat or that no security incident occurred.

## 5. Defender Operational log

The event log was checked using:

```powershell
Get-WinEvent -ListLog "Microsoft-Windows-Windows Defender/Operational" |
    Select-Object LogName, IsEnabled, RecordCount
```

Observed output:

| Property | Value |
|---|---|
| LogName | Microsoft-Windows-Windows Defender/Operational |
| IsEnabled | True |
| RecordCount | 3291 |

The log was enabled and reported 3,291 records at the time of inspection.

This count is the log's reported record count, not the number of threat detections.

## 6. Event ID 1116 – Threat detection

Query:

```powershell
$DetectionEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Windows Defender/Operational"
    Id      = 1116
} -MaxEvents 50 -ErrorAction SilentlyContinue
```

No event records were displayed.

Output file:

`logs/threat-detection-events-1116.txt`

### Interpretation

The query did not return any displayed Event ID 1116 records.

There is therefore no detection event in this collection that can be used to identify a threat name, affected resource, or detection source.

No malware detection should be inferred from the Event ID 5007 records.

## 7. Event ID 1117 – Threat action

Query:

```powershell
$ActionEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Windows Defender/Operational"
    Id      = 1117
} -MaxEvents 50 -ErrorAction SilentlyContinue
```

No event records were displayed.

Output file:

`logs/threat-action-events-1117.txt`

### Interpretation

No Event ID 1117 records were returned by the query.

The available evidence does not establish that Defender performed a threat-remediation action during the records examined.

Because no corresponding detection event was returned either, there was no detection-to-remediation sequence to correlate in this collection.

## 8. Event IDs 1118 and 1119 – Remediation failures

Query:

```powershell
$FailureEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Windows Defender/Operational"
    Id      = 1118, 1119
} -MaxEvents 50 -ErrorAction SilentlyContinue
```

No event records were displayed.

Output file:

`logs/remediation-failure-events.txt`

### Interpretation

No Event ID 1118 or 1119 records were returned by the query.

The collection therefore did not establish a Defender remediation failure or critical action failure.

The absence of returned records should not be interpreted as proof that every protection or remediation operation on the endpoint has always succeeded.

## 9. Event ID 5007 – Configuration changes

Query:

```powershell
$ConfigEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Windows Defender/Operational"
    Id      = 5007
} -MaxEvents 30 -ErrorAction SilentlyContinue
```

The query returned the latest 30 Event ID 5007 records.

Output file:

`logs/defender-configuration-events-5007.txt`

The returned records covered:

`06-12-2026 15:37:56` to `08-12-2026 06:21:45`

### Observed configuration paths

| Configuration path | Observation |
|---|---|
| `UX Configuration\ToastOrSsoTrigger` | Repeated transitions between `0x0` and `0x1` |
| `CoreService\WdConfigHash` | Several old and new hexadecimal values |
| `Features\EcsConfigs\ETag\Tag` | Value changed |
| `Features\EcsConfigs\MpFc_Kernel_*` | Several configuration entries were recorded with value `0x0` |
| `Features\Controls` | Multiple numeric and underscore-prefixed entries were recorded with `0x0` or `0x1` |

### Specific observations

The `ToastOrSsoTrigger` value changed repeatedly between `0x0` and `0x1` across the returned records.

The `WdConfigHash` value changed at several points. For example:

```text
06-12-2026 15:58:19
Old: 0x4B26CB7B
New: 0xEACBD941

07-12-2026 06:54:28
Old: 0xEACBD941
New: 0x5045EA01

07-12-2026 10:35:25
Old: 0x5045EA01
New: 0x59C84646

08-12-2026 06:12:54
Old: 0x59C84646
New: 0x3CAF7D00

08-12-2026 06:21:45
Old: 0x3CAF7D00
New: 0x27CC5C7A
```

The 08 December records also included changes under `Features\EcsConfigs` and `Features\Controls`.

### Interpretation

Event ID 5007 records a Defender configuration change. The returned messages establish that the listed configuration values changed.

However, the event text collected here does not establish:

- Which user initiated each change.
- Which process initiated each change.
- Whether the change was expected or unexpected.
- Whether any change weakened a security control.
- Whether any change was caused by malware.

The hexadecimal values and internal configuration names should not be assigned a security meaning without additional documentation and corroborating evidence.

These records require contextual validation rather than automatic classification as malicious activity.

## 10. Consolidated event timeline

The following event collections were combined:

- Event ID 1116.
- Event ID 1117.
- Event IDs 1118 and 1119.
- Event ID 5007.

The resulting timeline contained the 30 returned Event ID 5007 records. No records from the other queried event categories were displayed.

Output file:

`analysis/defender-event-timeline.txt`

The timeline is a consolidated view of selected Defender event categories. It is not a complete endpoint activity timeline.

## 11. Confirmed evidence files

The following files were written by the collection commands:

```text
evidence/
├── system-information.txt
├── defender-protection-status.txt
└── threat-detection-records.txt

logs/
├── threat-detection-events-1116.txt
├── threat-action-events-1117.txt
├── remediation-failure-events.txt
└── defender-configuration-events-5007.txt

analysis/
└── defender-event-timeline.txt
```

Some files may contain no event output because their corresponding queries returned no records.

## 12. Findings classification

### Confirmed observations

- Defender reported `SxS Passive Mode`.
- Real-time protection and several other protection properties were reported as `False`.
- Tamper protection was reported as `True`.
- The Defender Operational log was enabled and reported 3,291 records.
- `Get-MpThreatDetection` returned no records.
- Queries for Event IDs 1116, 1117, 1118, and 1119 displayed no records.
- The latest 30 Event ID 5007 records documented configuration changes.
- The returned Event ID 5007 messages included changes to UX configuration, configuration hashes, ECS configuration, and control entries.

### Not established

- A malware infection.
- A successful threat detection.
- A successful quarantine or remediation operation.
- A remediation failure.
- Malicious Defender configuration tampering.
- The user or process responsible for the Event ID 5007 changes.
- The exact security effect of the internal configuration values.
- Active real-time Defender protection during this collection.

## 13. Investigation conclusion

The lab successfully collected Defender status information and configuration-change telemetry.

No threat-detection, threat-action, or remediation-failure records were displayed by the queried commands. The latest 30 Event ID 5007 records documented multiple configuration changes between 06 and 08 December 2026.

The configuration-change records are valid investigation leads, but the available evidence is insufficient to classify them as malicious. Their origin and operational context remain unknown.

The most important operational limitation is Defender's reported `SxS Passive Mode` and the disabled real-time protection properties. This investigation demonstrates how to review available Defender telemetry, not how to validate active malware prevention or EDR response.
