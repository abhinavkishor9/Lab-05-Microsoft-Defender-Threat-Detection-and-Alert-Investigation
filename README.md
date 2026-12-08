
# Lab 05 – Microsoft Defender Threat Detection and Alert Investigation

## Overview

This lab examines Microsoft Defender threat-detection and response telemetry using PowerShell and the Windows Defender Operational event log.

The investigation focuses on identifying available threat-detection records, reviewing remediation-related events, examining configuration-change events, and building a chronological view of the collected Defender telemetry.

The lab follows a read-only approach. No malware was executed, no protection settings were changed, and no exclusions or security controls were modified.

## Environment

| Component | Details |
|---|---|
| Hostname | `DESKTOP-9MMM37V` |
| Operating System | Windows 11 Pro |
| PowerShell | 7.7.0 |
| Collection Date | 08 December 2026 |
| Lab Directory | `C:\EPP-EDR-Labs\Lab05` |
| Event Log | `Microsoft-Windows-Windows Defender/Operational` |

## Investigation objectives

- Examine the current Microsoft Defender protection state.
- Retrieve available threat-detection records.
- Query Defender Event ID 1116 detection events.
- Examine Event ID 1117 response events.
- Check Event IDs 1118 and 1119 for remediation failures.
- Review Event ID 5007 configuration changes.
- Consolidate the returned events into a chronological timeline.
- Document findings, limitations, and evidence without making unsupported conclusions.

## Key findings

### 1. Defender protection state

At the time of collection, `Get-MpComputerStatus` reported:

| Property | Observed value |
|---|---|
| `AMServiceEnabled` | `True` |
| `AMRunningMode` | `SxS Passive Mode` |
| `AntivirusEnabled` | `True` |
| `RealTimeProtectionEnabled` | `False` |
| `BehaviorMonitorEnabled` | `False` |
| `IoavProtectionEnabled` | `False` |
| `NISEnabled` | `False` |
| `IsTamperProtected` | `True` |
| Antivirus signature version | `1.463.656.0` |
| Signature last updated | `07-12-2026 21:32:10` |

The service and antivirus status properties reported as `True` do not mean that Defender real-time protection was active. The reported operating mode was `SxS Passive Mode`, and the relevant protection properties were `False`.

### 2. Threat-detection records

`Get-MpThreatDetection` returned no records during collection.

The Event ID 1116 query also displayed no matching records.

This means that no threat-detection records were returned by these collection commands. It does not establish that the endpoint has never experienced a threat or that no detection occurred outside the available records.

### 3. Response and remediation records

The queries for the following events displayed no records:

- Event ID 1117 – threat action.
- Event ID 1118 – action failure.
- Event ID 1119 – critical action failure.

Consequently, this collection did not establish a Defender remediation action or remediation failure.

### 4. Defender configuration-change events

The Defender Operational log was enabled and reported 3,291 records.

The latest 30 Event ID 5007 records were retrieved. They covered the period from:

- Earliest displayed event: `06-12-2026 15:37:56`
- Latest displayed event: `08-12-2026 06:21:45`

The returned messages included changes involving:

- `HKLM\SOFTWARE\Microsoft\Windows Defender\UX Configuration\ToastOrSsoTrigger`
- `HKLM\SOFTWARE\Microsoft\Windows Defender\CoreService\WdConfigHash`
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Features\EcsConfigs`
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Features\Controls`

Several `ToastOrSsoTrigger` values changed between `0x0` and `0x1`. Other events recorded changes to Defender configuration hashes, ECS configuration values, and internal control entries.

These events document configuration changes. Their presence alone does not establish malicious tampering, weakening of protection, or compromise. The responsible process, user, and operational context were not established by the displayed event messages.

## Lab workflow

1. Created the Lab 05 directory structure.
2. Captured host and PowerShell information.
3. Collected Defender protection status.
4. Queried `Get-MpThreatDetection`.
5. Verified the Defender Operational event log.
6. Queried detection, response, and remediation-failure event IDs.
7. Retrieved the latest 30 Event ID 5007 records.
8. Built a chronological timeline from the returned events.

## Evidence structure

```text
Lab05/
├── evidence/
│   ├── system-information.txt
│   ├── defender-protection-status.txt
│   └── threat-detection-records.txt
├── logs/
│   ├── threat-detection-events-1116.txt
│   ├── threat-action-events-1117.txt
│   ├── remediation-failure-events.txt
│   └── defender-configuration-events-5007.txt
├── analysis/
│   └── defender-event-timeline.txt
└── reports/
```

Files with no displayed event output may be empty because the corresponding query returned no records. Their contents should be interpreted alongside the collection commands and results.

## Investigation conclusion

The investigation successfully collected Defender protection-state information and configuration-change telemetry.

No threat-detection, threat-action, or remediation-failure records were displayed by the queried commands. The most recent 30 Event ID 5007 records documented multiple Defender configuration changes across 06–08 December 2026.

The evidence does not establish a malware infection, successful remediation, failed remediation, or malicious configuration tampering.

A key limitation is that Defender reported `SxS Passive Mode`, with real-time protection and several other protection properties disabled. The lab therefore evaluates available Defender telemetry rather than validating active real-time detection or prevention capability.

## Safety and scope

- No malware or suspicious payloads were downloaded or executed.
- No Defender protection settings were modified.
- No exclusions were added or removed.
- No security services or drivers were stopped.
- No remediation, quarantine, or isolation operation was performed.
- All investigation commands were intended for read-only collection.

## Related documentation

- [Investigation Notes](investigation-notes.md)
- [Troubleshooting Notes](troubleshooting-notes.md)
- [Timeline](timeline.md)
- [Concept](concept.md)
- [Lab Objectives](lab-objectives.md)
- [Lab Scenario](lab-scenario.md)
