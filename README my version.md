# Lab-05-Microsoft-Defender-Threat-Detection-and-Alert-Investigation
## Overview
### 1. Introduction

Endpoint protection is not limited to installing antivirus software or checking whether a security service is running. A security analyst must also understand how endpoint security products record detections, report response actions, and expose configuration changes.

Microsoft Defender provides PowerShell cmdlets and Windows event logs that can be used to examine its status and available security telemetry.

In this lab, the focus is on investigating that telemetry rather than generating a malware detection.

The central question is:

**What can we establish from the Defender records available on an endpoint, and what remains unknown?**

### 2. Understanding the detection and response process

A typical endpoint threat investigation considers several distinct stages.

#### Stage 1 – Threat detection

A security product identifies an item or activity that matches its detection criteria.

For an analyst, the relevant questions include:

- What was detected?
- What threat name or identifier was reported?
- Which file or resource was involved?
- When was the detection recorded?
- What detection context is available?

In the Defender Operational log, Event ID 1116 is associated with malware or potentially unwanted software detection.

#### Stage 2 – Response or remediation

After a detection, the security product may take an action based on its configuration and capabilities.

Examples of response actions include taking action on a file or otherwise handling a detected threat.

Event ID 1117 records a Defender threat action.

A detection event and a response event are not interchangeable. The presence of a detection does not, by itself, prove that remediation succeeded.

#### Stage 3 – Remediation failure

A response action may fail or encounter a critical failure.

The relevant Defender Operational event IDs examined in this lab are:

- Event ID 1118 – action failure.
- Event ID 1119 – critical action failure.

An analyst should investigate the full event message and available context rather than assuming that the endpoint is compromised solely because an action-failure event exists.

#### Stage 4 – Configuration changes

Security configuration changes can affect how a security product operates.

Event ID 5007 records Microsoft Defender configuration changes.

An analyst should establish:

- Which configuration path changed?
- What was the previous value?
- What is the new value?
- When did the change occur?
- Is there evidence identifying the initiating process or user?
- Is the change consistent with expected system activity?

A configuration-change event is an investigation lead. It is not automatically evidence of malicious tampering.

### 3. Defender PowerShell and event-log investigation

This lab uses two complementary sources of information.

#### Defender PowerShell cmdlets

`Get-MpComputerStatus` retrieves information about Defender's reported protection state, operating mode, and signatures.

`Get-MpThreatDetection` retrieves available Defender threat-detection records.

These commands provide a useful starting point, but their output must be interpreted in the context of the endpoint's operating mode and configuration.

#### Windows Defender Operational event log

The log used in this lab is:

```text
Microsoft-Windows-Windows Defender/Operational
```

The investigation queries selected event IDs to review detection, response, failure, and configuration-change records.

Event records provide timestamps and messages that can help reconstruct what the product reported.

### 4. Important distinction: Detection versus protection state

A security service can be present and running without every protection capability being active.

For example, the Lab 05 endpoint reported:

```text
AMServiceEnabled          : True
AMRunningMode             : SxS Passive Mode
AntivirusEnabled          : True
RealTimeProtectionEnabled : False
BehaviorMonitorEnabled    : False
IoavProtectionEnabled     : False
NISEnabled                : False
```

These values must be read together.

The presence of a service or a `True` status property does not establish that every protection component is actively providing prevention or detection.

The operating mode and individual protection properties are important investigation context.

### 5. Understanding Event ID 5007

Event ID 5007 records a Defender configuration change.

The event message commonly includes an old value and a new value.

For example, the Lab 05 collection included changes to:

```text
HKLM\SOFTWARE\Microsoft\Windows Defender\UX Configuration\ToastOrSsoTrigger
```

It also recorded changes involving:

```text
HKLM\SOFTWARE\Microsoft\Windows Defender\CoreService\WdConfigHash
```

and entries beneath:

```text
HKLM\SOFTWARE\Microsoft\Windows Defender\Features\EcsConfigs
HKLM\SOFTWARE\Microsoft\Windows Defender\Features\Controls
```

The analyst should preserve the configuration path and old/new values.

However, an unfamiliar configuration path or hexadecimal value does not automatically indicate malicious activity. Internal configuration values should not be assigned a security meaning without documentation and corroborating evidence.

### 6. Correlation and timeline analysis

Event correlation means examining multiple records to determine whether they describe related activity.

A useful investigation may compare:

- Detection timestamps.
- Response-action timestamps.
- Remediation-failure timestamps.
- Configuration-change timestamps.
- Relevant process and account activity.
- The endpoint's protection state at the time.

Events occurring close together are not necessarily related.

Correlation should be based on available identifiers, timestamps, event content, and supporting telemetry—not proximity alone.

The timeline created in this lab combines the selected Defender event categories. Because no detection or response records were displayed, the resulting timeline contains the returned Event ID 5007 records only.

### 7. Evidence versus interpretation

An important discipline in security investigations is to separate observed facts from conclusions.

| Evidence | Appropriate interpretation |
|---|---|
| Event ID 1116 returned | Defender recorded a detection event |
| Event ID 1117 returned | Defender recorded a threat action |
| Event ID 1118 or 1119 returned | Defender recorded an action failure |
| Event ID 5007 returned | Defender recorded a configuration change |
| No matching event returned | The query did not return a matching record |
| Defender reports passive mode | The operating mode must be considered when interpreting protection capability |

A record may establish that an event occurred without establishing why it happened or who caused it.

Likewise, no returned event does not prove that the associated activity never occurred.

### 8. Why passive mode matters

The Lab 05 endpoint reported `SxS Passive Mode`, with real-time protection and several other protection properties reported as `False`.

This changes how the investigation should be interpreted.

A lack of returned detections cannot be used to claim that active Defender prevention or detection successfully inspected and blocked all threats.

The correct approach is to document the protection state and describe the available telemetry without making unsupported claims about active protection capability.

### 9. Key takeaways

- Detection, response, remediation failure, and configuration change are different event categories.
- Event ID 1116 and Event ID 1117 represent different stages of a threat-handling process.
- Event IDs 1118 and 1119 provide information about action failures.
- Event ID 5007 is useful for investigating Defender configuration changes.
- A configuration-change event does not automatically indicate compromise.
- Defender's operating mode and protection properties must be considered before interpreting missing detections.
- Event correlation requires supporting evidence.
- An analyst must distinguish confirmed observations, plausible explanations, and unknowns.

### 10. Lab conclusion

Microsoft Defender investigation requires more than checking for threat names or alerts. It involves understanding the protection state, reviewing the event records available, examining configuration changes, and determining what the evidence can actually support.

The Lab 05 investigation demonstrated how to collect and organize this information using PowerShell while preserving the distinction between an observed event and an inferred cause.

This lab examines Microsoft Defender threat-detection and response telemetry using PowerShell and the Windows Defender Operational event log.

The investigation focuses on identifying available threat-detection records, reviewing remediation-related events, examining configuration-change events, and building a chronological view of the collected Defender telemetry.

The lab follows a read-only approach. No malware was executed, no protection settings were changed, and no exclusions or security controls were modified.


## Lab Objectives

### Primary objective

Develop a practical understanding of how to investigate Microsoft Defender threat-detection, response, remediation-failure, and configuration-change telemetry using PowerShell and the Windows Defender Operational event log.

### Technical objectives

By completing this lab, the learner should be able to:

1. **Establish endpoint context**
   - Identify the hostname, user context, PowerShell version, and collection time.
   - Record the endpoint's current Defender operating mode.

2. **Evaluate Defender protection status**
   - Use `Get-MpComputerStatus`.
   - Examine real-time protection, behavior monitoring, IOAV protection, network inspection, tamper protection, and signature information.
   - Distinguish service availability from active protection capability.

3. **Retrieve threat-detection records**
   - Use `Get-MpThreatDetection`.
   - Query Event ID 1116.
   - Identify what information a detection record can provide.
   - Document a no-record result accurately.

4. **Examine threat-response telemetry**
   - Query Event ID 1117.
   - Understand why a detection record and a response-action record must be evaluated separately.
   - Avoid assuming that a detection automatically resulted in successful remediation.

5. **Investigate remediation failures**
   - Query Event IDs 1118 and 1119.
   - Distinguish a recorded action failure from a confirmed security compromise.
   - Identify the event details needed for further investigation.

6. **Review configuration-change events**
   - Query Event ID 5007.
   - Extract configuration paths, timestamps, and old/new values.
   - Recognize unfamiliar internal configuration entries without automatically classifying them as malicious.

7. **Develop timeline-analysis skills**
   - Combine selected event categories into a chronological sequence.
   - Identify which event categories are represented.
   - Recognize the limitations of a timeline built from only selected event sources.

8. **Maintain evidence quality**
   - Save command output to organized evidence, log, and analysis directories.
   - Preserve event messages and timestamps.
   - Distinguish an empty query result from an actual query failure.

### Analytical objectives

The learner should be able to answer the following questions using collected evidence:

- What operating mode did Defender report?
- Which protection properties were enabled or disabled?
- Were threat-detection records returned?
- Were threat-action records returned?
- Were remediation-failure records returned?
- What Defender configuration changes were recorded?
- What can be confirmed about those configuration changes?
- Which details remain unknown?
- How does passive mode affect the interpretation of missing detection records?

### Investigation discipline

Throughout the lab, maintain the following standards:

- Do not treat the absence of an event as proof that an activity never happened.
- Do not treat a configuration change as proof of malicious tampering.
- Do not claim successful detection or remediation without supporting records.
- Do not infer the meaning of undocumented internal configuration values.
- Do not attribute an event to a user or process unless supporting evidence identifies it.
- Separate confirmed observations from assumptions and unresolved questions.

### Expected learning outcome

On completion, the learner should be able to conduct a structured, read-only review of Microsoft Defender telemetry, explain the difference between detection and response records, investigate configuration-change events, and produce an evidence-based endpoint investigation summary.

## Lab Scenario

### Scenario: Reviewing Microsoft Defender Detection and Configuration Telemetry

You are working as a SOC analyst responsible for reviewing endpoint security telemetry from a Windows workstation.

During a routine security review, you are asked to establish whether Microsoft Defender has recorded any threat detections or response actions and whether recent configuration changes require further investigation.

The endpoint is `DESKTOP-9MMM37V`, running Windows 11 Pro. Previous endpoint reviews showed that Defender was operating in passive mode. Your task is to verify its current state rather than assume that its protection capabilities have changed.

### Investigation context

You begin by collecting the endpoint's system information and Microsoft Defender protection status.

The current status reports `SxS Passive Mode`. Real-time protection, behavior monitoring, IOAV protection, and network inspection are reported as disabled. Tamper protection is reported as enabled.

You then inspect the available Defender threat-detection records and query the Windows Defender Operational log for detection and response-related events.

No records are displayed by the threat-detection query or the queries for Event IDs 1116, 1117, 1118, and 1119.

However, the latest 30 Event ID 5007 records show multiple configuration changes across 06–08 December 2026. The events include changes to `ToastOrSsoTrigger`, `WdConfigHash`, ECS configuration entries, and internal control entries.

These records attract your attention because configuration changes can be relevant during an endpoint security investigation. However, the event messages do not establish who or what initiated the changes.

### Your assignment

As the assigned SOC analyst, you must determine:

1. What protection mode and protection status did Defender report during collection?
2. Did the available records show a threat detection?
3. Did the available records show a response or remediation action?
4. Were any remediation failures recorded by the queried event categories?
5. What configuration changes were documented by Event ID 5007?
6. Can the available evidence establish whether those changes were expected or malicious?
7. What additional evidence would be required to identify the initiating process, user, and operational context?

### Investigation constraints

The investigation must remain read-only.

You must not:

- Download or execute malware.
- Disable or weaken Defender.
- Modify Defender preferences.
- Add, remove, or change antivirus exclusions.
- Stop security services or drivers.
- Perform quarantine, remediation, or isolation actions.

Your conclusions must be based on the records actually collected.

### Expected analyst approach

Treat the lack of returned threat-detection and response records as a collection finding, not proof that the endpoint has never experienced a threat.

Treat the Event ID 5007 records as configuration-change evidence. Preserve their timestamps and old/new values, but do not label them malicious without corroborating evidence.

Consider Defender's passive operating mode when explaining why the absence of detection records cannot establish that active real-time protection was functioning successfully.

### Expected outcome

Produce an investigation summary that clearly separates:

- Confirmed Defender protection-state observations.
- Threat-detection and response records returned by the queries.
- Configuration changes recorded in the event log.
- Findings that require further validation.
- Limitations that affect the strength of the conclusions.

The purpose of the exercise is not to declare the endpoint compromised or clean. It is to demonstrate how a SOC analyst evaluates endpoint security telemetry carefully, preserves evidence, and avoids conclusions that the available data cannot support.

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

