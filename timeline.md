
# Lab 05 – Investigation Timeline

## 1. Lab details

| Field | Details |
|---|---|
| Lab | Lab 05 – Microsoft Defender Threat Detection and Alert Investigation |
| Host | `DESKTOP-9MMM37V` |
| Date | 08 December 2026 |
| PowerShell | 7.7.0 |
| Event log | `Microsoft-Windows-Windows Defender/Operational` |

This timeline separates the sequence of investigation activities from the timestamps of the Defender events retrieved during collection.

## 2. Investigation activity sequence

| Sequence | Activity | Result |
|---|---|---|
| 1 | Created the Lab 05 directory structure | `evidence`, `logs`, `analysis`, and `reports` created |
| 2 | Captured system information | Host, username, PowerShell version, and collection time recorded |
| 3 | Queried Defender protection status | Defender reported `SxS Passive Mode` |
| 4 | Saved protection status | Evidence file written |
| 5 | Queried `Get-MpThreatDetection` | No records displayed |
| 6 | Saved threat-detection query output | Evidence file written |
| 7 | Checked Defender Operational log | Log enabled; 3,291 records reported |
| 8 | Queried Event ID 1116 | No records displayed |
| 9 | Queried Event ID 1117 | No records displayed |
| 10 | Queried Event IDs 1118 and 1119 | No records displayed |
| 11 | Queried Event ID 5007 | Latest 30 records returned |
| 12 | Saved Event ID 5007 output | Log evidence file written |
| 13 | Combined the queried event collections | Timeline contained the 30 returned Event ID 5007 records |

The system information file recorded the collection time as:

`2026-12-08 06:55:02`

Individual execution timestamps for the other PowerShell queries were not separately recorded.

## 3. Defender Event ID 5007 timeline

The latest 30 Event ID 5007 records returned by the query covered the period from 06 December to 08 December 2026.

The events are listed below in chronological order.

### 06 December 2026

| Time | Configuration observation |
|---|---|
| 15:37:56 | `ToastOrSsoTrigger` changed from `0x1` to `0x0` |
| 15:58:19 | `WdConfigHash` changed from `0x4B26CB7B` to `0xEACBD941` |
| 19:32:21 | `ToastOrSsoTrigger` changed from `0x0` to `0x1` |
| 20:45:01 | `ToastOrSsoTrigger` changed from `0x1` to `0x0` |
| 21:29:19 | `ToastOrSsoTrigger` changed from `0x0` to `0x1` |

### 07 December 2026

| Time | Configuration observation |
|---|---|
| 06:34:41 | `ToastOrSsoTrigger` changed from `0x1` to `0x0` |
| 06:54:28 | `WdConfigHash` changed from `0xEACBD941` to `0x5045EA01` |
| 08:34:36 | `ToastOrSsoTrigger` changed from `0x0` to `0x1` |
| 09:58:18 | `ToastOrSsoTrigger` changed from `0x1` to `0x0` |
| 10:35:25 | `WdConfigHash` changed from `0x5045EA01` to `0x59C84646` |
| 14:21:20 | `ToastOrSsoTrigger` changed from `0x0` to `0x1` |
| 15:33:02 | `ToastOrSsoTrigger` changed from `0x1` to `0x0` |
| 19:20:30 | `ToastOrSsoTrigger` changed from `0x0` to `0x1` |
| 20:10:31 | `ToastOrSsoTrigger` changed from `0x1` to `0x0` |
| 21:17:01 | `ToastOrSsoTrigger` changed from `0x0` to `0x1` |

### 08 December 2026

| Time | Configuration observation |
|---|---|
| 06:05:32 | `ToastOrSsoTrigger` changed from `0x1` to `0x0` |
| 06:12:53 | Four `Features\EcsConfigs\MpFc_Kernel_*` entries were recorded with value `0x0`; the ECS `ETag\Tag` value also changed |
| 06:12:54 | `WdConfigHash` changed from `0x59C84646` to `0x3CAF7D00`; seven `Features\Controls` entries were also recorded |
| 06:21:45 | `WdConfigHash` changed from `0x3CAF7D00` to `0x27CC5C7A` |

The seven `Features\Controls` entries recorded at 06:12:54 were:

| Entry | New value |
|---|---|
| `381` | `0x1` |
| `_40` | `0x0` |
| `_39` | `0x0` |
| `282` | `0x1` |
| `_37` | `0x0` |
| `203` | `0x1` |
| `_38` | `0x0` |

The four ECS configuration entries were:

- `MpFc_Kernel_FailClosedLoopbackRenameSymlink`
- `MpFc_Kernel_AnchorRenameParentOfTarget`
- `MpFc_Kernel_CheckRenameLinkDestinationSymLink`
- `MpFc_Kernel_SwapLoopbackRenameParentOfTarget`

The event at 06:12:53 also recorded a change to:

`Features\EcsConfigs\ETag\Tag`

The old and new ETag strings were present in the original event output and preserved in the Event ID 5007 log file.

## 4. Detection and response event results

| Event category | Event ID | Collection result |
|---|---:|---|
| Threat detection | 1116 | No records displayed |
| Threat action | 1117 | No records displayed |
| Action failure | 1118 | No records displayed |
| Critical action failure | 1119 | No records displayed |
| Configuration change | 5007 | Latest 30 records returned |

`Get-MpThreatDetection` also returned no displayed records.

The consolidated timeline therefore contained only the 30 Event ID 5007 records. No detection-to-response sequence was established.

## 5. Protection-state observation

During the 08 December collection, Defender reported:

- `AMRunningMode`: `SxS Passive Mode`
- `RealTimeProtectionEnabled`: `False`
- `BehaviorMonitorEnabled`: `False`
- `IoavProtectionEnabled`: `False`
- `NISEnabled`: `False`
- `IsTamperProtected`: `True`

This protection state is important context when evaluating the lack of returned detection and response events.

## 6. Timeline interpretation

The returned records establish that multiple Defender configuration changes were logged between 06 and 08 December 2026.

They do not establish the cause of those changes, the process or user responsible, or whether the changes were malicious.

The recurring `ToastOrSsoTrigger` transitions and changes to `WdConfigHash`, ECS configuration, and control entries should be treated as observations requiring further context.

No malware detection, remediation action, or remediation failure was established by this collection.

## 7. Timeline evidence

```text
evidence/
├── system-information.txt
└── defender-protection-status.txt

logs/
├── threat-detection-events-1116.txt
├── threat-action-events-1117.txt
├── remediation-failure-events.txt
└── defender-configuration-events-5007.txt

analysis/
└── defender-event-timeline.txt
```

The event timestamps above are from the returned Defender event records. The activity sequence records the order in which the lab commands were executed, not separately measured execution times.
