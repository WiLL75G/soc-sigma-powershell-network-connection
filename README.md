# SOC Detection Validation: PowerShell-Initiated Network Connection (Sigma Rule 1f21ec3f)

A syntactically perfect Sigma rule that could not fire, because the one event type it depends on was silently disabled on the endpoint. This validation finds that visibility gap by baselining first, closes it, verifies the rule then fires on a real download cradle, and characterizes a false-positive condition, the full detection-validation loop end to end.

## At a Glance

| Field | Detail |
| --- | --- |
| Work Type | Detection-engineering validation, upstream contribution |
| Rule under test | `net_connection_win_powershell_network_connection.yml` (ID 1f21ec3f) |
| Host | JAMES-VM, Windows 11, 192.168.64.17 |
| Telemetry | Sysmon Event ID 3 (Network Connection) |
| Primary Finding | Sysmon EID 3 disabled at baseline, rule could not fire |
| Secondary Finding | Legitimate Azure traffic outside `filter_main_msrange` fires FP |
| ATT&CK | T1059.001 |
| Upstream | Filed as SigmaHQ issue #6056 |

## What This Is

A detection-engineering validation, not a live incident. The objective was to verify, against real endpoint telemetry, whether the public SigmaHQ rule `net_connection_win_powershell_network_connection.yml` (rule ID `1f21ec3f-810d-4b0e-8045-322202e22b4b`) fires on the behaviour it claims to detect: a network connection initiated by `powershell.exe` or `pwsh.exe` to a remote host (MITRE ATT&CK T1059.001).

During validation, a baseline assessment revealed that Sysmon network connection logging (Event ID 3) was disabled, meaning the rule could not have fired at all. The gap was remediated, the sensor verified, and the rule then confirmed to fire on a benign PowerShell download cradle. A secondary finding surfaced: a legitimate administrative connection also triggered the rule because its destination fell outside the rule's `filter_main_msrange` exclusion block.

This is one entry in an upstream-contribution portfolio. The JAMES-VM endpoint and its Sysmon telemetry are the same home-lab backbone behind the `detection-engineering-labs` and `sentinel-soc-lab-setup` work; here that lab is turned on the SigmaHQ ruleset itself, filed as issue #6056.

## Executive Summary

The Sigma rule was confirmed to function as designed once endpoint visibility was correctly configured. The validation surfaced two outcomes of analytical value.

First, a visibility gap on the endpoint (network logging disabled) would have silently prevented detection in a production setting, reinforcing that detection rules are only as reliable as the underlying telemetry. Second, the rule's Microsoft IP exclusion list is narrow by design, and legitimate Azure-hosted traffic outside the listed ranges produces false positives. The rule author explicitly documents this as expected tuning work ("Additional filters are required. Adjust to your environment."). All test traffic used in this exercise was benign; no malicious activity occurred.

## Affected System

The system under test was a single isolated lab endpoint. No production systems were involved.

| Attribute | Value |
| --- | --- |
| Hostname | JAMES-VM |
| Role | Lab endpoint under test (UTM virtual machine) |
| Operating system | Windows 11 |
| Internal IP | 192.168.64.17 |
| Telemetry source | Sysmon (Microsoft-Windows-Sysmon/Operational) |
| Detection platform | Sigma rule evaluated against Sysmon Event ID 3 |

## Investigation Methodology

### Step 1: Baseline check for Sysmon Event ID 3

The first action was to confirm the endpoint was producing the telemetry the rule depends on. The rule keys exclusively off Sysmon Event ID 3 (Network Connection), which populates the `Image`, `Initiated`, `DestinationIp`, and `User` fields.

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 -FilterXPath "*[System[EventID=3]]"
```

The query returned no events.

![Baseline Event ID 3 query returns no events](screenshots/01_baseline_eventid3_missing.png)

**SOC Observations:** The absence of any Event ID 3 records indicated the rule could not fire on this endpoint regardless of activity. This is a visibility gap, captured before any change as the baseline state, and it is the entire finding in miniature: a rule cannot detect what the sensor never records.

### Step 2: Confirm Sysmon is running and the log channel exists

To distinguish a dead sensor from a configuration gap, the same query was run with the Event ID filter removed.

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5
```

The query returned five events, all Event ID 4 (Sysmon service state changed).

![Sysmon running but only logging Event ID 4](screenshots/02_baseline_only_eventid4.png)

**SOC Observations:** Sysmon was running and the log channel existed, but only service state-change events were present. This ruled out a dead sensor and pointed to a configuration-level cause, the distinction that decides whether you reinstall or reconfigure.

### Step 3: Inspect the active Sysmon configuration

The running configuration was printed (read-only, no changes made) to identify the root cause.

```powershell
sysmon -c
```

Output confirmed `Network connection: disabled`. The active config file was `C:\Windows\System32\sysmonconfig.xml` with config hash `SHA256=DC84AB61C8AB22CF8C1038FA054D89A865C07726F9D4ADF321A1463E7171C404`.

![Sysmon network connection logging disabled](screenshots/03_baseline_networkconnect_disabled.png)

**SOC Observations:** Root cause confirmed. The global network connection capture switch was disabled, overriding any NetworkConnect rules present in the config. Sysmon does not log Event ID 3 by default, so this is a common real-world misconfiguration, not a lab artifact.

### Step 4: Download a known-good community configuration

The SwiftOnSecurity sysmon-config was downloaded to a new filename to preserve the existing config until the replacement was verified.

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "C:\Windows\System32\sysmonconfig-swift.xml"
```

![Download SwiftOnSecurity config](screenshots/04_download_swift_config.png)

**SOC Observations:** The original config was deliberately left intact. Replacing a known state only after the new state is verified is standard change-management practice, and it means a failed swap leaves a working fallback in place.

### Step 5: Verify the downloaded configuration

The file size was checked and the config was searched for the NetworkConnect section before loading.

```powershell
Get-Item "C:\Windows\System32\sysmonconfig-swift.xml" | Select-Object Name, Length
Select-String -Path "C:\Windows\System32\sysmonconfig-swift.xml" -Pattern "NetworkConnect"
```

The file was 123,257 bytes and contained both an include and an exclude NetworkConnect block.

![Verify config size and NetworkConnect presence](screenshots/05_verify_swift_config_networkconnect.png)

**SOC Observations:** A healthy file size confirmed a complete download, not an error page saved as XML. The presence of include and exclude NetworkConnect blocks confirmed the config enables network logging with noise filtering.

### Step 6: Load the verified configuration

The new config was applied to the running Sysmon. This is a live hot-swap; no reinstall or reboot is required.

```powershell
sysmon -c "C:\Windows\System32\sysmonconfig-swift.xml"
```

Output confirmed the configuration validated and updated successfully.

![Load SwiftOnSecurity config](screenshots/06_load_swift_config.png)

**SOC Observations:** The schema version notice (config declared 4.50, binary at 4.91) is expected backward-compatible behaviour and did not block the update.

### Step 7: Confirm the gap is closed

The same `sysmon -c` command from Step 3 was re-run to confirm the change took effect.

```powershell
sysmon -c
```

Output now showed `Network connection: enabled`, and the config hash had changed to `SHA256=055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162`.

![Sysmon network connection logging enabled](screenshots/07_verify_networkconnect_enabled.png)

**SOC Observations:** The before/after on the same command, plus the changed config hash, provides cryptographic confirmation that the configuration was actually swapped, not merely claimed. A screenshot of a success message can be staged; a changed SHA256 cannot.

### Step 8: Generate a benign test connection

A harmless outbound connection was generated to confirm Event ID 3 would now be produced.

```powershell
Test-NetConnection -ComputerName "github.com" -Port 443
```

The connection succeeded (`TcpTestSucceeded : True`) to remote address 20.87.245.0.

![Generate benign test connection](screenshots/08_generate_test_connection.png)

**SOC Observations:** This connection was initiated by powershell.exe and would itself become relevant evidence for the secondary finding below.

### Step 9: Confirm Event ID 3 is now logging

The original baseline query from Step 1 was re-run.

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 -FilterXPath "*[System[EventID=3]]"
```

The query now returned Event ID 3 records.

![Event ID 3 now logging](screenshots/09_confirm_eventid3_logging.png)

**SOC Observations:** The identical query that failed at baseline now returns data. Re-running the exact baseline query, rather than a new one, is what makes this definitive proof that the gap is closed.

### Step 10: Confirm all rule-required fields are populated

The most recent Event ID 3 was expanded to confirm the four fields the rule depends on were present.

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 1 -FilterXPath "*[System[EventID=3]]" | Format-List
```

The event showed `Image` ending in `powershell.exe`, `Initiated: true`, a populated `DestinationIp`, and `User: JAMES-VM\william`.

![Event ID 3 full field detail](screenshots/10_eventid3_full_fields.png)

**SOC Observations:** All four fields the Sigma rule evaluates were populated, confirming the sensor produces telemetry compatible with the rule logic. Enabling the event is not enough; the event has to carry the fields the rule reads.

### Step 11: Detonate the PowerShell download cradle

A benign PowerShell download cradle was executed. The technique is identical to the malicious T1059.001 pattern; only the payload (a public README) is harmless.

```powershell
(New-Object System.Net.WebClient).DownloadString("https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/README.md")
```

The README content downloaded into memory and printed to the console.

![Detonate download cradle](screenshots/11a_detonate_download_cradle.png)

![Download cradle output continued](screenshots/11b_detonate_download_cradle_output.png)

**SOC Observations:** The cradle used System.Net.WebClient, the same .NET class real download cradles use, generating a powershell.exe outbound connection for the rule to evaluate. Testing with the real technique class, not an approximation, is what makes the true-positive result meaningful.

### Step 12: Confirm the rule fires on the cradle connection

The Event ID 3 generated by the cradle was retrieved and mapped against the rule logic field by field.

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3 -FilterXPath "*[System[EventID=3]]" | Format-List
```

The cradle connection went to `185.199.109.133` (GitHub Pages CDN, public address) from user `JAMES-VM\william`.

![Event ID 3 cradle connection detail](screenshots/12_eventid3_cradle_connection.png)

**SOC Observations:** This event satisfies the rule's selection and survives every exclusion filter, confirming a true-positive detection (full analysis below).

## Indicators (Benign Test Artifacts)

No malicious activity occurred during this exercise. The following are benign test indicators recorded for completeness and clearly labelled as such.

| Indicator | Type | Classification |
| --- | --- | --- |
| `(New-Object System.Net.WebClient).DownloadString(...)` | PowerShell command | Benign test cradle (technique demonstration only) |
| 185.199.109.133 | Destination IP | GitHub Pages CDN (benign; true-positive trigger) |
| 20.87.245.0 | Destination IP | Azure-hosted GitHub endpoint (benign; false-positive trigger) |
| powershell.exe | Process | Legitimate Windows binary used for test |

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Relevance |
| --- | --- | --- | --- |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | The behaviour class the Sigma rule detects; reproduced via a benign download cradle |

## Findings

Two findings resulted from this validation.

**Finding 1, primary.** The Sigma rule functions correctly. A PowerShell-initiated connection to a public, non-Microsoft destination from a non-SYSTEM user satisfies the rule's `selection` (`Image|endswith` powershell.exe, `Initiated: 'true'`) and survives all `filter_main_*` exclusions, so the condition `selection and not 1 of filter_main_*` evaluates true and the rule fires. The cradle connection to 185.199.109.133 is a confirmed true positive. Worth noting: GitHub CDN space such as 185.199.108.0/22 should not be whitelisted, as adversaries are known to abuse GitHub for payload hosting.

**Finding 2, secondary.** The benign administrative connection to 20.87.245.0 also fired the rule. This address is Azure-hosted, Microsoft-adjacent space, but falls outside the rule's `filter_main_msrange` block `20.184.0.0/13` (which covers 20.184.0.0 to 20.191.255.255). The rule's `falsepositives` section explicitly anticipates this, stating that additional filters are required and must be adjusted per environment. Microsoft publishes authoritative ranges via the weekly Azure IP Ranges and Service Tags file, but those ranges rotate frequently, making any static hardcoded list fragile over time.

## Response

No containment or eradication was required, as no malicious activity occurred. The operational response was remediation of the endpoint visibility gap by enabling Sysmon network connection logging, followed by verification that the detection rule fires as intended.

The secondary finding regarding the Microsoft range filter was documented for escalation to the rule maintainers as an evidenced question rather than a unilateral change, given the rule author's stated design intent. Raising it as a question respects that a mature rule's narrow filter may be deliberate; the maintainer, not the validator, decides the fix.

## The SOC Angle

The most important lesson here is that a detection rule is only as trustworthy as the telemetry beneath it.

The rule was syntactically valid and logically sound the entire time, yet it could not have fired, because the endpoint silently failed to produce the one event type the rule depends on. In a production SOC this is the most dangerous failure mode there is: a detection that exists on paper, reports green in the console, and generates zero coverage in practice. Nobody gets an alert saying "your alert isn't working."

Baselining first is what catches it. Validating detections against live telemetry, rather than assuming they work because the rule is well-written, is the entire difference between assumed coverage and proven coverage, and it is the discipline this whole validation portfolio is built on.

## Learning Outcome

- Sysmon does not log network connections (Event ID 3) by default; the global network capture switch must be enabled or the rule cannot fire.
- Baseline-first methodology surfaced the visibility gap before any change, making the remediation measurable via a before/after config hash.
- Sigma rule logic can be validated manually by mapping each captured event field against the rule's selection and filter blocks.
- Exclusion filters in detection rules are intentionally narrow and require environment-specific tuning; legitimate cloud traffic outside listed ranges produces false positives.
- The correct way to raise a detection-logic concern on a mature open-source project is an evidenced issue that respects the author's design intent, not an unsolicited logic-change pull request.

## Repository Structure

```
soc-sigma-powershell-network-connection/
├── README.md
└── screenshots/
    ├── 01_baseline_eventid3_missing.png
    ├── 02_baseline_only_eventid4.png
    ├── 03_baseline_networkconnect_disabled.png
    ├── 04_download_swift_config.png
    ├── 05_verify_swift_config_networkconnect.png
    ├── 06_load_swift_config.png
    ├── 07_verify_networkconnect_enabled.png
    ├── 08_generate_test_connection.png
    ├── 09_confirm_eventid3_logging.png
    ├── 10_eventid3_full_fields.png
    ├── 11a_detonate_download_cradle.png
    ├── 11b_detonate_download_cradle_output.png
    └── 12_eventid3_cradle_connection.png
```

## Conclusion

The SigmaHQ rule for PowerShell-initiated network connections was validated end to end against live Sysmon telemetry. A pre-existing endpoint visibility gap was discovered, remediated, and verified, and the rule was then confirmed to produce a true-positive detection on a benign download cradle. A secondary false-positive condition was identified and documented for evidenced escalation to the maintainers. The exercise demonstrates a complete detection-validation workflow grounded in baseline-first methodology and field-level rule analysis, and reinforces that proven coverage requires validating detections against real telemetry rather than assuming rules work as written.
