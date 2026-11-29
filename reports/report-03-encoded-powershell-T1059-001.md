# Incident report: Encoded PowerShell command (T1059.001)

**Date:** 2026-11-23 (lab time)  **Severity:** High (simulated; common attacker obfuscation)

## Summary

`powershell -enc dwBoAG8AYQBtAGkA` was run on the lab Windows Server. The encoded string is the harmless command `whoami`. Wazuh already had a built-in rule (92027) that alerted on it, but my first custom rule (100101) never fired because the built-in rule matched first.

## Timeline

| Time | Event | Source |
| --- | --- | --- |
| 21:51:46 | `powershell -enc dwBoAG8AYQBtAGkA` executed | Sysmon Event 1 |
| 21:51:46 | Wazuh built-in alert for the event | rule.id 92027, groups `sysmon`, `sysmon_eid1_detections`, `windows` |
| 22:02:33 | Custom rule 100101 fired after chaining under 92027 [TODO: confirm] | Wazuh alert, rule.id 100101 |

## Evidence

- The Sysmon Event 1 command line contains `-enc` followed by a base64 string.
- Decoding the string (UTF-16LE base64) gives `whoami`. In a real incident, decode every encoded command to see what the attacker ran.
- The alert's `rule.groups` showed `sysmon_eid1_detections`, a built-in group. I recorded the rule ID from the alert (92027).


![Lab architecture](screenshots/architecture.png)

  ![Rule 92027 alert](screenshots/t1059-rule-92027-alert.png)
  ![Rule 100101 alert](screenshots/t1059-rule-100101-alert.png)

## MITRE ATT&CK mapping

| Tactic | Technique ID | Evidence |
| --- | --- | --- |
| Execution | T1059.001 Command and Scripting Interpreter: PowerShell | `powershell.exe` with `-enc` and a base64 string |

## Impact and scope

Simulated activity in an isolated lab. Encoded PowerShell is common in real intrusions because it hides the command from casual inspection. Scoping questions: what does the decoded command do, what spawned PowerShell, and did it make network connections or drop files?

## Recommended response

1. Decode the base64 payload and review what it does.
2. Review the parent process and the user session.
3. Search for child processes, network connections (Sysmon Event 3) and file writes (Event 11) from the same PowerShell process.
4. Isolate the host if the payload is malicious.

## Detection improvement

My first version attached to the group `sysmon_event1`, and it never fired. Wazuh evaluates sibling rules in order and stops at the first match, so the built-in rule **92027** matched first and my rule was never checked. Fix: attach the custom rule to the built-in rule's ID so it runs as a follow-on.

```xml
<rule id="100101" level="12">
  <if_sid>92027</if_sid>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)powershell\S*\s+-(e|ec|enc|encodedcommand)\s</field>
  <description>Lab: PowerShell started with an encoded command on $(win.system.computer)</description>
  <mitre>
    <id>T1059.001</id>
  </mitre>
</rule>
```

**Key lesson:** when a built-in alert already exists, find its `rule.id` in the alert and chain under it with `if_sid`, rather than competing with it. I identified the built-in rule by reading `rule.id` and `rule.groups` on the alert in the dashboard, then tested with `wazuh-logtest`.

**Known limitations:** the rule only runs when 92027 fires, so encoded commands that 92027 misses are not covered. [TODO: state whether 100101 fired and adjust]
