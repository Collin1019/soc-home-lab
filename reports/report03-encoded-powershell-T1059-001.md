# Encoded PowerShell Detection – T1059.001

**Date:** 29 November 2026  
**Detection:** Wazuh rule 92027 / Custom rule 100101  
**Environment:** Isolated Windows Server lab

## 1. Summary

Executed an encoded PowerShell command on the lab Windows Server:

```powershell
powershell -enc dwBoAG8AYQBtAGkA
```

The Base64 payload decodes to `whoami` using UTF-16LE encoding. Wazuh's built-in rule 92027 detected the execution.

My initial custom rule (100101) did not trigger as expected. I modified it to use `if_sid` referencing rule 92027, allowing it to extend the existing detection.

## 2. Evidence

**Sysmon Event ID:** 1 (Process Creation)

- **Process:** `powershell.exe`
- **Command line:** `powershell -enc dwBoAG8AYQBtAGkA`
- **Decoded command:** `whoami`
- **Detection rule:** 92027
- **Custom rule:** 100101

### Raw Sysmon Event

### Raw Sysmon Event

**Event ID:** 1 – Process Creation

```json
{
  "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "Product": "Microsoft® Windows® Operating System",
  "Description": "Windows PowerShell",
  "ProcessGuid": "{e3b82725-039d-6b0c-ca01-000000001300}",
  "ProcessId": "5724",
  "ParentImage": "Not provided",
  "ParentProcessGuid": "{e3b82725-f249-6b0b-ae01-000000001300}",
  "ParentProcessId": "5228",
  "ParentCommandLine": "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\"",
  "CurrentDirectory": "C:\\Users\\Administrator\\",
  "User": "Not provided",
  "LogonGuid": "{e3b82725-f1b7-6b0b-959c-280000000000}",
  "LogonId": "0x289c95",
  "UtcTime": "2026-11-29 10:51:09.554"
}
```

### Wazuh Detection – Rule 92027

![Wazuh built-in rule 92027](../screenshots/t1059-rule-92027-alert.png)

### Wazuh Detection – Rule 100101

![Wazuh custom rule 100101](../screenshots/t1059-rule-100101-alert.png)

## 3. Detection Improvement

The initial custom rule was configured against the `sysmon_event1` group but did not generate the expected alert.

Investigation identified that the event was already being detected by built-in rule 92027. I changed the custom rule to use `if_sid` to establish a parent-child relationship with the existing detection.

### Custom Wazuh Rule

```xml
<rule id="100101" level="12">
  <if_sid>92027</if_sid>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)\bpowershell(?:\.exe)?\s+-(?:encodedcommand|enc|ec|e)(?:\s|$)</field>
  <description>Lab: PowerShell started with an encoded command on $(win.system.computer)</description>
  <mitre>
    <id>T1059.001</id>
  </mitre>
</rule>
```

The revised rule was tested using `wazuh-logtest`.

**Validation results:**

- Original detection: Rule 92027 matched.
- Custom detection: Rule 100101 matched (confirm using the Wazuh alert).
- Test payload: `powershell -enc dwBoAG8AYQBtAGkA`

## 4. MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1059.001 – PowerShell | Encoded PowerShell command execution |

## 5. Key Takeaways

- Identified an existing Wazuh detection before developing a custom rule.
- Used `if_sid` to extend the built-in detection.
- Analysed a Base64-encoded PowerShell command.
- Tested custom detection logic using `wazuh-logtest`.

**Limitation:** The custom rule depends on built-in rule 92027. Encoded PowerShell executions that do not match the parent rule will not trigger this custom detection.

## 6. References

- [MITRE ATT&CK – T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [Wazuh – Rules Syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Microsoft – about_PowerShell.exe](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe)