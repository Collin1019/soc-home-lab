# SOC Home Lab: Wazuh + Sysmon + Atomic Red Team

A free, isolated home lab I built to practice the SOC analyst workflow: generate attacker behavior, find the evidence in a SIEM, spot detection gaps, write detection rules, and document the investigation.

**Status:** core lab complete, 3 techniques investigated. [TODO: update as you add more]

## Architecture

| Machine | Role | Lab IP |
| --- | --- | --- |
| Ubuntu Server (Wazuh server) | SIEM: Wazuh manager, indexer, dashboard, Filebeat | 192.168.56.10 |
| Windows Server 2022 Evaluation (Desktop Experience) | Victim endpoint: Sysmon + Wazuh agent + Atomic Red Team | 192.168.56.20 |
| My PC (host) | Runs VirtualBox, browses the Wazuh dashboard | 192.168.56.1 |

- Each VM has two adapters: **host-only** (192.168.56.0/24, private lab traffic) and **NAT** (internet for installs, switched off during testing).
- Agent logs travel from the Windows VM to the Wazuh server over the host-only network.

[TODO: add the architecture diagram image here, for example `![Lab architecture](screenshots/architecture.png)`]

## Tools and versions

| Tool | Version | Purpose |
| --- | --- | --- |
| VirtualBox | 7.2.x [TODO: exact version] | Hypervisor |
| Ubuntu Server | [TODO: exact version, e.g. 24.04 LTS] | Wazuh host |
| Wazuh (all-in-one) | 4.14.x [TODO: exact version] | SIEM and endpoint monitoring |
| Windows Server 2022 Evaluation | Desktop Experience | Victim endpoint |
| Sysmon + sysmon-modular config | [TODO: version] | Detailed endpoint telemetry tagged with MITRE ATT&CK IDs |
| Atomic Red Team (Invoke-AtomicRedTeam) | [TODO: version or date installed] | Attack simulation |

## What I built

1. Created an isolated VirtualBox lab network with a static IP plan.
2. Installed Wazuh with the official all-in-one installer and enrolled the Windows agent.
3. Installed Sysmon with the sysmon-modular configuration and forwarded its event log to Wazuh through the agent's `ossec.conf`.
4. Enabled raw-event archiving on the Wazuh server so I could search events that did not trigger an alert.
5. Ran Atomic Red Team and manual tests, investigated each in the dashboard, and wrote custom rules for the gaps I found.

## Investigations

| # | Technique | Report | Outcome |
| --- | --- | --- | --- |
| 1 | T1053.005 Scheduled Task | [report-01-scheduled-task-T1053-005.md](report-01-scheduled-task-T1053-005.md) | Detection gap found and closed with custom rule 100100 |
| 2 | T1136.001 Create Local Account | [report-02-local-account-T1136-001.md](report-02-local-account-T1136-001.md) | Detected by default Windows event; custom rule 100102 drafted |
| 3 | T1059.001 Encoded PowerShell | [report-03-encoded-powershell-T1059-001.md](report-03-encoded-powershell-T1059-001.md) | Built-in rule 92027 alerted; custom rule 100101 needed to chain under it |

## Custom detections

See [lab-detection-rules.xml](lab-detection-rules.xml).

| Rule ID | Technique | What it detects |
| --- | --- | --- |
| 100100 | T1053.005 | `schtasks /create` in a Sysmon process-creation event |
| 100101 | T1059.001 | PowerShell started with `-enc` / `-encodedcommand` |
| 100102 | T1136.001 | `net user ... /add` |

## Lessons learned

- **Wazuh only indexes events that match a rule.** The `schtasks /create` event reached the server but was invisible in the alerts index until I enabled archives, which showed a real detection gap.
- **Check the stored value before writing a regex.** Wazuh stores the command line with a backslash before the closing quote, so my first pattern never matched. `wazuh-logtest` against a real event's `full_log` is the fastest way to check a rule.
- **Rule order matters.** A custom rule under the same parent as a built-in rule may never run if the built-in rule matches first. Chaining under the built-in rule's ID (`if_sid`) fixed this for encoded PowerShell.
- **Snapshots and isolation.** I snapshot before each phase and run attack simulations on a host-only network with NAT off.

## Safety

All attack simulations run only inside this isolated lab VM. Do not run Atomic Red Team tests on a machine you care about.

## Next steps

- [TODO: e.g. Kali RDP brute force, Active Directory domain controller, Suricata network detection]
