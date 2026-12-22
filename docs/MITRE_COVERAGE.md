# MITRE ATT&CK Coverage

| Tactic | Technique | Rule | Status |
|---|---|---|---|
| Execution / Defense Evasion | T1059.001, T1027 | rules/windows/proc_creation_win_powershell_encoded_command.yml | experimental |
| Initial Access | T1190 | rules/web/web_cve_2026_109618_php2shell_exploit_attempt.yml (CVE-2026-109618) | test |
| Initial Access | T1190 | rules/web/web_cve_2026_109618_php2shell_upload_progress_body.yml (CVE-2026-109618) | experimental |
| Execution / Discovery | T1190, T1082 | rules/web/web_cve_2026_109618_php2shell_success_marker.yml (CVE-2026-109618) | experimental |
| Discovery | T1580, T1526 | rules/cloud/aws_artex_permission_probe_burst.yml (ARTEX) | experimental |
| Persistence / Privilege Escalation | T1098.001, T1098.003 | rules/cloud/azure_artex_app_credential_and_role_grant.yml (ARTEX) | experimental |
| Credential Access / Initial Access | T1110, T1078.004 | rules/cloud/azure_artex_service_principal_secret_guessing.yml (ARTEX) | experimental |
| Persistence | T1505.003 | rules/linux/file_event_lnx_artex_database_script_write.yml (ARTEX) | experimental |
| Persistence | T1505.003 | rules/linux/file_event_lnx_artex_web_script_write.yml (ARTEX) | experimental |
| Credential Access | T1552.001, T1552.004, T1003.008 | rules/linux/proc_creation_lnx_artex_secret_file_sweep.yml (ARTEX) | experimental |
| Command and Control / Exfiltration | T1102, T1105, T1567 | rules/linux/proc_creation_lnx_artex_web_service_callback.yml (ARTEX) | experimental |
| Execution / Persistence | T1059.004, T1505.003 | rules/linux/proc_creation_lnx_artex_web_service_command_burst.yml (ARTEX) | experimental |
| Reconnaissance | T1595.002 | rules/web/web_artex_default_tooling.yml (ARTEX) | experimental |
| Reconnaissance / Initial Access | T1595.003, T1190 | rules/web/web_artex_llm_gateway_probe.yml (ARTEX) | experimental |
| Reconnaissance | T1595.002, T1595.003 | rules/web/web_artex_path_sweep_burst.yml (ARTEX) | experimental |
| Reconnaissance | T1595.003, T1594 | rules/web/web_artex_recon_marker_sequence.yml (ARTEX) | experimental |
| Command and Control | T1105 | rules/windows/file_event_win_artex_default_artifacts.yml (ARTEX) | experimental |
| Persistence | T1505.003 | rules/windows/file_event_win_artex_web_script_write.yml (ARTEX) | experimental |
| Lateral Movement | T1021.006 | rules/windows/net_connection_win_artex_winrm_fanout.yml (ARTEX) | experimental |
| Execution / Persistence | T1059.001, T1059.003, T1505.003 | rules/windows/proc_creation_win_artex_web_service_command_burst.yml (ARTEX) | experimental |
| Credential Access | T1558.003 | rules/windows/win_security_artex_kerberoasting_burst.yml (ARTEX) | experimental |

Tip: generate an ATT&CK Navigator layer from rule tags with `sigma2attack` (from pySigma tooling) and import it at https://mitre-attack.github.io/attack-navigator/.
