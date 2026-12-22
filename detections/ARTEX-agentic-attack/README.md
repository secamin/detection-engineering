# ARTEX — Agentic AI Attack Framework

**Behaviour-first detection of AI agents that run reconnaissance, exploitation and post-exploitation at machine speed**

> [!CAUTION]
> **Lab-developed content — tune before production use.**
> The Sigma rules were tested offline with synthetic events (see [`tests/`](../../tests/)). The native SIEM queries
> have not been run in a live tenant. Before deploying, adjust index names, log sources, field names and thresholds
> to your environment. Provided as-is, for defensive use only, without warranty.

| | |
|---|---|
| Threat | ARTEX, an open-source multi-agent AI penetration testing framework abused by several threat actors |
| Type | Attack framework, not a vulnerability: there is no CVE and no single patch |
| Severity | **High** |
| Timeline | Released July 2026; public repository taken offline 8 October 2026; modified forks still circulate |
| Reported use | Theft of AI provider keys, web exploitation, cloud and identity compromise |
| Related tools | CyberStrikeAI, AntiFox and other forks; the Section A detections apply to them too |
| Log sources | Web/WAF, endpoint process and file events, Windows Security, Entra ID, AWS CloudTrail, firewall/NDR |

## What it is
A planner agent splits a goal into tasks. Worker agents run a real shell and common tools (nmap, curl, sqlmap, hydra,
nuclei, a headless browser), read the output and choose the next step. The techniques are not new. What changes is the
speed, the number of variations and the persistence after a block.

## Detection approach
User-Agents, source IPs and file names are chosen by the operator or by the agent at run time, so they are weak evidence.
Primary logic uses what an agent has to do whatever its configuration:

- request many different paths and collect many errors in a very short time;
- run many **different** commands from a web or database process, because each step depends on the last output;
- write script files repeatedly until a web shell works;
- look for several **types** of secret within minutes;
- test harvested credentials until one is accepted;
- cross several ATT&CK tactics on one host or account in minutes (**A15, the strongest signal**).

Default ARTEX strings are kept in Section B. They raise confidence and help scoping. **No hit in Section B does not
mean that ARTEX is absent.**

## Detection content in this repo
| ID | Behaviour | ATT&CK | Sigma | Splunk | Sentinel | Cortex XDR | QRadar | ArcSight |
|---|---|---|---|---|---|---|---|---|
| A1 | Machine-speed path sweep | T1595.002, T1595.003 | [rule](../../rules/web/web_artex_path_sweep_burst.yml) | ✔ | ✔ | – | ✔ | ✔ |
| A2 | Source map + config + API docs harvesting | T1595.003, T1594 | [rule](../../rules/web/web_artex_recon_marker_sequence.yml) | ✔ | ✔ | – | – | – |
| A3 | User-Agent rotation from one source | T1595.002 | – | ✔ | ✔ | – | – | – |
| A4 | LLM gateway endpoint enumeration | T1595.003, T1190 | [rule](../../rules/web/web_artex_llm_gateway_probe.yml) | ✔ | ✔ | – | ✔ | ✔ |
| A5 | Command burst from web/DB service | T1059, T1505.003 | [Linux](../../rules/linux/proc_creation_lnx_artex_web_service_command_burst.yml), [Windows](../../rules/windows/proc_creation_win_artex_web_service_command_burst.yml) | ✔ | ✔ | ✔ | ✔ | ✔ |
| A6 | Web shell write and retry | T1505.003 | [Linux](../../rules/linux/file_event_lnx_artex_web_script_write.yml), [Linux DB](../../rules/linux/file_event_lnx_artex_database_script_write.yml), [Windows](../../rules/windows/file_event_win_artex_web_script_write.yml) | ✔ | ✔ | ✔ | ✔ | ✔ |
| A7 | Secret-file sweep | T1552.001, T1552.004, T1003.008 | [Linux](../../rules/linux/proc_creation_lnx_artex_secret_file_sweep.yml) | ✔ | ✔ | ✔ | – | – |
| A8 | Callback / tunnel service from a server process | T1102, T1105, T1567 | [Linux](../../rules/linux/proc_creation_lnx_artex_web_service_callback.yml) | ✔ | ✔ | ✔ | ✔ | ✔ |
| A9 | Password spray, then success | T1110.003 | – | ✔ | ✔ | – | ✔ | ✔ |
| A10 | Service principal secret guessing | T1110, T1078.004 | [rule](../../rules/cloud/azure_artex_service_principal_secret_guessing.yml) | ✔ | ✔ | – | – | – |
| A11 | Application adds credential and grants role | T1098.001, T1098.003 | [rule](../../rules/cloud/azure_artex_app_credential_and_role_grant.yml) | ✔ | ✔ | – | – | – |
| A12 | AWS permission probing | T1580, T1526 | [rule](../../rules/cloud/aws_artex_permission_probe_burst.yml) | ✔ | ✔ | – | – | – |
| A13 | Kerberoasting burst | T1558.003 | [rule](../../rules/windows/win_security_artex_kerberoasting_burst.yml) | ✔ | ✔ | ✔ | ✔ | ✔ |
| A14 | WinRM fan-out | T1021.006 | [rule](../../rules/windows/net_connection_win_artex_winrm_fanout.yml) | ✔ | ✔ | ✔ | ✔ | ✔ |
| **A15** | **3+ detections over 3+ tactics on one entity in 15 min** | multiple | – | ✔ | ✔ | – | CRE | ✔ |
| B1–B3 | Default ARTEX indicators | – | [web](../../rules/web/web_artex_default_tooling.yml), [Windows files](../../rules/windows/file_event_win_artex_default_artifacts.yml) | ✔ | ✔ | B3 | B1, B2 | ✔ |

Files: [`splunk.spl`](splunk.spl) · [`sentinel.kql`](sentinel.kql) · [`cortex_xdr.xql`](cortex_xdr.xql) · [`qradar.aql`](qradar.aql) · [`arcsight.txt`](arcsight.txt)

## Thresholds
| ID | Starting value | Origin |
|---|---|---|
| A1 | 100 paths and 50 client errors per minute (Sigma, QRadar, ArcSight: 50 different failed paths) | Microsoft hunt; simplified for the others |
| A3 | 3 User-Agent families, 20 requests per minute, in 3 different minutes | ThreatDefence hunt |
| A5 | 5 different commands in 10 minutes | ThreatDefence hunt (Microsoft uses 10 in 5 minutes) |
| A6 | 3 files in 10 minutes, or any write by a database process | Microsoft hunt |
| A7 | 3 secret types in 10 minutes | Microsoft hunt |
| A9 | 100 failures over 20 users | ThreatDefence hunt |
| A12 | 5 different actions in 5 minutes (SIEM queries also need 10 calls) | ThreatDefence hunt |
| A13, A14 | 10 services / 10 hosts in 10 minutes | ThreatDefence hunt |
| A15 | 3 detections, 3 tactics, 15 minutes | ThreatDefence hunt |
| A2, A4 | 3 marker types / 3 endpoints in 10 minutes | Set in this repo, no published baseline |

These are starting points. Run each query over 14–30 days of your own data before you enable alerting.

## IOC quick reference
| Indicator | Value | Where | Attacker can change? |
|---|---|---|---|
| User-Agent | `artex-enrich/*`, `artex-pentest/*`, `artex-readonly/*`, `artex-selfupdate`, `Mozilla/5.0 (ARTEX)` | HTTP request | Yes |
| User-Agent | `norma/*` (web-fetch library), `spa-api-recon`, `scopeweaver` | HTTP request | Yes |
| Header | `X-ARTX-KEY` (web shell access) | HTTP request | Yes |
| Task ID | `artex-i` + number in file, account or token names | Endpoint, SaaS, cloud | Yes |
| Folders / files | `C:\ProgramData\artx*`, `\Temp\artex_stage\`, `artex-probe*`, `artx_s<n>` | Endpoint | Yes |
| Console favicon | mmh3 `-576220750` | External attack-surface scan | Yes, but shared by most forks |

IP lists are not included because they expire quickly and some addresses are shared VPN or WARP exits. Use a maintained
feed for enrichment, not for blocking.

## Known gaps
- An exposed AI gateway that answers **without** authentication returns 200 and does not trigger A4. Find these with an
  attack-surface review.
- A5 and A8 depend on the direct parent process. Commands run inside an interactive reverse shell have the shell as
  parent; use the process-tree (causality) fields where your EDR has them.
- Slow operation below the thresholds is not covered. A15 over a longer window and decoy credentials help.
- A13 covers RC4 tickets only.

## Response
1. On A15, or A5/A6 with any other hit: isolate the host first, then investigate. Some reported intrusions reached
   privileged access in under three hours.
2. Expect parallel paths. Containing one session does not stop the others: search the same source, account and time
   window across all detections.
3. Rotate every secret that the affected host or application could read, including AI provider keys.
4. In Entra ID, review credentials and role assignments added by service principals since the first hit.
5. Remove web shells **and** close the entry point. Agents retry after containment.

## Tuning notes
- Allowlist authorised scanners, red team ranges, CI/CD hosts and identity automation accounts by address or ID.
  Avoid allowlisting by User-Agent.
- Log the real client IP behind a CDN or load balancer; otherwise A1–A4 group all users together.
- Decoy credentials, decoy API keys and decoy documents work well against agents and give very few false positives.

## References
- Microsoft – What defenders need to know about ARTEX: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- Amazon Threat Intelligence – ARTEX campaigns: https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/
- ThreatDefence – ARTEX detection and hunting: https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting
- Netskope – Hunt the behavior, not the tool: https://threatlabs.netskope.com/blog/2026/11/artex-behavior-detection
- ReversingLabs – ARTEX and related forks: https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks
- ExtraHop – Inside an agentic attack framework: https://www.extrahop.com/blog/artext-inside-an-agentic-attack-framework
- ThreatBook – ARTEX FAQ: https://threatbook.io/blog/artex-official-faq-from-threatbook
