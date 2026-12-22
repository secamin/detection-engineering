// ARTEX Agentic AI Attack Framework - Palo Alto Cortex XDR XQL
// Endpoint fields follow the xdr_data schema; verify names in your tenant before saving correlation rules.
// Structure: Section A = behaviour-based (primary, survives attacker changes)
//            Section B = default ARTEX indicators (high confidence, low coverage - unmodified tooling only)
// Numbering matches the other SIEM files. A1-A4 and A9-A12 need web, Entra ID or AWS logs: run them in your SIEM.

// =====================================================================
// SECTION A - BEHAVIOUR-BASED DETECTIONS (primary)
// =====================================================================

// ---- A5 - Web / application / database service starts a burst of different commands (T1059, T1505.003)
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name ~= "^(w3wp|httpd|apache2|nginx|php-fpm.*|php-cgi|java|node|gunicorn|uvicorn|sqlservr|mysqld|mariadbd|postgres)(\.exe)?$"
| filter action_process_image_name ~= "^(sh|bash|dash|cmd|powershell|pwsh|curl|wget|nc|ncat|certutil|bitsadmin|whoami|id|uname|net|nltest|tasklist|python3?|perl)(\.exe)?$"
| bin _time span = 10m
| comp count_distinct(action_process_image_command_line) as distinct_commands, values(action_process_image_command_line) as commands,
       values(actor_process_image_name) as parents by agent_hostname, _time
| filter distinct_commands >= 5

// ---- A6 - Server-side script written by a web process, 3+ files in 10 minutes (T1505.003)
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.FILE and event_sub_type in (ENUM.FILE_CREATE_NEW, ENUM.FILE_WRITE, ENUM.FILE_RENAME)
| filter action_file_name ~= "\.(php|phtml|jsp|jspx|asp|aspx|ashx)$" and action_file_path not contains "Temporary ASP.NET Files"
| filter actor_process_image_name ~= "^(w3wp|httpd|apache2|nginx|php-fpm.*|php-cgi|java|node)(\.exe)?$"
| bin _time span = 10m
| comp count_distinct(action_file_path) as files, values(action_file_path) as paths by agent_hostname, actor_process_image_name, _time
| filter files >= 3

// ---- A6b - Server-side script written by a database process (one event is enough)
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.FILE and event_sub_type in (ENUM.FILE_CREATE_NEW, ENUM.FILE_WRITE, ENUM.FILE_RENAME)
| filter action_file_name ~= "\.(php|phtml|jsp|jspx|asp|aspx|ashx)$"
| filter actor_process_image_name ~= "^(sqlservr|mysqld|mariadbd|postgres)(\.exe)?$"
| fields _time, agent_hostname, actor_process_image_name, actor_process_command_line, action_file_path

// ---- A7 - Sweep of different secret files by one user (T1552.001, T1003.008)
// Each flag is one secret type; the sum counts types, not commands.
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| alter t_shadow = if(action_process_image_command_line contains "/etc/shadow", 1, 0),
        t_env = if(action_process_image_command_line ~= "[/\\\s]\.env(\.|\s|$)", 1, 0),
        t_ssh = if(action_process_image_command_line ~= "id_rsa|id_ed25519|\.ssh[/\\]", 1, 0),
        t_cloud = if(action_process_image_command_line ~= "\.aws[/\\]credentials|\.azure[/\\]|\.kube[/\\]config", 1, 0),
        t_web = if(action_process_image_command_line ~= "web\.config|wp-config\.php|application\.(properties|yml)|appsettings\.json", 1, 0)
| bin _time span = 10m
| comp max(t_shadow) as shadow, max(t_env) as dotenv, max(t_ssh) as ssh_key, max(t_cloud) as cloud, max(t_web) as web_config
       by agent_hostname, action_process_username, _time
| alter secret_types = add(add(add(add(shadow, dotenv), ssh_key), cloud), web_config)
| filter secret_types >= 3

// ---- A8 - Service process contacts a callback or tunnel service (T1102, T1567)
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter causality_actor_process_image_name ~= "^(w3wp|httpd|apache2|nginx|php-fpm.*|php-cgi|java|node|gunicorn|uvicorn|sqlservr|mysqld|mariadbd|postgres)(\.exe)?$"
      or actor_process_image_name ~= "^(w3wp|httpd|apache2|nginx|php-fpm.*|php-cgi|java|node|gunicorn|uvicorn|sqlservr|mysqld|mariadbd|postgres)(\.exe)?$"
| filter action_process_image_command_line ~= "webhook\.site|interact\.sh|\.oast\.|ngrok|trycloudflare\.com"
| fields _time, agent_hostname, actor_process_image_name, action_process_image_command_line

// ---- A13 - Kerberoasting burst (T1558.003) - needs domain controller event log collection
dataset = xdr_data
| filter event_type = ENUM.EVENT_LOG and action_evtlog_event_id = 4769
| alter encryption = json_extract_scalar(action_evtlog_data_fields, "$.TicketEncryptionType"),
        service = json_extract_scalar(action_evtlog_data_fields, "$.ServiceName"),
        requester = json_extract_scalar(action_evtlog_data_fields, "$.TargetUserName")
| filter encryption = "0x17" and service not contains "$" and service != "krbtgt"
| bin _time span = 10m
| comp count_distinct(service) as services, values(service) as service_names by requester, _time
| filter services >= 10

// ---- A14 - WinRM fan-out (T1021.006)
dataset = xdr_data
| filter event_type = ENUM.NETWORK and action_remote_port in (5985, 5986)
| bin _time span = 10m
| comp count_distinct(action_remote_ip) as targets, values(action_remote_ip) as target_ips by agent_hostname, actor_process_image_name, _time
| filter targets >= 10

// =====================================================================
// SECTION B - DEFAULT ARTEX INDICATORS (unmodified tooling only - trivially changed)
// =====================================================================

// ---- B3 - Default file, folder and command-line artifacts
config case_sensitive = false
| dataset = xdr_data
| filter action_process_image_command_line ~= "artex-probe|artex_stage|ProgramData\\artx|artx_s\d+|artex-i\d{3,}"
      or action_file_path ~= "artex-probe|artex_stage|ProgramData\\artx|artx_s\d+|artex-i\d{3,}"
| fields _time, agent_hostname, actor_process_image_name, action_process_image_command_line, action_file_path
