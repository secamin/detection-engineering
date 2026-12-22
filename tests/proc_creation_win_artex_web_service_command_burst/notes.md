# proc_creation_win_artex_web_service_command_burst

- **True positive:** five different commands from w3wp in 80 s. Rule must fire.
- **True negative:** one batch file repeated 20 times; commands typed by a user. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
