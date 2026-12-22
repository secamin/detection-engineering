# proc_creation_lnx_artex_web_service_command_burst

- **True positive:** five different commands from php-fpm in 80 s. Rule must fire.
- **True negative:** one health script repeated 20 times; six commands from an SSH session. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
