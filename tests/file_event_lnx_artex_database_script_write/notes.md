# file_event_lnx_artex_database_script_write

- **True positive:** mysqld writes a .php file. Rule must fire.
- **True negative:** mysqld writes a CSV export. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
