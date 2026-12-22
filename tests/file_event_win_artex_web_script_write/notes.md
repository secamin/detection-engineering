# file_event_win_artex_web_script_write

- **True positive:** three numbered .aspx files in 80 s. Rule must fire.
- **True negative:** ASP.NET temporary files; Web Deploy. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
