# file_event_lnx_artex_web_script_write

- **True positive:** three numbered .php files in 80 s. Rule must fire.
- **True negative:** image and PDF uploads; deployment through git. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
