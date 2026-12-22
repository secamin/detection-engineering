# file_event_win_artex_default_artifacts

- **True positive:** default folder and intent-ID file name. Rule must fire.
- **True negative:** unrelated software named Artex. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
