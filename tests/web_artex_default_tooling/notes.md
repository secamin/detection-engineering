# web_artex_default_tooling

- **True positive:** default agent strings. Rule must fire.
- **True negative:** unrelated product named Artex; plain curl. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
