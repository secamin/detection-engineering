# web_artex_recon_marker_sequence

- **True positive:** all three marker types in 40 s. Rule must fire.
- **True negative:** source maps and config only, no API documentation. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
