# web_artex_path_sweep_burst

- **True positive:** 55 different 404 paths in 55 s. Rule must fire.
- **True negative:** one missing file requested 60 times; 55 paths spread over 27 min. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
