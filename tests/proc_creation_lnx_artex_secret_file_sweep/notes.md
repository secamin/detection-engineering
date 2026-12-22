# proc_creation_lnx_artex_secret_file_sweep

- **True positive:** three secret files in 60 s. Rule must fire.
- **True negative:** same .env read ten times; three files over two hours. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
