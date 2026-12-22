# aws_artex_permission_probe_burst

- **True positive:** six different DryRun actions in 50 s. Rule must fire.
- **True negative:** one denied action repeated 40 times. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
