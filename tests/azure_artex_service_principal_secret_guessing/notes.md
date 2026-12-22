# azure_artex_service_principal_secret_guessing

- **True positive:** two rejected secrets, then success. Rule must fire.
- **True negative:** success before the secret expired; failures only. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
