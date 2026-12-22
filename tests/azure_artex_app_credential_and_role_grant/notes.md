# azure_artex_app_credential_and_role_grant

- **True positive:** credential and role grant by one app in 5 min. Rule must fire.
- **True negative:** automated secret rotation only; both actions by a human administrator. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
