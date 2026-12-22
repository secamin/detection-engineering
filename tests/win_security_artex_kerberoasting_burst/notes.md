# win_security_artex_kerberoasting_burst

- **True positive:** 12 RC4 service tickets in 22 s. Rule must fire.
- **True negative:** AES tickets; computer-account tickets. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
