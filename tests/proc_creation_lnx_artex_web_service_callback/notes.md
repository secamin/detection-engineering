# proc_creation_lnx_artex_web_service_callback

- **True positive:** apache2 child posts to webhook.site. Rule must fire.
- **True negative:** apache2 child contacts a normal host; an administrator tests a webhook from a shell. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
