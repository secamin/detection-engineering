# web_artex_llm_gateway_probe

- **True positive:** three gateway endpoints rejected in 10 s. Rule must fire.
- **True negative:** one endpoint retried with an expired key; successful API client. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
