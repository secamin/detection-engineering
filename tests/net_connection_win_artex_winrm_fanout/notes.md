# net_connection_win_artex_winrm_fanout

- **True positive:** 12 WinRM targets in 110 s. Rule must fire.
- **True negative:** one WinRM target; many HTTPS targets. Rule must not fire.
- **Method:** synthetic events evaluated offline against the Sigma logic, including the correlation window (2026-12-23). Result: pass.
- **Not yet done:** replay in a live SIEM with real log sources and field mappings. Status stays `experimental` until then.
