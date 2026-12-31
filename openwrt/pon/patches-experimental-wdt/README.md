# Experimental EN7523 Watchdog Patch (DISABLED BY DEFAULT)

This directory is intentionally **NOT** inside `openwrt/pon/patches-6.18/` and is
kept on the separate `research/en7523-wdt-exp` branch so it is never applied or
enabled automatically on Preview 5 or physical hardware.

See `docs/research/EN7523-WATCHDOG-AUDIT.md` and `tools/test_en7523_wdt_model.py`
for register semantics, `reg` size audit (`0x38` vs `0x3c` vs `0x40`), `max_timeout`
clock risk at `div=1`, and the silicon validation checklist.
