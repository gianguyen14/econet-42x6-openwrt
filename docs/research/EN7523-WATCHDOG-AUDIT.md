# EN7523 / EN7571 Hardware Watchdog Audit (`research/en7523-wdt-exp`)

Date: 2026-12-31  
Scope: Both **vGP-42X6V1** and **GW040-NS** stock firmware dumps vs upstream Linux 6.18.54 `drivers/watchdog/airoha_wdt.c` and DT binding `airoha,en7581-wdt.yaml`.

> **Safety status:** Watchdog DT node is **NOT** enabled in Preview 5 (`status = "disabled"` in the experimental branch patch). Do **not** enable or touch undocumented MMIO on physical hardware without silicon verification.

## 1. Summary matrix

| Component | Finding | Classification |
|---|---|---|
| EN7571 optical frontend | `en7571_WatchDog()` (`b-phy.S:32e2c`) is a single `bx lr` stub; no watchdog inside EN7571 | `SOURCE-VERIFIED` |
| EN7523 kernel driver | `CONFIG_AIROHA_WATCHDOG=y` is **already compiled** into Preview 5 (`out/preview5/kernel.config`), binding `"airoha,en7581-wdt"` | `SOURCE-VERIFIED` |
| EN7523 DT node | Missing from `arch/arm/boot/dts/airoha/en7523.dtsi`; driver never probes today | `SOURCE-VERIFIED` |
| Stock vGP-42X6V1 DT | `apb_timer1@1fbf0100`, `compatible = "econet,ecnt-timer"`, `reg = <0x1fbf0100 0x40>`, IRQs `<0x14 0x15 0x16 0x19>` | `SOURCE-VERIFIED` |
| Stock GW040-NS DT | Identical `apb_timer1@1fbf0100`, `compatible = "econet,ecnt-timer"`, `reg = <0x1fbf0100 0x40>`, IRQs `<0x14 0x15 0x16 0x19>` | `SOURCE-VERIFIED` |
| Stock kernel symbols | Both vGP-42X6V1 and GW040-NS contain `arch/arm/mach-econet/tcwdog.c`, `timer_WatchDogConfigure`, `set_wdogTimer_threshold`, `wdog_kick`, `tc3162wdog_kick`, `watchdog_reset` | `SOURCE-VERIFIED` |
| Offset `0x00` (`TIMER_CTRL`) | Bit 5 = Timer3 enable (`WDT_TIMER_ENABLE`), bit 21 = Timer3 IRQ enable (`WDT_TIMER_INTERRUPT`), bit 25 = WDT reset enable (`WDT_ENABLE`) | `SOURCE-VERIFIED` |
| Offset `0x2c` (`WDT_TIMER_LOAD_VALUE`) | `timerSet(3, ms, ...)` maps `param_1=3 -> uVar5=5`, writing `base + 5*8 + 4 = +0x2c` | `SOURCE-VERIFIED` |
| Offset `0x30` (`WDT_TIMER_CUR_VALUE`) | Current Timer3 countdown value (read by `airoha_wdt_get_timeleft()`) | `SOURCE-VERIFIED` (driver) / `UNKNOWN` (not read in stock `wdog_kick`) |
| Offset `0x34` (`WDT_THRESHOLD`) | Written by stock `set_wdogTimer_threshold(GET_SYS_CLK() * 2000000)` (~2 s threshold); **never written by upstream `airoha_wdt.c`** | `SOURCE-VERIFIED` (reset value on EN7523: `UNKNOWN`) |
| Offset `0x38` (`WDT_RELOAD`) | `wdog_kick()` writes `1` (`BIT(0) = WDT_RLD`) | `SOURCE-VERIFIED` |
| Register size `0x38` vs `0x3c` vs `0x40` | `an7581.dtsi:389` & `an7583.dtsi:501` declare `0x38` (**excludes `0x38` `WDT_RELOAD`!** works only via 4 KiB page rounding); `airoha,en7581-wdt.yaml:42` uses `0x3c`; **both stock DTs use `0x40`**. Experimental DT uses **`0x40`** | `SOURCE-VERIFIED` |
| Register model tests | `tools/test_en7523_wdt_model.py`: start, stop, ping, timeout, reset, threshold `0x34`, reboot, `nowayout=1`, `reg=0x38/0x3c/0x40`, clock overflow, simulated bus stall | `MODEL-TESTED` |
| Independence during APB/AXI/PBUS stall | CPU-side `wdog_kick()` blocks on any stalled APB/AXI access. Whether `apb_timer1`'s clock/reset tree stays independent during a hung XPON/PCIe slave is not documented in public sources or stock dumps | `UNKNOWN` |

## 2. Clock source and `max_timeout` risk (`SOURCE-VERIFIED`)

Upstream `drivers/clk/clk-en7523.c` defines `EN7523_CLK_BUS` with `bus_base[] = { 500000000, 540000000 }` and divider `1..8`. Stock `timerSet()` computes `GET_SYS_CLK() * ms * 500`, where `GET_SYS_CLK()` reads `(SCU+0x284 & 0xfffff) >> 10` (MHz). That equals `(bus_clk_Hz / 2) * (ms / 1000)`, matching `airoha_wdt.c`'s `wdt_freq = clk_get_rate(bus_clk) / 2`.

| `bus_base` | `div` | `bus_clk` | `wdt_freq` | `max_timeout` (`0xffffffff / wdt_freq`) | Default `heartbeat = 24 s` fits? |
|---:|---:|---:|---:|---:|:---:|
| 500 MHz | 1 | 500.00 MHz | 250.00 MHz | **17 s** | **NO** |
| 500 MHz | 2 | 250.00 MHz | 125.00 MHz | 34 s | YES |
| 500 MHz | 3 | 166.67 MHz | 83.33 MHz | 51 s | YES |
| 540 MHz | 1 | 540.00 MHz | 270.00 MHz | **15 s** | **NO** |
| 540 MHz | 2 | 270.00 MHz | 135.00 MHz | 31 s | YES |
| 540 MHz | 3 | 180.00 MHz | 90.00 MHz | 47 s | YES |

## 3. Experimental DT candidate (disabled by default)

On separate branch `research/en7523-wdt-exp` (patch `openwrt/pon/patches-experimental-wdt/980-01-arm-dts-en7523-add-disabled-watchdog-node.patch`, **not applied** by default):

```dts
	watchdog: watchdog@1fbf0100 {
		compatible = "airoha,en7581-wdt";
		reg = <0x1fbf0100 0x40>;
		clocks = <&scu EN7523_CLK_BUS>;
		clock-names = "bus";
		status = "disabled";
	};
```

## 4. Silicon validation checklist (before ever enabling)

1. Confirm live `EN7523_CLK_BUS` rate via debugfs (`clk_summary`) equals stock `GET_SYS_CLK()` (`SCU+0x284[19:10]`).
2. Read-only dump of `0x1fbf0100..0x1fbf013c` at boot (with console + power cycle ready) to record reset value of **`+0x34` (`WDT_THRESHOLD`)**.
3. Verify `heartbeat` parameter is explicitly set below `max_timeout` (e.g., `10 s` if `bus_clk >= 250 MHz`).
4. Verify `procd` feeds `/dev/watchdog` cleanly and that stopping feed triggers a real hardware reset.
5. Do **not** assume the watchdog recovers an APB/AXI/PBUS hang until explicitly demonstrated on silicon.
