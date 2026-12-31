# Deep Synchronous MMIO Safety Audit (EN7523 / vGP-42X6V1)

Date: 2026-12-31  
Scope: Programmatic enumeration of Linux 6.18.54 driver sources (`phy-airoha-xpon.c`, `airoha_xpon.c`, `airoha_ppe.c`, `airoha_eth.c`, `mt7530.c`, `mt7530-mmio.c`) cross-referenced against both stock firmware dumps (vGP-42X6V1 and GW040-NS) and Preview 5 patches (`970-46`, `970-47`).

> **Critical caveat:** Re-checking `PHY_READY` and `FW_READY` immediately before an MMIO access (patch `970-47`) shrinks the software race window after slow UART logging, **but does NOT eliminate asynchronous hardware races** (e.g., a LOS glitch occurring between the status read and the subsequent `readl()`/`writel()`). No software check can make a synchronous APB/AXI access non-blocking without a hardware bus timeout.

## 1. Enumeration summary (`SOURCE-VERIFIED`)

| Subsystem | Source file | Sync MMIO call sites | Bounded `*_poll_timeout` calls | Dominant helpers |
|---|---|---:|---:|---|
| GPON PHY | `drivers/phy/airoha/phy-airoha-xpon.c` | **160** | **0** | `airoha_xpon_phy_write` (51), `read` (46), `rmw` (34), `regmap_*` (27) |
| xPON MAC | `drivers/net/ethernet/airoha/airoha_xpon.c` | **244** | **3** | `gpon_read` (95), `gpon_write` (47), `epon_write` (39), `epon_read` (23) |
| PPE | `drivers/net/ethernet/airoha/airoha_ppe.c` | **46** | **5** | `airoha_fe_rr` (15), `rmw` (12), `wr` (9), `set` (5), `clear` (4) |
| QDMA / ETH | `drivers/net/ethernet/airoha/airoha_eth.c` | **337** | **11** | `airoha_fe_*` (218), `airoha_qdma_*` (87) |
| Switch (MT7530) | `drivers/net/dsa/mt7530.c` | **196** | **14** | `mt7530_*` (171), `core_*` (17) |
| Switch MMIO shim | `drivers/net/dsa/mt7530-mmio.c` | **0** (uses `devm_regmap_init_mmio`) | **0** | `sw_regmap_config` |
| **Total** | | **983** | **33** | |

## 2. Classification by clock, readiness, power domain, and stall risk

| Register window / access | Clock / Reset prerequisite | Power / PHY readiness | Known stall risk | Current Preview 5 protection |
|---|---|---|---|---|
| `XPON_GPON_EXT_PREAMBLE` (`0x0408`) | `SSR3` GPON mode, `RST_CTRL2` bit 0 deasserted, `SCU` PHY clocks active | `FW_READY=1` AND `PHY_READY=1` (downstream signal locked) | **HIGH** — stalls bus with no timeout on vGP-42X6V1 when accessed without ready state (`SILICON-VERIFIED` hang on older kernel) | Default off (`en7523_allow_ext_preamble=0`), serialized under PHY mutex, `970-47` re-checks `PHY_READY`+`FW_READY` immediately before access; `gpon-test register` tracks cross-boot `register.hang` |
| `XPON_RX_FEC_STATUS` (`0x021c`), `XPON_TX_FEC_STATUS` (`0x040c`) | Same as above | Unknown exact precondition on vGP-42X6V1 (both exist in stock vGP and GW040-NS) | **HIGH (guarded)** — `0x040c` shares the `0x040x` block; older kernel hung on LuCI OMCI poll | Bypassed on EN7523 (`no_fec_status_reg`, returns `-EOPNOTSUPP`) |
| `XPON_TRANS_STATUS` (`0x05e0`) | Same as above | Unknown exact precondition; inverted polarity in stock vGP `phy_los_status()` vs `los_status_read_proc()` | **HIGH (guarded)** — not inside `0x040x` (comment corrected by `970-47`), still guarded pending silicon verification | Derived from `XPON_PHYSTA1_READY` on EN7523 |
| `XPON_PHYFWREADY`, `XPON_PHYSTA1`, `XPON_PHYSET*`, `XPON_TDCSET2` | `SCU_RST` deasserted, 25/40 MHz crystal strap | Safe before downstream lock | LOW (`SILICON-VERIFIED` on Preview 2 without fibre) | Normal read/write with `phy_lock` |
| `xPON MAC` (`0x1fb60000`, `GPON_*` / `EPON_*`) | `SCU RST_CTRL1` (`0x834`) bit 31 (`XPON_MAC_RST`) deasserted, `RST_CTRL2` bits 7..8 (`XSI_*`) deasserted | Reads `0xdeadbeef` while `XPON_MAC_RST` asserted (`950-01`) | LOW when unreset; **MEDIUM** if reset pulsed mid-session | `950-01` deasserts via RMW without touching `XPON_PHY_RST`; `970-08` stops MPI around MAC reset; 3 bounded polls |
| `SCU` (`0x1fb00000`, `0x830`, `0x834`, `SSR3`) | Always clocked | Always ready | `0x1fb00860` returns `0xdeadbeef` (`SILICON-VERIFIED` on vGP + GW040-NS) | `950-25` accepts `0xdeadbeef` read sentinel safely |
| `FE` / `PPE` (`0x1fb50000`) | FE clock & reset released by `airoha_fe_init` | `PPE` SRAM enable state affects FOE table reads (stale/timeout on GW040-NS silicon) | **MEDIUM** — GDM forwarding into stopped PPE caused traffic loss on GW040-NS silicon | PPE disabled by default on vGP Preview 5; 5 bounded polls in `airoha_ppe.c` |
| `QDMA0` / `QDMA1` (`0x1fb54000` / `0x1fb56000`) | FE clock & reset released | Ring DMA descriptors allocated before doorbell | LOW; `970-45` removes per-packet doorbell read | 11 bounded polls; `970-44` RX refill; `970-45` write-only doorbell |
| `MT7530` switch (`0x1fb58000`) | Switch reset deasserted in `mt7988_probe` | PLL setup completes before port setup | LOW (14 bounded polls) | Standard upstream `mt7530-mmio` |
| `PCIe` root complex (context note) | PCIe clock/PHY | Link up | **HIGH** — EN7523 RC has **no completion timeout** (`readl()` spins forever; documented in `docs/pcie-root-cause.md`) | Out of scope of GPON driver; noted as SoC-level interconnect limitation |

## 3. Vendor bus timeout & reset isolation findings (`SOURCE-VERIFIED` / `UNKNOWN`)

- Searched both vGP-42X6V1 (`b-fdt-1fc.dts`, `b-kernel-soc.c`, `b-phy.c`) and GW040-NS (`fdt-512m.dtb`, `kernel-4.4.115.Image`):
  - **No APB/AXI/PBUS transaction timeout register or interrupt** was found in either stock DT or `b-kernel-soc.c`. (`phy_pbus_stress_test` in `b-phy.c:1255` is a debug stress routine, not a bus timeout controller.)
  - **Reset isolation:** `SCU RST_CTRL1 (0x834)` and `RST_CTRL2 (0x830)` allow deasserting/asserting individual blocks (`XPON_MAC_RST`, `XPON_PHY_RST`, `XSI_*`), but **cannot** abort an in-flight stalled synchronous CPU `readl()`/`writel()`.
  - **Optical safety preserved:** `970-40`/`970-41` lock `TX_DISABLE` GPIO16 active-high under one spinlock across shutdown, panic, and emergency restart without altering board polarity or calibration checks.

## 4. Residual risks & honest limitations

1. `phy-airoha-xpon.c` has **0** bounded `*_poll_timeout` loops (all waits use manual loops or `workqueue`), which is acceptable for non-stalling registers but does not protect against a stalled slave.
2. Re-checking `PHY_READY` before `0x0408` (`970-47`) cannot eliminate an asynchronous LOS glitch between the check and the bus transaction.
3. Hardware watchdog independence during a stalled APB/AXI slave remains **`UNKNOWN`** (see `EN7523-WATCHDOG-AUDIT.md`).
