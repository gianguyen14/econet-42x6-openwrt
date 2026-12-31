# Cross-Project Comparison: GW040-NS DP3 vs vGP-42X6V1 Preview 5

Date: 2026-12-31  
Sources compared (read-only):
- GW040-NS: `/root/vgp-42x6v1/gw040ns-v130` (`9d8b87f`, 88 overlay patches) + `/root/vgp-42x6v1/en7523-qemu-vgp/firmware-patches/dp3/` (4 DP3 patches)
- vGP-42X6V1: Preview 5 (`d7921d1`, 106 patches in `openwrt/pon/patches-6.18/`)

Shared baseline: **58 identical patch filenames** already live in both trees.

## 1. Optimization & safety matrix

| Area | GW040-NS / DP3 | vGP-42X6V1 Preview 5 | Recommendation | Classification |
|---|---|---|---|---|
| **TX shutdown laser lock** | `950-91` (`tx_shut` + `smp_mb()`) | **`970-40` + `970-41`** (single spinlock covering flag + GPIO16 + panic & restart notifiers) | Keep Preview 5 (strictly stronger) | `SOURCE-VERIFIED`, `MODEL-TESTED` |
| **TX doorbell / batching** | `951-04` (`tx_kick`, `idx_rsv`, `head_idx`, extra guards `!qdma`, `tx_next >= ndesc`, `BITS_PER_TYPE`) | **`970-45`** (zero-read doorbell, per-ring `tx_kick`, OAM separated). Verified `airoha_rmw()` returns **new** value (`airoha_eth.c:141-147`) and EN7523 `tx_ring = 8 < 32` | No bug in Preview 5; optional defensive guards from `951-04` useful only for AN7581 upstreaming | `SOURCE-VERIFIED` |
| **RX ring exhaustion recovery** | `970-44` origin / twin patch | **`970-44`** already in Preview 5 | Already integrated | `SOURCE-VERIFIED` |
| **QDMA RX DMA sync length** | `950-39` (sync received `len` bytes instead of full buffer) | **`950-39`** already in Preview 5 | Already integrated | `SOURCE-VERIFIED` |
| **RX headroom** | Uses `PP_FLAG_DMA_SYNC_DEV` + standard `airoha_eth` headroom (`SKB_WITH_OVERHEAD(q->buf_size)`) | Identical (`airoha_eth.c`) | No delta | `SOURCE-VERIFIED` |
| **BQL TX completion batching** | `950-36` (8-slot per-subqueue batch + `napi_consume_skb` outside `q->lock`) | **`950-36`** already in Preview 5 | Already integrated | `SOURCE-VERIFIED` |
| **BQL min / trTCM bucket shift** | `950-33`, `950-35` | **`950-33`, `950-35`** already in Preview 5 | Already integrated | `SOURCE-VERIFIED` |
| **Checksum / TSO / GRO** | `NETIF_F_RXCSUM`, `IP_CSUM`, `IPV6_CSUM`, `TSO`, `TSO6`, `GRO` on; **`NETIF_F_GRO_HW` off** on xPON GDM2 (`950-29`) | Identical (`950-29` in Preview 5) | No delta; keep `GRO_HW` off on GDM2 | `SOURCE-VERIFIED` |
| **OMCI devnum & PLOAM FIFO** | `950-50`, `950-51` | **`950-50`, `950-51`** already in Preview 5 | Already integrated | `SOURCE-VERIFIED` |
| **Interrupt handling / affinity** | `gw040ns-gpon-guard` pins xPON/QDMA IRQ to CPU1 (`smp_affinity=2`) | Default kernel IRQ balance (no pinning) | **Compatible candidate** — benchmark on silicon before enabling by default | `SOURCE-VERIFIED` (benefit `UNKNOWN` until silicon bench) |
| **RPS / XPS** | Neither repo sets custom `RPS`/`XPS` rules in `airoha_eth.c` or base-files | None | No delta; benchmark on dual-core EN7523 silicon if needed | `SOURCE-VERIFIED` |
| **Network sysctl defaults** | `99-gw040ns-net.conf`: `nf_conntrack_max=32768`, `netdev_max_backlog=4096`, `rmem_max=wmem_max=4194304` | OpenWrt defaults | **Compatible candidate** — optional for vGP-42X6V1 (512 MiB DDR3), verify RAM budget on silicon | `SOURCE-VERIFIED` |
| **PPE / HW NAT** | `950-40..42`, `950-44`, `950-46`, `950-48`, `950-90` (default off; silicon traffic loss incident) | Identical patches present, **default off** | Keep disabled by default until silicon-validated | `SOURCE-VERIFIED` |
| **WED / NPU / HW-LRO debugfs** | `950-43`, `950-47`, `950-52`, `950-53`, `951-06`, `951-07` | Not present / disabled | **Do NOT port** (experimental NPU/WED/HW-LRO only) | `SOURCE-VERIFIED` |
| **NAND / JFFS2 patches** | `960` (W25N01KV OOB w/o ECC), `961`, `962` (JFFS2) | Uses **UBI/UBIFS** in `data` (`963` BBT fix already shared) | **Do NOT port** (JFFS2-specific) | `SOURCE-VERIFIED` |
| **SoC base bring-up patches** | `100`, `110`, `202-29/30`, `402-08`, `610-42x6`, `930-42..52`, `940-01..06` | Already in `realldz` base tree | Already integrated | `SOURCE-VERIFIED` |
