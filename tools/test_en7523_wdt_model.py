#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""EN7523 apb_timer1@1fbf0100 watchdog register model & regression tests (MODEL-TESTED).

Models the exact register semantics verified against BOTH stock firmware dumps
(vGP-42X6V1 b-kernel-soc.c / b-fdt-1fc.dts and GW040-NS fdt-512m.dtb / tcwdog.c)
and upstream Linux drivers/watchdog/airoha_wdt.c:
  0x00 TIMER_CTRL            bit 5 = WDT_TIMER_ENABLE, bit 21 = WDT_TIMER_INTERRUPT,
                             bit 25 = WDT_ENABLE (reset on expiry)
  0x2c WDT_TIMER_LOAD_VALUE  Timer3 load register (uVar5=5 -> 5*8+4 = 0x2c)
  0x30 WDT_TIMER_CUR_VALUE   Timer3 down-counter (readable current value)
  0x34 WDT_THRESHOLD         Stock set_wdogTimer_threshold() (NOT touched by airoha_wdt.c!)
  0x38 WDT_RELOAD            bit 0 = WDT_RLD (wdog_kick writes 1)

Note: This is a software register model ONLY (MODEL-TESTED). Hardware clock/reset
independence during an APB/AXI/PBUS stall remains UNKNOWN until silicon testing.
"""
import sys

TIMER_CTRL = 0x00
WDT_TIMER_ENABLE = 1 << 5
WDT_TIMER_INTERRUPT = 1 << 21
WDT_ENABLE = 1 << 25
WDT_TIMER_LOAD_VALUE = 0x2C
WDT_TIMER_CUR_VALUE = 0x30
WDT_THRESHOLD = 0x34
WDT_RELOAD = 0x38
WDT_RLD = 1 << 0


class En7523WdtModel:
    """Cycle-stepped model of EN7523 apb_timer1 watchdog bank."""

    def __init__(self, reg_size: int = 0x40, bus_clk_hz: int = 250_000_000,
                 clk_independent_of_stall: bool = True):
        self.reg_size = reg_size
        self.bus_clk_hz = bus_clk_hz
        self.wdt_freq = bus_clk_hz // 2
        self.clk_independent_of_stall = clk_independent_of_stall
        self.reset()

    def reset(self):
        self.ctrl = 0
        self.load = 0
        self.cur = 0
        self.threshold = 0
        self.irq_fired = False
        self.reset_fired = False
        self.bus_stalled = False
        self.cpu_kick_blocked = 0
        self.reset_count = 0

    def _check_bounds(self, off: int):
        if off < 0 or off + 4 > self.reg_size:
            raise IndexError(f"MMIO offset {off:#x}..{off+3:#x} outside DT reg size {self.reg_size:#x}")

    def read(self, off: int) -> int:
        self._check_bounds(off)
        if self.bus_stalled:
            raise TimeoutError(f"CPU MMIO read {off:#x} stalled on APB/AXI bus")
        if off == TIMER_CTRL:
            return self.ctrl
        if off == WDT_TIMER_LOAD_VALUE:
            return self.load
        if off == WDT_TIMER_CUR_VALUE:
            return self.cur
        if off == WDT_THRESHOLD:
            return self.threshold
        if off == WDT_RELOAD:
            return 0
        return 0

    def write(self, off: int, val: int):
        self._check_bounds(off)
        if self.bus_stalled:
            self.cpu_kick_blocked += 1
            raise TimeoutError(f"CPU MMIO write {off:#x} stalled on APB/AXI bus")
        val &= 0xFFFFFFFF
        if off == TIMER_CTRL:
            self.ctrl = val
        elif off == WDT_TIMER_LOAD_VALUE:
            self.load = val
            self.cur = val
        elif off == WDT_THRESHOLD:
            self.threshold = val
        elif off == WDT_RELOAD:
            if val & WDT_RLD:
                self.cur = self.load
                self.irq_fired = False

    def advance_ms(self, ms: float):
        if self.bus_stalled and not self.clk_independent_of_stall:
            return  # Counter also frozen if timer shares stalled clock/reset
        if not (self.ctrl & WDT_TIMER_ENABLE) or self.wdt_freq == 0:
            return
        ticks = int(self.wdt_freq * (ms / 1000.0))
        if ticks <= 0:
            return
        prev = self.cur
        self.cur = max(0, self.cur - ticks)
        if (self.ctrl & WDT_TIMER_INTERRUPT) and self.threshold > 0:
            if prev > self.threshold >= self.cur:
                self.irq_fired = True
        if self.cur == 0 and (self.ctrl & WDT_ENABLE):
            self.reset_fired = True
            self.reset_count += 1
            self.bus_stalled = False  # SoC reset clears stall


class AirohaWdtDriverSim:
    """Faithful mirror of upstream drivers/watchdog/airoha_wdt.c operations."""

    def __init__(self, hw: En7523WdtModel, heartbeat: int = 24, nowayout: bool = False):
        self.hw = hw
        self.heartbeat = heartbeat
        self.nowayout = nowayout
        self.max_timeout = 0xFFFFFFFF // hw.wdt_freq if hw.wdt_freq else 0
        self.timeout = heartbeat
        self.active = False

    def probe_check(self) -> tuple[bool, str]:
        if self.hw.wdt_freq == 0:
            return False, "EINVAL: zero bus clock"
        if self.heartbeat > self.max_timeout:
            return False, f"heartbeat={self.heartbeat}s > max_timeout={self.max_timeout}s"
        return True, "ok"

    def start(self):
        v = self.hw.read(TIMER_CTRL)
        v |= (WDT_TIMER_ENABLE | WDT_ENABLE | WDT_TIMER_INTERRUPT)
        self.hw.write(TIMER_CTRL, v)
        self.hw.write(WDT_TIMER_LOAD_VALUE, (self.timeout * self.hw.wdt_freq) & 0xFFFFFFFF)
        self.active = True

    def stop(self):
        if self.nowayout:
            return False
        v = self.hw.read(TIMER_CTRL)
        v &= ~(WDT_ENABLE | WDT_TIMER_ENABLE)
        self.hw.write(TIMER_CTRL, v)
        self.active = False
        return True

    def ping(self):
        v = self.hw.read(WDT_RELOAD)
        v |= WDT_RLD
        self.hw.write(WDT_RELOAD, v)

    def get_timeleft(self) -> int:
        cur = self.hw.read(WDT_TIMER_CUR_VALUE)
        return (cur + self.hw.wdt_freq - 1) // self.hw.wdt_freq

    def set_timeout(self, timeout: int):
        if timeout == 0 or timeout > self.max_timeout:
            raise ValueError(f"timeout {timeout}s outside 1..{self.max_timeout}s")
        self.timeout = timeout
        if self.active:
            self.stop()
            self.start()


def main():
    tests = []
    def chk(cond: bool, name: str, detail: str = ""):
        tag = "PASS" if cond else "FAIL"
        print(f"{tag:4s} {name}" + ("" if cond else f": {detail}"))
        tests.append((tag, name))

    # 1. Basic start / countdown / ping / get_timeleft / stop (250 MHz bus -> 125 MHz WDT, max=34s)
    hw = En7523WdtModel(reg_size=0x40, bus_clk_hz=250_000_000)
    drv = AirohaWdtDriverSim(hw, heartbeat=24)
    chk(drv.probe_check()[0] and drv.max_timeout == 34, "clock_250m: wdt=125MHz max_timeout=34s >= 24s")
    drv.start()
    chk(hw.ctrl == (WDT_TIMER_ENABLE | WDT_ENABLE | WDT_TIMER_INTERRUPT), "start: TIMER_CTRL bits 5/21/25 set")
    hw.advance_ms(10_000)
    chk(drv.get_timeleft() == 14, f"countdown: 10s elapsed -> timeleft={drv.get_timeleft()}s")
    drv.ping()
    chk(drv.get_timeleft() == 24, f"ping: WDT_RELOAD(0x38)=1 reloads to {drv.get_timeleft()}s")
    hw.advance_ms(20_000)
    chk(not hw.reset_fired and drv.get_timeleft() == 4, "no early reset before timeout")
    drv.stop()
    hw.advance_ms(10_000)
    chk(not hw.reset_fired and not (hw.ctrl & (WDT_ENABLE | WDT_TIMER_ENABLE)), "stop: disables timer & reset")

    # 2. Timeout -> reset firing
    drv.set_timeout(5)
    drv.start()
    hw.advance_ms(4_900)
    chk(not hw.reset_fired, "timeout: still alive at 4.9s")
    hw.advance_ms(200)
    chk(hw.reset_fired and hw.reset_count == 1, "timeout: SoC reset fires at 5.0s")

    # 3. Stock threshold 0x34 pre-reset warning IRQ semantics
    hw.reset()
    hw.write(WDT_THRESHOLD, 2 * hw.wdt_freq)  # 2s threshold (matches stock set_wdogTimer_threshold)
    drv.set_timeout(5)
    drv.start()
    hw.advance_ms(3_100)
    chk(hw.irq_fired and not hw.reset_fired, "threshold 0x34: IRQ fires at 2s remaining before reset")
    hw.advance_ms(2_000)
    chk(hw.reset_fired, "threshold 0x34: reset fires after countdown hits 0")

    # 4. Stock reboot path (timerSet(3, 5000) + threshold + kick + enable)
    hw.reset()
    hw.write(WDT_THRESHOLD, 2 * hw.wdt_freq)
    hw.write(WDT_TIMER_LOAD_VALUE, 5 * hw.wdt_freq)
    hw.write(WDT_RELOAD, WDT_RLD)
    hw.write(TIMER_CTRL, WDT_TIMER_ENABLE | WDT_TIMER_INTERRUPT | WDT_ENABLE)
    hw.advance_ms(5_100)
    chk(hw.reset_fired, "reboot: stock 5s WDT forced reboot fires")

    # 5. nowayout=1 refuses stop
    hw.reset()
    drv_no = AirohaWdtDriverSim(hw, heartbeat=10, nowayout=True)
    drv_no.start()
    chk(drv_no.stop() is False and (hw.ctrl & WDT_ENABLE) != 0, "nowayout=1: refuses stop")

    # 6. DT reg size audit NC (0x38 excludes WDT_RELOAD vs 0x3c yaml vs 0x40 stock)
    hw_bad = En7523WdtModel(reg_size=0x38, bus_clk_hz=250_000_000)
    drv_bad = AirohaWdtDriverSim(hw_bad, heartbeat=10)
    drv_bad.start()
    oob = False
    try:
        drv_bad.ping()
    except IndexError:
        oob = True
    chk(oob, "NC reg=0x38: WDT_RELOAD(0x38) is OUT OF BOUNDS (upstream an7581/an7583 DTS bug)")
    hw_yaml = En7523WdtModel(reg_size=0x3C, bus_clk_hz=250_000_000)
    AirohaWdtDriverSim(hw_yaml, heartbeat=10).ping()
    hw_stock = En7523WdtModel(reg_size=0x40, bus_clk_hz=250_000_000)
    AirohaWdtDriverSim(hw_stock, heartbeat=10).ping()
    chk(True, "reg=0x3c (binding yaml) and reg=0x40 (both stock DTs) cover WDT_RELOAD(0x38)")

    # 7. Critical clock check: div=1 (500/540 MHz) overflows default heartbeat=24s!
    for base in (500_000_000, 540_000_000):
        hw_fast = En7523WdtModel(reg_size=0x40, bus_clk_hz=base)
        ok, msg = AirohaWdtDriverSim(hw_fast, heartbeat=24).probe_check()
        chk(not ok, f"NC bus={base//1_000_000}MHz (div=1): default heartbeat=24s exceeds max_timeout ({msg})")

    # 8. Simulated APB/AXI/PBUS stall (independent vs shared clock domain)
    hw_ind = En7523WdtModel(reg_size=0x40, bus_clk_hz=250_000_000, clk_independent_of_stall=True)
    drv_ind = AirohaWdtDriverSim(hw_ind, heartbeat=5)
    drv_ind.start()
    hw_ind.bus_stalled = True
    kick_failed = False
    try:
        drv_ind.ping()
    except TimeoutError:
        kick_failed = True
    hw_ind.advance_ms(5_100)
    chk(kick_failed and hw_ind.reset_fired and not hw_ind.bus_stalled,
        "bus stall (independent timer clk): CPU kick blocked, WDT resets SoC and clears stall")

    hw_dep = En7523WdtModel(reg_size=0x40, bus_clk_hz=250_000_000, clk_independent_of_stall=False)
    drv_dep = AirohaWdtDriverSim(hw_dep, heartbeat=5)
    drv_dep.start()
    hw_dep.bus_stalled = True
    hw_dep.advance_ms(60_000)
    chk(not hw_dep.reset_fired,
        "NC bus stall (shared stalled clk): WDT CANNOT recover if timer clock stalls with APB/AXI")

    # 9. Zero clock NC
    hw_z = En7523WdtModel(reg_size=0x40, bus_clk_hz=0)
    chk(not AirohaWdtDriverSim(hw_z).probe_check()[0], "NC zero bus clock rejected")

    passed = sum(1 for t, _ in tests if t == "PASS")
    print(f"\nSUMMARY: {passed}/{len(tests)} PASS (MODEL-TESTED)")
    sys.exit(0 if passed == len(tests) else 1)


if __name__ == "__main__":
    main()
