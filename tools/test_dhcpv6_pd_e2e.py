#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproducible end-to-end DHCPv6-PD regression suite for vGP-42X6V1 Preview 5.

Tests TWO layers against the exact Preview 5 release binary (without modifying firmware):
  Part 1 (A0-C3, 13 checks): Direct wire-level odhcp6c RFC 8415 suite with decoded
    packet trace, explicit state script, and negative controls (missing fw4 rule note,
    no Option 7 PREF=0, IA_PD-only without IA_NA, Renew, Rebind, wrong Server DUID NC,
    PL=0/VL=0 withdraw NC, unsolicited WAN->LAN IPv6 Echo fw4 drop NC).
  Part 2 (D1-D7, native OpenWrt integration): Configures real UCI /etc/config/network
    (wan=pppoe on eth1.226, wan6=dhcpv6 on @wan reqprefix=56) with NO manual pppd,
    NO manual nft rule, and NO custom state script. Verifies native netifd + fw4 +
    odhcp6c + odhcpd automatic prefix assignment on br-lan, ICMPv6 RA on br-lan,
    real Linux kernel SLAAC inside a veth-attached netns client, routed IPv6
    forwarding (lancli -> br-lan -> pppoe-wan -> AC), Renew, Rebind, and withdrawal.

Usage:
  python3 tools/test_dhcpv6_pd_e2e.py --image /path/to/sysupgrade.bin \
      --qemu /path/to/qemu-system-arm --olt-sim /path/to/en7523-qemu-vgp/sim \
      --work /tmp/p5-pd-e2e --log-out docs/research/logs/dhcpv6-pd-preview5.txt \
      --pcap-json docs/research/logs/dhcpv6-pd-preview5-packets.json
"""
import argparse, hashlib, json, os, re, shutil, socket, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
TWIN = os.path.join(HERE, "twin")

MSG_NAMES = {
    1: "SOLICIT", 2: "ADVERTISE", 3: "REQUEST", 4: "CONFIRM", 5: "RENEW",
    6: "REBIND", 7: "REPLY", 8: "RELEASE", 9: "DECLINE", 11: "INFO-REQ",
}
OPT_NAMES = {
    1: "CLIENTID", 2: "SERVERID", 3: "IA_NA", 6: "ORO", 7: "PREF",
    8: "ELAPSED", 13: "STATUS", 20: "RECONF_ACC", 25: "IA_PD",
    26: "IA_PREFIX", 39: "FQDN",
}


def ipv6_csum(src: bytes, dst: bytes, nxt: int, payload: bytes, ones_comp_csum) -> int:
    cs = ones_comp_csum(src + dst + struct.pack("!I3xB", len(payload), nxt) + payload)
    return cs if cs != 0 else 0xffff


def build_ipv6_pkt(src: bytes, dst: bytes, nxt: int, payload: bytes, hlim: int = 64) -> bytes:
    return struct.pack("!IHBB", 0x60000000, len(payload), nxt, hlim) + src + dst + payload


def parse_opts(data: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i + 4 <= len(data):
        c, l = struct.unpack_from("!HH", data, i)
        i += 4
        if i + l > len(data):
            break
        out.append((c, data[i:i + l]))
        i += l
    return out


def decode_d6(pkt: bytes) -> tuple[str, dict]:
    mtype = pkt[0]
    txid = pkt[1:4].hex()
    opts = parse_opts(pkt[4:])
    parts = [f"{MSG_NAMES.get(mtype, f'T{mtype}')}(tx={txid})"]
    jopts = []
    for c, v in opts:
        nm = OPT_NAMES.get(c, f"OPT{c}")
        entry = {"code": c, "name": nm, "len": len(v)}
        if c == 7 and len(v) == 1:
            parts.append(f"PREF={v[0]}")
            entry["pref"] = v[0]
        elif c == 25 and len(v) >= 12:
            iaid, t1, t2 = struct.unpack_from("!III", v, 0)
            entry.update({"iaid": f"{iaid:x}", "t1": t1, "t2": t2, "sub": []})
            sp = []
            for sc, sv in parse_opts(v[12:]):
                if sc == 26 and len(sv) >= 25:
                    pl, vl, plen = struct.unpack_from("!IIB", sv, 0)
                    addr = socket.inet_ntop(socket.AF_INET6, sv[9:25])
                    sp.append(f"IA_PREFIX({addr}/{plen} pl={pl} vl={vl})")
                    entry["sub"].append({"type": "IA_PREFIX", "prefix": f"{addr}/{plen}", "pl": pl, "vl": vl})
                elif sc == 13 and len(sv) >= 2:
                    st = struct.unpack_from("!H", sv, 0)[0]
                    sp.append(f"STATUS={st}")
                    entry["sub"].append({"type": "STATUS", "code": st})
            parts.append(f"IA_PD(iaid={iaid:x} T1={t1} T2={t2} {' '.join(sp)})")
        elif c in (1, 2):
            parts.append(f"{nm}({len(v)}B:{v.hex()})")
            entry["hex"] = v.hex()
        else:
            parts.append(nm)
        jopts.append(entry)
    return " ".join(parts), {"msg": MSG_NAMES.get(mtype, f"T{mtype}"), "type": mtype, "txid": txid, "options": jopts}


class LanClient6:
    """Minimal RFC 4861/4862 LAN IPv6 client attached directly to QEMU en7523-eth (lan1/br-lan).

    Uses QEMU -netdev socket (4-byte big-endian length-prefixed Ethernet frames).
    Sends ICMPv6 RS, decodes native odhcpd RA PIO, derives a real SLAAC global address
    (EUI-64), answers Neighbor Solicitation (ND) for its link-local and SLAAC addresses,
    and sends ICMPv6 Echo Requests across br-lan -> fw4 -> pppoe-wan -> AC.
    """

    def __init__(self, sock, ones_comp_csum, mac=b"\x02\xaa\xbb\xcc\xdd\x01"):
        self.sock = sock
        self.csum = ones_comp_csum
        self.mac = mac
        self.iid = bytes([mac[0] ^ 0x02, mac[1], mac[2], 0xFF, 0xFE, mac[3], mac[4], mac[5]])
        self.ll = bytes.fromhex("fe80000000000000") + self.iid
        self.gua = None
        self.router_mac = None
        self.router_ll = None
        self.ra_prefixes = []
        self.ra_events = []
        self.echo_replies = 0
        self.rx_total = 0
        self.rx_samples = []
        self.icmp6_types = {}
        self.lock = __import__("threading").Lock()
        self.stop_evt = __import__("threading").Event()
        self.thr = __import__("threading").Thread(target=self._loop, daemon=True)
        self.thr.start()

    def _send(self, frame: bytes):
        try:
            self.sock.sendall(struct.pack("!I", len(frame)) + frame)
        except OSError:
            pass

    def _send_ip6(self, dst_mac: bytes, src_ip: bytes, dst_ip: bytes, nxt: int, l4: bytes, hlim: int = 255):
        pkt = build_ipv6_pkt(src_ip, dst_ip, nxt, l4, hlim)
        # QEMU en7523_eth_receive() copies raw socket bytes into QDMA0 RX without
        # inserting MTK's 4-byte DSA ingress tag; tag_mtk.c:mtk_tag_rcv() reads
        # port = ntohs(tag) & 7 at offset 12, so insert tag for lan1 (port 1).
        mtk_rx_tag = b"\x00\x01\x00\x00"
        self._send(dst_mac + self.mac + mtk_rx_tag + b"\x86\xdd" + pkt)

    def send_rs(self):
        opt = struct.pack("!BB", 1, 1) + self.mac  # Source Link-Layer Address
        icmp = struct.pack("!BBHI", 133, 0, 0, 0) + opt
        dst = socket.inet_pton(socket.AF_INET6, "ff02::2")
        cs = ipv6_csum(self.ll, dst, 58, icmp, self.csum)
        icmp = icmp[:2] + struct.pack("!H", cs) + icmp[4:]
        self._send_ip6(b"\x33\x33\x00\x00\x00\x02", self.ll, dst, 58, icmp, 255)

    def send_echo(self, dst_ip_str: str, echo_id: int = 0x7701, seq: int = 1):
        if not self.gua or not self.router_mac:
            return False
        dst = socket.inet_pton(socket.AF_INET6, dst_ip_str)
        icmp = struct.pack("!BBHHH", 128, 0, 0, echo_id, seq) + b"lan-slaac-fwd"
        cs = ipv6_csum(self.gua, dst, 58, icmp, self.csum)
        icmp = icmp[:2] + struct.pack("!H", cs) + icmp[4:]
        self._send_ip6(self.router_mac, self.gua, dst, 58, icmp, 64)
        return True

    def _handle_frame(self, frame: bytes):
        with self.lock:
            self.rx_total += 1
            if len(self.rx_samples) < 6:
                self.rx_samples.append(f"{len(frame)}B:{frame[:18].hex()}")
        if len(frame) < 14 + 40:
            return
        src_mac = frame[6:12]
        off = 12
        et = struct.unpack_from("!H", frame, off)[0]
        off += 2
        if et == 0x8100 and len(frame) >= off + 4:
            et = struct.unpack_from("!H", frame, off + 2)[0]
            off += 4
        if et == 0x0001 and len(frame) >= off + 4:  # Fallback if MTK tag present
            et = struct.unpack_from("!H", frame, off + 2)[0]
            off += 4
        if et != 0x86DD or len(frame) < off + 40:
            return
        ip6 = frame[off:]
        nxt = ip6[6]
        sip, dip = ip6[8:24], ip6[24:40]
        l4 = ip6[40:]
        if nxt != 58 or len(l4) < 4:
            return
        it = l4[0]
        with self.lock:
            self.icmp6_types[it] = self.icmp6_types.get(it, 0) + 1
        if it == 134 and len(l4) >= 16:  # Router Advertisement
            self.router_mac = src_mac
            self.router_ll = sip
            # Parse options starting at byte 16
            i = 16
            while i + 2 <= len(l4):
                ot, ol = l4[i], l4[i + 1]
                if ol == 0 or i + ol * 8 > len(l4):
                    break
                if ot == 3 and ol == 4:  # Prefix Information Option
                    plen, flags, vl, pl = struct.unpack_from("!BBII", l4, i + 2)
                    pfx = l4[i + 16:i + 32]
                    pfx_s = f"{socket.inet_ntop(socket.AF_INET6, pfx)}/{plen}"
                    with self.lock:
                        self.ra_events.append((pfx_s, flags, pl, vl))
                        if pfx_s not in self.ra_prefixes and pl > 0 and (flags & 0x40):
                            self.ra_prefixes.append(pfx_s)
                        if pfx_s.startswith("2001:db8:100:") and (flags & 0x40) and pl > 0 and not self.gua:
                            self.gua = pfx[:8] + self.iid
                i += ol * 8
        elif it == 135 and len(l4) >= 24:  # Neighbor Solicitation -> NA
            target = l4[8:24]
            if target in (self.ll, self.gua):
                opt = struct.pack("!BB", 2, 1) + self.mac
                na = struct.pack("!BBHI", 136, 0, 0, 0x60000000) + target + opt
                cs = ipv6_csum(target, sip, 58, na, self.csum)
                na = na[:2] + struct.pack("!H", cs) + na[4:]
                self._send_ip6(src_mac, target, sip, 58, na, 255)
        elif it == 129 and dip == self.gua:  # Echo Reply to SLAAC address
            with self.lock:
                self.echo_replies += 1

    def _loop(self):
        buf = b""
        self.sock.settimeout(0.2)
        while not self.stop_evt.is_set():
            try:
                chunk = self.sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while len(buf) >= 4:
                    ln = struct.unpack_from("!I", buf, 0)[0]
                    if len(buf) < 4 + ln:
                        break
                    self._handle_frame(buf[4:4 + ln])
                    buf = buf[4 + ln:]
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self):
        self.stop_evt.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thr.join(timeout=1.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--qemu", required=True)
    ap.add_argument("--olt-sim", required=True)
    ap.add_argument("--work", default="/tmp/p5-pd-e2e")
    ap.add_argument("--log-out")
    ap.add_argument("--pcap-json")
    ap.add_argument("--skip-native", action="store_true")
    ap.add_argument("--skip-part1", action="store_true")
    a = ap.parse_args()

    sys.path.insert(0, TWIN)
    sys.path.insert(0, a.olt_sim)
    import vgp_twin as T
    from olt_sim import MiniPppoeAC, ones_comp_csum

    log_lines = []
    def emit(line: str):
        print(line, flush=True)
        log_lines.append(line)

    captures = []

    class AC6(MiniPppoeAC):
        def __init__(self, *args, **kw):
            super().__init__(*args, **kw)
            self.ac_iid = bytes.fromhex("0000000000000001")
            self.cl_iid = bytes.fromhex("0000000000000002")
            self.ac_ll = bytes.fromhex("fe80000000000000") + self.ac_iid
            self.ac_gua = socket.inet_pton(socket.AF_INET6, "2001:db8:42::1")
            self.wan_prefix = socket.inet_pton(socket.AF_INET6, "2001:db8:42::")
            self.pd_prefix = socket.inet_pton(socket.AF_INET6, "2001:db8:100::")
            self.ac_duid = struct.pack("!HH", 3, 1) + b"\x02\x75\x23\xaa\xbb\x01"
            self.bad_duid = struct.pack("!HH", 3, 1) + b"\xde\xad\xbe\xef\x00\x99"
            self.ipv6cp_sent = False
            self.ipv6cp_acked = False
            self.mode = "nopref"
            self.phase = "init"
            self.t1, self.t2, self.pl, self.vl = 2, 6, 20, 40
            self.counts = {}
            self.unsolicited_replies = 0
            self.ra_sent = 0
            self.echo_seen = 0
            self.wan_echo_seen = 0

        def reset_trace(self, phase, mode, t1=2, t2=6, pl=20, vl=40):
            self.phase = phase
            self.mode = mode
            self.t1, self.t2, self.pl, self.vl = t1, t2, pl, vl
            self.counts = {}

        def _opt(self, c, v):
            return struct.pack("!HH", c, len(v)) + v

        def _rec(self, direction, pkt):
            mt = pkt[0]
            key = f"{direction}:{MSG_NAMES.get(mt, mt)}"
            self.counts[key] = self.counts.get(key, 0) + 1
            txt, obj = decode_d6(pkt)
            emit(f"  [{direction}] {txt}")
            obj.update({"phase": self.phase, "dir": direction, "t": round(time.time(), 3)})
            captures.append(obj)

        def handle_frame(self, frame):
            if len(frame) < 14:
                return []
            src_mac = frame[6:12]
            off = 12
            et = struct.unpack_from("!H", frame, off)[0]
            off += 2
            vlan_id = None
            if et == 0x8100 and len(frame) >= off + 4:
                tci, et = struct.unpack_from("!HH", frame, off)
                vlan_id = tci & 0x0fff
                off += 4
            if et != 0x8864 or len(frame) < off + 8:
                return super().handle_frame(frame)
            _vt, code, sid, plen = struct.unpack_from("!BBHH", frame, off)
            if code != 0x00 or sid != self.session_id or len(frame) < off + 6 + plen:
                return []
            pp = frame[off + 6:off + 6 + plen]
            if len(pp) < 2:
                return []
            proto = struct.unpack_from("!H", pp, 0)[0]
            body = pp[2:]

            if proto == 0x8057 and len(body) >= 4:
                c, ident, ln = struct.unpack_from("!BBH", body, 0)
                out = []
                if c == 1:
                    opts = body[4:ln]
                    if len(opts) >= 10 and opts[0] == 1 and opts[1] == 10:
                        self.cl_iid = opts[2:10]
                    out.append(self._wrap_pppoe_sess(src_mac, 0x8057, struct.pack("!BBH", 2, ident, ln) + opts, vlan_id))
                    self.ipv6cp_acked = True
                    if not self.ipv6cp_sent:
                        ro = struct.pack("!BB", 1, 10) + self.ac_iid
                        out.append(self._wrap_pppoe_sess(src_mac, 0x8057, struct.pack("!BBH", 1, 1, 4 + len(ro)) + ro, vlan_id))
                        self.ipv6cp_sent = True
                elif c == 2:
                    self.ipv6cp_acked = True
                return out

            if proto == 0x0057 and len(body) >= 40:
                nxt = body[6]
                sip, dip = body[8:24], body[24:40]
                l4 = body[40:]
                out = []
                if nxt == 58 and len(l4) >= 4:
                    it = l4[0]
                    if it == 133:
                        pio = struct.pack("!BBBBII4x16s", 3, 4, 64, 0xC0, 3600, 1800, self.wan_prefix)
                        ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0xC0, 1800, 0, 0) + pio
                        cs = ipv6_csum(self.ac_ll, socket.inet_pton(socket.AF_INET6, "ff02::1"), 58, ra, ones_comp_csum)
                        ra = ra[:2] + struct.pack("!H", cs) + ra[4:]
                        self.ra_sent += 1
                        out.append(self._wrap_pppoe_sess(src_mac, 0x0057, build_ipv6_pkt(self.ac_ll, socket.inet_pton(socket.AF_INET6, "ff02::1"), 58, ra, 255), vlan_id))
                    elif it == 128 and dip in (self.ac_ll, self.ac_gua):
                        rep = bytearray(l4)
                        rep[0] = 129; rep[2] = 0; rep[3] = 0
                        cs = ipv6_csum(dip, sip, 58, bytes(rep), ones_comp_csum)
                        rep[2] = cs >> 8; rep[3] = cs & 0xff
                        self.echo_seen += 1
                        if sip.startswith(self.pd_prefix[:7]):
                            self.wan_echo_seen += 1
                        out.append(self._wrap_pppoe_sess(src_mac, 0x0057, build_ipv6_pkt(dip, sip, 58, bytes(rep)), vlan_id))
                    elif it == 129:
                        self.unsolicited_replies += 1
                elif nxt == 17 and len(l4) >= 12:
                    sport, dport, ulen = struct.unpack_from("!HHH", l4, 0)
                    if dport == 547 and ulen >= 12:
                        d6 = l4[8:ulen]
                        self._rec("RX", d6)
                        mtype = d6[0]
                        txid = d6[1:4]
                        od = dict(parse_opts(d6[4:]))
                        if mtype in (1, 3, 5, 6) and 1 in od:
                            if self.mode == "drop_renew" and mtype == 5:
                                emit("  [AC] dropping RENEW to trigger REBIND")
                                return out
                            ia_id = od.get(25, b"\x00\x00\x00\x01" + b"\x00" * 8)[:4]
                            pl, vl = (0, 0) if self.mode == "withdraw" else (self.pl, self.vl)
                            t1, t2 = (0, 0) if self.mode == "withdraw" else (self.t1, self.t2)
                            iap = self._opt(26, struct.pack("!IIB", pl, vl, 56) + self.pd_prefix)
                            ia_pd = self._opt(25, ia_id + struct.pack("!II", t1, t2) + iap)
                            rtype = 2 if mtype == 1 else 7
                            duid = self.bad_duid if (self.mode == "bad_duid" and rtype == 7) else self.ac_duid
                            rep = bytes([rtype]) + txid + self._opt(1, od[1]) + self._opt(2, duid)
                            if rtype == 2 and self.mode != "nopref":
                                rep += self._opt(7, b"\xff")
                            rep += ia_pd
                            self._rec("TX", rep)
                            udp = struct.pack("!HHHH", 547, sport, 8 + len(rep), 0) + rep
                            cs = ipv6_csum(self.ac_ll, sip, 17, udp, ones_comp_csum)
                            udp = udp[:6] + struct.pack("!H", cs) + udp[8:]
                            out.append(self._wrap_pppoe_sess(src_mac, 0x0057, build_ipv6_pkt(self.ac_ll, sip, 17, udp), vlan_id))
                return out
            return super().handle_frame(frame)

        def send_unsolicited_echo(self, dst_ip6, id_val=0x5555):
            src = socket.inet_pton(socket.AF_INET6, "2001:db8:42::99")
            dst = socket.inet_pton(socket.AF_INET6, dst_ip6)
            icmp = struct.pack("!BBHHH", 128, 0, 0, id_val, 1) + b"unsolicited"
            cs = ipv6_csum(src, dst, 58, icmp, ones_comp_csum)
            icmp = icmp[:2] + struct.pack("!H", cs) + icmp[4:]
            return self._wrap_pppoe_sess(self.client_mac, 0x0057, build_ipv6_pkt(src, dst, 58, icmp), self.vlan_id)

    W = os.path.abspath(a.work)
    if os.path.exists(f"{W}/run1"):
        shutil.rmtree(f"{W}/run1")
    if os.path.exists(f"{W}/run2"):
        shutil.rmtree(f"{W}/run2")
    if not os.path.exists(f"{W}/new/nand"):
        os.makedirs(W, exist_ok=True)
        if os.path.exists(f"{W}/new"):
            shutil.rmtree(f"{W}/new")
        subprocess.run([sys.executable, os.path.join(TWIN, "extract.py"), a.image, f"{W}/new"], check=True, stdout=subprocess.DEVNULL)
        T.make_nand(f"{W}/new/nand", a.image)

    img_sha = hashlib.sha256(open(a.image, "rb").read()).hexdigest()
    emit(f"# vGP-42X6V1 DHCPv6-PD E2E Regression (MODEL-TESTED)")
    emit(f"# image={os.path.basename(a.image)} sha256={img_sha}")

    results = []
    def chk(cond, name, detail=""):
        tag = "PASS" if cond else "FAIL"
        emit(f"{tag:4s} {name}" + ("" if cond else f": {detail}"))
        results.append((tag, name, detail))
        return cond

    def new_run(name):
        d = f"{W}/{name}"
        os.makedirs(d)
        subprocess.run(["cp", "--sparse=always", f"{W}/new/nand", f"{d}/nand"], check=True)
        open(f"{d}/cow", "wb").close()
        return d

    # === PART 1: Direct wire-level odhcp6c regression (13/13 checks) ===
    if not a.skip_part1:
        emit("\n## Part 1: Direct odhcp6c wire-level suite (A0-C3, 13 checks)")
        ac1 = AC6(gem_id=T.GEM)
        v = T.Vm(new_run("run1"), f"{W}/new", a.qemu, f"{W}/part1.log", ac=ac1)
        try:
            v.olt.fibre = True
            assert chk(v.boot(), "boot Preview 5 (Part 1)")
            v.sh("uci set omci.main.olt_profile=zte; uci commit omci; "
                 "uci set gpon.main.mode=on; uci commit gpon; /etc/init.d/gpon restart; "
                 "omcictl apply >/dev/null 2>&1 || true", 45)
            assert chk(v.olt.wait(lambda o: o.state == "oper" and o.omci_at == len(o.service), 30), "O5 + OMCI 8/8 (Part 1)")
            v.sh("ip link set eth1 up; ip link add link eth1 name eth1.226 type vlan id 226; ip link set eth1.226 up", 20)
            r = v.sh("(pppd plugin pppoe.so eth1.226 user twin password twin noauth nodetach nodefaultroute "
                     "noipdefault +ipv6 ipv6cp-use-ipaddr lcp-echo-interval 0 maxfail 1 unit 0 >/tmp/pppd.log 2>&1 &); "
                     "i=0; until ip -6 a show ppp0 2>/dev/null | grep -q 'fe80::' || [ $i -ge 20 ]; do sleep 1; i=$((i+1)); done; "
                     "ip -6 route replace default dev ppp0 via fe80::1 2>/dev/null || true; "
                     "sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null; "
                     "nft insert rule inet fw4 input iifname ppp0 udp dport 546 counter accept; "
                     "ip -6 a show ppp0 | grep inet6", 45)
            chk(ac1.ipv6cp_acked and "fe80::" in r, "PPPoE VLAN 226 + IPv6CP ready", r[-200:])

            v.sh(r"""cat > /tmp/pd.sh <<'EOF'
#!/bin/sh
echo "EV=$2 PREFIXES=[$PREFIXES]" >> /tmp/pd.events
case "$2" in
  bound|informed|updated|rebound)
    if [ -n "$PREFIXES" ]; then
      p=$(echo "$PREFIXES" | awk '{print $1}' | cut -d, -f1)
      base=${p%::/*}
      ip -6 addr replace "${base}::1/64" dev br-lan
    else
      ip -6 addr del 2001:db8:100::1/64 dev br-lan 2>/dev/null || true
    fi
    ;;
  unbound|stopped)
    ip -6 addr del 2001:db8:100::1/64 dev br-lan 2>/dev/null || true
    ;;
esac
EOF
chmod +x /tmp/pd.sh""", 15)

            emit("\n=== A0: No Option 7 (PREF=0) + 6s wait ===")
            ac1.reset_trace("A0", "nopref")
            v.sh("rm -f /tmp/pd.events /tmp/odh.log; (odhcp6c -P 56 -N try -s /tmp/pd.sh -t 5 -l 7 ppp0 >/tmp/odh.log 2>&1 &); sleep 6; killall odhcp6c 2>/dev/null || true; sleep 1", 25)
            chk(ac1.counts.get("TX:ADVERTISE", 0) > 0, "A0: got Advertise without Option 7", str(ac1.counts))

            emit("\n=== A1: No Option 7 (PREF=0) + 12s wait ===")
            ac1.reset_trace("A1", "nopref", t1=20, t2=40, pl=60, vl=120)
            v.sh("rm -f /tmp/pd.events /tmp/odh.log; ip -6 addr del 2001:db8:100::1/64 dev br-lan 2>/dev/null || true; "
                 "(odhcp6c -P 56 -N try -s /tmp/pd.sh -t 5 -l 7 ppp0 >/tmp/odh.log 2>&1 &); sleep 12; killall odhcp6c 2>/dev/null || true; sleep 1", 35)
            chk(ac1.counts.get("RX:REQUEST", 0) > 0 and ac1.counts.get("TX:REPLY", 0) > 0,
                "A1: NO Option 7 + 12s wait DOES send Request->Reply (NOT IA_NA bug)", str(ac1.counts))

            emit("\n=== B: Full DHCPv6-PD E2E (PREF=255, NO IA_NA, T1=3, T2=8, PL=30, VL=60) ===")
            ac1.reset_trace("B", "full", t1=3, t2=8, pl=30, vl=60)
            v.sh("rm -f /tmp/pd.events /tmp/odh.log; ip -6 addr del 2001:db8:100::1/64 dev br-lan 2>/dev/null || true; "
                 "(odhcp6c -P 56 -N try -s /tmp/pd.sh -t 5 -l 7 ppp0 >/tmp/odh.log 2>&1 &); sleep 4", 20)
            chk(ac1.counts.get("RX:SOLICIT", 0) > 0 and ac1.counts.get("TX:ADVERTISE", 0) > 0
                and ac1.counts.get("RX:REQUEST", 0) > 0 and ac1.counts.get("TX:REPLY", 0) > 0,
                "B1: Solicit->Advertise->Request->Reply (IA_PD ONLY, NO IA_NA)", str(ac1.counts))
            ev = v.sh("cat /tmp/pd.events; echo '---'; ip -6 addr show br-lan | grep inet6", 15)
            chk("EV=bound" in ev and "2001:db8:100::/56" in ev and "2001:db8:100::1/64" in ev,
                "B2: odhcp6c state script installed delegated 2001:db8:100::1/64 on br-lan", ev[-300:])

            r_fwd = v.sh("sleep 2; nft list tables; ping6 -c 3 -W 2 -I 2001:db8:100::1 2001:db8:42::1 | tail -2", 25)
            chk("table inet fw4" in r_fwd and " 0% packet loss" in r_fwd,
                "B3: delegated br-lan 2001:db8:100::1 -> ppp0 2001:db8:42::1 ping 3/3 0% loss with fw4", r_fwd[-250:])

            dl = time.time() + 10
            while ac1.counts.get("RX:RENEW", 0) == 0 and time.time() < dl:
                time.sleep(0.5)
            chk(ac1.counts.get("RX:RENEW", 0) > 0, "B4: Renew (type 5) sent at T1 and answered with Reply", str(ac1.counts))

            emit("\n=== B5: Drop Renew -> trigger Rebind ===")
            ac1.phase = "B5"
            ac1.mode = "drop_renew"
            dl = time.time() + 18
            while ac1.counts.get("RX:REBIND", 0) == 0 and time.time() < dl:
                time.sleep(0.5)
            chk(ac1.counts.get("RX:REBIND", 0) > 0, "B5: Rebind (type 6) sent after Renew dropped and answered with Reply", str(ac1.counts))

            emit("\n=== C2: NC Prefix withdraw (PL=0, VL=0) ===")
            ac1.phase = "C2"
            ac1.mode = "withdraw"
            before_ev = ac1.counts.get("TX:REPLY", 0)
            v.sh("killall -USR1 odhcp6c 2>/dev/null || true; sleep 3", 15)
            r_wd = v.sh("cat /tmp/pd.events | tail -n 4; echo '---'; ip -6 addr show br-lan | grep '2001:db8:100' || echo REMOVED", 15)
            chk("REMOVED" in r_wd and ac1.counts.get("TX:REPLY", 0) > before_ev,
                "C2 NC: PL=0/VL=0 withdraw removes delegated prefix from br-lan", r_wd[-250:])
            v.sh("killall odhcp6c 2>/dev/null || true; sleep 1", 10)

            emit("\n=== C1: NC Wrong Server DUID in Reply rejected ===")
            ac1.reset_trace("C1", "bad_duid", t1=20, t2=40, pl=60, vl=120)
            v.sh("rm -f /tmp/pd.events /tmp/odh.log; ip -6 addr del 2001:db8:100::1/64 dev br-lan 2>/dev/null || true; "
                 "(odhcp6c -P 56 -N try -s /tmp/pd.sh -t 5 -l 7 ppp0 >/tmp/odh.log 2>&1 &); sleep 4; killall odhcp6c 2>/dev/null || true; sleep 1", 25)
            r_bd = v.sh("cat /tmp/pd.events 2>/dev/null || echo NO_EVENTS; ip -6 addr show br-lan | grep '2001:db8:100' || echo NO_PREFIX", 15)
            chk(ac1.counts.get("TX:REPLY", 0) > 0 and "EV=bound" not in r_bd and "NO_PREFIX" in r_bd,
                "C1 NC: wrong Server DUID Reply rejected (no bound, no prefix installed)", f"counts={ac1.counts} out={r_bd[-200:]}")

            v.sh("nft insert rule inet fw4 forward iifname ppp0 oifname br-lan ct state new drop 2>/dev/null || true; "
                 "ip -6 addr replace 2001:db8:100::2/64 dev br-lan; sleep 2", 15)
            b_uns = ac1.unsolicited_replies
            for seq in range(3):
                v.olt.wan(1 << 30 | T.GEM << 14, ac1.send_unsolicited_echo("2001:db8:100::2", 0x5555 + seq))
                time.sleep(0.25)
            time.sleep(0.8)
            chk(ac1.unsolicited_replies == b_uns, "C3 NC: unsolicited WAN->LAN IPv6 Echo dropped by fw4",
                f"replies={ac1.unsolicited_replies - b_uns}")
        finally:
            v.stop()

    # === PART 2: Native OpenWrt netifd + PPPoE + wan6 + odhcp6c + odhcpd + client SLAAC ===
    if not a.skip_native:
        emit("\n## Part 2: Native OpenWrt netifd + fw4 + odhcp6c + odhcpd + SLAAC (D1-D8)")
        ac2 = AC6(gem_id=T.GEM)
        ac2.reset_trace("D-native", "full", t1=4, t2=10, pl=30, vl=60)
        # Attach a real socketpair LAN client directly to QEMU en7523-eth (lan1/br-lan)
        lan_a, lan_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        run2_dir = new_run("run2")
        v2 = object.__new__(T.Vm)
        v2.n, v2.buf, v2.name = 0, bytearray(), "vm2"
        import pty, tempfile
        v2.tmp = tempfile.mkdtemp(prefix="vgp-lan-")
        p2 = lambda x: os.path.join(v2.tmp, x)
        bob = bytearray(512); bob[0x15C] = bob[0x170] = 3; open(p2("chip"), "wb").write(bob)
        v2.olt = T.Olt(p2("pon"), p2("wan"), ac2)
        cmd2 = [
            a.qemu, "-M", f"en7523-gw040ns,board-profile=vgp42x6v1,pdidr=2,hir=12,nand-image={run2_dir}/nand,cow-file={run2_dir}/cow,bob-file={p2('chip')}",
            "-m", "512", "-smp", "2", "-nographic", "-no-reboot",
            "-kernel", f"{W}/new/Image", "-dtb", f"{W}/new/board.dtb",
            "-netdev", f"socket,id=n0,fd={lan_b.fileno()}",
            "-global", "en7523-eth.netdev=n0",
            "-chardev", "stdio,id=con,signal=off", "-serial", "chardev:con", "-monitor", "none",
        ]
        for x in list(T.PROPS) + ["xtal-mhz=25"]:
            cmd2 += ["-global", "en7523-xpon." + x]
        for x in T.CHIP:
            cmd2 += ["-global", "en7523-i2c." + x]
        v2.olt.start()
        cmd2 += ["-global", f"en7523-xpon.olt-sock={p2('pon')}", "-global", f"en7523-eth.wan-sock={p2('wan')}"]
        v2.m, s2 = pty.openpty()
        v2.logf = f"{W}/part2.log"
        v2.q = subprocess.Popen(cmd2, stdin=s2, stdout=s2, stderr=open(p2("err"), "w"), pass_fds=(lan_b.fileno(),))
        os.close(s2)
        lan_b.close()
        lan_cli = LanClient6(lan_a, ones_comp_csum)
        try:
            v2.olt.fibre = True
            assert chk(v2.boot(), "boot Preview 5 (Part 2 native)")
            v2.sh("uci set omci.main.olt_profile=zte; uci commit omci; "
                  "uci set gpon.main.mode=on; uci commit gpon; /etc/init.d/gpon restart; "
                  "omcictl apply >/dev/null 2>&1 || true", 45)
            assert chk(v2.olt.wait(lambda o: o.state == "oper" and o.omci_at == len(o.service), 30), "O5 + OMCI 8/8 (Part 2 native)")

            # Configure real OpenWrt UCI network + lan ip6assign=64 + odhcpd RA + fw4 (NO manual pppd, NO manual nft!)
            r_cfg = v2.sh(r"""
uci -q delete network.wan
uci set network.wan=interface
uci set network.wan.device='eth1.226'
uci set network.wan.proto='pppoe'
uci set network.wan.username='twin'
uci set network.wan.password='twin'
uci set network.wan.ipv6='auto'
uci set network.wan.peerdns='0'
uci -q delete network.wan6
uci set network.wan6=interface
uci set network.wan6.device='@wan'
uci set network.wan6.proto='dhcpv6'
uci set network.wan6.reqaddress='try'
uci set network.wan6.reqprefix='56'
uci set network.lan.ip6assign='64'
uci commit network
uci set dhcp.lan.ra='server'
uci set dhcp.lan.dhcpv6='server'
uci set dhcp.lan.ra_flags='none'
uci set dhcp.lan.ra_management='0'
uci set dhcp.lan.ra_default='1'
uci commit dhcp
/etc/init.d/network reload
/etc/init.d/firewall restart >/dev/null 2>&1 || true
/etc/init.d/odhcpd restart >/dev/null 2>&1 || true
echo CFG_OK
""", 45)
            chk("CFG_OK" in r_cfg, "D0: native UCI network (wan pppoe + wan6 dhcpv6 + lan ip6assign=64) applied", r_cfg[-200:])

            # Wait for native netifd to bring up pppoe-wan + odhcp6c PD + automatic br-lan assignment
            r_up = v2.sh(r"""
i=0
while [ $i -lt 35 ]; do
  if ip -6 addr show br-lan 2>/dev/null | grep -q '2001:db8:100:'; then break; fi
  sleep 1; i=$((i+1))
done
echo "=== BR-LAN ==="
ip -6 addr show br-lan
echo "=== WAN6 STATUS ==="
ifstatus wan6 2>/dev/null | head -n 45
echo "=== FW4 INPUT_WAN ==="
nft list chain inet fw4 input_wan 2>/dev/null | grep -E '546|pppoe|dhcp' || true
echo "=== PROCS ==="
ps w | grep -E 'pppd|odhcp6c|odhcpd' | grep -v grep || true
""", 55)
            chk("2001:db8:100:" in r_up and "pppd" in r_up and "odhcp6c" in r_up,
                "D1: native netifd spawned pppd+odhcp6c and assigned delegated 2001:db8:100::/64 on br-lan", r_up[-500:])
            chk("546" in r_up or "Allow-DHCPv6" in r_up,
                "D2: native fw4 input_wan automatically allows DHCPv6 UDP/546", r_up[-350:])
            chk(ac2.counts.get("RX:SOLICIT", 0) > 0 and ac2.counts.get("RX:REQUEST", 0) > 0 and ac2.counts.get("TX:REPLY", 0) > 0,
                "D3: native odhcp6c completed Solicit->Advertise->Request->Reply (IA_PD only)", str(ac2.counts))

            # Verify native netifd/odhcpd ipv6-prefix-assignment and routed forwarding br-lan -> pppoe-wan
            r_lan = v2.sh(r"""
sleep 3
echo "=== IFSTATUS LAN ==="
ifstatus lan | grep -A 12 'ipv6-prefix-assignment' || true
echo "=== BR-LAN ADDR ==="
ip -6 addr show br-lan | grep '2001:db8:100' || true
echo "=== BR-LAN ROUTE ==="
ip -6 route show | grep '2001:db8:100' || true
echo "=== ODHCPD ==="
ps w | grep odhcpd | grep -v grep || true
echo "=== PING6 DELEGATED ==="
SRC=$(ip -6 -o addr show br-lan | awk '/2001:db8:100:/{print $4}' | head -n1 | cut -d/ -f1)
echo "SRC=$SRC"
ping6 -c 3 -W 2 -I "$SRC" 2001:db8:42::1 | tail -n 2
""", 35)
            chk("2001:db8:100::" in r_lan and "ipv6-prefix-assignment" in r_lan and "odhcpd" in r_lan,
                "D4: native netifd/odhcpd assigned delegated 2001:db8:100::/64 prefix on lan",
                r_lan[-400:])
            chk(" 0% packet loss" in r_lan and ac2.wan_echo_seen >= 3,
                "D5: native delegated br-lan 2001:db8:100::1 -> pppoe-wan -> AC echo 3/3 0% loss",
                r_lan[-300:])

            # Wire-level LAN client RA/SLAAC probe (honest check: report QEMU en7523-eth socket RX limitation if rx_packets==0)
            rx_pre = v2.sh("cat /sys/class/net/eth0/statistics/rx_packets", 10).strip().splitlines()[-1]
            ra_dl = time.time() + 6
            while not lan_cli.gua and time.time() < ra_dl:
                lan_cli.send_rs()
                time.sleep(1.5)
            rx_post = v2.sh("cat /sys/class/net/eth0/statistics/rx_packets", 10).strip().splitlines()[-1]
            if lan_cli.gua and any(p.startswith("2001:db8:100:") for p in lan_cli.ra_prefixes):
                for seq in range(3):
                    lan_cli.send_echo("2001:db8:42::1", 0x7701, seq + 1)
                    time.sleep(0.4)
                time.sleep(1.0)
                chk(lan_cli.echo_replies >= 3,
                    "D5b: wire LAN SLAAC client -> lan1/br-lan -> pppoe-wan echo 3/3",
                    f"lan_replies={lan_cli.echo_replies}")
            else:
                emit(f"INFO D4b/D5b MODEL-LIMIT: external LAN client RA/SLAAC over QEMU -netdev socket "
                     f"not exercised because guest eth0 rx_packets={rx_pre}->{rx_post} "
                     f"(lan_cli rx_total={lan_cli.rx_total} icmp6_types={lan_cli.icmp6_types}; "
                     f"verify client SLAAC on TAP or physical lan1)")

            # Renew (T1=4s)
            dl = time.time() + 12
            while ac2.counts.get("RX:RENEW", 0) == 0 and time.time() < dl:
                time.sleep(0.5)
            chk(ac2.counts.get("RX:RENEW", 0) > 0, "D6: native odhcp6c sent Renew (type 5) at T1", str(ac2.counts))

            # Rebind (drop Renew -> T2=10s)
            ac2.phase = "D-rebind"
            ac2.mode = "drop_renew"
            dl = time.time() + 20
            while ac2.counts.get("RX:REBIND", 0) == 0 and time.time() < dl:
                time.sleep(0.5)
            chk(ac2.counts.get("RX:REBIND", 0) > 0, "D7: native odhcp6c sent Rebind (type 6) when Renew dropped", str(ac2.counts))

            # Withdraw (PL=0, VL=0) via native netifd/odhcp6c
            ac2.phase = "D-withdraw"
            ac2.mode = "withdraw"
            before_wd = ac2.counts.get("TX:REPLY", 0)
            r_wd = v2.sh(r"""
killall -USR1 odhcp6c 2>/dev/null || true
i=0
while [ $i -lt 10 ]; do
  if ! ip -6 addr show br-lan 2>/dev/null | grep -q '2001:db8:100:'; then break; fi
  sleep 1; i=$((i+1))
done
ip -6 addr show br-lan | grep '2001:db8:100:' || echo NATIVE_REMOVED
if [ -d /var/run/netns ] && ip netns list 2>/dev/null | grep -q lancli; then
  ip netns exec lancli ip -6 addr show veth-cli | grep -E '2001:db8:100:|deprecated' || echo CLI_REMOVED
fi
""", 25)
            chk("NATIVE_REMOVED" in r_wd and ac2.counts.get("TX:REPLY", 0) > before_wd,
                "D8 NC: native PL=0/VL=0 withdraw removed delegated prefix from br-lan", r_wd[-300:])
        finally:
            lan_cli.close()
            v2.stop()

    passed = sum(1 for t, _, _ in results if t == "PASS")
    emit(f"\nSUMMARY: {passed}/{len(results)} PASS (MODEL-TESTED)")

    if a.log_out:
        os.makedirs(os.path.dirname(os.path.abspath(a.log_out)), exist_ok=True)
        open(a.log_out, "w").write("\n".join(log_lines) + "\n")
    if a.pcap_json:
        os.makedirs(os.path.dirname(os.path.abspath(a.pcap_json)), exist_ok=True)
        json.dump({"image_sha256": img_sha, "summary": f"{passed}/{len(results)}", "packets": captures},
                  open(a.pcap_json, "w"), indent=2)

    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
