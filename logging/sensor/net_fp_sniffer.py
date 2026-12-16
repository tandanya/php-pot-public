#!/usr/bin/env python3
"""
Passive T-Pot / Stage-1 Network Fingerprinting Sidecar (`net_fp_sniffer.py`)
=============================================================================
Pure Python stdlib passive sniffer computing:
- JA4T (TCP SYN Window Size, Option Order, MSS, Window Scale) + passive `tcp_os`
- JA4  (TLS ClientHello protocol, SNI, cipher/extension counts, ALPN, sorted SHA-256 hashes)

Writes `/opt/honeypot/logs/net_fp_live.json` atomically so `Agora_Logger::lookupNetFp()`
and `agora_sensor_v3.py` correlate client stack fingerprints without placing a proxy in front of Apache.
"""
import hashlib
import json
import os
import socket
import struct
import threading
import time
from typing import Dict, Optional, Set, Tuple


DEFAULT_FP_MAP_PATH = "/opt/honeypot/logs/net_fp_live.json"
DEFAULT_MONITORED_PORTS = {80, 443, 5432, 7777}
MAX_ENTRIES = 4096
ENTRY_TTL_SECONDS = 180.0

_OPT_NAMES = {
    0: "eol",
    1: "nop",
    2: "mss",
    3: "ws",
    4: "sok",
    8: "ts",
}


def is_grease(val: int) -> bool:
    """Returns True if a 16-bit TLS identifier matches RFC 8701 GREASE (0x?a?a)."""
    return (val & 0x0F0F) == 0x0A0A


def normalize_initial_ttl(ttl: int) -> int:
    """Rounds observed IPv4 TTL up to standard OS initial TTL buckets."""
    if ttl <= 64:
        return 64
    if ttl <= 128:
        return 128
    return 255


def compute_ja4t_and_os(win: int, options_bytes: bytes, ttl: int) -> Tuple[str, str]:
    """Parses raw TCP options and TTL into canonical JA4T and passive OS estimate."""
    opts_list = []
    mss_val = "00"
    ws_val = "00"
    idx = 0
    n = len(options_bytes)
    while idx < n:
        kind = options_bytes[idx]
        if kind == 0:
            break
        if kind == 1:
            opts_list.append("01")
            idx += 1
            continue
        if idx + 1 >= n:
            break
        opt_len = options_bytes[idx + 1]
        if opt_len < 2 or idx + opt_len > n:
            break
        opts_list.append(f"{kind:02d}")
        if kind == 2 and opt_len == 4:
            mss_val = str(struct.unpack("!H", options_bytes[idx + 2:idx + 4])[0])
        elif kind == 3 and opt_len == 3:
            ws_val = str(options_bytes[idx + 2])
        idx += opt_len

    opts_str = "-".join(opts_list) if opts_list else "00"
    ja4t = f"{win}_{opts_str}_{mss_val}_{ws_val}"

    init_ttl = normalize_initial_ttl(ttl)
    if init_ttl == 64:
        # macOS/FreeBSD default SYN window is 65535 with window scaling (`03` = ws)
        if win == 65535 and "03" in opts_list:
            tcp_os = "macos_bsd"
        else:
            tcp_os = "linux"
    elif init_ttl == 128:
        tcp_os = "windows"
    else:
        tcp_os = "other"
    return ja4t, tcp_os


def _tls_ver_label(ver: int) -> str:
    return {
        0x0304: "t13",
        0x0303: "t12",
        0x0302: "t11",
        0x0301: "t10",
        0x0300: "s30",
    }.get(ver, "t00")


def compute_ja4_from_tls_payload(payload: bytes) -> Optional[str]:
    """Computes canonical JA4 fingerprint from a TCP payload carrying a TLS ClientHello."""
    if len(payload) < 43:
        return None
    # Record type 0x16 = Handshake; Handshake type 0x01 = ClientHello
    if payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        pos = 9  # Skip 5-byte TLS record hdr + 4-byte Handshake hdr
        if pos + 34 > len(payload):
            return None
        legacy_ver = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2 + 32  # legacy_version + 32-byte random

        if pos >= len(payload):
            return None
        sid_len = payload[pos]
        pos += 1 + sid_len
        if pos + 2 > len(payload):
            return None

        ciphers_len = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2
        if pos + ciphers_len > len(payload):
            return None
        ciphers = []
        for i in range(0, ciphers_len, 2):
            c = struct.unpack("!H", payload[pos + i:pos + i + 2])[0]
            if not is_grease(c):
                ciphers.append(f"{c:04x}")
        pos += ciphers_len

        if pos >= len(payload):
            return None
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return None

        exts_total_len = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2
        exts_end = min(len(payload), pos + exts_total_len)

        sni_present = False
        alpn_tag = "00"
        supported_vers = []
        ext_ids_for_hash = []
        ext_count = 0
        sig_algs = []

        while pos + 4 <= exts_end:
            ext_type, ext_len = struct.unpack("!HH", payload[pos:pos + 4])
            pos += 4
            if pos + ext_len > exts_end:
                break
            ext_data = payload[pos:pos + ext_len]
            pos += ext_len

            if is_grease(ext_type):
                continue
            ext_count += 1
            if ext_type == 0x0000:
                sni_present = True
            elif ext_type == 0x0010 and len(ext_data) >= 3:
                # ALPN first protocol
                list_len = struct.unpack("!H", ext_data[:2])[0]
                if 2 < len(ext_data) and list_len > 0:
                    first_len = ext_data[2]
                    proto_b = ext_data[3:3 + first_len]
                    if proto_b == b"h2":
                        alpn_tag = "h2"
                    elif proto_b.startswith(b"http/1"):
                        alpn_tag = "h1"
                    elif len(proto_b) >= 2:
                        cleaned = "".join(ch for ch in proto_b.decode("ascii", errors="ignore") if ch.isalnum())
                        alpn_tag = (cleaned[:2] or "00").lower()
            elif ext_type == 0x002B and len(ext_data) >= 3:
                # supported_versions (1-byte length + u16 list)
                v_len = ext_data[0]
                for i in range(1, min(1 + v_len, len(ext_data) - 1), 2):
                    v = struct.unpack("!H", ext_data[i:i + 2])[0]
                    if not is_grease(v):
                        supported_vers.append(v)
            elif ext_type == 0x000D and len(ext_data) >= 4:
                # signature_algorithms preserves original order after '_' in JA4_c
                sa_len = struct.unpack("!H", ext_data[:2])[0]
                for i in range(2, min(2 + sa_len, len(ext_data) - 1), 2):
                    sa = struct.unpack("!H", ext_data[i:i + 2])[0]
                    if not is_grease(sa):
                        sig_algs.append(f"{sa:04x}")

            if ext_type not in (0x0000, 0x0010):
                ext_ids_for_hash.append(f"{ext_type:04x}")

        top_ver = max(supported_vers) if supported_vers else legacy_ver
        proto_str = _tls_ver_label(top_ver)
        sni_char = "d" if sni_present else "i"
        c_cnt = min(99, len(ciphers))
        e_cnt = min(99, ext_count)

        ciphers_sorted = ",".join(sorted(ciphers))
        cipher_h12 = hashlib.sha256(ciphers_sorted.encode("ascii")).hexdigest()[:12] if ciphers else "000000000000"

        ext_part = ",".join(sorted(ext_ids_for_hash))
        if sig_algs:
            ext_material = f"{ext_part}_{','.join(sig_algs)}"
        else:
            ext_material = ext_part
        ext_h12 = hashlib.sha256(ext_material.encode("ascii")).hexdigest()[:12] if ext_material else "000000000000"

        return f"{proto_str}{sni_char}{c_cnt:02d}{e_cnt:02d}{alpn_tag}_{cipher_h12}_{ext_h12}"
    except Exception:
        return None


def parse_ipv4_tcp_packet(raw_packet: bytes, has_eth: bool = True) -> Optional[dict]:
    """Extracts source/dest endpoints and passive JA4T/JA4 metadata from raw Ethernet+IPv4+TCP bytes."""
    offset = 0
    if has_eth:
        if len(raw_packet) < 14:
            return None
        eth_proto = struct.unpack("!H", raw_packet[12:14])[0]
        offset = 14
        # Handle optional single 802.1Q VLAN tag
        if eth_proto == 0x8100 and len(raw_packet) >= 18:
            eth_proto = struct.unpack("!H", raw_packet[16:18])[0]
            offset = 18
        if eth_proto != 0x0800:
            return None

    if len(raw_packet) < offset + 20:
        return None
    ver_ihl = raw_packet[offset]
    if (ver_ihl >> 4) != 4:
        return None
    ip_hdr_len = (ver_ihl & 0x0F) * 4
    if ip_hdr_len < 20 or len(raw_packet) < offset + ip_hdr_len + 20:
        return None

    total_len = struct.unpack("!H", raw_packet[offset + 2:offset + 4])[0]
    ttl = raw_packet[offset + 8]
    ip_proto = raw_packet[offset + 9]
    if ip_proto != 6:  # TCP only
        return None

    src_ip = socket.inet_ntoa(raw_packet[offset + 12:offset + 16])
    dst_ip = socket.inet_ntoa(raw_packet[offset + 16:offset + 20])

    tcp_start = offset + ip_hdr_len
    src_port, dst_port, _seq, _ack, data_off_flags, win = struct.unpack(
        "!HHIIHH", raw_packet[tcp_start:tcp_start + 16]
    )
    tcp_hdr_len = ((data_off_flags >> 12) & 0x0F) * 4
    flags = data_off_flags & 0x3F
    if tcp_hdr_len < 20 or len(raw_packet) < tcp_start + tcp_hdr_len:
        return None

    options_bytes = raw_packet[tcp_start + 20:tcp_start + tcp_hdr_len]
    ip_end = min(len(raw_packet), offset + total_len) if total_len >= ip_hdr_len + tcp_hdr_len else len(raw_packet)
    payload = raw_packet[tcp_start + tcp_hdr_len:ip_end]

    is_syn = bool(flags & 0x02) and not bool(flags & 0x10)
    ja4t = ""
    tcp_os = ""
    if is_syn:
        ja4t, tcp_os = compute_ja4t_and_os(win, options_bytes, ttl)

    ja4 = compute_ja4_from_tls_payload(payload) if payload else None
    if not is_syn and not ja4:
        return None

    return {
        "src_ip": src_ip,
        "src_port": int(src_port),
        "dst_ip": dst_ip,
        "dst_port": int(dst_port),
        "ja4t": ja4t,
        "tcp_os": tcp_os,
        "ja4": ja4 or "",
    }


class PassiveNetFpSniffer:
    """Background daemon capturing JA4/JA4T passively via AF_PACKET without modifying network topology."""

    def __init__(
        self,
        map_path: str = DEFAULT_FP_MAP_PATH,
        monitored_ports: Optional[Set[int]] = None,
        interface: str = "",
    ):
        self.map_path = map_path
        self.monitored_ports = monitored_ports or set(DEFAULT_MONITORED_PORTS)
        self.interface = interface
        self._lock = threading.Lock()
        self._entries: Dict[str, dict] = {}
        self._dirty = False
        self._last_flush = 0.0
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def record_packet_meta(self, meta: dict, now_ts: Optional[float] = None) -> None:
        if not meta:
            return
        now = float(now_ts if now_ts is not None else time.time())
        dst_port = int(meta.get("dst_port", 0))
        if self.monitored_ports and dst_port not in self.monitored_ports:
            return

        src_ip = str(meta.get("src_ip", ""))
        src_port = int(meta.get("src_port", 0))
        if not src_ip:
            return

        ep_key = f"{src_ip}:{src_port}"
        ip_key = f"ip:{src_ip}"
        with self._lock:
            for key in (ep_key, ip_key):
                cur = self._entries.get(key, {"ja4": "", "ja4t": "", "tcp_os": "", "ts": int(now)})
                if meta.get("ja4t"):
                    cur["ja4t"] = meta["ja4t"]
                if meta.get("tcp_os"):
                    cur["tcp_os"] = meta["tcp_os"]
                if meta.get("ja4"):
                    cur["ja4"] = meta["ja4"]
                cur["ts"] = int(now)
                self._entries[key] = cur
            if len(self._entries) > MAX_ENTRIES:
                cutoff = int(now - ENTRY_TTL_SECONDS)
                self._entries = {k: v for k, v in self._entries.items() if int(v.get("ts", 0)) >= cutoff}
            self._dirty = True

    def lookup(self, src_ip: str, src_port: int = 0) -> dict:
        with self._lock:
            if src_port > 0 and f"{src_ip}:{src_port}" in self._entries:
                return dict(self._entries[f"{src_ip}:{src_port}"])
            if f"ip:{src_ip}" in self._entries:
                return dict(self._entries[f"ip:{src_ip}"])
        return {"ja4": "", "ja4t": "", "tcp_os": ""}

    def flush_if_needed(self, force: bool = False) -> None:
        now = time.time()
        with self._lock:
            if not self._dirty and not force:
                return
            if not force and (now - self._last_flush) < 0.25:
                return
            snapshot = dict(self._entries)
            self._dirty = False
            self._last_flush = now

        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.map_path)), exist_ok=True)
            tmp_path = f"{self.map_path}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(snapshot, f)
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, self.map_path)
        except Exception:
            pass

    def _run_loop(self) -> None:
        af_packet = getattr(socket, "AF_PACKET", None)
        if af_packet is None:
            return
        try:
            sock = socket.socket(af_packet, socket.SOCK_RAW, socket.ntohs(0x0003))
            if self.interface:
                sock.bind((self.interface, 0))
            sock.settimeout(0.5)
        except Exception:
            return

        try:
            while not self._stop_event.is_set():
                try:
                    raw_pkt, _ = sock.recvfrom(65535)
                except socket.timeout:
                    self.flush_if_needed()
                    continue
                except Exception:
                    break
                meta = parse_ipv4_tcp_packet(raw_pkt, has_eth=True)
                if meta:
                    self.record_packet_meta(meta)
                self.flush_if_needed()
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run_loop, name="PassiveNetFpSniffer", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.flush_if_needed(force=True)
