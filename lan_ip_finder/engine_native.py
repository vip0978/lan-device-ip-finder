"""Windows 10/11 原生免驱动降级探测引擎（pktmon 监听 + 临时辅助 IP SendARP）。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import byref, c_ubyte, c_ulong
import ipaddress
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from typing import Callable

from lan_ip_finder.adapter_manager import CREATE_NO_WINDOW, is_admin, run_hidden_command
from lan_ip_finder.models import NetworkAdapter, PacketObservation
from lan_ip_finder.oui_db import mac_bytes_to_str, normalize_mac
from lan_ip_finder.protocols import (
    TIER1_SUBNETS,
    build_ethernet_ip_list_identity_payload,
    build_mdns_ptr_query_payload,
    build_ssdp_msearch_payload,
    build_ws_discovery_probe_payload,
    iter_priority_hosts,
)

_MAC_PATTERN = re.compile(r"([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})")
_ARP_WHO_HAS_RE = re.compile(
    r"who-has\s+(\d+\.\d+\.\d+\.\d+)\s+(?:tell\s+)?(\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)
_ARP_IS_AT_RE = re.compile(
    r"(\d+\.\d+\.\d+\.\d+)\s+is-at\s+([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})",
    re.IGNORECASE,
)
_IPV4_FLOW_RE = re.compile(
    r"(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?\s*>\s*(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?"
)


def detect_pktmon() -> bool:
    """检查当前系统是否内置 Windows 10/11 pktmon 工具。"""
    if os.name != "nt":
        return False
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    return (sys_root / "System32" / "pktmon.exe").exists()


def _is_usable_ip(ip_text: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_text)
    except ValueError:
        return False
    return not (
        addr.is_unspecified
        or addr.is_multicast
        or addr == ipaddress.IPv4Address("255.255.255.255")
    )


def parse_pktmon_line(
    line: str, local_macs: set[str] | None = None
) -> PacketObservation | None:
    """解析 pktmon 实时日志输出文本行，提取非本机的设备 IP/MAC 线索。"""
    text = (line or "").strip()
    if not text:
        return None

    normalized_locals = {m for m in (normalize_mac(x) for x in (local_macs or set())) if m}
    mac_matches = [normalize_mac(m) for m in _MAC_PATTERN.findall(text)]
    mac_matches = [m for m in mac_matches if m and m != "00:00:00:00:00:00"]
    if not mac_matches:
        return None

    src_mac = mac_matches[0]
    if src_mac in normalized_locals:
        return None

    # 1. ARP Request: Request who-has <target> tell <sender>
    who_has = _ARP_WHO_HAS_RE.search(text)
    if who_has:
        target_ip, sender_ip = who_has.group(1), who_has.group(2)
        if sender_ip == "0.0.0.0" and _is_usable_ip(target_ip):
            return PacketObservation(
                ip=target_ip,
                mac=src_mac,
                source="ARP探测(免驱动)",
                clue="设备开机检测 IP 冲突 (ARP Probe)",
            )
        if _is_usable_ip(sender_ip):
            if sender_ip == target_ip:
                return PacketObservation(
                    ip=sender_ip,
                    mac=src_mac,
                    source="免费ARP(免驱动)",
                    clue="开机/重连声明 IP (GARP)",
                )
            clue = (
                f"正在寻找目标 IP: {target_ip}"
                if _is_usable_ip(target_ip)
                else "ARP 请求"
            )
            return PacketObservation(
                ip=sender_ip, mac=src_mac, source="ARP请求(免驱动)", clue=clue
            )

    # 2. ARP Reply: Reply <sender_ip> is-at <sender_mac>
    is_at = _ARP_IS_AT_RE.search(text)
    if is_at:
        sender_ip = is_at.group(1)
        reply_mac = normalize_mac(is_at.group(2)) or src_mac
        if reply_mac not in normalized_locals and _is_usable_ip(sender_ip):
            return PacketObservation(
                ip=sender_ip,
                mac=reply_mac,
                source="ARP应答(免驱动)",
                clue="响应 ARP 探测",
            )

    # 3. IPv4 流量行: <src_ip>.<sport> > <dst_ip>.<dport>
    if "ethertype IPv4" in text or "IPv4" in text:
        flow = _IPV4_FLOW_RE.search(text)
        if flow:
            src_ip, _sport, dst_ip, dport = (
                flow.group(1),
                flow.group(2),
                flow.group(3),
                flow.group(4),
            )
            if _is_usable_ip(src_ip):
                target_desc = f"{dst_ip}:{dport}" if dport else dst_ip
                return PacketObservation(
                    ip=src_ip,
                    mac=src_mac,
                    source="IPv4(免驱动)",
                    clue=f"通信目标 -> {target_desc}",
                )

    return None


def send_arp_win32(target_ip: str, src_ip: str = "0.0.0.0") -> str | None:
    """调用 Windows 原生 iphlpapi.dll SendARP 获取目标 IP 的 MAC 地址。"""
    if os.name != "nt":
        return None
    iphlpapi = ctypes.windll.iphlpapi
    dest_int = int.from_bytes(socket.inet_aton(target_ip), "little")
    src_int = int.from_bytes(socket.inet_aton(src_ip), "little")
    mac_buf = (c_ubyte * 6)()
    mac_len = c_ulong(6)
    rc = iphlpapi.SendARP(c_ulong(dest_int), c_ulong(src_int), byref(mac_buf), byref(mac_len))
    if rc == 0 and mac_len.value == 6:
        return mac_bytes_to_str(bytes(mac_buf))
    return None


class NativeEngine:
    """Win10/11 免驱动降级引擎：pktmon 抓包 + 临时辅助 IP SendARP。"""

    def __init__(self) -> None:
        self.pktmon_available = detect_pktmon()
        self._capture_stop = threading.Event()
        self._capture_proc: subprocess.Popen[bytes] | None = None
        self._capture_thread: threading.Thread | None = None

    def _find_pktmon_comp_id(self, adapter_mac: str) -> str | None:
        target = adapter_mac.replace(":", "-").upper()
        code, stdout, _stderr = run_hidden_command(["pktmon", "comp", "list"], timeout=10)
        if code != 0 or not stdout:
            return None
        for line in stdout.splitlines():
            if target in line.upper():
                parts = line.strip().split()
                if parts and parts[0].isdigit():
                    return parts[0]
        return None

    def start_capture(
        self,
        adapter: NetworkAdapter,
        on_observation: Callable[[PacketObservation], None],
        on_error: Callable[[str], None],
    ) -> None:
        """启动 pktmon 实时抓包监听器（需管理员权限）。"""
        if not self.pktmon_available:
            raise RuntimeError("当前 Windows 系统未自带 pktmon.exe，请安装 Npcap 后使用全部抓包功能。")
        if not is_admin():
            raise PermissionError("免驱动实时抓包需要管理员权限，请点击右上角“提权重启”。")

        self.stop_capture()
        self._cleanup_pktmon()
        comp_id = self._find_pktmon_comp_id(adapter.mac)

        cmd = ["pktmon", "start", "--capture"]
        if comp_id:
            cmd.extend(["--comp", comp_id])
        cmd.extend(["--pkt-size", "128", "--log-mode", "real-time"])

        self._capture_stop.clear()
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        self._capture_proc = proc
        local_macs = {adapter.mac}

        def _reader() -> None:
            try:
                assert proc.stdout is not None
                while not self._capture_stop.is_set():
                    raw_line = proc.stdout.readline()
                    if not raw_line:
                        break
                    text = raw_line.decode("utf-8", errors="replace")
                    obs = parse_pktmon_line(text, local_macs=local_macs)
                    if obs is not None:
                        on_observation(obs)
            except Exception as exc:
                if not self._capture_stop.is_set():
                    on_error(f"免驱动监听读取异常: {exc}")
            finally:
                self._cleanup_pktmon()

        self._capture_thread = threading.Thread(
            target=_reader, name="native-pktmon", daemon=True
        )
        self._capture_thread.start()

    def stop_capture(self) -> None:
        """停止 pktmon 会话并清理过滤规则。"""
        self._capture_stop.set()
        proc = self._capture_proc
        self._capture_proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        self._cleanup_pktmon()
        if self._capture_thread and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=2.0)
        self._capture_thread = None

    @staticmethod
    def _cleanup_pktmon() -> None:
        if not detect_pktmon():
            return
        try:
            run_hidden_command(["pktmon", "stop"], timeout=8)
            run_hidden_command(["pktmon", "filter", "remove"], timeout=8)
        except Exception:
            pass

    def _send_udp_broadcast_probes(self) -> None:
        probes = [
            ("255.255.255.255", 44818, build_ethernet_ip_list_identity_payload()),
            ("239.255.255.250", 1900, build_ssdp_msearch_payload()),
            ("239.255.255.250", 3702, build_ws_discovery_probe_payload()),
            ("224.0.0.251", 5353, build_mdns_ptr_query_payload()),
        ]
        for host, port, payload in probes:
            sock = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.settimeout(0.2)
                sock.sendto(payload, (host, port))
            except OSError:
                pass
            finally:
                if sock is not None:
                    sock.close()

    def active_scan(
        self,
        adapter: NetworkAdapter,
        stop_event: threading.Event,
        on_progress: Callable[[int, int, str], None],
        on_observation: Callable[[PacketObservation], None],
        on_error: Callable[[str], None],
        subnets: tuple[str, ...] | list[str] = TIER1_SUBNETS,
    ) -> None:
        """免驱动模式主动扫描：临时挂载辅助 IP 后并发调用 SendARP，结束即刻清理。"""
        if not is_admin():
            on_error("免驱动跨网段主动扫描需要管理员权限，请点击右上角“提权重启”。")
            return

        self._send_udp_broadcast_probes()
        subnet_list = list(subnets)
        hosts = list(iter_priority_hosts())
        total_steps = len(subnet_list) * len(hosts)
        done = 0
        norm_local = normalize_mac(adapter.mac)

        for subnet in subnet_list:
            if stop_event.is_set():
                return
            helper_ip = f"{subnet}.254"
            added_helper = False
            on_progress(done, total_steps, f"免驱动扫描网段 {subnet}.0/24 ...")

            try:
                code, _out, err = run_hidden_command(
                    [
                        "netsh",
                        "interface",
                        "ipv4",
                        "add",
                        "address",
                        f"name={adapter.alias}",
                        f"addr={helper_ip}",
                        "mask=255.255.255.0",
                    ],
                    timeout=10,
                )
                if code == 0:
                    added_helper = True
                    time.sleep(0.15)
                else:
                    # 若本身该网段已有 IP 也可继续尝试 SendARP；记录非致命警告
                    if "对象已存在" not in err and "already" not in err.lower():
                        pass

                with ThreadPoolExecutor(max_workers=32) as pool:
                    futures = {
                        pool.submit(send_arp_win32, f"{subnet}.{h}", helper_ip): f"{subnet}.{h}"
                        for h in hosts
                        if f"{subnet}.{h}" != helper_ip
                    }
                    for fut, target_ip in futures.items():
                        if stop_event.is_set():
                            break
                        mac = fut.result()
                        done += 1
                        if mac and normalize_mac(mac) != norm_local:
                            on_observation(
                                PacketObservation(
                                    ip=target_ip,
                                    mac=mac,
                                    source="SendARP(免驱动)",
                                    clue="响应系统 ARP 探测",
                                )
                            )
                        if done % 25 == 0:
                            on_progress(done, total_steps, f"免驱动扫描网段 {subnet}.0/24 ...")
                    # 若提前取消，把剩余计数对齐
                    done = min(total_steps, done + (1 if helper_ip else 0))
            finally:
                if added_helper:
                    run_hidden_command(
                        [
                            "netsh",
                            "interface",
                            "ipv4",
                            "delete",
                            "address",
                            f"name={adapter.alias}",
                            f"addr={helper_ip}",
                        ],
                        timeout=10,
                    )

        if not stop_event.is_set():
            on_progress(total_steps, total_steps, "免驱动常见工控网段扫描完成。")
