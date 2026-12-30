"""基于 ctypes 直调 wpcap.dll (Npcap / WinPcap) 的二层高速探测引擎。"""

from __future__ import annotations

import ctypes
from ctypes import POINTER, byref, c_char, c_char_p, c_int, c_long, c_ubyte, c_uint32, c_void_p
import os
from pathlib import Path
import threading
import time
from typing import Callable

from lan_ip_finder.models import NetworkAdapter
from lan_ip_finder.protocols import (
    COMMON_INDUSTRIAL_SUBNETS,
    build_arp_request,
    build_discovery_broadcast_frames,
    iter_priority_hosts,
)

PCAP_ERRBUF_SIZE = 256
_DLL_DIR_HANDLES: list[object] = []


class PcapIf(ctypes.Structure):
    """Npcap pcap_if_t 链表节点结构。"""


PcapIf._fields_ = [
    ("next", POINTER(PcapIf)),
    ("name", c_char_p),
    ("description", c_char_p),
    ("addresses", c_void_p),
    ("flags", c_uint32),
]


class PcapPkthdr(ctypes.Structure):
    """Npcap struct pcap_pkthdr（Win64 LLP64 下 timeval 两个 long 均为 4 字节，共 16 字节）。"""

    _fields_ = [
        ("tv_sec", c_long),
        ("tv_usec", c_long),
        ("caplen", c_uint32),
        ("len", c_uint32),
    ]


def _load_wpcap() -> tuple[ctypes.CDLL | None, str | None]:
    if os.name != "nt":
        return None, None

    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidates = [
        sys_root / "System32" / "Npcap" / "wpcap.dll",
        sys_root / "System32" / "wpcap.dll",
    ]
    for dll_path in candidates:
        if not dll_path.exists():
            continue
        try:
            if hasattr(os, "add_dll_directory"):
                _DLL_DIR_HANDLES.append(os.add_dll_directory(str(dll_path.parent)))
            lib = ctypes.CDLL(str(dll_path))
            _configure_wpcap_signatures(lib)
            return lib, str(dll_path)
        except OSError:
            continue
    return None, None


def _configure_wpcap_signatures(lib: ctypes.CDLL) -> None:
    lib.pcap_findalldevs.argtypes = [POINTER(POINTER(PcapIf)), ctypes.c_char_p]
    lib.pcap_findalldevs.restype = c_int

    lib.pcap_freealldevs.argtypes = [POINTER(PcapIf)]
    lib.pcap_freealldevs.restype = None

    lib.pcap_open_live.argtypes = [c_char_p, c_int, c_int, c_int, ctypes.c_char_p]
    lib.pcap_open_live.restype = c_void_p

    lib.pcap_next_ex.argtypes = [c_void_p, POINTER(POINTER(PcapPkthdr)), POINTER(POINTER(c_ubyte))]
    lib.pcap_next_ex.restype = c_int

    lib.pcap_sendpacket.argtypes = [c_void_p, POINTER(c_ubyte), c_int]
    lib.pcap_sendpacket.restype = c_int

    lib.pcap_close.argtypes = [c_void_p]
    lib.pcap_close.restype = None


def detect_npcap() -> tuple[bool, str | None]:
    """检测本机是否安装可用的 Npcap / WinPcap 驱动。"""
    lib, dll_path = _load_wpcap()
    return (lib is not None), dll_path


class NpcapEngine:
    """使用 Npcap 进行二层混杂监听与免改本机 IP 跨网段探测。"""

    def __init__(self) -> None:
        self._lib, self.dll_path = _load_wpcap()
        self._capture_stop = threading.Event()
        self._capture_thread: threading.Thread | None = None

    @property
    def available(self) -> bool:
        return self._lib is not None

    def list_devices(self) -> list[tuple[str, str]]:
        """返回 Npcap 可打开的所有设备列表 (npf_name, description)。"""
        if self._lib is None:
            return []
        alldevs = POINTER(PcapIf)()
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        rc = self._lib.pcap_findalldevs(byref(alldevs), errbuf)
        if rc != 0:
            err = errbuf.value.decode("utf-8", errors="replace")
            raise RuntimeError(f"Npcap 枚举设备失败: {err}")

        devices: list[tuple[str, str]] = []
        try:
            cur = alldevs
            while bool(cur):
                node = cur.contents
                name = node.name.decode("utf-8", errors="replace") if node.name else ""
                desc = node.description.decode("utf-8", errors="replace") if node.description else ""
                if name:
                    devices.append((name, desc))
                cur = node.next
        finally:
            if bool(alldevs):
                self._lib.pcap_freealldevs(alldevs)
        return devices

    def find_device_name(self, adapter_guid: str) -> str | None:
        """根据网卡 GUID 精确匹配 Npcap 的 \\Device\\NPF_{GUID} 名称。"""
        target = adapter_guid.strip().upper()
        for name, _desc in self.list_devices():
            if target and target in name.upper():
                return name
        return None

    def _open_handle(self, device_name: str, read_timeout_ms: int = 200) -> c_void_p:
        assert self._lib is not None
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        handle = self._lib.pcap_open_live(
            device_name.encode("utf-8"),
            65536,
            1,  # 混杂模式
            read_timeout_ms,
            errbuf,
        )
        if not handle:
            err = errbuf.value.decode("utf-8", errors="replace")
            raise RuntimeError(f"无法打开 Npcap 网卡句柄 ({device_name}): {err}")
        return c_void_p(handle)

    def start_capture(
        self,
        adapter: NetworkAdapter,
        on_frame: Callable[[bytes], None],
        on_error: Callable[[str], None],
    ) -> None:
        """启动后台二层实时抓包线程。"""
        if self._lib is None:
            raise RuntimeError("当前环境未检测到 Npcap。")
        self.stop_capture()

        npf_name = self.find_device_name(adapter.guid)
        if not npf_name:
            raise RuntimeError(
                f"未在 Npcap 设备列表中找到网口 [{adapter.alias}] ({adapter.guid})，请确认已以管理员权限运行或重装 Npcap。"
            )

        ready = threading.Event()
        startup_error: list[str] = []
        self._capture_stop.clear()

        def _worker() -> None:
            assert self._lib is not None
            handle: c_void_p | None = None
            try:
                handle = self._open_handle(npf_name, read_timeout_ms=200)
            except Exception as exc:
                startup_error.append(str(exc))
                ready.set()
                return

            ready.set()
            hdr = POINTER(PcapPkthdr)()
            pkt_data = POINTER(c_ubyte)()
            try:
                while not self._capture_stop.is_set():
                    res = self._lib.pcap_next_ex(handle, byref(hdr), byref(pkt_data))
                    if res == 1 and bool(hdr) and bool(pkt_data):
                        caplen = hdr.contents.caplen
                        if caplen > 0:
                            raw = ctypes.string_at(pkt_data, caplen)
                            on_frame(raw)
                    elif res == 0:
                        continue
                    elif res == -1:
                        on_error("Npcap 抓包读取异常，可能网口已被禁用或拔出。")
                        break
                    else:
                        break
            except Exception as exc:
                on_error(f"Npcap 抓包线程异常: {exc}")
            finally:
                if handle:
                    self._lib.pcap_close(handle)

        self._capture_thread = threading.Thread(
            target=_worker, name="npcap-capture", daemon=True
        )
        self._capture_thread.start()
        ready.wait(timeout=3.0)
        if startup_error:
            self.stop_capture()
            raise RuntimeError(startup_error[0])

    def stop_capture(self) -> None:
        """停止实时抓包线程并等待句柄安全关闭。"""
        self._capture_stop.set()
        if self._capture_thread and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=2.5)
        self._capture_thread = None

    def active_scan(
        self,
        adapter: NetworkAdapter,
        stop_event: threading.Event,
        on_progress: Callable[[int, int, str], None],
        on_error: Callable[[str], None],
        subnets: tuple[str, ...] | list[str] = COMMON_INDUSTRIAL_SUBNETS,
    ) -> None:
        """在不改变本机网卡 IP 的前提下，通过 Npcap 直接二层发送广播唤醒与跨网段 ARP 请求。"""
        if self._lib is None:
            on_error("当前环境未检测到 Npcap。")
            return

        npf_name = self.find_device_name(adapter.guid)
        if not npf_name:
            on_error(f"未在 Npcap 中找到网口 [{adapter.alias}]。")
            return

        handle: c_void_p | None = None
        try:
            handle = self._open_handle(npf_name, read_timeout_ms=100)
            broadcast_frames = build_discovery_broadcast_frames(adapter.mac, src_ip="0.0.0.0")
            subnet_list = list(subnets)
            hosts = list(iter_priority_hosts())
            total_steps = len(broadcast_frames) * 2 + len(subnet_list) * len(hosts)
            done = 0

            # 阶段 1：发送多协议广播唤醒帧（2 轮，触发西门子/罗克韦尔/IoT秒回）
            for round_idx in range(2):
                if stop_event.is_set():
                    return
                for frame in broadcast_frames:
                    if stop_event.is_set():
                        return
                    self._send_raw(handle, frame)
                    done += 1
                on_progress(done, total_steps, f"正在发送多协议广播唤醒帧 (第 {round_idx + 1}/2 轮)...")
                time.sleep(0.15)

            # 阶段 2：按优先级逐个网段发送跨网段二层 ARP 探测（控速 ~1200 pps）
            batch_count = 0
            for subnet in subnet_list:
                if stop_event.is_set():
                    return
                on_progress(done, total_steps, f"正在探测工控/IoT 网段 {subnet}.0/24 ...")
                for host in hosts:
                    if stop_event.is_set():
                        return
                    # 伪装成同网段 .254（若扫 .254 本身则伪装为 .253）发出二层 ARP 请求
                    spoof_src_ip = f"{subnet}.254" if host != 254 else f"{subnet}.253"
                    frame = build_arp_request(adapter.mac, spoof_src_ip, f"{subnet}.{host}")
                    self._send_raw(handle, frame)
                    done += 1
                    batch_count += 1
                    if batch_count % 20 == 0:
                        on_progress(done, total_steps, f"正在探测网段 {subnet}.0/24 ...")
                        time.sleep(0.015)

            on_progress(total_steps, total_steps, "常见工控/IoT 网段扫描完成。")
        except Exception as exc:
            on_error(f"Npcap 主动扫描异常: {exc}")
        finally:
            if handle:
                self._lib.pcap_close(handle)

    def _send_raw(self, handle: c_void_p, frame: bytes) -> None:
        assert self._lib is not None
        buf = (c_ubyte * len(frame)).from_buffer_copy(frame)
        rc = self._lib.pcap_sendpacket(handle, buf, len(frame))
        if rc != 0:
            raise RuntimeError("Npcap 发送数据帧失败，请检查网线或网口状态。")
