"""双引擎探测调度器与线程安全设备去重聚合服务。"""

from __future__ import annotations

import threading
import time
from typing import Callable

from lan_ip_finder.adapter_manager import is_admin
from lan_ip_finder.engine_native import NativeEngine, detect_pktmon
from lan_ip_finder.engine_npcap import NpcapEngine, detect_npcap
from lan_ip_finder.models import (
    DiscoveredDevice,
    EngineCapabilities,
    NetworkAdapter,
    PacketObservation,
)
from lan_ip_finder.oui_db import lookup_vendor, normalize_mac
from lan_ip_finder.protocols import (
    COMMON_INDUSTRIAL_SUBNETS,
    TIER1_SUBNETS,
    parse_ethernet_frame,
)


def probe_capabilities(
    npcap_detector: Callable[[], tuple[bool, str | None]] = detect_npcap,
    pktmon_detector: Callable[[], bool] = detect_pktmon,
    admin_checker: Callable[[], bool] = is_admin,
) -> EngineCapabilities:
    """探测运行环境能力并决定默认引擎模式。"""
    has_npcap, npcap_path = npcap_detector()
    has_pktmon = pktmon_detector()
    admin = admin_checker()

    if has_npcap:
        msg = "已启用 Npcap 二层极速模式（支持免改本机 IP 高速探测全网段）"
        if not admin:
            msg += "；建议以管理员运行以使用“一键配对同网段 IP”。"
        return EngineCapabilities(
            mode="npcap",
            npcap_available=True,
            npcap_path=npcap_path,
            pktmon_available=has_pktmon,
            is_admin=admin,
            message=msg,
        )

    if has_pktmon:
        return EngineCapabilities(
            mode="native",
            npcap_available=False,
            npcap_path=None,
            pktmon_available=True,
            is_admin=admin,
            message="未检测到 Npcap，已自动切换为 Windows 免驱动模式（推荐安装 Npcap 获取更快完整探测）。",
        )

    return EngineCapabilities(
        mode="limited",
        npcap_available=False,
        npcap_path=None,
        pktmon_available=False,
        is_admin=admin,
        message="未检测到 Npcap 且系统不支持 pktmon，仅可使用主动 ARP 扫描。",
    )


class DeviceRegistry:
    """线程安全的发现设备去重聚合表（支持无 IP DHCP 设备后续自动补全 IP）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._devices: dict[tuple[str, str], DiscoveredDevice] = {}

    def record(self, obs: PacketObservation) -> DiscoveredDevice:
        norm_mac = normalize_mac(obs.mac) or obs.mac.upper()
        ip_str = obs.ip.strip()

        with self._lock:
            # 若先抓到无 IP 的 DHCP Discover，后续抓到同一 MAC 带 IP 的包，自动原地升级补全 IP
            blank_key = ("", norm_mac)
            key = (ip_str, norm_mac)

            if ip_str and blank_key in self._devices and key not in self._devices:
                existing = self._devices.pop(blank_key)
                existing.ip = ip_str
                self._devices[key] = existing
            elif not ip_str:
                # 若同一 MAC 已经有了明确 IP，把 DHCP 线索合并进第一条带 IP 的记录中
                matched_key = next(
                    (k for k in self._devices if k[1] == norm_mac and k[0]), None
                )
                if matched_key is not None:
                    key = matched_key

            device = self._devices.get(key)
            now = obs.timestamp or time.time()
            if device is None:
                vendor = lookup_vendor(norm_mac)
                sources = [obs.source] if obs.source else []
                clues = [obs.clue] if obs.clue else []
                device = DiscoveredDevice(
                    ip=ip_str,
                    mac=norm_mac,
                    vendor=vendor,
                    sources=sources,
                    clues=clues,
                    device_name=obs.device_name.strip(),
                    netmask=obs.netmask.strip(),
                    gateway=obs.gateway.strip(),
                    first_seen=now,
                    last_seen=now,
                    packet_count=1,
                )
                self._devices[key] = device
            else:
                device.last_seen = max(device.last_seen, now)
                device.packet_count += 1
                if obs.source and obs.source not in device.sources:
                    if len(device.sources) < 5:
                        device.sources.append(obs.source)
                if obs.clue and obs.clue not in device.clues:
                    device.clues.append(obs.clue)
                    if len(device.clues) > 4:
                        device.clues.pop(0)
                if obs.device_name and not device.device_name:
                    device.device_name = obs.device_name.strip()
                if obs.netmask and not device.netmask:
                    device.netmask = obs.netmask.strip()
                if obs.gateway and not device.gateway:
                    device.gateway = obs.gateway.strip()

            return device

    def list_devices(self) -> list[DiscoveredDevice]:
        with self._lock:
            return sorted(
                self._devices.values(),
                key=lambda d: d.last_seen,
                reverse=True,
            )

    def clear(self) -> None:
        with self._lock:
            self._devices.clear()


class ScannerService:
    """统一管理被动实时监听与跨未知网段主动扫描的业务服务。"""

    def __init__(
        self,
        capabilities: EngineCapabilities | None = None,
        npcap_engine: NpcapEngine | None = None,
        native_engine: NativeEngine | None = None,
    ) -> None:
        self.capabilities = capabilities or probe_capabilities()
        self.npcap = npcap_engine or (NpcapEngine() if self.capabilities.npcap_available else None)
        self.native = native_engine or NativeEngine()
        self.registry = DeviceRegistry()

        self._listening = False
        self._scanning = False
        self._scan_stop = threading.Event()
        self._scan_thread: threading.Thread | None = None
        self._local_macs: set[str] = set()

    @property
    def is_listening(self) -> bool:
        return self._listening

    @property
    def is_scanning(self) -> bool:
        return self._scanning

    def start_listening(
        self,
        adapter: NetworkAdapter,
        on_device: Callable[[DiscoveredDevice], None],
        on_error: Callable[[str], None],
    ) -> None:
        if self._listening:
            return
        self._local_macs = {normalize_mac(adapter.mac)}

        def _handle_obs(obs: PacketObservation) -> None:
            if normalize_mac(obs.mac) in self._local_macs:
                return
            device = self.registry.record(obs)
            on_device(device)

        def _handle_frame(raw: bytes) -> None:
            for obs in parse_ethernet_frame(raw, local_macs=self._local_macs):
                _handle_obs(obs)

        if self.capabilities.mode == "npcap" and self.npcap and self.npcap.available:
            self.npcap.start_capture(adapter, on_frame=_handle_frame, on_error=on_error)
            self._listening = True
            return

        if self.native.pktmon_available:
            self.native.start_capture(adapter, on_observation=_handle_obs, on_error=on_error)
            self._listening = True
            return

        raise RuntimeError("当前无可用的抓包引擎（未安装 Npcap 且系统缺少 pktmon）。")

    def stop_listening(self) -> None:
        if not self._listening:
            return
        self._listening = False
        if self.npcap:
            self.npcap.stop_capture()
        self.native.stop_capture()

    def start_active_scan(
        self,
        adapter: NetworkAdapter,
        on_device: Callable[[DiscoveredDevice], None],
        on_progress: Callable[[int, int, str], None],
        on_done: Callable[[], None],
        on_error: Callable[[str], None],
    ) -> None:
        """启动一键主动扫描；若尚未开启监听则自动先开启监听以捕获全网段回包。"""
        if self._scanning:
            return

        if not self._listening:
            try:
                self.start_listening(adapter, on_device=on_device, on_error=on_error)
            except Exception as exc:
                # 若仅抓包不可用（如非管理员无 Npcap），仍可允许提示或继续
                on_error(str(exc))
                if self.capabilities.mode == "npcap":
                    on_done()
                    return

        self._scan_stop.clear()
        self._scanning = True

        def _handle_obs(obs: PacketObservation) -> None:
            if normalize_mac(obs.mac) in self._local_macs:
                return
            device = self.registry.record(obs)
            on_device(device)

        def _scan_worker() -> None:
            try:
                if self.capabilities.mode == "npcap" and self.npcap and self.npcap.available:
                    self.npcap.active_scan(
                        adapter=adapter,
                        stop_event=self._scan_stop,
                        on_progress=on_progress,
                        on_error=on_error,
                        subnets=COMMON_INDUSTRIAL_SUBNETS,
                    )
                else:
                    self.native.active_scan(
                        adapter=adapter,
                        stop_event=self._scan_stop,
                        on_progress=on_progress,
                        on_observation=_handle_obs,
                        on_error=on_error,
                        subnets=TIER1_SUBNETS,
                    )
            finally:
                self._scanning = False
                on_done()

        self._scan_thread = threading.Thread(
            target=_scan_worker, name="active-scan", daemon=True
        )
        self._scan_thread.start()

    def stop_active_scan(self) -> None:
        self._scan_stop.set()
        if self._scan_thread and self._scan_thread.is_alive():
            self._scan_thread.join(timeout=3.0)
        self._scan_thread = None
        self._scanning = False

    def clear(self) -> None:
        self.registry.clear()

    def shutdown(self) -> None:
        self.stop_active_scan()
        self.stop_listening()
