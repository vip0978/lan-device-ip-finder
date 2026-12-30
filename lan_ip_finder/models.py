"""核心数据模型定义。"""

from __future__ import annotations

from dataclasses import dataclass, field
import time


@dataclass(slots=True)
class NetworkAdapter:
    """Windows 网络适配器信息模型。"""

    guid: str
    alias: str
    description: str
    mac: str
    is_up: bool
    link_speed: str
    is_ethernet: bool
    is_virtual: bool
    dhcp_enabled: bool
    ipv4_addresses: list[tuple[str, str]] = field(default_factory=list)
    gateways: list[str] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)


@dataclass(slots=True)
class PacketObservation:
    """单次抓包或探测解析出的设备观测记录。"""

    ip: str
    mac: str
    source: str
    clue: str = ""
    device_name: str = ""
    netmask: str = ""
    gateway: str = ""
    timestamp: float = field(default_factory=time.time)


@dataclass(slots=True)
class DiscoveredDevice:
    """去重聚合后的目标设备记录。"""

    ip: str
    mac: str
    vendor: str
    sources: list[str] = field(default_factory=list)
    clues: list[str] = field(default_factory=list)
    device_name: str = ""
    netmask: str = ""
    gateway: str = ""
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    packet_count: int = 1


@dataclass(slots=True)
class AdapterIpBackup:
    """修改网卡前保存的原始 IP 配置备份。"""

    adapter_guid: str
    adapter_alias: str
    dhcp_enabled: bool
    ipv4_addresses: list[tuple[str, str]] = field(default_factory=list)
    gateways: list[str] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)
    paired_ip: str = ""
    paired_netmask: str = ""
    created_at: str = ""


@dataclass(slots=True)
class EngineCapabilities:
    """当前运行环境探测引擎与权限能力描述。"""

    mode: str  # "npcap" | "native" | "limited"
    npcap_available: bool
    npcap_path: str | None
    pktmon_available: bool
    is_admin: bool
    message: str
