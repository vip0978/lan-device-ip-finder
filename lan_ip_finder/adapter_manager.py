"""Windows 网卡枚举、管理员提权及同网段 IP 配对/安全还原管理。"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Callable

from lan_ip_finder.models import AdapterIpBackup, NetworkAdapter
from lan_ip_finder.oui_db import normalize_mac

if os.name == "nt":
    import ctypes
else:  # pragma: no cover
    ctypes = None

CREATE_NO_WINDOW = 0x08000000

_VIRTUAL_KEYWORDS = (
    "vmware",
    "virtualbox",
    "hyper-v",
    "vethernet",
    "virtual",
    "tap-windows",
    "wintun",
    "wireguard",
    "zerotier",
    "tailscale",
    "clash",
    "loopback",
    "bluetooth",
    "npcap",
    "wan miniport",
    "pppoe",
    "teredo",
    "isatap",
)

_WIRELESS_KEYWORDS = ("wi-fi", "wifi", "wireless", "802.11", "wlan", "bluetooth")

_POWERSHELL_ADAPTERS_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$items = @()
if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
    $adapters = Get-NetAdapter
    foreach ($a in $adapters) {
        $idx = $a.ifIndex
        $ipIf = Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 | Select-Object -First 1
        $ips = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 | Where-Object { $_.IPAddress -and $_.IPAddress -ne '127.0.0.1' } | ForEach-Object {
            @{ ip = $_.IPAddress; prefix = [int]$_.PrefixLength }
        })
        $gws = @(Get-NetRoute -InterfaceIndex $idx -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | ForEach-Object { $_.NextHop } | Where-Object { $_ -and $_ -ne '0.0.0.0' })
        $dnsObj = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 | Select-Object -First 1
        $dns = @()
        if ($dnsObj -and $dnsObj.ServerAddresses) {
            $dns = @($dnsObj.ServerAddresses | Where-Object { $_ })
        }
        $dhcp = $true
        if ($ipIf) {
            $dhcp = ($ipIf.Dhcp -eq 'Enabled')
        }
        $items += [PSCustomObject]@{
            guid = [string]$a.InterfaceGuid
            alias = [string]$a.Name
            description = [string]$a.InterfaceDescription
            mac = [string]$a.MacAddress
            is_up = ($a.Status -eq 'Up')
            link_speed = [string]$a.LinkSpeed
            if_type = [int]$a.ifType
            media_type = [string]$a.NdisPhysicalMedium
            dhcp_enabled = [bool]$dhcp
            ipv4 = $ips
            gateways = $gws
            dns = $dns
        }
    }
} else {
    $nics = Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.MACAddress -and $_.GUID }
    foreach ($n in $nics) {
        $cfg = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($n.InterfaceIndex)" | Select-Object -First 1
        $ips = @()
        $gws = @()
        $dns = @()
        $dhcp = $true
        if ($cfg) {
            $dhcp = [bool]$cfg.DHCPEnabled
            if ($cfg.IPAddress) {
                for ($i = 0; $i -lt $cfg.IPAddress.Count; $i++) {
                    $ipVal = $cfg.IPAddress[$i]
                    if ($ipVal -match '^\d+\.\d+\.\d+\.\d+$') {
                        $maskVal = if ($cfg.IPSubnet -and $i -lt $cfg.IPSubnet.Count) { $cfg.IPSubnet[$i] } else { '255.255.255.0' }
                        $ips += @{ ip = $ipVal; mask = $maskVal }
                    }
                }
            }
            if ($cfg.DefaultIPGateway) { $gws = @($cfg.DefaultIPGateway) }
            if ($cfg.DNSServerSearchOrder) { $dns = @($cfg.DNSServerSearchOrder) }
        }
        $items += [PSCustomObject]@{
            guid = [string]$n.GUID
            alias = [string]$n.NetConnectionID
            description = [string]$n.Name
            mac = [string]$n.MACAddress
            is_up = ($n.NetConnectionStatus -eq 2)
            link_speed = ''
            if_type = 6
            media_type = ''
            dhcp_enabled = $dhcp
            ipv4 = $ips
            gateways = $gws
            dns = $dns
        }
    }
}
$items | ConvertTo-Json -Depth 5
"""

CommandRunner = Callable[[list[str]], tuple[int, str, str]]


def is_admin() -> bool:
    """检查当前进程是否具备 Windows 管理员权限。"""
    if ctypes is None:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def relaunch_as_admin() -> bool:
    """触发 UAC 以管理员身份重新启动当前程序，成功发起提权返回 True。"""
    if ctypes is None:
        return False
    if getattr(sys, "frozen", False):
        executable = sys.executable
        params = subprocess.list2cmdline(sys.argv[1:])
    else:
        executable = sys.executable
        params = subprocess.list2cmdline(["-m", "lan_ip_finder", *sys.argv[1:]])
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, params, None, 1)
    return int(ret) > 32


def run_hidden_command(cmd: list[str], timeout: int = 20) -> tuple[int, str, str]:
    """隐藏控制台窗口执行系统命令，安全解码 UTF-8/GBK 输出。"""
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    return proc.returncode, _decode_output(proc.stdout), _decode_output(proc.stderr)


def _decode_output(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return raw.decode("mbcs", errors="replace").strip()


def prefix_to_netmask(prefix: int) -> str:
    """将前缀长度转换为点分十进制子网掩码。"""
    prefix = max(0, min(32, int(prefix)))
    return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)


def _classify_adapter(alias: str, description: str, if_type: int, media_type: str) -> tuple[bool, bool]:
    text = f"{alias} {description} {media_type}".lower()
    is_virtual = any(kw in text for kw in _VIRTUAL_KEYWORDS)
    is_wireless = any(kw in text for kw in _WIRELESS_KEYWORDS) or if_type == 71
    is_loopback = if_type == 24 or "loopback" in text
    is_ethernet = (not is_wireless) and (not is_loopback) and (
        if_type in (6, 117) or "802.3" in text or "ethernet" in text or "以太网" in text or "pci" in text or "usb" in text
    )
    return is_ethernet, is_virtual


def parse_adapters_json(raw_json: str, include_all: bool = False) -> list[NetworkAdapter]:
    """解析 PowerShell 输出的网卡 JSON 数据并排序过滤。"""
    text = (raw_json or "").strip()
    if not text:
        return []
    parsed = json.loads(text)
    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list):
        return []

    adapters: list[NetworkAdapter] = []
    for item in parsed:
        if not isinstance(item, dict):
            continue
        guid = str(item.get("guid") or "").strip()
        alias = str(item.get("alias") or "").strip()
        description = str(item.get("description") or "").strip()
        mac = normalize_mac(str(item.get("mac") or ""))
        if not guid or not alias or not mac:
            continue

        if_type = int(item.get("if_type") or 6)
        media_type = str(item.get("media_type") or "")
        is_ethernet, is_virtual = _classify_adapter(alias, description, if_type, media_type)

        raw_ipv4 = item.get("ipv4") or []
        ipv4_list: list[tuple[str, str]] = []
        for entry in raw_ipv4:
            if not isinstance(entry, dict):
                continue
            ip_val = str(entry.get("ip") or "").strip()
            if not ip_val:
                continue
            if entry.get("mask"):
                mask_val = str(entry["mask"])
            elif entry.get("prefix") is not None:
                mask_val = prefix_to_netmask(int(entry["prefix"]))
            else:
                mask_val = "255.255.255.0"
            ipv4_list.append((ip_val, mask_val))

        gateways = [str(g).strip() for g in (item.get("gateways") or []) if str(g).strip()]
        dns_servers = [str(d).strip() for d in (item.get("dns") or []) if str(d).strip()]

        adapter = NetworkAdapter(
            guid=guid,
            alias=alias,
            description=description,
            mac=mac,
            is_up=bool(item.get("is_up")),
            link_speed=str(item.get("link_speed") or "").strip(),
            is_ethernet=is_ethernet,
            is_virtual=is_virtual,
            dhcp_enabled=bool(item.get("dhcp_enabled", True)),
            ipv4_addresses=ipv4_list,
            gateways=gateways,
            dns_servers=dns_servers,
        )
        if include_all or (adapter.is_ethernet and not adapter.is_virtual):
            adapters.append(adapter)

    adapters.sort(
        key=lambda a: (
            not a.is_up,
            a.is_virtual,
            not a.is_ethernet,
            a.alias.lower(),
        )
    )
    return adapters


def list_network_adapters(
    include_all: bool = False,
    runner: CommandRunner | None = None,
) -> list[NetworkAdapter]:
    """枚举本机 Windows 网卡列表，默认仅返回物理有线网口并按已连接置顶。"""
    exec_fn = runner or run_hidden_command
    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        _POWERSHELL_ADAPTERS_SCRIPT,
    ]
    code, stdout, stderr = exec_fn(cmd)
    if code != 0 and not stdout.strip():
        raise RuntimeError(f"枚举网卡失败：{stderr or '未知错误'}")
    return parse_adapters_json(stdout, include_all=include_all)


def choose_pairing_ip(
    target_ip: str,
    netmask: str = "255.255.255.0",
    avoid_ips: set[str] | None = None,
) -> tuple[str, str]:
    """为电脑挑选与目标设备同网段且不冲突的静态配对 IP。"""
    addr = ipaddress.IPv4Address(target_ip)
    if addr.is_unspecified or addr.is_multicast or addr == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError(f"目标 IP 不可用于网段配对: {target_ip}")

    mask_str = (netmask or "").strip() or "255.255.255.0"
    try:
        network = ipaddress.IPv4Network(f"{target_ip}/{mask_str}", strict=False)
    except ValueError:
        network = ipaddress.IPv4Network(f"{target_ip}/255.255.255.0", strict=False)

    if network.prefixlen >= 31:
        network = ipaddress.IPv4Network(f"{target_ip}/255.255.255.0", strict=False)

    blocked: set[int] = {int(addr), int(network.network_address), int(network.broadcast_address)}
    for ip_text in avoid_ips or set():
        try:
            blocked.add(int(ipaddress.IPv4Address(ip_text)))
        except ValueError:
            continue

    # 避开常见网关 .1（如在当前子网内）
    first_host = int(network.network_address) + 1
    if first_host < int(network.broadcast_address):
        blocked.add(first_host)

    # 优先从广播地址前 5 位（/24 下为 .250）向下递减挑选，降低与现场设备冲突概率
    start = int(network.broadcast_address) - 5
    end = int(network.network_address) + 1
    for candidate_int in range(max(start, end), end - 1, -1):
        if candidate_int not in blocked:
            return str(ipaddress.IPv4Address(candidate_int)), str(network.netmask)

    # 再尝试完整主机段（包括原本避开的 .254/.1 等，但绝不选目标设备自身）
    strict_blocked = {int(addr), int(network.network_address), int(network.broadcast_address)}
    for ip_text in avoid_ips or set():
        try:
            strict_blocked.add(int(ipaddress.IPv4Address(ip_text)))
        except ValueError:
            continue
    for candidate_int in range(int(network.broadcast_address) - 1, int(network.network_address), -1):
        if candidate_int not in strict_blocked:
            return str(ipaddress.IPv4Address(candidate_int)), str(network.netmask)

    raise RuntimeError(f"网段 {network} 内没有可用的配对 IP 地址")


class BackupStore:
    """网卡原始配置 JSON 持久化存储（防止重复配对覆盖真实原始配置）。"""

    def __init__(self, path: Path | None = None) -> None:
        if path is None:
            base = Path(os.environ.get("LOCALAPPDATA") or Path.home())
            path = base / "LANDeviceIPFinder" / "adapter_backup.json"
        self.path = path

    def load(self) -> AdapterIpBackup | None:
        if not self.path.exists():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            ipv4_raw = data.get("ipv4_addresses") or []
            ipv4_pairs = [(str(item[0]), str(item[1])) for item in ipv4_raw if len(item) >= 2]
            return AdapterIpBackup(
                adapter_guid=str(data["adapter_guid"]),
                adapter_alias=str(data["adapter_alias"]),
                dhcp_enabled=bool(data["dhcp_enabled"]),
                ipv4_addresses=ipv4_pairs,
                gateways=[str(x) for x in (data.get("gateways") or [])],
                dns_servers=[str(x) for x in (data.get("dns_servers") or [])],
                paired_ip=str(data.get("paired_ip") or ""),
                paired_netmask=str(data.get("paired_netmask") or ""),
                created_at=str(data.get("created_at") or ""),
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def save_if_absent(self, backup: AdapterIpBackup) -> tuple[AdapterIpBackup, bool]:
        """保存备份；若同一网卡已有未还原备份，则保留原网络配置，仅更新最新配对 IP。"""
        existing = self.load()
        created_new = True
        if existing is not None and existing.adapter_guid.upper() == backup.adapter_guid.upper():
            merged = AdapterIpBackup(
                adapter_guid=existing.adapter_guid,
                adapter_alias=backup.adapter_alias or existing.adapter_alias,
                dhcp_enabled=existing.dhcp_enabled,
                ipv4_addresses=existing.ipv4_addresses,
                gateways=existing.gateways,
                dns_servers=existing.dns_servers,
                paired_ip=backup.paired_ip,
                paired_netmask=backup.paired_netmask,
                created_at=existing.created_at,
            )
            created_new = False
        else:
            merged = backup

        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(asdict(merged), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return merged, created_new

    def clear(self) -> None:
        try:
            if self.path.exists():
                self.path.unlink()
        except OSError:
            pass


def describe_backup(backup: AdapterIpBackup | None) -> str:
    """生成易于阅读的原网卡配置中文摘要。"""
    if backup is None:
        return "当前无未还原的网卡临时修改"
    if backup.dhcp_enabled:
        return f"[{backup.adapter_alias}] 原配置：自动获取 IP (DHCP)"
    ips = ", ".join(f"{ip}/{mask}" for ip, mask in backup.ipv4_addresses) or "无"
    return f"[{backup.adapter_alias}] 原配置：静态 {ips}"


def pair_adapter_ip(
    adapter: NetworkAdapter,
    target_ip: str,
    netmask: str = "255.255.255.0",
    avoid_ips: set[str] | None = None,
    backup_store: BackupStore | None = None,
    runner: CommandRunner | None = None,
    require_admin: bool = True,
) -> AdapterIpBackup:
    """备份原配置并一键将网卡设为与目标设备同网段的静态 IP。"""
    if require_admin and not is_admin():
        raise PermissionError("修改电脑网卡 IP 需要管理员权限，请点击右上角“提权重启”。")

    pc_ip, chosen_mask = choose_pairing_ip(target_ip, netmask=netmask, avoid_ips=avoid_ips)
    store = backup_store or BackupStore()
    exec_fn = runner or run_hidden_command

    candidate_backup = AdapterIpBackup(
        adapter_guid=adapter.guid,
        adapter_alias=adapter.alias,
        dhcp_enabled=adapter.dhcp_enabled,
        ipv4_addresses=list(adapter.ipv4_addresses),
        gateways=list(adapter.gateways),
        dns_servers=list(adapter.dns_servers),
        paired_ip=pc_ip,
        paired_netmask=chosen_mask,
        created_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )
    saved_backup, created_new = store.save_if_absent(candidate_backup)

    cmd = [
        "netsh",
        "interface",
        "ipv4",
        "set",
        "address",
        f"name={adapter.alias}",
        "source=static",
        f"address={pc_ip}",
        f"mask={chosen_mask}",
    ]
    code, stdout, stderr = exec_fn(cmd)
    if code != 0:
        if created_new:
            store.clear()
        detail = stderr or stdout or f"退出码 {code}"
        raise RuntimeError(f"设置网卡静态 IP 失败：{detail}")

    return saved_backup


def restore_adapter_ip(
    backup: AdapterIpBackup | None = None,
    backup_store: BackupStore | None = None,
    runner: CommandRunner | None = None,
    require_admin: bool = True,
) -> tuple[bool, str]:
    """根据持久化备份一键还原网卡原始 IP / 网关 / DNS 配置。"""
    if require_admin and not is_admin():
        raise PermissionError("还原电脑网卡配置需要管理员权限，请点击右上角“提权重启”。")

    store = backup_store or BackupStore()
    target_backup = backup or store.load()
    if target_backup is None:
        return False, "未找到可还原的原始网卡配置备份。"

    exec_fn = runner or run_hidden_command
    alias = target_backup.adapter_alias

    if target_backup.dhcp_enabled or not target_backup.ipv4_addresses:
        cmds = [
            ["netsh", "interface", "ipv4", "set", "address", f"name={alias}", "source=dhcp"],
            ["netsh", "interface", "ipv4", "set", "dnsservers", f"name={alias}", "source=dhcp"],
        ]
    else:
        ip0, mask0 = target_backup.ipv4_addresses[0]
        set_cmd = [
            "netsh",
            "interface",
            "ipv4",
            "set",
            "address",
            f"name={alias}",
            "source=static",
            f"address={ip0}",
            f"mask={mask0}",
        ]
        if target_backup.gateways:
            set_cmd.append(f"gateway={target_backup.gateways[0]}")
        cmds = [set_cmd]

        for extra_ip, extra_mask in target_backup.ipv4_addresses[1:]:
            cmds.append(
                [
                    "netsh",
                    "interface",
                    "ipv4",
                    "add",
                    "address",
                    f"name={alias}",
                    f"address={extra_ip}",
                    f"mask={extra_mask}",
                ]
            )

        if target_backup.dns_servers:
            cmds.append(
                [
                    "netsh",
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    f"name={alias}",
                    "source=static",
                    f"address={target_backup.dns_servers[0]}",
                    "register=primary",
                ]
            )
            for idx, extra_dns in enumerate(target_backup.dns_servers[1:], start=2):
                cmds.append(
                    [
                        "netsh",
                        "interface",
                        "ipv4",
                        "add",
                        "dnsservers",
                        f"name={alias}",
                        f"address={extra_dns}",
                        f"index={idx}",
                    ]
                )
        else:
            cmds.append(
                ["netsh", "interface", "ipv4", "set", "dnsservers", f"name={alias}", "source=dhcp"]
            )

    for cmd in cmds:
        code, stdout, stderr = exec_fn(cmd)
        if code != 0:
            detail = stderr or stdout or f"退出码 {code}"
            return False, f"还原网卡配置失败（{detail}），已保留备份文件。"

    store.clear()
    return True, f"已成功将网卡 [{alias}] 还原为原始配置。"
