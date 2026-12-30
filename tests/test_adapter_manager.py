"""网卡管理、IP 配对与备份还原单元测试（全 Mock，不修改真实网卡）。"""

import json
import pytest

from lan_ip_finder.adapter_manager import (
    BackupStore,
    choose_pairing_ip,
    pair_adapter_ip,
    parse_adapters_json,
    restore_adapter_ip,
)
from lan_ip_finder.models import NetworkAdapter


def test_parse_adapters_json_filters_and_sorts():
    raw = json.dumps(
        [
            {
                "guid": "{11111111-1111-1111-1111-111111111111}",
                "alias": "VMware Network Adapter VMnet8",
                "description": "VMware Virtual Ethernet Adapter",
                "mac": "00-50-56-C0-00-08",
                "is_up": True,
                "link_speed": "100 Mbps",
                "if_type": 6,
                "dhcp_enabled": False,
                "ipv4": [{"ip": "192.168.184.1", "prefix": 24}],
                "gateways": [],
                "dns": [],
            },
            {
                "guid": "{22222222-2222-2222-2222-222222222222}",
                "alias": "WLAN",
                "description": "Intel Wi-Fi 6 AX201",
                "mac": "AA-BB-CC-11-22-33",
                "is_up": True,
                "link_speed": "866 Mbps",
                "if_type": 71,
                "dhcp_enabled": True,
                "ipv4": [{"ip": "192.168.1.10", "prefix": 24}],
                "gateways": ["192.168.1.1"],
                "dns": ["192.168.1.1"],
            },
            {
                "guid": "{33333333-3333-3333-3333-333333333333}",
                "alias": "以太网 2",
                "description": "Realtek USB GbE Family Controller",
                "mac": "00-E0-4C-68-01-02",
                "is_up": False,
                "link_speed": "0 bps",
                "if_type": 6,
                "dhcp_enabled": True,
                "ipv4": [],
                "gateways": [],
                "dns": [],
            },
            {
                "guid": "{44444444-4444-4444-4444-444444444444}",
                "alias": "以太网",
                "description": "Realtek PCIe GbE Family Controller",
                "mac": "00-E0-4C-11-22-33",
                "is_up": True,
                "link_speed": "100 Mbps",
                "if_type": 6,
                "dhcp_enabled": True,
                "ipv4": [],
                "gateways": [],
                "dns": [],
            },
        ]
    )
    physical_only = parse_adapters_json(raw, include_all=False)
    assert [a.alias for a in physical_only] == ["以太网", "以太网 2"]

    all_adapters = parse_adapters_json(raw, include_all=True)
    assert len(all_adapters) == 4
    assert all_adapters[0].alias == "以太网"


def test_choose_pairing_ip_avoids_conflicts():
    pc_ip, mask = choose_pairing_ip("192.168.50.10", "255.255.255.0")
    assert pc_ip == "192.168.50.250"
    assert mask == "255.255.255.0"

    # 若 .250 已被占用，自动递减避开
    pc_ip2, _ = choose_pairing_ip(
        "192.168.50.250",
        "255.255.255.0",
        avoid_ips={"192.168.50.249", "192.168.50.1"},
    )
    assert pc_ip2 == "192.168.50.248"

    # 非 /24 网段也能正常选择
    pc_ip3, mask3 = choose_pairing_ip("10.10.0.5", "255.255.0.0")
    assert pc_ip3.startswith("10.10.")
    assert pc_ip3 != "10.10.0.5"
    assert mask3 == "255.255.0.0"


def test_pair_twice_preserves_original_dhcp_backup_and_restores(tmp_path):
    backup_path = tmp_path / "adapter_backup.json"
    store = BackupStore(backup_path)
    executed_cmds: list[list[str]] = []

    def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        executed_cmds.append(cmd)
        return 0, "确定。", ""

    adapter = NetworkAdapter(
        guid="{AAAA-BBBB}",
        alias="以太网",
        description="Realtek PCIe",
        mac="00:E0:4C:11:22:33",
        is_up=True,
        link_speed="100 Mbps",
        is_ethernet=True,
        is_virtual=False,
        dhcp_enabled=True,
        ipv4_addresses=[],
        gateways=[],
        dns_servers=[],
    )

    first = pair_adapter_ip(
        adapter,
        "192.168.50.10",
        backup_store=store,
        runner=fake_runner,
        require_admin=False,
    )
    assert first.dhcp_enabled is True
    assert first.paired_ip == "192.168.50.250"

    # 模拟网卡此时已是临时静态 IP，用户再次点击配对另一台不同网段设备
    mutated_adapter = NetworkAdapter(
        guid="{AAAA-BBBB}",
        alias="以太网",
        description="Realtek PCIe",
        mac="00:E0:4C:11:22:33",
        is_up=True,
        link_speed="100 Mbps",
        is_ethernet=True,
        is_virtual=False,
        dhcp_enabled=False,
        ipv4_addresses=[("192.168.50.250", "255.255.255.0")],
        gateways=[],
        dns_servers=[],
    )
    second = pair_adapter_ip(
        mutated_adapter,
        "192.168.88.20",
        backup_store=store,
        runner=fake_runner,
        require_admin=False,
    )
    # 关键：原始 DHCP 配置绝不能被临时 IP 覆盖！
    assert second.dhcp_enabled is True
    assert second.ipv4_addresses == []
    assert second.paired_ip == "192.168.88.250"

    ok, _msg = restore_adapter_ip(backup_store=store, runner=fake_runner, require_admin=False)
    assert ok is True
    assert store.load() is None
    assert any("source=dhcp" in " ".join(c) for c in executed_cmds[-2:])


def test_pair_failure_rolls_back_new_backup_and_static_restore(tmp_path):
    store = BackupStore(tmp_path / "backup.json")

    def fail_runner(_cmd: list[str]) -> tuple[int, str, str]:
        return 1, "", "拒绝访问"

    adapter = NetworkAdapter(
        guid="{CCCC-DDDD}",
        alias="以太网",
        description="Intel I219",
        mac="00:11:22:33:44:55",
        is_up=True,
        link_speed="1 Gbps",
        is_ethernet=True,
        is_virtual=False,
        dhcp_enabled=False,
        ipv4_addresses=[("10.1.1.50", "255.255.255.0")],
        gateways=["10.1.1.1"],
        dns_servers=["223.5.5.5"],
    )

    with pytest.raises(RuntimeError):
        pair_adapter_ip(
            adapter,
            "192.168.1.20",
            backup_store=store,
            runner=fail_runner,
            require_admin=False,
        )
    assert store.load() is None

    cmds: list[list[str]] = []

    def ok_runner(cmd: list[str]) -> tuple[int, str, str]:
        cmds.append(cmd)
        return 0, "", ""

    pair_adapter_ip(
        adapter,
        "192.168.1.20",
        backup_store=store,
        runner=ok_runner,
        require_admin=False,
    )
    ok, _ = restore_adapter_ip(backup_store=store, runner=ok_runner, require_admin=False)
    assert ok is True
    flat = [" ".join(c) for c in cmds]
    assert any("address=10.1.1.50" in line and "gateway=10.1.1.1" in line for line in flat)
    assert any("address=223.5.5.5" in line for line in flat)
