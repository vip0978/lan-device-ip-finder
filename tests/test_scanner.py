"""双引擎探测调度器、设备合并表与 pktmon 解析单元测试。"""

from lan_ip_finder.engine_native import parse_pktmon_line
from lan_ip_finder.models import PacketObservation
from lan_ip_finder.scanner import DeviceRegistry, probe_capabilities


def test_probe_capabilities_fallback_chain():
    cap_npcap = probe_capabilities(
        npcap_detector=lambda: (True, r"C:\Windows\System32\Npcap\wpcap.dll"),
        pktmon_detector=lambda: True,
        admin_checker=lambda: True,
    )
    assert cap_npcap.mode == "npcap"
    assert cap_npcap.npcap_available is True

    cap_native = probe_capabilities(
        npcap_detector=lambda: (False, None),
        pktmon_detector=lambda: True,
        admin_checker=lambda: False,
    )
    assert cap_native.mode == "native"
    assert cap_native.npcap_available is False

    cap_limited = probe_capabilities(
        npcap_detector=lambda: (False, None),
        pktmon_detector=lambda: False,
        admin_checker=lambda: False,
    )
    assert cap_limited.mode == "limited"


def test_device_registry_merges_dhcp_then_ip_and_clues():
    reg = DeviceRegistry()
    # 先抓到 DHCP Discover（无静态 IP）
    reg.record(
        PacketObservation(
            ip="",
            mac="dc-a6-32-11-22-33",
            source="DHCP请求",
            clue="设备为 DHCP 模式（无静态 IP，Discover）",
            device_name="raspi-touch",
            timestamp=10.0,
        )
    )
    # 随后设备配置了 APIPA 或静态 IP 并发出 ARP
    reg.record(
        PacketObservation(
            ip="169.254.10.20",
            mac="DC:A6:32:11:22:33",
            source="免费ARP",
            clue="开机/重连声明 IP (GARP)",
            timestamp=12.0,
        )
    )
    reg.record(
        PacketObservation(
            ip="169.254.10.20",
            mac="DC:A6:32:11:22:33",
            source="ARP请求",
            clue="正在寻找目标 IP: 169.254.10.1",
            timestamp=14.0,
        )
    )

    devices = reg.list_devices()
    assert len(devices) == 1
    d = devices[0]
    assert d.ip == "169.254.10.20"
    assert "树莓派" in d.vendor
    assert d.device_name == "raspi-touch"
    assert d.packet_count == 3
    assert "DHCP请求" in d.sources
    assert "ARP请求" in d.sources
    assert any("169.254.10.1" in c for c in d.clues)


def test_parse_pktmon_line_variants():
    local = {"AA:BB:CC:DD:EE:FF"}

    # ARP Request
    line_req = (
        "11:20:01.123 00-1B-1B-11-22-33 > FF-FF-FF-FF-FF-FF, ethertype ARP (0x0806), "
        "length 60: Request who-has 192.168.50.1 tell 192.168.50.10, length 46"
    )
    obs1 = parse_pktmon_line(line_req, local_macs=local)
    assert obs1 is not None
    assert obs1.ip == "192.168.50.10"
    assert obs1.mac == "00:1B:1B:11:22:33"
    assert "192.168.50.1" in obs1.clue

    # 本机发出的帧应被过滤
    line_local = (
        "11:20:01.125 AA-BB-CC-DD-EE-FF > FF-FF-FF-FF-FF-FF, ethertype ARP (0x0806), "
        "Request who-has 192.168.50.10 tell 192.168.50.254"
    )
    assert parse_pktmon_line(line_local, local_macs=local) is None

    # ARP Reply
    line_rep = (
        "11:20:01.200 00-26-B6-01-02-03 > AA-BB-CC-DD-EE-FF, ethertype ARP (0x0806), "
        "Reply 192.168.100.5 is-at 00:26:b6:01:02:03, length 46"
    )
    obs2 = parse_pktmon_line(line_rep, local_macs=local)
    assert obs2 is not None
    assert obs2.ip == "192.168.100.5"
    assert obs2.mac == "00:26:B6:01:02:03"

    # IPv4 TCP
    line_ip = (
        "11:20:02.001 24-0A-C4-55-66-77 > AA-BB-CC-DD-EE-FF, ethertype IPv4 (0x0800), "
        "10.0.0.88.502 > 10.0.0.1.51234: Flags [S]"
    )
    obs3 = parse_pktmon_line(line_ip, local_macs=local)
    assert obs3 is not None
    assert obs3.ip == "10.0.0.88"
    assert "10.0.0.1:51234" in obs3.clue
