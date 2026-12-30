"""二层/三层帧解析与构造单元测试。"""

import socket
import struct

from lan_ip_finder.oui_db import mac_str_to_bytes
from lan_ip_finder.protocols import (
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    ETHERTYPE_LLDP,
    ETHERTYPE_PROFINET,
    ETHERTYPE_VLAN_8021Q,
    build_arp_request,
    build_discovery_broadcast_frames,
    build_ethernet_ipv4_udp,
    build_profinet_dcp_identify_all,
    iter_priority_hosts,
    parse_ethernet_frame,
)


def test_parse_arp_request_with_plc_clue():
    frame = build_arp_request("00:1B:1B:11:22:33", "192.168.50.10", "192.168.50.1")
    obs = parse_ethernet_frame(frame, local_macs={"AA:BB:CC:DD:EE:FF"})
    assert len(obs) == 1
    assert obs[0].ip == "192.168.50.10"
    assert obs[0].mac == "00:1B:1B:11:22:33"
    assert obs[0].source == "ARP请求"
    assert "192.168.50.1" in obs[0].clue


def test_parse_garp_and_arp_probe_and_vlan():
    # 免费 ARP + 802.1Q VLAN Tag
    src_mac = mac_str_to_bytes("00:26:B6:01:02:03")
    vlan_header = b"\xff\xff\xff\xff\xff\xff" + src_mac + struct.pack("!HH", ETHERTYPE_VLAN_8021Q, 10) + struct.pack("!H", ETHERTYPE_ARP)
    arp_body = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        ETHERTYPE_IPV4,
        6,
        4,
        1,
        src_mac,
        socket.inet_aton("192.168.88.20"),
        b"\x00" * 6,
        socket.inet_aton("192.168.88.20"),
    )
    obs = parse_ethernet_frame(vlan_header + arp_body, local_macs=set())
    assert len(obs) == 1
    assert obs[0].ip == "192.168.88.20"
    assert obs[0].source == "免费ARP"

    # ARP Probe (sender_ip = 0.0.0.0)
    probe = build_arp_request("24:0A:C4:11:22:33", "0.0.0.0", "169.254.12.34")
    probe_obs = parse_ethernet_frame(probe, local_macs=set())
    assert len(probe_obs) == 1
    assert probe_obs[0].ip == "169.254.12.34"
    assert probe_obs[0].source == "ARP探测"
    assert "APIPA" in probe_obs[0].clue


def test_filter_local_mac_and_malformed_frames():
    frame = build_arp_request("AA:BB:CC:DD:EE:FF", "192.168.1.50", "192.168.1.1")
    assert parse_ethernet_frame(frame, local_macs={"aa-bb-cc-dd-ee-ff"}) == []

    for bad in [b"", b"\x00" * 10, b"\xff" * 14, b"\x00" * 12 + b"\x81\x00\x00"]:
        assert parse_ethernet_frame(bad, local_macs=set()) == []


def test_parse_profinet_dcp_identify_response():
    src_mac = mac_str_to_bytes("00:1B:1B:44:55:66")
    dst_mac = mac_str_to_bytes("AA:BB:CC:DD:EE:FF")
    ip_block_data = b"\x00\x00" + socket.inet_aton("192.168.0.55") + socket.inet_aton("255.255.255.0") + socket.inet_aton("192.168.0.1")
    ip_block = struct.pack("!BBH", 0x01, 0x02, len(ip_block_data)) + ip_block_data
    name_data = b"\x00\x00hmi-panel-1"
    name_block = struct.pack("!BBH", 0x02, 0x02, len(name_data)) + name_data + b"\x00"  # 奇数补1字节对齐
    dcp_data = ip_block + name_block
    dcp_hdr = struct.pack("!HBBIHH", 0xFEFF, 0x05, 0x01, 0x1234, 0, len(dcp_data))
    frame = dst_mac + src_mac + struct.pack("!H", ETHERTYPE_PROFINET) + dcp_hdr + dcp_data

    obs = parse_ethernet_frame(frame, local_macs=set())
    assert len(obs) == 1
    assert obs[0].ip == "192.168.0.55"
    assert obs[0].netmask == "255.255.255.0"
    assert obs[0].gateway == "192.168.0.1"
    assert obs[0].device_name == "hmi-panel-1"
    assert obs[0].source == "PROFINET DCP"


def test_parse_dhcp_discover_extracts_hostname_and_requested_ip():
    bootp = bytearray(236)
    bootp[0] = 1  # BootRequest
    bootp[28:34] = mac_str_to_bytes("DC:A6:32:01:02:03")
    options = (
        b"\x63\x82\x53\x63"
        + bytes([53, 1, 3])  # DHCP Request
        + bytes([50, 4]) + socket.inet_aton("192.168.1.88")
        + bytes([12, 9]) + b"esp32-hmi"
        + bytes([60, 5]) + b"udhcp"
        + b"\xff"
    )
    frame = build_ethernet_ipv4_udp(
        "DC:A6:32:01:02:03",
        "FF:FF:FF:FF:FF:FF",
        "0.0.0.0",
        "255.255.255.255",
        68,
        67,
        bytes(bootp) + options,
    )
    obs = parse_ethernet_frame(frame, local_macs=set())
    assert len(obs) == 1
    assert obs[0].ip == ""
    assert obs[0].source == "DHCP请求"
    assert obs[0].device_name == "esp32-hmi"
    assert "DHCP 模式" in obs[0].clue
    assert "192.168.1.88" in obs[0].clue
    assert "udhcp" in obs[0].clue


def test_parse_ethernet_ip_list_identity_reply():
    product = b"1756-EN2T"
    cip_item_data = bytearray(33 + len(product))
    cip_item_data[6:10] = socket.inet_aton("10.10.20.30")
    cip_item_data[32] = len(product)
    cip_item_data[33:] = product
    cip_item = struct.pack("<HH", 0x000C, len(cip_item_data)) + bytes(cip_item_data)
    encap = struct.pack("<HHII8sI", 0x0063, 2 + len(cip_item), 0, 0, b"\x00" * 8, 0) + struct.pack("<H", 1) + cip_item

    frame = build_ethernet_ipv4_udp(
        "00:00:BC:11:22:33",
        "AA:BB:CC:DD:EE:FF",
        "10.10.20.30",
        "255.255.255.255",
        44818,
        44818,
        encap,
    )
    obs = parse_ethernet_frame(frame, local_macs=set())
    assert len(obs) == 1
    assert obs[0].ip == "10.10.20.30"
    assert obs[0].source == "EtherNet/IP"
    assert obs[0].device_name == "1756-EN2T"


def test_parse_lldp_and_tcp_syn_and_builders():
    # LLDP
    src_mac = mac_str_to_bytes("00:90:E8:11:22:33")
    dst_mac = mac_str_to_bytes("01:80:C2:00:00:0E")
    name = b"moxa-nport"
    tlv_name = struct.pack("!H", (5 << 9) | len(name)) + name
    mgmt_val = bytes([5, 1]) + socket.inet_aton("192.168.127.254") + bytes([1, 0, 0, 0, 1, 0])
    tlv_mgmt = struct.pack("!H", (8 << 9) | len(mgmt_val)) + mgmt_val
    lldp_frame = dst_mac + src_mac + struct.pack("!H", ETHERTYPE_LLDP) + tlv_name + tlv_mgmt + b"\x00\x00"
    lldp_obs = parse_ethernet_frame(lldp_frame, local_macs=set())
    assert len(lldp_obs) == 1
    assert lldp_obs[0].ip == "192.168.127.254"
    assert lldp_obs[0].device_name == "moxa-nport"

    # TCP SYN to Modbus 502
    tcp_hdr = struct.pack("!HHIIHHHH", 40001, 502, 1, 0, (5 << 12) | 0x02, 65535, 0, 0)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 40, 1, 0, 64, 6, 0,
        socket.inet_aton("172.16.5.99"), socket.inet_aton("172.16.5.10"),
    )
    tcp_frame = dst_mac + src_mac + struct.pack("!H", ETHERTYPE_IPV4) + ip_hdr + tcp_hdr
    tcp_obs = parse_ethernet_frame(tcp_frame, local_macs=set())
    assert len(tcp_obs) == 1
    assert tcp_obs[0].ip == "172.16.5.99"
    assert "Modbus TCP" in tcp_obs[0].clue

    # 广播帧构造 & 主机优先级顺序
    frames = build_discovery_broadcast_frames("AA:BB:CC:DD:EE:FF")
    assert len(frames) == 5
    assert len(build_profinet_dcp_identify_all("AA:BB:CC:DD:EE:FF")) >= 60
    hosts = list(iter_priority_hosts())
    assert len(hosts) == 254
    assert len(set(hosts)) == 254
    assert hosts[0] == 1
