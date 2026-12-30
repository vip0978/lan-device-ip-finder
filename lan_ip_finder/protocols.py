"""纯字节级二层/三层以太网帧解析与主动探测帧构造模块。"""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
from typing import Iterator

from lan_ip_finder.models import PacketObservation
from lan_ip_finder.oui_db import mac_bytes_to_str, mac_str_to_bytes, normalize_mac

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN_8021Q = 0x8100
ETHERTYPE_VLAN_8021AD = 0x88A8
ETHERTYPE_PROFINET = 0x8892
ETHERTYPE_LLDP = 0x88CC

BROADCAST_MAC = "FF:FF:FF:FF:FF:FF"
PROFINET_MULTICAST_MAC = "01:0E:CF:00:00:00"
SSDP_MULTICAST_MAC = "01:00:5E:7F:FF:FA"
MDNS_MULTICAST_MAC = "01:00:5E:00:00:FB"

KNOWN_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    102: "西门子 S7",
    443: "HTTPS",
    502: "Modbus TCP",
    554: "RTSP 监控",
    1883: "MQTT",
    1900: "SSDP",
    3702: "WS-Discovery/ONVIF",
    4840: "OPC UA",
    5006: "三菱 MC",
    5007: "三菱 MC",
    5353: "mDNS",
    5555: "Android ADB",
    5900: "VNC",
    8000: "威纶通/海康",
    8080: "HTTP-Alt",
    8883: "MQTT TLS",
    9600: "欧姆龙 FINS",
    20248: "威纶通 HMI",
    44818: "EtherNet/IP",
}

TIER1_SUBNETS: tuple[str, ...] = (
    "192.168.0",
    "192.168.1",
    "192.168.2",
    "192.168.3",
    "192.168.10",
    "192.168.100",
    "192.168.137",
    "192.168.250",
    "10.0.0",
    "172.16.0",
)

TIER2_SUBNETS: tuple[str, ...] = (
    "192.168.4",
    "192.168.5",
    "192.168.7",
    "192.168.8",
    "192.168.20",
    "192.168.30",
    "192.168.50",
    "192.168.60",
    "192.168.88",
    "192.168.99",
    "192.168.110",
    "192.168.123",
    "192.168.168",
    "192.168.200",
    "10.1.1",
    "172.16.1",
)

COMMON_INDUSTRIAL_SUBNETS: tuple[str, ...] = TIER1_SUBNETS + TIER2_SUBNETS

_PRIORITY_HOST_OCTETS: tuple[int, ...] = (
    *range(1, 21),
    39,
    50,
    64,
    88,
    100,
    108,
    128,
    150,
    200,
    250,
    251,
    252,
    253,
    254,
)

_URL_RE = re.compile(r"https?://[^\s<\"']+", re.IGNORECASE)
_SSDP_SERVER_RE = re.compile(r"(?im)^SERVER:\s*([^\r\n]+)")


def iter_priority_hosts() -> Iterator[int]:
    """按高频工控/IoT 默认主机位优先产出 1..254 主机号（无重复）。"""
    seen: set[int] = set()
    for host in _PRIORITY_HOST_OCTETS:
        if 1 <= host <= 254 and host not in seen:
            seen.add(host)
            yield host
    for host in range(1, 255):
        if host not in seen:
            yield host


def _ip_bytes_to_str(raw_ip: bytes) -> str:
    return socket.inet_ntoa(raw_ip)


def _is_usable_source_ip(ip_str: str) -> bool:
    """判断 IPv4 是否为有效的单播源地址（排除 0.0.0.0、组播、255.255.255.255）。"""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if addr.is_unspecified or addr.is_multicast or addr == ipaddress.IPv4Address("255.255.255.255"):
        return False
    return True


def _format_port_clue(dst_ip: str, dst_port: int) -> str:
    label = KNOWN_PORTS.get(dst_port)
    if label:
        return f"目标 {dst_ip}:{dst_port} ({label})"
    return f"目标 {dst_ip}:{dst_port}"


def _ipv4_checksum(header: bytes) -> int:
    if len(header) % 2 == 1:
        header += b"\x00"
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) + header[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def parse_ethernet_frame(raw: bytes, local_macs: set[str] | None = None) -> list[PacketObservation]:
    """解析原始以太网帧，返回 0~N 条设备观测记录（畸形/截断帧静默返回空列表）。"""
    if not raw or len(raw) < 14:
        return []

    src_mac = mac_bytes_to_str(raw[6:12])
    if not src_mac or src_mac == "00:00:00:00:00:00":
        return []

    normalized_locals = {m for m in (normalize_mac(x) for x in (local_macs or set())) if m}
    if src_mac in normalized_locals:
        return []

    offset = 12
    ethertype = struct.unpack_from("!H", raw, offset)[0]
    offset += 2

    # 剥离最多两层 802.1Q / 802.1ad VLAN Tag
    vlan_hops = 0
    while ethertype in (ETHERTYPE_VLAN_8021Q, ETHERTYPE_VLAN_8021AD) and vlan_hops < 2:
        if len(raw) < offset + 4:
            return []
        ethertype = struct.unpack_from("!H", raw, offset + 2)[0]
        offset += 4
        vlan_hops += 1

    payload = raw[offset:]
    if ethertype == ETHERTYPE_ARP:
        return _parse_arp(payload, src_mac)
    if ethertype == ETHERTYPE_PROFINET:
        return _parse_profinet_dcp(payload, src_mac)
    if ethertype == ETHERTYPE_LLDP:
        return _parse_lldp(payload, src_mac)
    if ethertype == ETHERTYPE_IPV4:
        return _parse_ipv4(payload, src_mac)
    return []


def _parse_arp(payload: bytes, eth_src_mac: str) -> list[PacketObservation]:
    if len(payload) < 28:
        return []
    htype, ptype, hlen, plen, opcode = struct.unpack_from("!HHBBH", payload, 0)
    if htype != 1 or ptype != ETHERTYPE_IPV4 or hlen != 6 or plen != 4:
        return []
    if opcode not in (1, 2):
        return []

    sender_mac = mac_bytes_to_str(payload[8:14]) or eth_src_mac
    if sender_mac == "00:00:00:00:00:00":
        return []
    sender_ip = _ip_bytes_to_str(payload[14:18])
    target_ip = _ip_bytes_to_str(payload[24:28])

    if sender_ip == "0.0.0.0":
        if _is_usable_source_ip(target_ip):
            apipa_note = " (APIPA链路本地)" if target_ip.startswith("169.254.") else ""
            return [
                PacketObservation(
                    ip=target_ip,
                    mac=sender_mac,
                    source="ARP探测",
                    clue=f"设备开机检测 IP 冲突 (ARP Probe){apipa_note}",
                )
            ]
        return []

    if not _is_usable_source_ip(sender_ip):
        return []

    apipa_note = " (APIPA链路本地地址)" if sender_ip.startswith("169.254.") else ""
    if sender_ip == target_ip:
        return [
            PacketObservation(
                ip=sender_ip,
                mac=sender_mac,
                source="免费ARP",
                clue=f"开机/重连声明 IP (GARP){apipa_note}",
            )
        ]

    if opcode == 1:
        clue = (
            f"正在寻找目标 IP: {target_ip}{apipa_note}"
            if _is_usable_source_ip(target_ip)
            else f"ARP 请求{apipa_note}"
        )
        return [PacketObservation(ip=sender_ip, mac=sender_mac, source="ARP请求", clue=clue)]

    return [
        PacketObservation(
            ip=sender_ip,
            mac=sender_mac,
            source="ARP应答",
            clue=f"响应 ARP 探测{apipa_note}",
        )
    ]


def _parse_profinet_dcp(payload: bytes, eth_src_mac: str) -> list[PacketObservation]:
    # FrameID(2) + ServiceID(1) + ServiceType(1) + Xid(4) + ResponseDelay(2) + DataLength(2) = 12 字节
    if len(payload) < 12:
        return []
    frame_id, service_id, service_type, _xid, _delay, data_len = struct.unpack_from(
        "!HBBIHH", payload, 0
    )
    if frame_id != 0xFEFF or service_id != 0x05 or service_type != 0x01:
        return []

    block_end = min(len(payload), 12 + data_len)
    pos = 12
    ip_addr = ""
    netmask = ""
    gateway = ""
    station_name = ""
    vendor_value = ""

    while pos + 4 <= block_end:
        opt, sub, block_len = struct.unpack_from("!BBH", payload, pos)
        pos += 4
        if pos + block_len > block_end:
            break
        block_data = payload[pos : pos + block_len]
        # DCP 块按 2 字节对齐
        pos += block_len + (block_len % 2)

        if opt == 0x01 and sub == 0x02 and len(block_data) >= 14:
            # 跳过 2 字节 BlockInfo，依次读取 IP / Netmask / Gateway
            ip_addr = _ip_bytes_to_str(block_data[2:6])
            netmask = _ip_bytes_to_str(block_data[6:10])
            gateway = _ip_bytes_to_str(block_data[10:14])
        elif opt == 0x02 and sub == 0x02 and len(block_data) > 2:
            station_name = block_data[2:].decode("utf-8", errors="ignore").strip("\x00 ")
        elif opt == 0x02 and sub == 0x01 and len(block_data) > 2:
            vendor_value = block_data[2:].decode("utf-8", errors="ignore").strip("\x00 ")

    if not ip_addr and not station_name and not vendor_value:
        return []

    device_name = station_name or vendor_value
    if station_name and vendor_value and station_name != vendor_value:
        device_name = f"{station_name} ({vendor_value})"

    clue_parts: list[str] = ["PROFINET 设备应答"]
    if netmask:
        clue_parts.append(f"掩码 {netmask}")
    if gateway and gateway != "0.0.0.0":
        clue_parts.append(f"网关 {gateway}")

    return [
        PacketObservation(
            ip=ip_addr if _is_usable_source_ip(ip_addr) else "",
            mac=eth_src_mac,
            source="PROFINET DCP",
            clue="，".join(clue_parts),
            device_name=device_name,
            netmask=netmask,
            gateway=gateway if gateway != "0.0.0.0" else "",
        )
    ]


def _parse_lldp(payload: bytes, eth_src_mac: str) -> list[PacketObservation]:
    if len(payload) < 4:
        return []
    pos = 0
    sys_name = ""
    mgmt_ip = ""

    while pos + 2 <= len(payload):
        header = struct.unpack_from("!H", payload, pos)[0]
        pos += 2
        tlv_type = (header >> 9) & 0x7F
        tlv_len = header & 0x01FF
        if tlv_type == 0:
            break
        if pos + tlv_len > len(payload):
            break
        val = payload[pos : pos + tlv_len]
        pos += tlv_len

        if tlv_type == 5 and val:
            sys_name = val.decode("utf-8", errors="ignore").strip("\x00 ")
        elif tlv_type == 8 and len(val) >= 6:
            addr_len = val[0]
            addr_subtype = val[1]
            # Management Address Subtype 1 表示 IPv4，addr_len = 1(subtype) + 4(IPv4)
            if addr_subtype == 1 and addr_len == 5 and len(val) >= 6:
                candidate = _ip_bytes_to_str(val[2:6])
                if _is_usable_source_ip(candidate):
                    mgmt_ip = candidate

    if not mgmt_ip and not sys_name:
        return []

    return [
        PacketObservation(
            ip=mgmt_ip,
            mac=eth_src_mac,
            source="LLDP",
            clue="LLDP 链路发现通告",
            device_name=sys_name,
        )
    ]


def _parse_ipv4(payload: bytes, eth_src_mac: str) -> list[PacketObservation]:
    if len(payload) < 20:
        return []
    ver_ihl = payload[0]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(payload) < ihl:
        return []

    total_len = struct.unpack_from("!H", payload, 2)[0]
    if total_len >= ihl:
        payload = payload[: min(len(payload), total_len)]

    proto = payload[9]
    src_ip = _ip_bytes_to_str(payload[12:16])
    dst_ip = _ip_bytes_to_str(payload[16:20])
    l4 = payload[ihl:]

    if proto == 17:
        return _parse_udp(l4, eth_src_mac, src_ip, dst_ip)
    if proto == 6:
        return _parse_tcp(l4, eth_src_mac, src_ip, dst_ip)
    return []


def _parse_udp(
    l4: bytes, eth_src_mac: str, src_ip: str, dst_ip: str
) -> list[PacketObservation]:
    if len(l4) < 8:
        return []
    src_port, dst_port, _udp_len, _checksum = struct.unpack_from("!HHHH", l4, 0)
    udp_payload = l4[8:]

    # DHCP 客户端广播 (68 -> 67)
    if src_port == 68 and dst_port == 67:
        obs = _parse_dhcp_client(udp_payload, eth_src_mac, src_ip)
        if obs:
            return [obs]

    # EtherNet/IP ListIdentity 响应 (源端口 44818)
    if src_port == 44818 and len(udp_payload) >= 24:
        obs = _parse_ethernet_ip_reply(udp_payload, eth_src_mac, src_ip)
        if obs:
            return [obs]

    if not _is_usable_source_ip(src_ip):
        return []

    # SSDP / UPnP (1900)
    if src_port == 1900 or dst_port == 1900:
        text = udp_payload.decode("utf-8", errors="ignore")
        server_match = _SSDP_SERVER_RE.search(text)
        clue = f"SSDP 发现 ({server_match.group(1).strip()})" if server_match else "SSDP 设备广播"
        return [PacketObservation(ip=src_ip, mac=eth_src_mac, source="SSDP", clue=clue)]

    # WS-Discovery / ONVIF (3702)
    if src_port == 3702 or dst_port == 3702:
        text = udp_payload.decode("utf-8", errors="ignore")
        url_match = _URL_RE.search(text)
        clue = f"ONVIF/WSD 服务: {url_match.group(0)}" if url_match else "WS-Discovery 设备响应"
        return [PacketObservation(ip=src_ip, mac=eth_src_mac, source="WS-Discovery", clue=clue)]

    # mDNS (5353)
    if src_port == 5353 or dst_port == 5353:
        return [
            PacketObservation(
                ip=src_ip,
                mac=eth_src_mac,
                source="mDNS",
                clue="mDNS 本地网络通告",
            )
        ]

    # 其余有效单播源 IPv4 UDP
    return [
        PacketObservation(
            ip=src_ip,
            mac=eth_src_mac,
            source="IPv4/UDP",
            clue=_format_port_clue(dst_ip, dst_port),
        )
    ]


def _parse_dhcp_client(
    dhcp_payload: bytes, eth_src_mac: str, src_ip: str
) -> PacketObservation | None:
    # BOOTP 固定 236 字节 + 4 字节 Magic Cookie (0x63825363)
    if len(dhcp_payload) < 240:
        return None
    if dhcp_payload[0] != 1:  # BootRequest
        return None
    if dhcp_payload[236:240] != b"\x63\x82\x53\x63":
        return None

    client_mac = mac_bytes_to_str(dhcp_payload[28:34]) or eth_src_mac
    ciaddr = _ip_bytes_to_str(dhcp_payload[12:16])
    requested_ip = ""
    hostname = ""
    vendor_class = ""
    msg_type = 0

    pos = 240
    while pos < len(dhcp_payload):
        opt = dhcp_payload[pos]
        pos += 1
        if opt == 0:
            continue
        if opt == 255:
            break
        if pos >= len(dhcp_payload):
            break
        opt_len = dhcp_payload[pos]
        pos += 1
        if pos + opt_len > len(dhcp_payload):
            break
        val = dhcp_payload[pos : pos + opt_len]
        pos += opt_len

        if opt == 53 and opt_len >= 1:
            msg_type = val[0]
        elif opt == 50 and opt_len == 4:
            requested_ip = _ip_bytes_to_str(val)
        elif opt == 12:
            hostname = val.decode("utf-8", errors="ignore").strip("\x00 ")
        elif opt == 60:
            vendor_class = val.decode("utf-8", errors="ignore").strip("\x00 ")

    reported_ip = ""
    if _is_usable_source_ip(src_ip):
        reported_ip = src_ip
    elif _is_usable_source_ip(ciaddr):
        reported_ip = ciaddr

    msg_name = {1: "Discover", 3: "Request", 4: "Decline", 8: "Inform"}.get(msg_type, "DHCP")
    clue_parts = [f"设备为 DHCP 模式（无静态 IP，{msg_name}）"]
    if _is_usable_source_ip(requested_ip) and not reported_ip:
        clue_parts.append(f"曾申请旧IP: {requested_ip}")
    if vendor_class:
        clue_parts.append(f"标识: {vendor_class}")

    return PacketObservation(
        ip=reported_ip,
        mac=client_mac,
        source="DHCP请求",
        clue="，".join(clue_parts),
        device_name=hostname,
    )


def _parse_ethernet_ip_reply(
    payload: bytes, eth_src_mac: str, src_ip: str
) -> PacketObservation | None:
    command, _length, _session, status = struct.unpack_from("<HHII", payload, 0)
    if command != 0x0063 or status != 0:
        return None

    # Encapsulation header(24) + ItemCount(2)
    if len(payload) < 26:
        return None
    item_count = struct.unpack_from("<H", payload, 24)[0]
    pos = 26
    cip_ip = ""
    product_name = ""

    for _ in range(min(item_count, 8)):
        if pos + 4 > len(payload):
            break
        item_type, item_len = struct.unpack_from("<HH", payload, pos)
        pos += 4
        if pos + item_len > len(payload):
            break
        item_data = payload[pos : pos + item_len]
        pos += item_len

        # 0x000C = CIP Identity Item
        if item_type == 0x000C and len(item_data) >= 34:
            # EncapVer(2) + SocketAddr: sin_family(2), sin_port(2), sin_addr(4 big-endian)
            candidate_ip = _ip_bytes_to_str(item_data[6:10])
            if _is_usable_source_ip(candidate_ip):
                cip_ip = candidate_ip
            name_len = item_data[32]
            if 33 + name_len <= len(item_data):
                product_name = item_data[33 : 33 + name_len].decode("utf-8", errors="ignore").strip("\x00 ")

    final_ip = cip_ip if cip_ip else (src_ip if _is_usable_source_ip(src_ip) else "")
    if not final_ip and not product_name:
        return None

    return PacketObservation(
        ip=final_ip,
        mac=eth_src_mac,
        source="EtherNet/IP",
        clue="EtherNet/IP PLC/设备应答",
        device_name=product_name,
    )


def _parse_tcp(
    l4: bytes, eth_src_mac: str, src_ip: str, dst_ip: str
) -> list[PacketObservation]:
    if len(l4) < 20 or not _is_usable_source_ip(src_ip):
        return []
    src_port, dst_port, _seq, _ack, offset_flags = struct.unpack_from("!HHIIH", l4, 0)
    flags = offset_flags & 0x3F
    is_syn = bool(flags & 0x02) and not bool(flags & 0x10)
    if is_syn:
        clue = f"尝试连接 {_format_port_clue(dst_ip, dst_port)}"
    elif dst_port in KNOWN_PORTS or src_port in KNOWN_PORTS:
        clue = _format_port_clue(dst_ip, dst_port)
    else:
        clue = f"TCP 通信 -> {dst_ip}:{dst_port}"
    return [PacketObservation(ip=src_ip, mac=eth_src_mac, source="IPv4/TCP", clue=clue)]


def build_arp_request(src_mac: str, src_ip: str, target_ip: str) -> bytes:
    """构造标准 42 字节以太网 ARP Request 帧。"""
    src_mac_bytes = mac_str_to_bytes(src_mac)
    dst_mac_bytes = b"\xff\xff\xff\xff\xff\xff"
    eth_header = dst_mac_bytes + src_mac_bytes + struct.pack("!H", ETHERTYPE_ARP)
    arp_body = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        ETHERTYPE_IPV4,
        6,
        4,
        1,
        src_mac_bytes,
        socket.inet_aton(src_ip),
        b"\x00" * 6,
        socket.inet_aton(target_ip),
    )
    return eth_header + arp_body


def build_profinet_dcp_identify_all(src_mac: str, xid: int = 0x01020304) -> bytes:
    """构造 PROFINET DCP Identify All 多播帧，可唤醒任意未知网段的西门子/PROFINET设备。"""
    src_mac_bytes = mac_str_to_bytes(src_mac)
    dst_mac_bytes = mac_str_to_bytes(PROFINET_MULTICAST_MAC)
    eth_header = dst_mac_bytes + src_mac_bytes + struct.pack("!H", ETHERTYPE_PROFINET)
    all_selector = struct.pack("!BBH", 0xFF, 0xFF, 0x0000)
    dcp_header = struct.pack(
        "!HBBIHH",
        0xFEFE,  # FrameID: Identify Request
        0x05,    # ServiceID: Identify
        0x00,    # ServiceType: Request
        xid,
        0x000A,  # ResponseDelayFactor
        len(all_selector),
    )
    frame = eth_header + dcp_header + all_selector
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def build_ethernet_ipv4_udp(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    """构造完整二层+IPv4+UDP 以太网帧（用于免改本机IP的广播/组播协议探测）。"""
    src_mac_bytes = mac_str_to_bytes(src_mac)
    dst_mac_bytes = mac_str_to_bytes(dst_mac)
    eth_header = dst_mac_bytes + src_mac_bytes + struct.pack("!H", ETHERTYPE_IPV4)

    udp_len = 8 + len(payload)
    udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)

    ip_total_len = 20 + udp_len
    ip_header_zero = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total_len,
        0x1234,
        0x4000,
        64,
        17,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    checksum = _ipv4_checksum(ip_header_zero)
    ip_header = ip_header_zero[:10] + struct.pack("!H", checksum) + ip_header_zero[12:]
    return eth_header + ip_header + udp_header + payload


def build_ethernet_ip_list_identity_payload() -> bytes:
    """构造 24 字节 EtherNet/IP ListIdentity (0x0063) 广播请求报文。"""
    return struct.pack("<HHII8sI", 0x0063, 0, 0, 0, b"\x00" * 8, 0)


def build_ssdp_msearch_payload() -> bytes:
    """构造 SSDP M-SEARCH 发现报文。"""
    return (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")


def build_ws_discovery_probe_payload() -> bytes:
    """构造 WS-Discovery / ONVIF 设备发现 Probe XML 报文。"""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
        "<e:Header>"
        "<w:MessageID>uuid:11111111-2222-3333-4444-555555555555</w:MessageID>"
        "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"
        "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>"
        "</e:Header>"
        "<e:Body><d:Probe/></e:Body></e:Envelope>"
    ).encode("utf-8")


def build_mdns_ptr_query_payload() -> bytes:
    """构造 mDNS _services._dns-sd._udp.local PTR 查询报文。"""
    header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in ("_services", "_dns-sd", "_udp", "local")
    ) + b"\x00"
    question = labels + struct.pack("!HH", 12, 1)  # PTR, IN
    return header + question


def build_discovery_broadcast_frames(src_mac: str, src_ip: str = "0.0.0.0") -> list[bytes]:
    """生成全套免改 IP 主动广播唤醒帧（PROFINET / EtherNet/IP / SSDP / ONVIF / mDNS）。"""
    return [
        build_profinet_dcp_identify_all(src_mac),
        build_ethernet_ipv4_udp(
            src_mac,
            BROADCAST_MAC,
            src_ip,
            "255.255.255.255",
            44818,
            44818,
            build_ethernet_ip_list_identity_payload(),
        ),
        build_ethernet_ipv4_udp(
            src_mac,
            SSDP_MULTICAST_MAC,
            src_ip,
            "239.255.255.250",
            51900,
            1900,
            build_ssdp_msearch_payload(),
        ),
        build_ethernet_ipv4_udp(
            src_mac,
            SSDP_MULTICAST_MAC,
            src_ip,
            "239.255.255.250",
            53702,
            3702,
            build_ws_discovery_probe_payload(),
        ),
        build_ethernet_ipv4_udp(
            src_mac,
            MDNS_MULTICAST_MAC,
            src_ip,
            "224.0.0.251",
            5353,
            5353,
            build_mdns_ptr_query_payload(),
        ),
    ]
