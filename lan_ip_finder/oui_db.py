"""工控 HMI / PLC / 嵌入式板卡 / 物联网设备 MAC OUI 厂商识别库。"""

from __future__ import annotations

import re

_HEX_CLEAN_RE = re.compile(r"[^0-9a-fA-F]")

# 常见工控 HMI、PLC、嵌入式网口芯片及物联网设备真实 IEEE OUI 前缀表（大写冒号分隔）
OUI_VENDORS: dict[str, str] = {
    # 西门子 Siemens
    "00:0E:8C": "西门子 Siemens",
    "00:1B:1B": "西门子 Siemens",
    "00:1C:06": "西门子 Siemens",
    "28:63:36": "西门子 Siemens",
    "AC:64:17": "西门子 Siemens",
    "E0:DC:A0": "西门子 Siemens",
    "08:00:06": "西门子 Siemens",
    # 威纶通 Weintek
    "00:26:B6": "威纶通 Weintek",
    # 三菱 Mitsubishi Electric
    "00:0E:8E": "三菱 Mitsubishi",
    "00:1B:82": "三菱 Mitsubishi",
    "00:26:92": "三菱 Mitsubishi",
    # 欧姆龙 Omron
    "00:00:0A": "欧姆龙 Omron",
    # 台达 Delta Electronics
    "00:18:23": "台达 Delta",
    "00:12:F3": "台达 Delta",
    # 施耐德 Schneider Electric
    "00:80:F4": "施耐德 Schneider",
    "00:00:54": "施耐德 Schneider",
    # 罗克韦尔 Allen-Bradley / Rockwell Automation
    "00:00:BC": "罗克韦尔 Rockwell/AB",
    "00:1D:9C": "罗克韦尔 Rockwell/AB",
    "F4:54:33": "罗克韦尔 Rockwell/AB",
    # 倍福 Beckhoff
    "00:01:05": "倍福 Beckhoff",
    # 菲尼克斯 Phoenix Contact
    "00:A0:45": "菲尼克斯 Phoenix Contact",
    # 德国万可 WAGO
    "00:30:DE": "万可 WAGO",
    # 松下 Panasonic
    "00:80:45": "松下 Panasonic",
    "00:0B:97": "松下 Panasonic",
    # 基恩士 Keyence
    "00:01:FC": "基恩士 Keyence",
    # 宜科 / 研华 Advantech
    "00:0B:AB": "研华 Advantech",
    "00:D0:C9": "研华 Advantech",
    "C4:00:AD": "研华 Advantech",
    # MOXA 摩莎（串口服务器/工业交换机）
    "00:90:E8": "摩莎 MOXA",
    # 汇川 / 通用工业控制（含部分主流模块芯片）
    "00:1E:C0": "Microchip (常见工控/嵌入式)",
    "00:04:A3": "Microchip (常见工控/嵌入式)",
    "D8:80:39": "Microchip (常见工控/嵌入式)",
    "00:80:0F": "SMSC/Microchip (工控嵌入式网卡)",
    # 树莓派 Raspberry Pi
    "B8:27:EB": "树莓派 Raspberry Pi",
    "DC:A6:32": "树莓派 Raspberry Pi",
    "E4:5F:01": "树莓派 Raspberry Pi",
    "28:CD:C1": "树莓派 Raspberry Pi",
    "D8:3A:DD": "树莓派 Raspberry Pi",
    "2C:CF:67": "树莓派 Raspberry Pi",
    # 乐鑫 Espressif (ESP32 / ESP8266 物联网模块)
    "24:0A:C4": "乐鑫 Espressif (ESP32)",
    "30:AE:A4": "乐鑫 Espressif (ESP32)",
    "7C:9E:BD": "乐鑫 Espressif (ESP32)",
    "A4:CF:12": "乐鑫 Espressif (ESP32)",
    "C8:F0:9E": "乐鑫 Espressif (ESP32)",
    "EC:62:60": "乐鑫 Espressif (ESP32)",
    "40:22:D8": "乐鑫 Espressif (ESP32)",
    "08:3A:F2": "乐鑫 Espressif (ESP32)",
    "94:B9:7E": "乐鑫 Espressif (ESP32)",
    # WIZnet (W5500 / W5100 单片机网口)
    "00:08:DC": "WIZnet (W5500 嵌入式网口)",
    # 常见嵌入式板卡与网卡芯片
    "00:E0:4C": "瑞昱 Realtek (嵌入式/网卡)",
    "00:0E:C6": "亚信 ASIX (嵌入式/USB网卡)",
    "00:80:E1": "意法半导体 ST (STM32 嵌入式)",
    "00:04:9F": "恩智浦 NXP (i.MX 嵌入式/触摸屏)",
    "00:17:E9": "德州仪器 TI (嵌入式)",
    "D4:36:39": "德州仪器 TI (嵌入式)",
    "00:04:4B": "NVIDIA (Jetson 嵌入式)",
    "48:B0:2D": "NVIDIA (Jetson 嵌入式)",
    "52:54:00": "QEMU / KVM 虚拟机",
    # 物联网 / 安防 / 串口服务器 / 网络设备
    "28:57:BE": "海康威视 Hikvision",
    "44:19:B6": "海康威视 Hikvision",
    "BC:AD:28": "海康威视 Hikvision",
    "C0:56:E3": "海康威视 Hikvision",
    "54:C4:15": "海康威视 Hikvision",
    "3C:EF:8C": "大华 Dahua",
    "4C:11:BF": "大华 Dahua",
    "90:02:A9": "大华 Dahua",
    "E0:50:8B": "大华 Dahua",
    "D8:B0:4C": "有人物联网 USR",
    "00:40:8C": "安讯士 Axis",
    "AC:CC:8E": "安讯士 Axis",
    "50:C7:BF": "普联 TP-Link",
    "B0:BE:76": "普联 TP-Link",
    "00:E0:FC": "华为 Huawei",
    "48:46:FB": "华为 Huawei",
    "28:6C:07": "小米 Xiaomi",
    "64:09:80": "小米 Xiaomi",
    "00:15:6D": "优倍快 Ubiquiti",
    "FC:EC:DA": "优倍快 Ubiquiti",
    "00:50:56": "VMware 虚拟网卡",
    "00:0C:29": "VMware 虚拟网卡",
    "00:15:5D": "Microsoft Hyper-V",
    "08:00:27": "VirtualBox 虚拟网卡",
}


def normalize_mac(mac: str) -> str:
    """将任意常见格式的 MAC 地址标准化为大写冒号分隔格式，非法输入返回空字符串。"""
    if not isinstance(mac, str):
        return ""
    hex_chars = _HEX_CLEAN_RE.sub("", mac.strip())
    if len(hex_chars) != 12:
        return ""
    upper = hex_chars.upper()
    return ":".join(upper[i : i + 2] for i in range(0, 12, 2))


def mac_bytes_to_str(raw_mac: bytes) -> str:
    """将 6 字节原始 MAC 转换为标准字符串。"""
    if len(raw_mac) != 6:
        return ""
    return ":".join(f"{b:02X}" for b in raw_mac)


def mac_str_to_bytes(mac: str) -> bytes:
    """将标准 MAC 字符串转为 6 字节，非法输入抛出 ValueError。"""
    norm = normalize_mac(mac)
    if not norm:
        raise ValueError(f"无效的 MAC 地址: {mac!r}")
    return bytes.fromhex(norm.replace(":", ""))


def is_locally_administered_mac(mac: str) -> bool:
    """判断 MAC 是否为本地管理地址（首字节 bit 1 为 1，常见于随机或自定义 MAC）。"""
    norm = normalize_mac(mac)
    if not norm:
        return False
    first_octet = int(norm[:2], 16)
    return bool(first_octet & 0x02)


def lookup_vendor(mac: str) -> str:
    """根据 MAC 地址前 3 字节 OUI 查询厂商名称。"""
    norm = normalize_mac(mac)
    if not norm:
        return "未知厂商"
    prefix = norm[:8]
    vendor = OUI_VENDORS.get(prefix)
    if vendor:
        return vendor
    if is_locally_administered_mac(norm):
        return "未知厂商 (自定义/随机 MAC)"
    return "未知厂商"
