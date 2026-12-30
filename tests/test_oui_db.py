"""OUI 厂商识别库单元测试。"""

from lan_ip_finder.oui_db import (
    is_locally_administered_mac,
    lookup_vendor,
    mac_bytes_to_str,
    mac_str_to_bytes,
    normalize_mac,
)


def test_normalize_mac_formats():
    assert normalize_mac("00-1b-1b-aa-bb-cc") == "00:1B:1B:AA:BB:CC"
    assert normalize_mac("00:1b:1b:aa:bb:cc") == "00:1B:1B:AA:BB:CC"
    assert normalize_mac("001b.1baa.bbcc") == "00:1B:1B:AA:BB:CC"
    assert normalize_mac(" 001b1baabbcc ") == "00:1B:1B:AA:BB:CC"
    assert normalize_mac("invalid") == ""
    assert normalize_mac("") == ""


def test_mac_bytes_conversion():
    raw = bytes.fromhex("001B1B112233")
    assert mac_bytes_to_str(raw) == "00:1B:1B:11:22:33"
    assert mac_str_to_bytes("00-1b-1b-11-22-33") == raw


def test_lookup_known_industrial_and_iot_vendors():
    assert "西门子" in lookup_vendor("00:1B:1B:12:34:56")
    assert "威纶通" in lookup_vendor("00-26-b6-01-02-03")
    assert "树莓派" in lookup_vendor("dc:a6:32:aa:bb:cc")
    assert "ESP32" in lookup_vendor("24:0a:c4:11:22:33")
    assert "WIZnet" in lookup_vendor("00:08:dc:11:22:33")
    assert "有人物联网" in lookup_vendor("d8:b0:4c:01:02:03")


def test_lookup_locally_administered_and_unknown():
    # 02:xx:xx:xx:xx:xx bit 1 = 1 -> 自定义/随机 MAC
    assert is_locally_administered_mac("02:11:22:33:44:55") is True
    assert lookup_vendor("02:11:22:33:44:55") == "未知厂商 (自定义/随机 MAC)"
    assert is_locally_administered_mac("04:11:22:33:44:55") is False
    assert lookup_vendor("04:11:22:33:44:55") == "未知厂商"
    assert lookup_vendor("bad-mac") == "未知厂商"
