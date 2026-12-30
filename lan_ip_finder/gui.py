"""高 DPI 工业浅色风 Tkinter 桌面界面。"""

from __future__ import annotations

from datetime import datetime
import os
import queue
import re
import tkinter as tk
from tkinter import messagebox, ttk
import webbrowser

from lan_ip_finder import APP_EN_NAME, APP_NAME, __version__
from lan_ip_finder.adapter_manager import (
    BackupStore,
    choose_pairing_ip,
    describe_backup,
    list_network_adapters,
    pair_adapter_ip,
    relaunch_as_admin,
    restore_adapter_ip,
)
from lan_ip_finder.models import AdapterIpBackup, DiscoveredDevice, NetworkAdapter
from lan_ip_finder.scanner import ScannerService

if os.name == "nt":
    import ctypes
else:  # pragma: no cover
    ctypes = None

_IP_IN_TEXT_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _enable_dpi_awareness() -> None:
    if ctypes is None:
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class LanIpFinderApp:
    """网口设备 IP 探测器主窗口控制器。"""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{APP_NAME} ({APP_EN_NAME}) v{__version__}")
        self.root.geometry("1120x700")
        self.root.minsize(940, 580)
        self.root.configure(bg="#F4F6F9")

        self.scanner = ScannerService()
        self.backup_store = BackupStore()
        self.events: queue.Queue[tuple[str, object]] = queue.Queue()

        self.adapters: list[NetworkAdapter] = []
        self.selected_adapter: NetworkAdapter | None = None
        self.devices_by_iid: dict[str, DiscoveredDevice] = {}
        self._sort_reverse: dict[str, bool] = {}

        self.show_all_var = tk.BooleanVar(value=False)
        self.adapter_var = tk.StringVar()
        self.status_var = tk.StringVar(value="就绪：请选择连接设备的有线网口并开始实时监听或扫描。")
        self.pair_hint_var = tk.StringVar(value="选中列表中的设备后，可复制 IP 或一键配对同网段 IP")
        self.backup_var = tk.StringVar()

        self._setup_styles()
        self._build_ui()
        self._refresh_capabilities_badges()
        self._refresh_backup_banner(startup_alert=True)
        self.refresh_adapters()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._drain_events)

    def _setup_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", font=("Microsoft YaHei UI", 10), background="#F4F6F9", foreground="#1E293B")
        style.configure("Card.TFrame", background="#FFFFFF")
        style.configure("Main.TFrame", background="#F4F6F9")
        style.configure("Card.TLabel", background="#FFFFFF", foreground="#1E293B")
        style.configure("Muted.TLabel", background="#FFFFFF", foreground="#64748B", font=("Microsoft YaHei UI", 9))

        style.configure(
            "Primary.TButton",
            font=("Microsoft YaHei UI", 10, "bold"),
            background="#0F62FE",
            foreground="#FFFFFF",
            padding=(12, 6),
            borderwidth=0,
        )
        style.map("Primary.TButton", background=[("active", "#0353E9"), ("disabled", "#94A3B8")])

        style.configure(
            "Danger.TButton",
            font=("Microsoft YaHei UI", 10, "bold"),
            background="#DC2626",
            foreground="#FFFFFF",
            padding=(12, 6),
            borderwidth=0,
        )
        style.map("Danger.TButton", background=[("active", "#B91C1C"), ("disabled", "#FCA5A5")])

        style.configure(
            "Success.TButton",
            font=("Microsoft YaHei UI", 10, "bold"),
            background="#15803D",
            foreground="#FFFFFF",
            padding=(12, 6),
            borderwidth=0,
        )
        style.map("Success.TButton", background=[("active", "#166534"), ("disabled", "#86EFAC")])

        style.configure(
            "Secondary.TButton",
            font=("Microsoft YaHei UI", 9),
            background="#E2E8F0",
            foreground="#1E293B",
            padding=(10, 5),
            borderwidth=0,
        )
        style.map("Secondary.TButton", background=[("active", "#CBD5E1")])

        style.configure(
            "Treeview",
            font=("Microsoft YaHei UI", 10),
            rowheight=28,
            background="#FFFFFF",
            fieldbackground="#FFFFFF",
            foreground="#0F172A",
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            font=("Microsoft YaHei UI", 10, "bold"),
            background="#EEF2F6",
            foreground="#334155",
            padding=(6, 6),
        )
        style.map("Treeview", background=[("selected", "#DBEAFE")], foreground=[("selected", "#1E3A8A")])

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, style="Main.TFrame", padding=12)
        outer.pack(fill=tk.BOTH, expand=True)

        # 1. 顶部标题与引擎/权限徽章
        header = tk.Frame(outer, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=14, pady=10)
        header.pack(fill=tk.X, pady=(0, 10))

        title_box = tk.Frame(header, bg="#FFFFFF")
        title_box.pack(side=tk.LEFT, fill=tk.Y)
        tk.Label(
            title_box,
            text=APP_NAME,
            font=("Microsoft YaHei UI", 14, "bold"),
            bg="#FFFFFF",
            fg="#0F172A",
        ).pack(anchor=tk.W)
        tk.Label(
            title_box,
            text="适用于网线直连未知静态 IP 的工业触摸屏、PLC、嵌入式板卡与物联网设备",
            font=("Microsoft YaHei UI", 9),
            bg="#FFFFFF",
            fg="#64748B",
        ).pack(anchor=tk.W, pady=(2, 0))

        badge_box = tk.Frame(header, bg="#FFFFFF")
        badge_box.pack(side=tk.RIGHT, anchor=tk.CENTER)

        self.engine_badge = tk.Label(
            badge_box,
            text="",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        )
        self.engine_badge.pack(side=tk.LEFT, padx=(0, 8))
        self.engine_badge.bind("<Button-1>", lambda _e: self._show_engine_help())

        self.admin_badge = tk.Label(
            badge_box,
            text="",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=10,
            pady=4,
        )
        self.admin_badge.pack(side=tk.LEFT)
        self.admin_badge.bind("<Button-1>", lambda _e: self._on_admin_badge_click())

        # 2. 网口选择与探测操作卡片
        ctrl = tk.Frame(outer, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=14, pady=10)
        ctrl.pack(fill=tk.X, pady=(0, 10))

        row1 = tk.Frame(ctrl, bg="#FFFFFF")
        row1.pack(fill=tk.X, pady=(0, 8))

        tk.Label(row1, text="目标网口:", font=("Microsoft YaHei UI", 10, "bold"), bg="#FFFFFF", fg="#1E293B").pack(
            side=tk.LEFT, padx=(0, 8)
        )
        self.adapter_combo = ttk.Combobox(
            row1, textvariable=self.adapter_var, state="readonly", width=56, font=("Microsoft YaHei UI", 10)
        )
        self.adapter_combo.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        self.adapter_combo.bind("<<ComboboxSelected>>", lambda _e: self._on_adapter_changed())

        ttk.Button(row1, text="刷新网口", style="Secondary.TButton", command=self.refresh_adapters).pack(
            side=tk.LEFT, padx=(0, 8)
        )
        ttk.Checkbutton(
            row1,
            text="显示全部网卡(含无线/虚拟)",
            variable=self.show_all_var,
            command=self.refresh_adapters,
        ).pack(side=tk.LEFT)

        row2 = tk.Frame(ctrl, bg="#FFFFFF")
        row2.pack(fill=tk.X, pady=(0, 8))

        self.btn_listen = ttk.Button(
            row2, text="▶ 开始实时监听", style="Primary.TButton", command=self._toggle_listen
        )
        self.btn_listen.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_scan = ttk.Button(
            row2, text="⚡ 扫描常见工控/IoT网段", style="Success.TButton", command=self._toggle_scan
        )
        self.btn_scan.pack(side=tk.LEFT, padx=(0, 8))

        ttk.Button(row2, text="清空列表", style="Secondary.TButton", command=self._clear_devices).pack(
            side=tk.LEFT, padx=(0, 12)
        )

        self.progress = ttk.Progressbar(row2, mode="determinate", length=220)
        self.progress.pack(side=tk.RIGHT, padx=(8, 0))
        tk.Label(
            row2,
            textvariable=self.status_var,
            font=("Microsoft YaHei UI", 9),
            bg="#FFFFFF",
            fg="#334155",
            anchor=tk.E,
        ).pack(side=tk.RIGHT, fill=tk.X, expand=True)

        tip_bar = tk.Frame(ctrl, bg="#EFF6FF", padx=10, pady=6)
        tip_bar.pack(fill=tk.X)
        tk.Label(
            tip_bar,
            text="💡 实战技巧：网线直连未知网段设备时，请先点“开始实时监听”，再将设备断电重启或重新插拔网线，通常 3~10 秒即可抓到 IP 或 DHCP 请求。",
            font=("Microsoft YaHei UI", 9),
            bg="#EFF6FF",
            fg="#1D4ED8",
            anchor=tk.W,
        ).pack(fill=tk.X)

        # 3. 发现设备表格
        table_card = tk.Frame(outer, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=2, pady=2)
        table_card.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        columns = ("ip", "mac", "vendor_dev", "sources", "clues", "count", "last_seen")
        self.tree = ttk.Treeview(table_card, columns=columns, show="headings", selectmode="browse")

        headings = [
            ("ip", "IP 地址", 145),
            ("mac", "MAC 地址", 145),
            ("vendor_dev", "品牌 / 设备名", 210),
            ("sources", "发现方式", 145),
            ("clues", "目标 PLC / 通讯线索", 295),
            ("count", "包数", 60),
            ("last_seen", "最近捕获", 85),
        ]
        for col, title, width in headings:
            self.tree.heading(col, text=title, command=lambda c=col: self._sort_column(c))
            anchor = tk.CENTER if col in ("count", "last_seen") else tk.W
            self.tree.column(col, width=width, minwidth=60, anchor=anchor)

        vsb = ttk.Scrollbar(table_card, orient=tk.VERTICAL, command=self.tree.yview)
        hsb = ttk.Scrollbar(table_card, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        table_card.rowconfigure(0, weight=1)
        table_card.columnconfigure(0, weight=1)

        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._update_selection_hint())
        self.tree.bind("<Double-1>", lambda _e: self._copy_selected_ip())
        self.tree.bind("<Button-3>", self._show_context_menu)

        self.context_menu = tk.Menu(self.root, tearoff=0)
        self.context_menu.add_command(label="复制 IP 地址", command=self._copy_selected_ip)
        self.context_menu.add_command(label="复制 MAC 地址", command=self._copy_selected_mac)
        self.context_menu.add_command(label="复制整行详情", command=self._copy_selected_row)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="一键配对同网段 IP", command=self._pair_selected_device)

        # 4. 底部配对与网卡保护栏
        footer = tk.Frame(outer, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=14, pady=10)
        footer.pack(fill=tk.X)

        left_act = tk.Frame(footer, bg="#FFFFFF")
        left_act.pack(side=tk.LEFT, fill=tk.X, expand=True)

        btn_row = tk.Frame(left_act, bg="#FFFFFF")
        btn_row.pack(anchor=tk.W)
        ttk.Button(btn_row, text="📋 复制 IP", style="Secondary.TButton", command=self._copy_selected_ip).pack(
            side=tk.LEFT, padx=(0, 8)
        )
        self.btn_pair = ttk.Button(
            btn_row, text="🔗 一键配对同网段 IP", style="Primary.TButton", command=self._pair_selected_device
        )
        self.btn_pair.pack(side=tk.LEFT, padx=(0, 10))
        tk.Label(
            btn_row,
            textvariable=self.pair_hint_var,
            font=("Microsoft YaHei UI", 9),
            bg="#FFFFFF",
            fg="#475569",
        ).pack(side=tk.LEFT)

        right_backup = tk.Frame(footer, bg="#FFFFFF")
        right_backup.pack(side=tk.RIGHT)

        self.backup_label = tk.Label(
            right_backup,
            textvariable=self.backup_var,
            font=("Microsoft YaHei UI", 9),
            bg="#FFFFFF",
            fg="#64748B",
        )
        self.backup_label.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_restore = ttk.Button(
            right_backup,
            text="↩ 一键还原网卡原配置",
            style="Danger.TButton",
            command=self._restore_adapter,
        )
        self.btn_restore.pack(side=tk.LEFT)

    def _refresh_capabilities_badges(self) -> None:
        caps = self.scanner.capabilities
        if caps.mode == "npcap":
            self.engine_badge.configure(text="Npcap 极速模式 ●", bg="#DCFCE7", fg="#166534")
        elif caps.mode == "native":
            self.engine_badge.configure(text="免驱动模式 (点击装 Npcap)", bg="#FEF3C7", fg="#92400E")
        else:
            self.engine_badge.configure(text="受限模式 (请安装 Npcap)", bg="#FEE2E2", fg="#991B1B")

        if caps.is_admin:
            self.admin_badge.configure(text="管理员权限 ✓", bg="#DCFCE7", fg="#166534", cursor="arrow")
        else:
            self.admin_badge.configure(text="非管理员 - 点此提权重启", bg="#FEE2E2", fg="#991B1B", cursor="hand2")

    def _on_admin_badge_click(self) -> None:
        if self.scanner.capabilities.is_admin:
            return
        if messagebox.askyesno("提权重启", "修改本机网卡 IP 及部分抓包功能需要管理员权限，是否立即以管理员身份重启本软件？"):
            if relaunch_as_admin():
                self._cleanup_before_exit()
                self.root.destroy()
            else:
                messagebox.showerror("提权失败", "未能拉起 UAC 提权窗口，请手动右键“以管理员身份运行”。")

    def _show_engine_help(self) -> None:
        caps = self.scanner.capabilities
        if caps.mode == "npcap":
            messagebox.showinfo(
                "Npcap 极速模式已激活",
                f"当前已加载驱动：{caps.npcap_path}\n\n"
                "该模式下支持：\n"
                "1. 毫秒级二层实时监听（ARP / PROFINET / EtherNet/IP / DHCP / mDNS / ONVIF）\n"
                "2. 不修改电脑网卡 IP 直接高速跨未知网段扫描",
            )
            return

        open_web = messagebox.askyesno(
            "当前为 Windows 免驱动模式",
            f"{caps.message}\n\n"
            "安装 Npcap（免费、Wireshark 官方同款驱动，安装时勾选默认选项即可）后可解锁全网段极速探测。\n\n"
            "是否现在打开浏览器访问 Npcap 官方下载页？",
        )
        if open_web:
            webbrowser.open("https://npcap.com/#download")

    def refresh_adapters(self) -> None:
        prev_guid = self.selected_adapter.guid if self.selected_adapter else None
        try:
            self.adapters = list_network_adapters(include_all=self.show_all_var.get())
        except Exception as exc:
            messagebox.showerror("读取网卡失败", str(exc))
            return

        if not self.adapters:
            self.adapter_combo["values"] = []
            self.adapter_var.set("")
            self.selected_adapter = None
            if not self.show_all_var.get():
                self.status_var.set("未检测到物理有线网口：请插入网线/USB网卡后刷新，或勾选“显示全部网卡”。")
            else:
                self.status_var.set("未检测到可用网络适配器。")
            return

        labels = [self._format_adapter_label(a) for a in self.adapters]
        self.adapter_combo["values"] = labels

        chosen_idx = 0
        if prev_guid:
            for idx, ad in enumerate(self.adapters):
                if ad.guid == prev_guid:
                    chosen_idx = idx
                    break
        self.adapter_combo.current(chosen_idx)
        self.selected_adapter = self.adapters[chosen_idx]
        self._update_adapter_status_hint()

    @staticmethod
    def _format_adapter_label(adapter: NetworkAdapter) -> str:
        state = "已连接" if adapter.is_up else "未插线/断开"
        speed = f" {adapter.link_speed}" if adapter.is_up and adapter.link_speed else ""
        ip_part = (
            f" [{adapter.ipv4_addresses[0][0]}]"
            if adapter.ipv4_addresses
            else " [DHCP/无IP]"
        )
        return f"{adapter.alias} - {adapter.description} ({state}{speed}){ip_part}"

    def _on_adapter_changed(self) -> None:
        idx = self.adapter_combo.current()
        if 0 <= idx < len(self.adapters):
            if self.scanner.is_listening or self.scanner.is_scanning:
                self.scanner.shutdown()
                self._sync_action_buttons()
            self.selected_adapter = self.adapters[idx]
            self._update_adapter_status_hint()

    def _update_adapter_status_hint(self) -> None:
        ad = self.selected_adapter
        if not ad:
            return
        if not ad.is_up:
            self.status_var.set(f"提示：网口 [{ad.alias}] 当前处于断开状态，请插好网线并给目标设备上电。")
        else:
            self.status_var.set(f"已选网口 [{ad.alias}] ({ad.mac})，点击“开始实时监听”或“扫描”即可开始。")

    def _toggle_listen(self) -> None:
        if self.scanner.is_listening:
            self.scanner.stop_listening()
            self._sync_action_buttons()
            self.status_var.set("已停止实时监听。")
            return

        if not self.selected_adapter:
            messagebox.showwarning("未选择网口", "请先选择一个用于连接设备的网卡。")
            return

        try:
            self.scanner.start_listening(
                self.selected_adapter,
                on_device=lambda dev: self.events.put(("device", dev)),
                on_error=lambda err: self.events.put(("error", err)),
            )
            self._sync_action_buttons()
            self.status_var.set(
                f"正在 [{self.selected_adapter.alias}] 实时监听中... 可断电重启或插拔设备触发探测。"
            )
        except PermissionError as exc:
            messagebox.showwarning("需要管理员权限", str(exc))
        except Exception as exc:
            messagebox.showerror("启动监听失败", str(exc))

    def _toggle_scan(self) -> None:
        if self.scanner.is_scanning:
            self.scanner.stop_active_scan()
            self._sync_action_buttons()
            self.status_var.set("已停止主动扫描，实时监听仍保持运行。" if self.scanner.is_listening else "已停止主动扫描。")
            return

        if not self.selected_adapter:
            messagebox.showwarning("未选择网口", "请先选择一个用于连接设备的网卡。")
            return

        self.progress["value"] = 0
        self.progress["maximum"] = 100
        self.scanner.start_active_scan(
            self.selected_adapter,
            on_device=lambda dev: self.events.put(("device", dev)),
            on_progress=lambda cur, total, text: self.events.put(("progress", (cur, total, text))),
            on_done=lambda: self.events.put(("scan_done", None)),
            on_error=lambda err: self.events.put(("error", err)),
        )
        self._sync_action_buttons()

    def _sync_action_buttons(self) -> None:
        if self.scanner.is_listening:
            self.btn_listen.configure(text="■ 停止监听", style="Danger.TButton")
        else:
            self.btn_listen.configure(text="▶ 开始实时监听", style="Primary.TButton")

        if self.scanner.is_scanning:
            self.btn_scan.configure(text="■ 停止扫描", style="Danger.TButton")
        else:
            self.btn_scan.configure(text="⚡ 扫描常见工控/IoT网段", style="Success.TButton")

    def _clear_devices(self) -> None:
        self.scanner.clear()
        self.devices_by_iid.clear()
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self._update_selection_hint()

    def _drain_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "device":
                    self._upsert_device(payload)  # type: ignore[arg-type]
                elif kind == "progress":
                    cur, total, text = payload  # type: ignore[misc]
                    pct = (cur * 100.0 / total) if total else 0.0
                    self.progress["value"] = min(100.0, pct)
                    self.status_var.set(str(text))
                elif kind == "scan_done":
                    self._sync_action_buttons()
                    if self.progress["value"] >= 99.0:
                        self.progress["value"] = 100.0
                    if self.scanner.is_listening:
                        self.status_var.set("主动扫描结束，继续保持被动实时监听中（可断电重连设备捕获遗漏包）。")
                elif kind == "error":
                    self.status_var.set(f"提示：{payload}")
        except queue.Empty:
            pass
        finally:
            self.root.after(100, self._drain_events)

    def _upsert_device(self, dev: DiscoveredDevice) -> None:
        # 优先按 MAC 查找是否已有暂未分配 IP 的行需要原地更新
        target_iid = f"{dev.ip}|{dev.mac}"
        blank_iid = f"|{dev.mac}"
        if dev.ip and blank_iid in self.devices_by_iid and target_iid not in self.devices_by_iid:
            self.devices_by_iid.pop(blank_iid)
            if self.tree.exists(blank_iid):
                self.tree.delete(blank_iid)

        ip_display = dev.ip if dev.ip else "(仅DHCP请求)"
        vendor_dev = dev.vendor
        if dev.device_name:
            vendor_dev = f"{dev.vendor} | {dev.device_name}"
        sources_text = " / ".join(dev.sources)
        clues_text = "；".join(dev.clues)
        ts_text = datetime.fromtimestamp(dev.last_seen).strftime("%H:%M:%S")
        values = (ip_display, dev.mac, vendor_dev, sources_text, clues_text, dev.packet_count, ts_text)

        self.devices_by_iid[target_iid] = dev
        if self.tree.exists(target_iid):
            self.tree.item(target_iid, values=values)
        else:
            self.tree.insert("", 0, iid=target_iid, values=values)

        selected = self.tree.selection()
        if selected and selected[0] == target_iid:
            self._update_selection_hint()

    def _get_selected_device(self) -> DiscoveredDevice | None:
        sel = self.tree.selection()
        if not sel:
            return None
        return self.devices_by_iid.get(sel[0])

    def _extract_avoid_ips(self, dev: DiscoveredDevice) -> set[str]:
        avoid: set[str] = set()
        if dev.gateway:
            avoid.add(dev.gateway)
        for clue in dev.clues:
            for ip_hit in _IP_IN_TEXT_RE.findall(clue):
                avoid.add(ip_hit)
        return avoid

    def _update_selection_hint(self) -> None:
        dev = self._get_selected_device()
        if dev is None:
            self.pair_hint_var.set("选中列表中的设备后，可复制 IP 或一键配对同网段 IP")
            return
        if not dev.ip:
            self.pair_hint_var.set("该设备当前为 DHCP 模式（无静态 IP），建议接入路由器或开启网口共享")
            return
        try:
            pc_ip, mask = choose_pairing_ip(
                dev.ip,
                netmask=dev.netmask or "255.255.255.0",
                avoid_ips=self._extract_avoid_ips(dev),
            )
            self.pair_hint_var.set(f"配对将把电脑网口临时设为 {pc_ip} / {mask}")
        except Exception:
            self.pair_hint_var.set(f"已选中设备 {dev.ip}")

    def _copy_to_clipboard(self, text: str, tip: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status_var.set(tip)

    def _copy_selected_ip(self) -> None:
        dev = self._get_selected_device()
        if not dev:
            messagebox.showinfo("提示", "请先在表格中选中一台设备。")
            return
        if not dev.ip:
            messagebox.showinfo("提示", "该设备当前仅发出 DHCP 请求，暂无可复制的静态 IP。")
            return
        self._copy_to_clipboard(dev.ip, f"已复制 IP 地址：{dev.ip}")

    def _copy_selected_mac(self) -> None:
        dev = self._get_selected_device()
        if not dev:
            return
        self._copy_to_clipboard(dev.mac, f"已复制 MAC 地址：{dev.mac}")

    def _copy_selected_row(self) -> None:
        dev = self._get_selected_device()
        if not dev:
            return
        summary = (
            f"IP: {dev.ip or '(DHCP)'} | MAC: {dev.mac} | 厂商: {dev.vendor} | "
            f"设备名: {dev.device_name or '-'} | 线索: {'；'.join(dev.clues) or '-'}"
        )
        self._copy_to_clipboard(summary, "已复制设备完整详情。")

    def _show_context_menu(self, event: tk.Event) -> None:
        row_id = self.tree.identify_row(event.y)
        if row_id:
            self.tree.selection_set(row_id)
            self._update_selection_hint()
            self.context_menu.tk_popup(event.x_root, event.y_root)

    def _pair_selected_device(self) -> None:
        dev = self._get_selected_device()
        if not dev:
            messagebox.showinfo("提示", "请先在设备列表中选中要连接的目标设备。")
            return
        if not dev.ip:
            messagebox.showinfo(
                "该设备无静态 IP",
                "该设备目前处于 DHCP 自动获取模式（仅抓到 DHCP 请求），无法通过配对静态 IP 连接。\n"
                "建议将其接到带 DHCP 路由器的交换机，或打开 Windows“移动热点/网络共享”为它分配 IP。",
            )
            return
        if not self.selected_adapter:
            messagebox.showwarning("提示", "请先选择当前连接设备的有线网口。")
            return

        mask = dev.netmask or "255.255.255.0"
        avoid = self._extract_avoid_ips(dev)
        pc_ip, chosen_mask = choose_pairing_ip(dev.ip, netmask=mask, avoid_ips=avoid)

        if not messagebox.askyesno(
            "确认一键配对同网段 IP",
            f"即将把本机网口 [{self.selected_adapter.alias}] 临时配置为：\n"
            f"  IP 地址：{pc_ip}\n"
            f"  子网掩码：{chosen_mask}\n\n"
            f"（修改前会自动备份当前原配置，排查结束后可点击右下角“一键还原网卡原配置”恢复）\n\n是否继续？",
        ):
            return

        try:
            backup = pair_adapter_ip(
                self.selected_adapter,
                target_ip=dev.ip,
                netmask=chosen_mask,
                avoid_ips=avoid,
                backup_store=self.backup_store,
            )
            self._refresh_backup_banner(startup_alert=False)
            self.refresh_adapters()
            self.status_var.set(
                f"配对成功！电脑网口已设为 {backup.paired_ip}，现在可直接访问设备 {dev.ip}。"
            )
            messagebox.showinfo(
                "配对成功",
                f"电脑网口 [{backup.adapter_alias}] 已配置为 {backup.paired_ip}/{backup.paired_netmask}。\n"
                f"现在可以直接 Ping 或在工控/浏览器软件中连接 {dev.ip}。\n\n"
                "完成后请记得点击右下角“一键还原网卡原配置”。",
            )
        except PermissionError as exc:
            messagebox.showwarning("需要管理员权限", str(exc))
        except Exception as exc:
            messagebox.showerror("配对失败", str(exc))

    def _restore_adapter(self) -> None:
        backup = self.backup_store.load()
        if backup is None:
            messagebox.showinfo("提示", "当前没有待还原的网卡备份记录。")
            self._refresh_backup_banner(startup_alert=False)
            return

        try:
            ok, msg = restore_adapter_ip(backup=backup, backup_store=self.backup_store)
            self._refresh_backup_banner(startup_alert=False)
            self.refresh_adapters()
            if ok:
                self.status_var.set(msg)
                messagebox.showinfo("还原成功", msg)
            else:
                messagebox.showerror("还原失败", msg)
        except PermissionError as exc:
            messagebox.showwarning("需要管理员权限", str(exc))
        except Exception as exc:
            messagebox.showerror("还原异常", str(exc))

    def _refresh_backup_banner(self, startup_alert: bool) -> None:
        backup: AdapterIpBackup | None = self.backup_store.load()
        self.backup_var.set(describe_backup(backup))
        if backup is not None:
            self.backup_label.configure(fg="#B45309", font=("Microsoft YaHei UI", 9, "bold"))
            self.btn_restore.state(["!disabled"])
            if startup_alert:
                self.status_var.set(
                    f"提醒：检测到上次未还原的网卡临时修改（{backup.adapter_alias} -> {backup.paired_ip}），可点击右下角一键还原。"
                )
        else:
            self.backup_label.configure(fg="#64748B", font=("Microsoft YaHei UI", 9))
            self.btn_restore.state(["disabled"])

    def _sort_column(self, col: str) -> None:
        reverse = self._sort_reverse.get(col, False)
        items = list(self.tree.get_children(""))

        def _key(iid: str):
            val = self.tree.set(iid, col)
            if col == "count":
                try:
                    return int(val)
                except ValueError:
                    return 0
            return val.lower()

        items.sort(key=_key, reverse=reverse)
        for index, iid in enumerate(items):
            self.tree.move(iid, "", index)
        self._sort_reverse[col] = not reverse

    def _cleanup_before_exit(self) -> None:
        try:
            self.scanner.shutdown()
        except Exception:
            pass

    def _on_close(self) -> None:
        self._cleanup_before_exit()
        backup = self.backup_store.load()
        if backup is not None:
            choice = messagebox.askyesnocancel(
                "退出前确认",
                f"检测到网卡 [{backup.adapter_alias}] 仍处于临时配对状态（{backup.paired_ip}）。\n"
                "是否在退出前自动还原为原始配置？\n\n"
                "• 是：立即还原原配置并退出\n"
                "• 否：保留当前临时 IP 直接退出（下次打开仍可一键还原）\n"
                "• 取消：返回软件",
            )
            if choice is None:
                return
            if choice is True:
                try:
                    ok, msg = restore_adapter_ip(backup=backup, backup_store=self.backup_store)
                    if not ok:
                        messagebox.showerror("还原失败", msg)
                        return
                except Exception as exc:
                    messagebox.showerror("还原失败", str(exc))
                    return
        self.root.destroy()


def run_app() -> None:
    """应用启动入口。"""
    _enable_dpi_awareness()
    root = tk.Tk()
    LanIpFinderApp(root)
    root.mainloop()
