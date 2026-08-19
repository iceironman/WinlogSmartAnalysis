"""日志采集器：持续从 Windows 事件日志（或模拟源）轮询采集增量日志。

- real 模式：调用系统自带 wevtutil 查询事件日志（零第三方依赖，普通用户可读 Application 日志）。
- demo 模式：生成模拟的 Windows 风格日志，用于演示、开发或无权限环境。

增量机制：每条日志有唯一 record_id，调用方维护 seen_ids 集合，
采集器只返回新出现的 record_id，天然支持持续轮询且不丢不重。
"""

from __future__ import annotations

import datetime as dt
import json
import random
import subprocess
from typing import Iterable

# Windows 事件级别 ID -> 可读名称
LEVEL_MAP = {0: "Info", 1: "Critical", 2: "Error", 3: "Warning", 4: "Info", 5: "Verbose"}

# 常用模拟消息池（source, 级别, 事件ID, 消息模板）
# 异常模板池：demo 模式随机"出现异常"时替换为这些模板，保证消息与事件 ID 匹配
_DEMO_ANOMALIES: list[tuple[str, str, int, str]] = [
    ("Service Control Manager", "Error", 7034, "服务 {svc} 意外终止。"),
    ("Application Error", "Error", 1000, "应用程序 {app}.exe 发生未处理异常，错误模块 {mod}.dll。"),
    ("Kernel-Power", "Critical", 41, "系统在未正常关机的情况下重新启动。"),
    ("Disk", "Error", 153, "磁盘设备 {disk} 检测到写入错误，建议检查 SMART 状态。"),
    ("Security", "Warning", 4625, "登录失败：账户 {user}，来源 IP {ip}（连续失败，疑似暴力破解）。"),
    ("Microsoft-Windows-Ntfs", "Warning", 98, "卷 {vol} 检测到损坏扇区，正在尝试修复。"),
    ("Windows Error Reporting", "Warning", 1001, "已收集错误报告：{app} 崩溃转储。"),
]

_DEMO_EVENTS: list[tuple[str, str, int, str]] = [
    ("Service Control Manager", "Error", 7034, "服务 {svc} 意外终止。"),
    ("Service Control Manager", "Warning", 7036, "服务 {svc} 进入运行状态。"),
    ("Application Error", "Error", 1000, "应用程序 {app}.exe 发生未处理异常，错误模块 {mod}.dll。"),
    ("Windows Error Reporting", "Warning", 1001, "已收集错误报告：{app} 崩溃转储。"),
    ("Kernel-Power", "Critical", 41, "系统在未正常关机的情况下重新启动。"),
    ("Disk", "Error", 153, "磁盘设备 {disk} 检测到写入错误，建议检查 SMART 状态。"),
    ("Microsoft-Windows-DNS-Client", "Warning", 1014, "无法解析 DNS 记录 {host}。"),
    ("Microsoft-Windows-Ntfs", "Warning", 98, "卷 {vol} 检测到损坏扇区，正在尝试修复。"),
    ("Security", "Warning", 4625, "登录失败：账户 {user}，来源 IP {ip}。"),
    ("Microsoft-Windows-Defrag", "Info", 258, "卷 {vol} 碎片整理完成。"),
    ("Microsoft-Windows-WindowsUpdateClient", "Info", 19, "Windows Update 已成功安装更新 {kb}。"),
    ("Microsoft-Windows-DriverFrameworks", "Info", 20001, "设备 {dev} 驱动安装成功。"),
    ("EventLog", "Info", 6005, "事件日志服务已启动。"),
    ("User32", "Info", 1074, "进程 {proc} 已重启系统。"),
]


def _parse_event_time(s: str | None) -> str:
    if not s:
        return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    except ValueError:
        return s


class WindowsLogCollector:
    """真实模式：轮询 Windows 事件日志（基于 PowerShell Get-WinEvent）。

    为何不用 wevtutil：wevtutil /f:xml 会原样输出事件消息中按 ANSI/GBK 写入的字节，
    导致中文乱码且无法可靠还原；Get-WinEvent 由 .NET 内部按 Unicode 正确处理消息，
    且 ConvertTo-Json 将非 ASCII 转义为 \\uXXXX，输出纯 ASCII，编码完全安全。
    """

    def __init__(self, log_name: str = "Application", batch_size: int = 100, **_: object):
        self.log_name = log_name
        self.batch_size = batch_size

    def collect(self, seen_ids: set[int]) -> tuple[list[dict], set[int]]:
        """查询最新日志，返回 (新增条目, 更新后的 seen_ids)。"""
        try:
            ps_cmd = (
                "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
                f"Get-WinEvent -LogName {self.log_name} -MaxEvents {self.batch_size} | "
                "Select-Object RecordId,TimeCreated,ProviderName,Id,Level,Message,LogName | "
                "ConvertTo-Json -Compress"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True, timeout=30,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    proc.stderr.decode("utf-8", "replace").strip()
                    or f"Get-WinEvent 返回码 {proc.returncode}"
                )
            raw = proc.stdout
            # ConvertTo-Json 输出为纯 ASCII（非 ASCII 已转义），按 BOM 探测解码即可
            if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
                text = raw.decode("utf-16", errors="replace")
            else:
                text = raw.decode("utf-8-sig", errors="replace")
            data = json.loads(text or "[]")
            if isinstance(data, dict):  # PowerShell 5.1：单条记录输出为对象而非数组
                data = [data]
        except (json.JSONDecodeError, subprocess.TimeoutExpired) as e:
            print(f"[collector] 事件日志读取失败: {e}，本轮返回空")
            return [], seen_ids
        except RuntimeError as e:
            print(f"[collector] {e}（可能需要管理员权限，可换 demo 模式）")
            return [], seen_ids

        entries: list[dict] = []
        for o in data:
            record_id = int(o.get("RecordId") or 0)
            if record_id in seen_ids:
                continue
            provider = (o.get("ProviderName") or "").split("/")[-1] or "Unknown"
            event_id = int(o.get("Id") or 0)
            level = int(o.get("Level") or 4)
            message = (o.get("Message") or "").strip() or f"事件 {event_id} 来自 {provider}"
            entries.append({
                "time": _parse_event_time(o.get("TimeCreated") or ""),
                "level": LEVEL_MAP.get(level, "Info"),
                "level_id": level,
                "source": provider,
                "event_id": event_id,
                "record_id": record_id,
                "message": message,
                "channel": o.get("LogName") or self.log_name,
            })
        return entries, seen_ids | {e["record_id"] for e in entries}


class DemoLogCollector:
    """演示模式：周期性生成模拟 Windows 风格日志。"""

    def __init__(self, anomaly_rate: float = 0.35, batch_size: int = 5, **_: object):
        self.anomaly_rate = anomaly_rate
        self.batch_size = batch_size
        self._seq = random.randint(10000, 99999)
        self._apps = ["chrome", "explorer", "sqlservr", "iis_worker", "python"]
        self._svcs = ["spoolsv", "wuauserv", "MpsSvc", "W32Time", "DHCP"]
        self._disks = ["\\Device\\Harddisk0\\DR0", "\\Device\\Harddisk1\\DR1"]
        self._vols = ["C:", "D:", "E:"]
        self._hosts = ["mail.contoso.com", "api.corp.local", "dc01.corp.local"]
        self._users = ["administrator", "guest", "zhang3", "li4"]
        self._kbs = [f"KB{random.randint(1000000, 9999999)}" for _ in range(5)]

    def collect(self, seen_ids: set[int]) -> tuple[list[dict], set[int]]:
        now = dt.datetime.now()
        entries: list[dict] = []
        for _ in range(random.randint(1, self.batch_size)):
            self._seq += 1
            src, level, eid, tmpl = random.choice(_DEMO_EVENTS)
            msg = tmpl.format(
                svc=random.choice(self._svcs),
                app=random.choice(self._apps),
                mod=random.choice(["ntdll", "kernel32", "msvcrt", "sqlsrv"]),
                disk=random.choice(self._disks),
                vol=random.choice(self._vols),
                host=random.choice(self._hosts),
                user=random.choice(self._users),
                kb=random.choice(self._kbs),
                dev=random.choice(["USB\\VID_1234", "PCI\\VEN_8086", "IDE\\DISK"]),
                ip=f"{random.randint(1, 254)}.{random.randint(0, 254)}.{random.randint(0, 254)}.{random.randint(1, 254)}",
                proc=random.choice(self._apps) + ".exe",
            )
            # 随机触发"异常出现"：从异常模板池中整体替换，保证消息与级别/事件ID一致
            if random.random() < self.anomaly_rate and level == "Info":
                src, level, eid, tmpl = random.choice(_DEMO_ANOMALIES)
                msg = tmpl.format(
                    svc=random.choice(self._svcs),
                    app=random.choice(self._apps),
                    mod=random.choice(["ntdll", "kernel32", "msvcrt", "sqlsrv"]),
                    disk=random.choice(self._disks),
                    vol=random.choice(self._vols),
                    user=random.choice(self._users),
                    ip=f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}",
                )
            entries.append({
                "time": now.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "level": level,
                "level_id": {"Info": 4, "Warning": 3, "Error": 2, "Critical": 1}.get(level, 4),
                "source": src,
                "event_id": eid,
                "record_id": self._seq,
                "message": msg,
                "channel": "Demo",
            })
        return entries, seen_ids | {e["record_id"] for e in entries}


def get_collector(mode: str, **kwargs) -> object:
    """按模式构造采集器。"""
    if mode == "real":
        return WindowsLogCollector(**kwargs)
    return DemoLogCollector(**kwargs)
