"""Hardware detection and adaptive concurrency planning.

No third-party packages.  The planner is deliberately conservative: a slow
laptop must never be frozen just because a batch has many keys.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import math
import os
import platform
import shutil
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None


def _windows_memory() -> Dict[str, int]:
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", wt.DWORD),
            ("dwMemoryLoad", wt.DWORD),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    stat = MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(stat)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        return {
            "total_mb": int(stat.ullTotalPhys // (1024 * 1024)),
            "available_mb": int(stat.ullAvailPhys // (1024 * 1024)),
            "load_percent": int(stat.dwMemoryLoad),
        }
    return {}


def _unix_memory() -> Dict[str, int]:
    try:
        with open("/proc/meminfo", "r", encoding="ascii", errors="ignore") as fh:
            values = {}
            for line in fh:
                parts = line.split()
                if len(parts) >= 2:
                    values[parts[0].rstrip(":")] = int(parts[1])
        total = values.get("MemTotal", 0) // 1024
        avail = values.get("MemAvailable", values.get("MemFree", 0)) // 1024
        if total:
            return {"total_mb": total, "available_mb": avail,
                    "load_percent": int(round((1 - avail / total) * 100))}
    except Exception:
        pass
    if psutil is not None:
        vm = psutil.virtual_memory()
        return {"total_mb": vm.total // 1024 // 1024, "available_mb": vm.available // 1024 // 1024,
                "load_percent": vm.percent}
    return {}


def memory_info() -> Dict[str, int]:
    if psutil is not None:
        vm = psutil.virtual_memory()
        return {"total_mb": int(vm.total // (1024 * 1024)), "available_mb": int(vm.available // (1024 * 1024)),
                "load_percent": int(vm.percent)}
    if os.name == "nt":
        return _windows_memory()
    return _unix_memory()


def physical_cores() -> int:
    logical = os.cpu_count() or 4
    if psutil is not None:
        try:
            return max(1, int(psutil.cpu_count(logical=False) or logical // 2))
        except Exception:
            pass
    if os.name == "nt":
        try:
            kernel32 = ctypes.windll.kernel32
            length = wt.DWORD(0)
            kernel32.GetLogicalProcessorInformationEx(0, None, ctypes.byref(length))
            if length.value:
                buf = ctypes.create_string_buffer(length.value)
                if kernel32.GetLogicalProcessorInformationEx(0, buf, ctypes.byref(length)):
                    offset = 0
                    count = 0
                    while offset + 8 <= length.value:
                        relationship = ctypes.c_uint32.from_buffer(buf, offset).value
                        size = ctypes.c_uint32.from_buffer(buf, offset + 4).value
                        if size <= 0:
                            break
                        if relationship == 0:
                            count += 1
                        offset += size
                    if count:
                        return count
        except Exception:
            pass
    if platform.system() == "Linux":
        try:
            pairs = set()
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as fh:
                physical = core = None
                for line in fh:
                    if line.startswith("physical id"):
                        physical = line.split(":")[-1].strip()
                    elif line.startswith("core id"):
                        core = line.split(":")[-1].strip()
                        if physical is not None and core is not None:
                            pairs.add((physical, core))
            if pairs:
                return len(pairs)
        except Exception:
            pass
    return max(1, logical // 2)


def cpu_load_percent(sample_seconds: float = 0.12) -> float:
    if psutil is not None:
        try:
            return float(psutil.cpu_percent(interval=sample_seconds))
        except Exception:
            pass
    if os.name == "nt":
        try:
            idle1 = wt.FILETIME()
            kernel1 = wt.FILETIME()
            user1 = wt.FILETIME()
            ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle1), ctypes.byref(kernel1), ctypes.byref(user1))
            time.sleep(sample_seconds)
            idle2 = wt.FILETIME()
            kernel2 = wt.FILETIME()
            user2 = wt.FILETIME()
            ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle2), ctypes.byref(kernel2), ctypes.byref(user2))

            def ft(f):
                return (f.dwHighDateTime << 32) | f.dwLowDateTime

            idle = ft(idle2) - ft(idle1)
            total = (ft(kernel2) - ft(kernel1)) + (ft(user2) - ft(user1))
            if total > 0:
                return max(0.0, min(100.0, (1 - idle / total) * 100))
        except Exception:
            pass
    if hasattr(os, "getloadavg"):
        try:
            load = os.getloadavg()[0]
            return max(0.0, min(100.0, load / max(1, os.cpu_count() or 1) * 100))
        except Exception:
            pass
    return 0.0


def disk_info() -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "detected": False,
        "media_type": "未知/未获取",
        "note": "磁盘类型为可选项；未获取不影响按 CPU/内存降级",
    }
    try:
        usage = shutil.disk_usage(os.path.abspath(os.sep))
        result["free_gb"] = round(usage.free / (1024 ** 3), 1)
        result["total_gb"] = round(usage.total / (1024 ** 3), 1)
    except Exception:
        pass
    # psutil can expose partitions but not reliably media type; keep unknown
    # rather than inventing SSD/HDD.  Users can still run the benchmark.
    return result


@dataclass
class Plan:
    workers: int
    io_workers: int
    batch_size: int
    mode: str
    timeout_seconds: int
    retries: int
    memory_budget_mb: int
    per_task_mb: float
    reasons: list = field(default_factory=list)
    manual: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "workers": self.workers,
            "io_workers": self.io_workers,
            "batch_size": self.batch_size,
            "mode": self.mode,
            "timeout_seconds": self.timeout_seconds,
            "retries": self.retries,
            "memory_budget_mb": self.memory_budget_mb,
            "per_task_mb": round(self.per_task_mb, 2),
            "reasons": self.reasons,
            "manual": self.manual,
        }


def system_profile(*, detect_load: bool = True) -> Dict[str, Any]:
    logical = os.cpu_count() or 4
    physical = physical_cores()
    mem = memory_info()
    load = cpu_load_percent() if detect_load else 0.0
    disk = disk_info()
    return {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "logical_cores": logical,
        "physical_cores": physical,
        "cpu_model": platform.processor() or platform.machine(),
        "total_memory_mb": mem.get("total_mb"),
        "available_memory_mb": mem.get("available_mb"),
        "memory_load_percent": mem.get("load_percent"),
        "cpu_load_percent": round(load, 1),
        "disk": disk,
        "detected_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "psutil": psutil is not None,
    }


def make_plan(*, tasks: int, avg_key_length: int = 6000, ref_bytes: int = 0,
              deep: bool = False, profile: Optional[Dict[str, Any]] = None,
              override: Optional[Dict[str, Any]] = None) -> Plan:
    profile = profile or system_profile(detect_load=True)
    logical = int(profile.get("logical_cores") or os.cpu_count() or 4)
    physical = int(profile.get("physical_cores") or max(1, logical // 2))
    avail = int(profile.get("available_memory_mb") or 1024)
    load = float(profile.get("cpu_load_percent") or 0.0)
    tasks = max(1, int(tasks or 1))
    avg_key_length = max(64, int(avg_key_length or 6000))
    override = override or {}
    reasons: list = []

    safe = max(1, int(min(logical - 1 if logical >= 4 else logical, max(1, round(logical * 0.75)))))
    reasons.append(f"逻辑核心 {logical}，物理核心 {physical}；并发安全上限取逻辑核心的 75%（{safe}）")
    if deep:
        safe = max(1, min(safe, max(1, logical // 2)))
        reasons.append("最深模式成本更高，并发上限再减半")

    # Estimated resident working set for one analysis.  Deep mode may materialize
    # character and byte tables, so budget more headroom.
    per_task_mb = 2.2 + avg_key_length / 1024 / 1024 * 8 + (8.0 if deep else 0.0)
    budget_mb = max(256, int(avail * 0.30))
    by_mem = max(1, int(budget_mb // per_task_mb))
    reasons.append(f"可用内存 {avail} MB，解析预算 {budget_mb} MB，单任务约 {per_task_mb:.1f} MB，内存上限 {by_mem} 线程")
    if avail < 1024:
        by_mem = min(by_mem, 1)
        reasons.append("可用内存低于 1 GB，强制降为 1 个解析线程")

    by_tasks = 1 if tasks <= 2 else (min(2, safe) if tasks <= 8 else (min(4, safe) if tasks <= 64 else safe))
    reasons.append(f"任务数 {tasks}，任务规模上限 {by_tasks} 线程")
    load_ratio = load / 100.0
    if load >= 75:
        safe = max(1, int(safe * 0.5))
        reasons.append(f"当前 CPU 负载 {load:.1f}%，已超过 75%，并发再降 50%")
    elif load >= 50:
        safe = max(1, int(safe * 0.75))
        reasons.append(f"当前 CPU 负载 {load:.1f}%，并发再降 25%")

    workers = max(1, min(safe, by_mem, by_tasks, 16))
    if tasks <= 2:
        workers = 1
    io_workers = max(1, min(4, logical, max(1, workers // 2 + 1)))
    batch = int(math.ceil(tasks / max(1, workers * 4)))
    if deep:
        batch = max(2, min(batch, 16))
    else:
        batch = max(4, min(batch, 96))
    if avail < 1536:
        batch = min(batch, 8)
    reasons.append(f"最终默认：{workers} 解析线程 / {io_workers} I/O 线程 / 批大小 {batch}")

    timeout = 45 if deep else 18
    retries = 1
    mode = "deep" if deep else "summary"

    manual: Dict[str, Any] = {}
    for key, lo, hi in (("workers", 1, max(1, logical * 2)), ("batch_size", 1, 2048),
                        ("timeout_seconds", 3, 600), ("retries", 0, 5)):
        if key in override and override[key] not in (None, ""):
            try:
                value = int(override[key])
                manual[key] = max(lo, min(hi, value))
                if value != manual[key]:
                    reasons.append(f"手动参数 {key}={value} 超出范围，已夹到 {manual[key]}")
            except (TypeError, ValueError):
                reasons.append(f"手动参数 {key} 不是整数，已忽略")
    if "workers" in manual:
        workers = manual["workers"]
        reasons.append(f"手动覆盖解析线程数：{workers}")
    if "batch_size" in manual:
        batch = manual["batch_size"]
        reasons.append(f"手动覆盖批大小：{batch}")
    if "timeout_seconds" in manual:
        timeout = manual["timeout_seconds"]
    if "retries" in manual:
        retries = manual["retries"]
    if "mode" in override and override["mode"] in ("summary", "deep"):
        mode = override["mode"]
        reasons.append(f"手动覆盖解析深度：{mode}")
        if mode == "deep" and workers > max(1, logical // 2):
            reasons.append("警告：最深模式线程数较高，内存可能上升；界面仍与解析线程隔离")

    return Plan(workers=workers, io_workers=io_workers, batch_size=batch, mode=mode,
                timeout_seconds=timeout, retries=retries, memory_budget_mb=budget_mb,
                per_task_mb=per_task_mb, reasons=reasons, manual=manual)
