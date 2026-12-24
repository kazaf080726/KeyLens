"""Post-analysis keybox rename preview/execution.

The preview is pure: it never renames, copies, or creates files.  Execution is
separate and only starts after the user explicitly chooses copy vs in-place.
All operations are local filesystem work; no parser or network call is made.
"""
from __future__ import annotations

import csv
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .models import catalog
from .provisioning import (
    boot_state_from_result,
    filename_boot_state,
    filename_date,
)

from .naming import (
    INVALID_FILENAME_CHARS,
    RENAME_ROOT,
    WINDOWS_RESERVED,
    _output_doc_bytes,
    expiry_date_of,
    sanitize_component,
)

def _fs_path(path) -> str:
    """Windows long-path friendly native path; harmless on POSIX."""
    raw = str(path)
    if os.name != "nt" or raw.startswith("\\\\?\\"):
        return raw
    if len(raw) < 240:
        return raw
    if raw.startswith("\\\\"):
        return "\\\\?\\UNC\\" + raw[2:]
    if not os.path.isabs(raw):
        raw = os.path.abspath(raw)
    return "\\\\?\\" + raw


def _mkdir(path) -> None:
    if os.name == "nt":
        os.makedirs(_fs_path(path), exist_ok=True)
    else:
        Path(path).mkdir(parents=True, exist_ok=True)


ROLE_LABELS = {
    "主密钥建议": "主",
    "备用密钥建议": "备",
    "候选/需人工确认": "候选",
    "候选/不参与主备": "候选",
    "不建议": "未定",
    "重复项（不参与主备排序）": "未定",
}


def vendor_label(result: Dict[str, Any], model_entry: Optional[Dict[str, Any]] = None) -> str:
    """Vendor for a filename; a chosen model brand wins, otherwise keybox vendor."""
    if model_entry:
        return str(model_entry.get("brand") or "未知")
    category = ((result.get("vendor") or {}).get("category") or "unknown").lower()
    if category == "google":
        return "Google"
    if category == "oneplus":
        return "OnePlus"
    if category == "xiaomi":
        return "小米"
    if category == "other":
        raw = str((result.get("vendor") or {}).get("filename_name") or
                  (result.get("vendor") or {}).get("vendor") or "").strip()
        return catalog().canonical_brand(raw) or (raw or "其他")
    return "未知"


def role_label(result: Dict[str, Any]) -> str:
    role = ((result.get("recommendation") or {}).get("role") or "")
    return ROLE_LABELS.get(role, "未定")


def source_extension(doc) -> str:
    """Preserve the original extension exactly; no extension means no dot."""
    source = getattr(doc, "source", {}) or {}
    name = str(source.get("name") or source.get("display_name") or "")
    suffix = Path(name).suffix
    if not suffix or len(suffix) > 20 or any(ch in suffix for ch in '\\/:*?"<>|'):
        return ""
    return suffix


def _short_component(value: str, fallback: str, limit: int) -> str:
    value = INVALID_FILENAME_CHARS.sub("_", str(value or "")).strip()
    value = re.sub(r"\s+", " ", value).strip(" ._")
    if not value:
        value = fallback
    if value.upper() in WINDOWS_RESERVED:
        value = "_" + value
    return value[:limit].rstrip(" .") or fallback


def inplace_block_reason(doc) -> str:
    """Return why this parsed item cannot rename its original file in place."""
    if doc is None:
        return "缺少可写出的解析内容"
    source = getattr(doc, "source", {}) or {}
    path = str(source.get("path") or "")
    if source.get("kind") != "file" or not path:
        return "该输入来自粘贴/上传，浏览器没有提供原始文件路径；请改用“本机目录或文件路径”导入，或使用副本模式"
    if getattr(doc, "keybox_total", 1) > 1:
        return "同一原文件包含多个 keybox，不能原地拆分为多个文件名；请先用副本模式拆分，再对单文件原地改名"
    if not Path(path).is_file():
        return "原始文件已不存在或不可访问；只能使用副本模式"
    return ""


def rename_basename(result: Dict[str, Any], doc,
                    model_entry: Optional[Dict[str, Any]] = None) -> str:
    """New filename rule: 厂商-日期-Verified Boot State + original extension.

    ``model_entry`` is accepted for API compatibility but is deliberately not
    part of the filename any more.
    """
    vendor = _short_component(vendor_label(result), "未知", 32)
    date, _ = filename_date(result)
    date = date or "日期未知"
    boot = _short_component(filename_boot_state(result), "未提供", 24)
    ext = source_extension(doc)
    stem = f"{vendor}-{date}-{boot}"
    if len(stem) > 180:
        stem = stem[:180].rstrip(" ._")
    return stem + ext


def _now_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-" + "".join(
        __import__("random").choice("abcdef0123456789") for _ in range(4)
    )


def _target_dir_for(job, mode: str, copy_dir: Optional[str]) -> Path:
    if mode == "inplace":
        return RENAME_ROOT / f"{job.id}_inplace_{time.strftime('%Y%m%d-%H%M%S')}"
    if copy_dir:
        return Path(copy_dir).expanduser()
    base = RENAME_ROOT / job.id
    if not base.exists():
        return base
    n = 2
    while (RENAME_ROOT / f"{job.id}_{n}").exists():
        n += 1
    return RENAME_ROOT / f"{job.id}_{n}"


def _selected_results(job, selected_ids: Optional[Sequence[str]]) -> List[Dict[str, Any]]:
    results = list(job.results)
    if selected_ids is None:
        return results
    wanted = {str(x) for x in selected_ids}
    return [r for r in results if str(r.get("id")) in wanted]


def build_preview(job, *, mode: str = "copy", selected_ids: Optional[Sequence[str]] = None,
                  copy_dir: Optional[str] = None,
                  model_assignments: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Build a collision-aware rename preview without touching the filesystem."""
    if mode not in ("copy", "inplace"):
        raise ValueError("重命名方式无效")
    if job.status != "done" or not getattr(job, "docs_by_id", None):
        raise ValueError("任务尚未完成，不能重命名")
    if not job.results:
        raise ValueError("没有可重命名的结果")

    results = _selected_results(job, selected_ids)
    if not results:
        raise ValueError("未选择任何密钥")
    if mode == "copy":
        target_root = _target_dir_for(job, "copy", copy_dir)
    else:
        target_root = None

    used: set = set()
    rows: List[Dict[str, Any]] = []
    stats = {"total": len(results), "selected": len(results), "collisions": 0,
             "unknown_date": 0, "unknown_vendor": 0, "blocked": 0, "same": 0,
             "inplace_eligible": 0, "inplace_blocked": 0, "unknown_model": 0,
             "vbs_green": 0, "vbs_orange": 0, "vbs_other": 0, "vbs_unknown": 0}
    for result in results:
        key_id = result.get("id")
        doc = job.docs_by_id.get(key_id)
        expiry = expiry_date_of(result) or "日期未知"
        rename_date, date_basis = filename_date(result)
        name_date = rename_date or "日期未知"
        boot = boot_state_from_result(result)
        boot_state = boot.get("state") or "未提供"
        if boot.get("verdict") == "pass":
            stats["vbs_green"] += 1
        elif boot.get("state") == "orange":
            stats["vbs_orange"] += 1
        elif boot.get("verdict") == "fail":
            stats["vbs_other"] += 1
        else:
            stats["vbs_unknown"] += 1
        if name_date == "日期未知":
            stats["unknown_date"] += 1
        source = getattr(doc, "source", {}) if doc else {}
        source_name = str(source.get("display_name") or source.get("name") or "")
        source_path = str(source.get("path") or "")
        block_reason = inplace_block_reason(doc)
        assignments = {str(k): str(v or "") for k, v in (model_assignments or {}).items()}
        forced_unknown = str(key_id) in assignments
        if forced_unknown:
            assigned_id = assignments.get(str(key_id), "")
            model_entry = catalog().get(assigned_id) if assigned_id else None
            model_source = "manual" if model_entry else "unknown"
        else:
            model_entry = catalog().infer_from_doc(result, doc) if doc else None
            model_source = "auto" if model_entry else "unknown"
        if not model_entry:
            stats["unknown_model"] += 1
        keybox_vendor = vendor_label(result)
        filename_vendor = keybox_vendor
        if filename_vendor == "未知":
            stats["unknown_vendor"] += 1
        model_aliases = (model_entry or {}).get("aliases") or []
        row: Dict[str, Any] = {
            "id": key_id,
            "source_name": source_name,
            "source_path": source_path,
            "source_kind": source.get("kind") or "",
            "vendor": filename_vendor,
            "vendor_keybox": keybox_vendor,
            "vendor_conflict": bool(
                model_entry and keybox_vendor not in ("未知", "其他") and keybox_vendor != filename_vendor
            ),
            "model": (model_entry or {}).get("model") or "机型未知",
            "model_id": (model_entry or {}).get("id") or "",
            "model_brand": (model_entry or {}).get("brand") or "",
            "model_source": model_source,
            "model_regions": (model_entry or {}).get("regions") or [],
            "model_type": (model_entry or {}).get("type") or "",
            "model_aliases": list(model_aliases)[:12],
            "expiry": expiry,
            "date": name_date,
            "date_basis": date_basis,
            "verified_boot_state": boot_state,
            "verified_boot_verdict": boot.get("verdict") or "unknown",
            "verified_boot_label": boot.get("label") or "未知",
            "verified_boot_tone": boot.get("tone") or "unknown",
            "role": role_label(result),
            "mode": mode,
            "status": "ready",
            "problem": "",
            "new_name": "",
            "new_path": "",
            "extension": source_extension(doc) if doc else "",
            "inplace_ok": not block_reason,
            "inplace_reason": block_reason,
        }
        if doc is None:
            row.update(status="blocked", problem="缺少可写出的解析内容")
            stats["blocked"] += 1
            rows.append(row)
            continue

        base = rename_basename(result, doc)
        if mode == "inplace":
            if block_reason:
                row.update(status="blocked", problem=block_reason)
                stats["blocked"] += 1
                rows.append(row)
                continue
            target_dir = Path(source_path).parent
        else:
            target_dir = target_root

        stem, ext = os.path.splitext(base)
        candidate = base
        n = 1
        key = (str(target_dir).lower(), candidate.lower())
        target_path = target_dir / candidate
        try:
            same_source = bool(source_path) and target_path.resolve() == Path(source_path).resolve()
        except OSError:
            same_source = False
        while key in used or (target_path.exists() and not same_source):
            n += 1
            candidate = f"{stem}_{n}{ext}"
            key = (str(target_dir).lower(), candidate.lower())
            target_path = target_dir / candidate
            if n > 9999:
                row.update(status="blocked", problem="重名冲突过多，无法生成唯一名称")
                stats["blocked"] += 1
                break
        if row["status"] == "blocked":
            rows.append(row)
            continue
        used.add(key)
        row["new_name"] = candidate
        row["new_path"] = str(target_path)
        if n > 1:
            stats["collisions"] += 1
            row["problem"] = f"重名，已追加 _{n}"
        if same_source:
            row["status"] = "same"
            stats["same"] += 1
            row["problem"] = "文件名已符合规则，无需改名"
        rows.append(row)

    stats["inplace_eligible"] = sum(1 for r in rows if r.get("inplace_ok"))
    stats["inplace_blocked"] = len(rows) - stats["inplace_eligible"]
    return {
        "job_id": job.id,
        "mode": mode,
        "copy_dir": str(target_root) if target_root else "",
        "rule": "格式：[厂商]-[日期]-[Verified Boot State] + 原扩展名；日期取 System Patch Level（map[7]，YYYY-MM-DD），缺失时回退叶证书到期日期；状态取 Provisioning map[8]（green=通过，orange=不通过，未识别写“未提供”）；重名追加 _2、_3；不覆盖已有文件。",
        "note": ("原地模式会修改原文件名称，建议先备份；同名/多 keybox/上传输入会标为未定。"
                 if mode == "inplace" else
                 "副本模式只写新文件，原文件保持不变；多 keybox 文件会拆分为多个副本。"),
        "stats": stats,
        "inplace_available": stats["inplace_eligible"] > 0,
        "inplace_note": (
            "" if stats["inplace_eligible"] else
            "当前批次没有可原地改名的原始文件：浏览器上传/粘贴不提供本机路径，或单个文件包含多个 keybox。请使用副本模式；需要原地请通过“本机目录或文件路径”重新导入单 keybox 文件。"
        ),
        "rows": rows,
    }


def _write_mapping(mapping: Dict[str, Any], directory: Path) -> Dict[str, Any]:
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "_重命名映射.json"
    csv_path = directory / "_重命名映射.csv"
    md_path = directory / "_重命名映射.md"
    with json_path.open("w", encoding="utf-8") as fh:
        json.dump(mapping, fh, ensure_ascii=False, indent=2)
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["密钥编号", "运行模式", "执行方式", "原名称", "原路径", "新名称", "新路径",
                         "状态", "厂商", "日期", "日期来源", "Verified Boot State", "VBS 判定",
                         "到期日期", "主/备", "失败/未定原因"])
        for r in mapping.get("rows", []):
            writer.writerow([r.get("id"), r.get("runtime_mode", ""), r.get("mode_label", ""),
                             r.get("original", ""), r.get("source_path", ""), r.get("new_name", ""),
                             r.get("new_path", ""), r.get("status", ""), r.get("vendor", ""),
                             r.get("date", ""), r.get("date_basis", ""),
                             r.get("verified_boot_state", ""), r.get("verified_boot_label", ""),
                             r.get("expiry", ""), r.get("role", ""), r.get("reason", "")])
    lines = [
        "# KeyLens 重命名映射",
        "",
        f"- 任务：`{mapping.get('job_id')}`",
        f"- 执行方式：{mapping.get('mode_label')}",
        f"- 生成时间：{mapping.get('generated_at')}",
        f"- 输出目录：`{mapping.get('output_dir')}`",
        f"- 规则：{mapping.get('rule')}",
        "",
        "| 编号 | 原路径 | 日期 | Verified Boot State | 新名称 | 状态 | 原因 |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in mapping.get("rows", []):
        lines.append(f"| {r.get('id')} | `{r.get('source_path')}` | {r.get('date', '')} | "
                     f"{r.get('verified_boot_state', '')} / {r.get('verified_boot_label', '')} | "
                     f"`{r.get('new_name')}` | {r.get('status')} | {r.get('reason')} |")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    mapping.update({"mapping_json": str(json_path), "mapping_csv": str(csv_path),
                    "mapping_md": str(md_path)})
    return mapping


def execute_rename(job, preview: Dict[str, Any], *,
                   progress: Optional[Callable[[int, int, int, int], None]] = None) -> Dict[str, Any]:
    """Execute a preview atomically per item.  Failures do not stop other items."""
    mode = preview.get("mode") or "copy"
    rows = list(preview.get("rows") or [])
    copy_root = Path(preview.get("copy_dir") or _target_dir_for(job, "copy", None))
    operation_dir = copy_root if mode == "copy" else _target_dir_for(job, "inplace", None)
    try:
        _mkdir(operation_dir)
    except OSError as exc:
        raise RuntimeError(f"无法创建输出目录：{exc}") from exc

    mapping_rows: List[Dict[str, Any]] = []
    success = failed = skipped = 0
    backup_rows = []
    if mode == "inplace":
        for r in rows:
            if r.get("source_path") and r.get("new_path"):
                backup_rows.append({"id": r.get("id"), "old": r.get("source_path"), "new": r.get("new_path")})
        try:
            (operation_dir / "_原地重命名备份清单.json").write_text(
                json.dumps({"job_id": job.id, "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "rows": backup_rows}, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            pass

    for idx, r in enumerate(rows, 1):
        result = job.results[[str(x.get("id")) for x in job.results].index(str(r.get("id")))] if any(
            str(x.get("id")) == str(r.get("id")) for x in job.results) else {}
        doc = job.docs_by_id.get(str(r.get("id")))
        row = dict(r)
        row.update({
            "runtime_mode": (result.get("mode_label") or "本地版"),
            "mode_label": "原地重命名" if mode == "inplace" else "复制副本",
            "original": r.get("source_name") or "",
            "source_path": r.get("source_path") or "",
            "new_name": r.get("new_name") or "",
            "new_path": r.get("new_path") or "",
            "status": "未执行",
            "reason": r.get("problem") or "",
        })
        if r.get("status") == "blocked" or not doc:
            row["status"] = "未定"
            row["reason"] = r.get("problem") or "缺少可写出的解析内容"
            failed += 1
            mapping_rows.append(row)
            if progress:
                progress(idx, len(rows), success, failed)
            continue
        if r.get("status") == "same":
            row["status"] = "成功"
            row["reason"] = "文件名已符合规则，无需改名"
            success += 1
            mapping_rows.append(row)
            if progress:
                progress(idx, len(rows), success, failed)
            continue
        source = Path(r.get("source_path") or "")
        target = Path(r.get("new_path") or "")
        try:
            if mode == "copy":
                _mkdir(target.parent)
                if target.exists():
                    stem, ext = os.path.splitext(r["new_name"])
                    n = 2
                    while target.exists():
                        target = target.parent / f"{stem}_{n}{ext}"
                        n += 1
                    row["new_name"] = target.name
                    row["new_path"] = str(target)
                    row["reason"] = "执行时发现重名，已追加序号"
                data, how = _output_doc_bytes(doc, doc.raw_bytes or b"")
                with open(_fs_path(target), "xb") as fh:
                    fh.write(data)
                row["status"] = "成功"
                row["reason"] = (row.get("reason") + "；" if row.get("reason") else "") + how
                success += 1
            else:
                if source.resolve() == target.resolve():
                    row["status"] = "成功"
                    row["reason"] = "文件名已符合规则，无需改名"
                    success += 1
                else:
                    if not source.is_file():
                        raise FileNotFoundError("原文件不存在")
                    if target.exists():
                        raise FileExistsError(f"目标已存在，拒绝覆盖：{target}")
                    if not os.access(source.parent, os.W_OK):
                        raise PermissionError(f"目录不可写：{source.parent}")
                    os.rename(_fs_path(source), _fs_path(target))
                    row["status"] = "成功"
                    row["reason"] = "原地重命名完成"
                    success += 1
        except (OSError, ValueError) as exc:
            row["status"] = "失败"
            row["reason"] = f"{type(exc).__name__}：{exc}"
            failed += 1
        mapping_rows.append(row)
        if progress:
            progress(idx, len(rows), success, failed)

    mapping: Dict[str, Any] = {
        "job_id": job.id,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "mode": mode,
        "mode_label": "原地重命名" if mode == "inplace" else "复制副本",
        "output_dir": str(operation_dir),
        "rule": preview.get("rule") or "",
        "stats": {"total": len(rows), "success": success, "failed": failed,
                  "skipped": skipped, "blocked": sum(1 for x in mapping_rows if x.get("status") == "未定")},
        "backup_manifest": str(operation_dir / "_原地重命名备份清单.json") if mode == "inplace" else "",
        "rows": mapping_rows,
    }
    try:
        _write_mapping(mapping, operation_dir)
    except OSError as exc:
        mapping["mapping_write_error"] = str(exc)
    return mapping


@dataclass
class RenameTask:
    id: str
    job_id: str
    preview: Dict[str, Any]
    status: str = "running"
    processed: int = 0
    total: int = 0
    success: int = 0
    failed: int = 0
    mapping: Optional[Dict[str, Any]] = None
    error: str = ""
    started_at: float = field(default_factory=time.time)
    finished_at: Optional[float] = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def public(self) -> Dict[str, Any]:
        with self.lock:
            pct = (self.processed / self.total * 100) if self.total else 0.0
            return {
                "id": self.id, "job_id": self.job_id, "status": self.status,
                "processed": self.processed, "total": self.total,
                "success": self.success, "failed": self.failed,
                "progress": round(pct, 1), "error": self.error,
                "mode": self.preview.get("mode"),
                "mapping": self.mapping if self.status in ("done", "error") else None,
                "mapping_paths": {
                    "json": (self.mapping or {}).get("mapping_json"),
                    "csv": (self.mapping or {}).get("mapping_csv"),
                    "md": (self.mapping or {}).get("mapping_md"),
                } if self.mapping else {},
                "started_at": time.strftime("%H:%M:%S", time.localtime(self.started_at)),
                "finished_at": time.strftime("%H:%M:%S", time.localtime(self.finished_at)) if self.finished_at else None,
            }

    def _progress(self, processed: int, total: int, success: int, failed: int) -> None:
        with self.lock:
            self.processed, self.total = processed, total
            self.success, self.failed = success, failed

    def run(self, job) -> None:
        try:
            mapping = execute_rename(job, self.preview, progress=self._progress)
            with self.lock:
                self.mapping = mapping
                self.status = "done"
                self.success = mapping["stats"]["success"]
                self.failed = mapping["stats"]["failed"]
                self.processed = self.total = len(mapping["rows"])
        except Exception as exc:  # noqa: BLE001
            with self.lock:
                self.error = str(exc)
                self.status = "error"
        finally:
            with self.lock:
                self.finished_at = time.time()


def start_task(job, preview: Dict[str, Any]) -> RenameTask:
    task = RenameTask(id=_now_id(), job_id=job.id, preview=preview,
                      total=len(preview.get("rows") or []))
    thread = threading.Thread(target=task.run, args=(job,), name=f"rename-{task.id}", daemon=True)
    thread.start()
    return task
