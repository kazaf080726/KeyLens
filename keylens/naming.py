"""Safe output naming and original-preserving renamed copies.

The tool never renames or overwrites the source files.  It writes copies into
`重命名输出/<job-id>/` and records a full mapping.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
from . import paths
from .provisioning import filename_boot_state, filename_date

RENAME_ROOT = paths.data_path("重命名输出")
WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def sanitize_component(value: str, fallback: str = "未知", max_len: int = 48) -> str:
    value = (value or "").strip()
    value = INVALID_FILENAME_CHARS.sub("_", value)
    value = re.sub(r"\s+", " ", value).strip(" ._")
    if not value:
        value = fallback
    if value.upper() in WINDOWS_RESERVED:
        value = "_" + value
    return value[:max_len].rstrip(" .") or fallback


def expiry_date_of(result: Dict[str, Any]) -> Optional[str]:
    adopted = (result.get("date_info") or {}).get("adopted_expiry") or {}
    date = adopted.get("iso_date")
    if not date:
        date = (result.get("expiry") or {}).get("expiry_date")
    if date and re.fullmatch(r"20\d{2}-\d{2}-\d{2}", str(date)):
        return str(date)
    return None


def vendor_name_of(result: Dict[str, Any]) -> str:
    vendor = (result.get("vendor") or {}).get("filename_name") or "未知"
    return sanitize_component(str(vendor), "未知", 32)


def new_basename(result: Dict[str, Any], extension: str = ".xml") -> str:
    vendor = vendor_name_of(result)
    date = filename_date(result)[0] or "日期未知"
    boot = filename_boot_state(result)
    ext = extension or ".dat"
    if not ext.startswith("."):
        ext = "." + ext
    return f"{vendor}-{date}-{boot}{ext}"


def _safe_extension(source_name: str, result: Dict[str, Any]) -> str:
    fmt = result.get("format") or ""
    if fmt == "android_keybox_xml":
        return ".xml"
    if fmt == "pem_keybox":
        return ".pem"
    suffix = Path(source_name or "").suffix.lower()
    if suffix and re.fullmatch(r"\.[a-z0-9]{1,10}", suffix) and suffix not in (".py", ".exe", ".dll", ".bat", ".cmd", ".ps1"):
        return suffix
    return ".txt"


def _output_doc_bytes(doc, original_bytes: bytes) -> Tuple[bytes, str]:
    """Return bytes for one keybox; split multi-keybox containers if necessary."""
    if doc.keybox_total <= 1:
        return original_bytes, "原样复制"
    fragment = doc.keybox_fragment or ""
    wrapped = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<AndroidAttestation>\n'
        '    <NumberOfKeyboxes>1</NumberOfKeyboxes>\n'
        f'{fragment}\n'
        '</AndroidAttestation>\n'
    ).encode("utf-8")
    return wrapped, "从多 Keybox 文件拆分"


def create_renamed_copies(job, out_root: Optional[Path] = None) -> Dict[str, Any]:
    """Create non-destructive, collision-safe copies for every analyzed key."""
    if not job.docs_by_id or not job.results:
        raise ValueError("任务尚未完成，不能生成重命名副本")
    root = Path(out_root) if out_root else RENAME_ROOT
    target_dir = root / job.id
    suffix = 1
    while target_dir.exists():
        target_dir = root / f"{job.id}_{suffix}"
        suffix += 1
    target_dir.mkdir(parents=True, exist_ok=False)
    rows: List[Dict[str, Any]] = []
    used_names: set = set()
    for result in job.results:
        key_id = result.get("id")
        doc = job.docs_by_id.get(key_id)
        if doc is None:
            rows.append({
                "id": key_id, "original": "", "new_name": "", "status": "跳过",
                "reason": "缺少可写出的内容", "vendor": vendor_name_of(result),
                "expiry": expiry_date_of(result) or "未知",
            })
            continue
        source_name = (doc.source.get("name") or doc.source.get("display_name") or f"{key_id}.xml")
        extension = _safe_extension(source_name, result)
        base = new_basename(result, extension)
        stem, ext = os.path.splitext(base)
        candidate = base
        n = 1
        while candidate.lower() in used_names or (target_dir / candidate).exists():
            n += 1
            candidate = f"{stem}_{n}{ext}"
        used_names.add(candidate.lower())
        original_bytes = doc.raw_bytes or b""
        try:
            data, mode = _output_doc_bytes(doc, original_bytes)
            path = target_dir / candidate
            # 'xb' guarantees that a race never overwrites an existing file.
            with open(path, "xb") as fh:
                fh.write(data)
            status = "已生成副本"
            reason = mode
            if result.get("duplicate"):
                reason += "；该密钥被标记为重复项"
        except FileExistsError:
            candidate = f"{stem}_{int(time.time())}{ext}"
            try:
                data, mode = _output_doc_bytes(doc, original_bytes)
                with open(target_dir / candidate, "xb") as fh:
                    fh.write(data)
                status, reason = "已生成副本", mode + "；发生命名竞争，追加时间戳"
            except Exception as exc:  # noqa: BLE001
                status, reason = "失败", f"写入失败：{exc}"
        except OSError as exc:
            status, reason = "失败", f"写入失败：{exc}"
        rows.append({
            "id": key_id,
            "original": doc.source.get("display_name") or source_name,
            "source_path": doc.source.get("path") or "",
            "new_name": candidate,
            "new_path": str(target_dir / candidate) if status == "已生成副本" else "",
            "status": status,
            "reason": reason,
            "vendor": vendor_name_of(result),
            "expiry": expiry_date_of(result) or "未知",
            "mode": result.get("mode_label") or "本地版",
            "revocation": (result.get("revocation") or {}).get("label") or "未知",
            "revocation_source": (result.get("revocation") or {}).get("source_label") or "无",
            "duplicate": result.get("duplicate"),
        })
    mapping = {
        "job_id": job.id,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "output_dir": str(target_dir),
        "rule": "[密钥厂商]+[到期日期]；日期 YYYY-MM-DD；未知日期写“日期未知”；重名追加 _2、_3…；只写副本，不改原文件。",
        "rows": rows,
    }
    mapping_json = target_dir / "_重命名映射.json"
    mapping_csv = target_dir / "_重命名映射.csv"
    try:
        with mapping_json.open("w", encoding="utf-8") as fh:
            json.dump(mapping, fh, ensure_ascii=False, indent=2)
        with mapping_csv.open("w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["密钥编号", "运行模式", "吊销状态", "吊销来源", "原名称", "原路径", "新名称", "状态", "原因", "厂商", "到期日期", "重复标记"])
            for r in rows:
                writer.writerow([r["id"], r.get("mode", ""), r.get("revocation", ""), r.get("revocation_source", ""),
                                 r["original"], r.get("source_path", ""), r["new_name"],
                                 r["status"], r["reason"], r["vendor"], r["expiry"],
                                 (r.get("duplicate") or {}).get("type", "") if r.get("duplicate") else ""])
    except OSError as exc:
        mapping["mapping_write_error"] = str(exc)
    mapping["mapping_json"] = str(mapping_json)
    mapping["mapping_csv"] = str(mapping_csv)
    return mapping


def mapping_as_rows(mapping: Dict[str, Any]) -> List[List[str]]:
    return [[r.get("id"), r.get("original"), r.get("new_name"), r.get("status"),
             r.get("vendor"), r.get("expiry"), r.get("reason")]
            for r in mapping.get("rows", [])]


# New-style legacy entry point: keep the old API (copy-all) but use the new
# preview/execute pipeline and naming rule.  The interactive UI calls
# rename_ops.build_preview / start_task directly.
def create_renamed_copies(job, out_root: Optional[Path] = None) -> Dict[str, Any]:
    from .rename_ops import build_preview, execute_rename
    copy_dir = str(Path(out_root) / job.id) if out_root else None
    preview = build_preview(job, mode="copy", copy_dir=copy_dir)
    return execute_rename(job, preview)
