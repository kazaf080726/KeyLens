"""Read-only reference-library index, built exactly once per process."""
from __future__ import annotations

import hashlib
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import dates
from .checks import analyze_chain, ChainAnalysis
from .features import (
    FEATURE_LABELS,
    FEATURE_WEIGHTS,
    RefMatch,
    compare_features,
    feature_vector,
    group_frequency_fit,
)
from .parser import ParsedDoc, normalize_vendor, parse_payload

VALID_DIR_NAME = "有效密钥参考"
INVALID_DIR_NAME = "无效密钥参考"
REFERENCE_EXTENSIONS = {".xml", ".pem", ".txt", ".key", ".crt", ".cer", ""}
MAX_REF_FILE_BYTES = 8 * 1024 * 1024


@dataclass
class RefRecord:
    label: str                    # valid / invalid
    sample_id: str
    file: str
    path: str
    keybox_index: int
    doc: ParsedDoc
    features: Dict[str, Any]
    chain: ChainAnalysis
    file_sha256: str
    loaded_at: str
    expiry_utc: Optional[datetime]
    not_before_utc: Optional[datetime]
    vendor: Optional[str]
    approval: Optional[str]
    device_type: Optional[str]

    def public(self) -> Dict[str, Any]:
        leaf = self.doc.leaf
        phase = dates.validity_metrics(leaf.not_before_utc if leaf else None,
                                       leaf.not_after_utc if leaf else None)
        return {
            "sample_id": self.sample_id,
            "label": self.label,
            "file": self.file,
            "keybox_index": self.keybox_index,
            "vendor": self.vendor,
            "approval": self.approval,
            "device_type": self.device_type,
            "cert_count": len(self.doc.certs),
            "expiry_date": phase.get("expiry_date"),
            "phase": phase.get("phase"),
            "remaining_display": phase.get("display"),
            "chain_ok": self.chain.all_link_signatures_ok,
            "key_match": self.chain.key_match,
            "root_fingerprint_short": (self.chain.root_fingerprint or "")[:16],
            "features": self.features,
            "parse_errors": list(self.doc.parse_errors),
            "warnings": list(self.doc.warnings)[:4],
        }


@dataclass
class ReferenceWarning:
    level: str
    message: str
    evidence: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {"level": self.level, "message": self.message, "evidence": self.evidence}


class ReferenceIndex:
    """Immutable-by-convention index shared by all parser threads."""

    def _resolve_ref_dir(self, name: str) -> Path:
        local = self.base_dir / name
        if local.is_dir():
            return local
        if self.fallback_base_dir and (self.fallback_base_dir / name).is_dir():
            return self.fallback_base_dir / name
        return local

    def __init__(self, base_dir: str, now: Optional[datetime] = None,
                 fallback_base_dir: Optional[str] = None):
        self.base_dir = Path(base_dir).resolve()
        self.fallback_base_dir = (Path(fallback_base_dir).resolve()
                                  if fallback_base_dir else None)
        self.valid_dir = self._resolve_ref_dir(VALID_DIR_NAME)
        self.invalid_dir = self._resolve_ref_dir(INVALID_DIR_NAME)
        self.notes: List[str] = []
        if self.fallback_base_dir:
            for label, chosen in ((VALID_DIR_NAME, self.valid_dir),
                                  (INVALID_DIR_NAME, self.invalid_dir)):
                if chosen.parent == self.fallback_base_dir:
                    self.notes.append(f"{label}：使用打包内置参考（同级目录未提供）")
        self.now = (now or dates.now_local()).astimezone()
        self.valid: List[RefRecord] = []
        self.invalid: List[RefRecord] = []
        self.errors: List[Dict[str, Any]] = []
        self.warnings: List[ReferenceWarning] = []
        self.files_seen = 0
        self.bytes_seen = 0
        self.loaded_at = ""
        self.load_ms = 0.0
        self.index_hash = ""
        self.trusted_roots: Tuple[str, ...] = ()
        self.root_subjects: Tuple[str, ...] = ()
        self.available = False
        self._lock = threading.Lock()
        self._match_cache: Dict[str, Dict[str, Any]] = {}
        self._load()

    # -- loading ---------------------------------------------------------
    def _load(self) -> None:
        start = time.perf_counter()
        self.loaded_at = self.now.strftime("%Y-%m-%d %H:%M:%S")
        file_hashes: List[str] = []
        for label, directory in (("valid", self.valid_dir), ("invalid", self.invalid_dir)):
            if not directory.exists():
                self.warnings.append(ReferenceWarning(
                    "error", f"参考目录不存在：{directory.name}",
                    ["参考库不完整；目标密钥仍会按通用规则与另一组参考解析"]))
                continue
            if not directory.is_dir():
                self.warnings.append(ReferenceWarning(
                    "error", f"参考路径不是文件夹：{directory.name}"))
                continue
            files = sorted(self._iter_reference_files(directory))
            if not files:
                self.warnings.append(ReferenceWarning(
                    "error", f"参考目录为空：{directory.name}"))
                continue
            for path in files:
                self.files_seen += 1
                try:
                    data = path.read_bytes()
                except OSError as exc:
                    self.errors.append({"label": label, "file": path.name,
                                        "error": f"读取失败：{exc}"})
                    continue
                if len(data) > MAX_REF_FILE_BYTES:
                    self.errors.append({"label": label, "file": path.name,
                                        "error": f"文件超过 {MAX_REF_FILE_BYTES // 1024 // 1024} MB，已跳过"})
                    continue
                self.bytes_seen += len(data)
                file_sha = hashlib.sha256(data).hexdigest()
                file_hashes.append(file_sha)
                source = {
                    "name": path.name,
                    "path": str(path),
                    "display_path": f"{path.parent.name}/{path.name}",
                    "kind": "reference",
                    "label": label,
                }
                try:
                    docs, errors = parse_payload(data, source)
                except Exception as exc:  # noqa: BLE001
                    self.errors.append({"label": label, "file": path.name,
                                        "error": f"解析异常：{exc}"})
                    continue
                for err in errors:
                    self.errors.append({"label": label, "file": path.name, "error": err})
                if not docs:
                    self.errors.append({"label": label, "file": path.name,
                                        "error": "没有可用的 Keybox 样本"})
                    continue
                for doc_index, doc in enumerate(docs):
                    if not doc.certs:
                        self.errors.append({
                            "label": label, "file": path.name, "keybox_index": doc.keybox_index,
                            "error": "参考样本没有可解析证书，已跳过",
                            "parse_errors": doc.parse_errors,
                        })
                        continue
                    try:
                        chain = analyze_chain(doc.certs, doc.private_key_info, doc.device_id,
                                              doc.cert_count_declared)
                    except Exception as exc:  # noqa: BLE001
                        chain = ChainAnalysis(cert_count=len(doc.certs))
                        chain.problems.append(f"证书链检查异常：{exc}")
                    prov = doc.provisioning or {}
                    meta = prov.get("5") if isinstance(prov.get("5"), dict) else {}
                    vendor = normalize_vendor(prov.get("3")) if isinstance(prov.get("3"), str) else None
                    approval = meta.get("1") if isinstance(meta.get("1"), str) else None
                    device_type = meta.get("6") if isinstance(meta.get("6"), str) else None
                    leaf = doc.leaf
                    rec = RefRecord(
                        label=label,
                        sample_id=f"{label}-{path.stem}-{doc.keybox_index + 1}",
                        file=path.name,
                        path=str(path),
                        keybox_index=doc.keybox_index,
                        doc=doc,
                        features=feature_vector(doc),
                        chain=chain,
                        file_sha256=file_sha,
                        loaded_at=self.loaded_at,
                        expiry_utc=leaf.not_after_utc if leaf else None,
                        not_before_utc=leaf.not_before_utc if leaf else None,
                        vendor=vendor,
                        approval=approval,
                        device_type=device_type,
                    )
                    (self.valid if label == "valid" else self.invalid).append(rec)
                    for err in doc.parse_errors:
                        self.errors.append({"label": label, "file": path.name,
                                            "keybox_index": doc.keybox_index, "error": err})
                    for warn in doc.warnings:
                        self.warnings.append(ReferenceWarning(
                            "warning", f"{label}参考 {path.name}：{warn}"))
        self.load_ms = round((time.perf_counter() - start) * 1000, 1)
        self.index_hash = hashlib.sha256("".join(sorted(file_hashes)).encode()).hexdigest() if file_hashes else ""
        roots = [r.chain.root_fingerprint for r in self.valid if r.chain.root_fingerprint]
        if not roots:
            roots = [r.chain.root_fingerprint for r in self.invalid if r.chain.root_fingerprint]
        self.trusted_roots = tuple(dict.fromkeys(roots))
        subjects = []
        for r in self.valid or self.invalid:
            if r.doc.certs:
                subjects.append(r.doc.certs[-1].subject_text)
        self.root_subjects = tuple(dict.fromkeys(subjects))
        self.available = bool(self.valid or self.invalid)
        self._audit_labels()

    @staticmethod
    def _iter_reference_files(directory: Path) -> Iterable[Path]:
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for name in files:
                if name.startswith("."):
                    continue
                path = Path(root) / name
                if path.suffix.lower() in REFERENCE_EXTENSIONS:
                    yield path

    def _audit_labels(self) -> None:
        if not self.valid:
            self.warnings.append(ReferenceWarning(
                "error", "没有成功加载任何“有效”参考样本",
                ["涉及参考标签的结论会降级为“未知/需人工确认”"]))
        if not self.invalid:
            self.warnings.append(ReferenceWarning(
                "error", "没有成功加载任何“无效”参考样本",
                ["涉及“无效参考相似度”的结论会降级"]))
        # Current-time conflicts are evidence, not a reason to rewrite labels.
        for rec in self.valid:
            phase = dates.validity_metrics(rec.not_before_utc, rec.expiry_utc, self.now)
            if phase["phase"] == "expired":
                self.warnings.append(ReferenceWarning(
                    "warning",
                    f"“有效”参考中有已过期样本：{rec.file}",
                    [f"到期 {phase.get('expiry_date')}，{phase.get('display')}；标签可能是采集时快照"]))
            if rec.approval and rec.approval.upper() == "NOT_APPROVED":
                self.warnings.append(ReferenceWarning(
                    "warning",
                    f"“有效”参考样本的扩展供应状态为 NOT_APPROVED：{rec.file}",
                    ["该字段不是 AOSP 标准字段，不能单独定案；目标密钥会标记冲突"]))
        for rec in self.invalid:
            phase = dates.validity_metrics(rec.not_before_utc, rec.expiry_utc, self.now)
            if phase["phase"] == "valid":
                self.warnings.append(ReferenceWarning(
                    "warning",
                    f"“无效”参考中有尚未到期的样本：{rec.file}",
                    [f"到期 {phase.get('expiry_date')}；无效原因可能来自供应状态或远程吊销"]))
        if self.valid and self.invalid:
            if not any(r.chain.all_link_signatures_ok for r in self.valid + self.invalid):
                self.warnings.append(ReferenceWarning(
                    "error", "参考库中没有任何证书链通过本地验签",
                    ["请检查参考文件完整性；目标密钥不会仅凭相似度判为有效"]))
        self.errors = self.errors[:80]
        self.warnings = self.warnings[:80]

    # -- public profiles -------------------------------------------------
    def root_is_trusted(self, fingerprint: Optional[str]) -> Optional[bool]:
        if not self.trusted_roots:
            return None
        return bool(fingerprint and fingerprint in self.trusted_roots)

    def _group_profile(self, records: Sequence[RefRecord]) -> Dict[str, Any]:
        def count(key: str) -> Dict[str, int]:
            out: Dict[str, int] = {}
            for r in records:
                v = r.features.get(key)
                if v is None:
                    continue
                out[str(v)] = out.get(str(v), 0) + 1
            return dict(sorted(out.items(), key=lambda x: (-x[1], x[0])))

        expiries = []
        phases = []
        for r in records:
            phase = dates.validity_metrics(r.not_before_utc, r.expiry_utc, self.now)
            phases.append(phase["phase"])
            if phase.get("expiry_date"):
                expiries.append(phase["expiry_date"])
        chain_ok = sum(1 for r in records if r.chain.all_link_signatures_ok)
        key_match = sum(1 for r in records if r.chain.key_match)
        return {
            "count": len(records),
            "vendors": count("vendor"),
            "approvals": count("approval"),
            "device_types": count("device_type"),
            "cert_counts": count("cert_count"),
            "curves": count("curve"),
            "optional_shapes": count("optional_shape"),
            "expiry_min": min(expiries) if expiries else None,
            "expiry_max": max(expiries) if expiries else None,
            "currently_expired": sum(1 for p in phases if p == "expired"),
            "currently_valid": sum(1 for p in phases if p == "valid"),
            "chain_signatures_ok": chain_ok,
            "key_match_ok": key_match,
            "root_fingerprints": sorted(set((r.chain.root_fingerprint or "")[:16] for r in records if r.chain.root_fingerprint)),
        }

    def to_public(self) -> Dict[str, Any]:
        return {
            "available": self.available,
            "base_dir": str(self.base_dir),
            "valid_dir": str(self.valid_dir),
            "invalid_dir": str(self.invalid_dir),
            "valid_count": len(self.valid),
            "invalid_count": len(self.invalid),
            "files_seen": self.files_seen,
            "bytes_seen": self.bytes_seen,
            "loaded_at": self.loaded_at,
            "load_ms": self.load_ms,
            "index_hash": self.index_hash,
            "trusted_roots": [{"fingerprint": fp, "subjects": list(self.root_subjects)}
                              for fp in self.trusted_roots],
            "valid_profile": self._group_profile(self.valid),
            "invalid_profile": self._group_profile(self.invalid),
            "samples": [r.public() for r in self.valid] + [r.public() for r in self.invalid],
            "warnings": [w.as_dict() for w in self.warnings],
            "errors": self.errors,
            "notes": list(self.notes) + [
                "参考库在启动时只解析一次，之后仅读；所有解析线程共享同一索引。",
                "参考标签只作为本地证据；证书过期、私钥不匹配、链验签失败等硬证据优先。",
                "本工具不联网，因此无法核实 Google 侧吊销/封禁状态。",
            ],
        }

    # -- matching --------------------------------------------------------
    def nearest(self, doc: ParsedDoc) -> Dict[str, Any]:
        if not self.available:
            return {
                "available": False,
                "applicable": False,
                "summary": "参考库不可用，未进行相似度比对",
                "nearest_valid": None,
                "nearest_invalid": None,
                "valid_fit": 0.0,
                "invalid_fit": 0.0,
                "conflict": False,
                "notes": ["参考库缺失或为空；结论已降级，未知项需人工确认"],
            }
        if not doc.certs or not doc.format.startswith(("android", "pem")):
            return {
                "available": True,
                "applicable": False,
                "summary": "输入不是 Android keybox/PEM 结构，参考库相似度不适用",
                "nearest_valid": None,
                "nearest_invalid": None,
                "valid_fit": 0.0,
                "invalid_fit": 0.0,
                "conflict": False,
                "notes": ["通用文本密钥没有足够结构特征与 keybox 参考比较"],
            }
        key = doc.identity_hash
        with self._lock:
            cached = self._match_cache.get(key)
        if cached is not None:
            return cached
        features = feature_vector(doc)
        best_valid: Optional[RefMatch] = None
        best_invalid: Optional[RefMatch] = None
        top_valid = []
        top_invalid = []
        for rec in self.valid:
            comp = compare_features(features, rec.features)
            match = RefMatch(comp["score"], rec.sample_id, "valid", rec.file, rec.vendor,
                             dates.local_date(rec.expiry_utc) if rec.expiry_utc else None,
                             comp, rec.features)
            top_valid.append(match)
        for rec in self.invalid:
            comp = compare_features(features, rec.features)
            match = RefMatch(comp["score"], rec.sample_id, "invalid", rec.file, rec.vendor,
                             dates.local_date(rec.expiry_utc) if rec.expiry_utc else None,
                             comp, rec.features)
            top_invalid.append(match)
        top_valid.sort(key=lambda m: m.score, reverse=True)
        top_invalid.sort(key=lambda m: m.score, reverse=True)
        best_valid = top_valid[0] if top_valid else None
        best_invalid = top_invalid[0] if top_invalid else None
        valid_fit = group_frequency_fit(features, self.valid)
        invalid_fit = group_frequency_fit(features, self.invalid)
        vscore = best_valid.score if best_valid else 0.0
        iscore = best_invalid.score if best_invalid else 0.0
        vfit = valid_fit["score"]
        ifit = invalid_fit["score"]
        conflict = abs(vfit - ifit) < 10 and bool(self.valid and self.invalid)
        # Exact leaf-certificate match is far stronger than feature similarity.
        exact_matches = []
        if doc.leaf:
            for rec in self.valid + self.invalid:
                if rec.doc.leaf and rec.doc.leaf.sha256 == doc.leaf.sha256:
                    exact_matches.append({
                        "sample_id": rec.sample_id,
                        "label": rec.label,
                        "file": rec.file,
                    })
        if exact_matches:
            labels = sorted(set(m["label"] for m in exact_matches))
            if labels == ["valid"]:
                conflict = False
            elif labels == ["invalid"]:
                conflict = False
            else:
                conflict = True
        summary = "未发现强参考匹配"
        if exact_matches:
            summary = "叶证书与参考样本完全一致"
        elif best_valid and vscore >= 85:
            summary = "与有效参考结构高度相似"
        elif best_invalid and iscore >= 85:
            summary = "与无效参考结构高度相似"
        elif vscore or iscore:
            summary = "仅有中低度参考相似性"
        result = {
            "available": True,
            "applicable": True,
            "summary": summary,
            "features": features,
            "nearest_valid": best_valid.summary() if best_valid else None,
            "nearest_invalid": best_invalid.summary() if best_invalid else None,
            "top_valid": [m.summary() for m in top_valid[:3]],
            "top_invalid": [m.summary() for m in top_invalid[:3]],
            "valid_fit": valid_fit,
            "invalid_fit": invalid_fit,
            "exact_matches": exact_matches,
            "valid_nearest_score": vscore,
            "invalid_nearest_score": iscore,
            "score_gap_valid_minus_invalid": round(vscore - iscore, 1),
            "group_fit_gap_valid_minus_invalid": round(vfit - ifit, 1),
            "conflict": conflict,
            "notes": [
                "相似度是结构指纹的加权吻合度，不是有效性概率。",
                "硬证据（私钥匹配、验签、日期、供应状态）优先于参考相似度。",
                "参考标签存在采集时快照与例外，冲突会在异常清单中明确列出。",
            ],
        }
        with self._lock:
            self._match_cache[key] = result
        return result
