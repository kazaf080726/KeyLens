"""Explainable feature fingerprints and weighted similarity.

Similarity is a *structural* signal only.  It never overrides hard checks or
the local clock, and it is intentionally reported as a percentage with its
matching/conflicting features so a beginner can inspect the evidence.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple


FEATURE_LABELS = {
    "format": "文件格式",
    "vendor": "厂商标识",
    "approval": "供应状态",
    "device_type": "设备类型",
    "cert_count": "证书数量",
    "chain_profile": "证书链结构",
    "key_algorithm": "密钥算法",
    "curve": "椭圆曲线",
    "leaf_sig_alg": "叶证书签名算法",
    "optional_shape": "可选字段组合",
    "field1_bucket": "近30天签发量档位",
    "field4": "已验证实体字段(4)",
    "field6": "丢失设备字段(6)",
    "field7": "系统补丁日期字段(7)",
    "field8": "Verified Boot 字段(8)",
    "device_id_format": "DeviceID 格式",
    "leaf_lifetime": "叶证书有效跨度",
}

FEATURE_WEIGHTS = {
    "format": 0.03,
    "vendor": 0.18,
    "approval": 0.12,
    "device_type": 0.10,
    "cert_count": 0.06,
    "chain_profile": 0.13,
    "key_algorithm": 0.04,
    "curve": 0.05,
    "leaf_sig_alg": 0.03,
    "optional_shape": 0.08,
    "field1_bucket": 0.03,
    "field4": 0.02,
    "field6": 0.02,
    "field7": 0.02,
    "field8": 0.03,
    "device_id_format": 0.02,
    "leaf_lifetime": 0.04,
}


def _approval(doc) -> Optional[str]:
    prov = doc.provisioning or {}
    meta = prov.get("5")
    if isinstance(meta, dict):
        val = meta.get("1")
        if isinstance(val, str):
            return val
    # Some producers place status directly at key 2/5; report only clear values.
    for key in ("2", "5"):
        val = prov.get(key)
        if isinstance(val, str) and val.upper() in ("APPROVED", "NOT_APPROVED"):
            return val.upper()
    return None


def _device_type(doc) -> Optional[str]:
    prov = doc.provisioning or {}
    meta = prov.get("5")
    if isinstance(meta, dict):
        val = meta.get("6")
        if isinstance(val, str):
            return val
    return None


def _cert_count(doc) -> int:
    return len(doc.certs)


def _vendor(doc) -> Optional[str]:
    prov = doc.provisioning or {}
    val = prov.get("3")
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def _chain_profile(doc) -> Optional[str]:
    if not doc.certs:
        return None
    names = [c.subject_cn or c.subject_text for c in doc.certs]
    curves = [c.curve_name or "?" for c in doc.certs]
    return " > ".join(names) + " | " + "/".join(curves)


def _optional_shape(doc) -> Optional[str]:
    prov = doc.provisioning
    if not isinstance(prov, dict):
        return None
    return ",".join(sorted(prov.keys()))


def _field1_bucket(doc) -> Optional[str]:
    prov = doc.provisioning or {}
    val = prov.get("1")
    if not isinstance(val, int):
        return None
    if val <= 1:
        return "1"
    if val <= 8:
        return "2-8"
    if val <= 64:
        return "9-64"
    if val <= 1024:
        return "65-1024"
    return ">1024"


def _leaf_lifetime(doc) -> Optional[str]:
    leaf = doc.leaf
    if leaf is None:
        return None
    seconds = (leaf.not_after_utc - leaf.not_before_utc).total_seconds()
    days = seconds / 86400
    if days <= 7:
        return "≤7天"
    if days <= 30:
        return "8-30天"
    if days <= 90:
        return "31-90天"
    if days <= 365:
        return "91-365天"
    return ">365天"


def feature_vector(doc) -> Dict[str, Any]:
    prov = doc.provisioning or {}
    return {
        "format": doc.format,
        "vendor": _vendor(doc),
        "approval": _approval(doc),
        "device_type": _device_type(doc),
        "cert_count": _cert_count(doc),
        "chain_profile": _chain_profile(doc),
        "key_algorithm": (doc.key_algorithm or (doc.private_key_info.curve_name if doc.private_key_info else None)),
        "curve": doc.leaf.curve_name if doc.leaf else None,
        "leaf_sig_alg": doc.leaf.signature_alg_name if doc.leaf else None,
        "optional_shape": _optional_shape(doc),
        "field1_bucket": _field1_bucket(doc),
        "field4": "present" if "4" in prov else "absent",
        "field6": str(prov.get("6")) if "6" in prov else "absent",
        "field7": "present" if "7" in prov else "absent",
        "field8": str(prov.get("8")) if "8" in prov else "absent",
        "device_id_format": ("32hex" if len(doc.device_id) == 32 else (f"len{len(doc.device_id)}" if doc.device_id else None)),
        "leaf_lifetime": _leaf_lifetime(doc),
    }


def _fmt(value: Any) -> str:
    if value is None:
        return "缺失"
    if isinstance(value, bool):
        return "是" if value else "否"
    return str(value)


def compare_features(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    total_weight = 0.0
    matched_weight = 0.0
    matches: List[str] = []
    differences: List[str] = []
    unknown: List[str] = []
    details = []
    for key, weight in FEATURE_WEIGHTS.items():
        av = a.get(key)
        bv = b.get(key)
        label = FEATURE_LABELS.get(key, key)
        if av is None or bv is None:
            unknown.append(f"{label}：一方缺失")
            details.append({"feature": key, "label": label, "left": av, "right": bv,
                            "match": None, "weight": weight})
            continue
        total_weight += weight
        same = av == bv
        if same:
            matched_weight += weight
            matches.append(f"{label}相同（{_fmt(av)}）")
        else:
            differences.append(f"{label}不同（{_fmt(av)} ≠ {_fmt(bv)}）")
        details.append({"feature": key, "label": label, "left": _fmt(av), "right": _fmt(bv),
                        "match": same, "weight": weight})
    score = (matched_weight / total_weight * 100.0) if total_weight else 0.0
    return {
        "score": round(score, 1),
        "comparable_weight": round(total_weight, 3),
        "matches": matches,
        "differences": differences,
        "unknown": unknown,
        "details": details,
    }


def group_frequency_fit(features: Dict[str, Any], refs: Sequence[Any]) -> Dict[str, Any]:
    """How typical is this fingerprint within a labelled reference group.

    Frequencies are used instead of hand-written centroids, keeping the score
    auditable and avoiding invented "typical keybox" rules.
    """
    if not refs:
        return {"score": 0.0, "n": 0, "per_feature": {}}
    total_weight = 0.0
    fit = 0.0
    per_feature: Dict[str, Any] = {}
    for key, weight in FEATURE_WEIGHTS.items():
        vals = [r.features.get(key) for r in refs if r.features.get(key) is not None]
        if not vals:
            continue
        observed = features.get(key)
        if observed is None:
            continue
        count = sum(1 for v in vals if v == observed)
        freq = (count + 0.5) / (len(vals) + 1.0)  # Laplace-smoothed
        total_weight += weight
        fit += weight * freq
        per_feature[key] = {
            "label": FEATURE_LABELS.get(key, key),
            "observed": observed,
            "frequency": round(count / len(vals), 2),
            "support": count,
            "n": len(vals),
            "smoothed": round(freq, 2),
        }
    score = (fit / total_weight * 100.0) if total_weight else 0.0
    return {"score": round(score, 1), "n": len(refs), "per_feature": per_feature}


@dataclass
class RefMatch:
    score: float
    sample_id: str
    label: str
    file: str
    vendor: Optional[str]
    expiry: Optional[str]
    comparison: Dict[str, Any]
    sample_features: Dict[str, Any]

    def summary(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "sample_id": self.sample_id,
            "label": self.label,
            "file": self.file,
            "vendor": self.vendor,
            "expiry": self.expiry,
            "comparison": self.comparison,
        }
