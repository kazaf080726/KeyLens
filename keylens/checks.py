"""Reusable static integrity checks with a process-wide verification cache.

The cache is safe for concurrent readers: results are immutable dict-like
values and only inserted once.  Intermediate/root certificates repeat across
keyboxes, so caching avoids doing the same P-384 verification thousands of
times.
"""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .asn1 import (
    CertificateInfo,
    PrivateKeyInfo,
    certificate_signature_check,
    self_signed_check,
)

_CACHE: Dict[Tuple[str, str], Dict[str, Any]] = {}
_CACHE_LOCK = threading.Lock()


def _cached_link(child: CertificateInfo, parent: CertificateInfo) -> Dict[str, Any]:
    key = (child.sha256, parent.sha256)
    cached = _CACHE.get(key)
    if cached is not None:
        return cached
    result = certificate_signature_check(child, parent)
    with _CACHE_LOCK:
        _CACHE[key] = result
    return result


def _cached_self(cert: CertificateInfo) -> Dict[str, Any]:
    key = (cert.sha256, "self")
    cached = _CACHE.get(key)
    if cached is not None:
        return cached
    result = self_signed_check(cert)
    with _CACHE_LOCK:
        _CACHE[key] = result
    return result


def clear_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


@dataclass
class ChainAnalysis:
    cert_count: int = 0
    links: List[Dict[str, Any]] = field(default_factory=list)
    root_self_signed: Optional[bool] = None
    root_fingerprint: Optional[str] = None
    root_subject: Optional[str] = None
    all_link_signatures_ok: Optional[bool] = None
    unsupported_links: int = 0
    failed_links: int = 0
    key_match: Optional[bool] = None
    key_match_detail: Dict[str, Any] = field(default_factory=dict)
    device_id_consistent: Optional[bool] = None
    problems: List[str] = field(default_factory=list)
    unknowns: List[str] = field(default_factory=list)

    def summary(self) -> Dict[str, Any]:
        return {
            "cert_count": self.cert_count,
            "links": self.links,
            "root_self_signed": self.root_self_signed,
            "root_fingerprint": self.root_fingerprint,
            "root_subject": self.root_subject,
            "all_link_signatures_ok": self.all_link_signatures_ok,
            "unsupported_links": self.unsupported_links,
            "failed_links": self.failed_links,
            "key_match": self.key_match,
            "key_match_detail": self.key_match_detail,
            "device_id_consistent": self.device_id_consistent,
            "problems": self.problems,
            "unknowns": self.unknowns,
        }


def check_key_match(private: Optional[PrivateKeyInfo],
                    leaf: Optional[CertificateInfo]) -> Tuple[Optional[bool], Dict[str, Any]]:
    if private is None:
        return None, {"reason": "私钥缺失或无法解析"}
    if leaf is None:
        return None, {"reason": "叶证书缺失"}
    if getattr(private, "algorithm", "EC") == "RSA":
        if leaf.rsa_n is None or leaf.rsa_e is None:
            return False, {"reason": "私钥为 RSA，但叶证书不是可解析的 RSA 公钥"}
        ok = (private.rsa_n == leaf.rsa_n and private.rsa_e == leaf.rsa_e)
        return ok, {
            "derived_public_fingerprint_sha256": private.public_fingerprint_sha256,
            "leaf_public_key_sha256": hashlib.sha256(leaf.spki_der).hexdigest(),
            "key_type": "RSA",
            "key_bits": private.public_key_bits,
            "reason": "RSA 私钥模数/指数与叶证书一致" if ok else "RSA 私钥与叶证书公钥不一致",
        }
    if leaf.public_point is None or leaf.curve_oid is None:
        return None, {"reason": "叶证书公钥算法/曲线不受支持"}
    if private.derived_public_point is None:
        return None, {"reason": "无法从私钥推导公钥"}
    ok = private.derived_public_point == leaf.public_point
    detail = {
        "derived_public_fingerprint_sha256": private.public_fingerprint_sha256,
        "leaf_public_key_sha256": hashlib.sha256(leaf.spki_der).hexdigest(),
        "curve": leaf.curve_name,
        "key_type": "EC",
        "reason": "私钥推导公钥与叶证书公钥一致" if ok else "私钥推导公钥与叶证书公钥不一致",
    }
    return ok, detail


def analyze_chain(certs: Sequence[CertificateInfo], private: Optional[PrivateKeyInfo],
                  device_id: str = "",
                  expected_count: Optional[int] = None) -> ChainAnalysis:
    out = ChainAnalysis(cert_count=len(certs))
    if not certs:
        out.problems.append("没有可解析的证书")
        return out
    out.root_fingerprint = certs[-1].sha256
    out.root_subject = certs[-1].subject_text
    for i in range(len(certs) - 1):
        child, parent = certs[i], certs[i + 1]
        link = _cached_link(child, parent)
        link = dict(link)
        link.update({
            "child_index": i,
            "child_subject": child.subject_text,
            "parent_subject": parent.subject_text,
            "child_not_after_utc": child.not_after_iso,
            "parent_not_after_utc": parent.not_after_iso,
            "algorithm": child.signature_alg_name,
        })
        out.links.append(link)
        if link.get("supported") and link.get("ok") is False:
            out.failed_links += 1
            out.problems.append(f"第 {i} 环签名验证失败：{link.get('reason')}")
        if link.get("ok") is None or not link.get("supported"):
            out.unsupported_links += 1
            out.unknowns.append(f"第 {i} 环签名无法本地验证：{link.get('reason')}")
    self_check = _cached_self(certs[-1])
    out.root_self_signed = self_check.get("ok") if self_check.get("supported") else None
    if out.root_self_signed is False:
        out.problems.append(f"根证书自签名验证失败：{self_check.get('reason')}")
    if out.root_self_signed is None:
        out.unknowns.append(f"根证书自签名无法验证：{self_check.get('reason')}")
    if out.failed_links == 0 and out.unsupported_links == 0:
        out.all_link_signatures_ok = True
    elif out.failed_links:
        out.all_link_signatures_ok = False
    else:
        out.all_link_signatures_ok = None

    out.key_match, out.key_match_detail = check_key_match(private, certs[0])
    if out.key_match is False:
        out.problems.append("私钥与叶证书不匹配，不能作为同一 keybox 使用")
    if out.key_match is None:
        out.unknowns.append(f"私钥匹配无法确认：{out.key_match_detail.get('reason')}")

    if device_id and certs[0].subject_cn:
        out.device_id_consistent = device_id.lower() == certs[0].subject_cn.lower()
        if not out.device_id_consistent:
            out.problems.append("Keybox DeviceID 与叶证书 CN 不一致")
    else:
        out.device_id_consistent = None
        out.unknowns.append("DeviceID 或叶证书 CN 缺失，无法核对设备标识")

    if expected_count is not None and expected_count != len(certs):
        out.problems.append(f"证书链声明/期望 {expected_count} 张，实际可解析 {len(certs)} 张")
    return out
