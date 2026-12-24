"""Classification, local validity rules, recommendations and evidence assembly."""
from __future__ import annotations

import hashlib
import os
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import dates
from .asn1 import ASN1Error, CertificateInfo, parse_der_children
from .checks import ChainAnalysis, analyze_chain
from .features import compare_features, feature_vector
from .parser import ParsedDoc, normalize_vendor, sha256_bytes
from .provisioning import (
    verified_boot_state_info,
    provisioning_summary,
)
from .refs import ReferenceIndex
from .root_registry import identify_root
from .remote import RevocationContext, evaluate_certificates

STATUS_LABELS = {
    "valid": "有效",
    "invalid": "无效",
    "expired": "已过期",
    "not_started": "未生效",
    "format_error": "格式异常",
    "unknown": "未知/需人工确认",
    "revoked": "已吊销",
}

STATUS_TONES = {
    "valid": "good",
    "invalid": "bad",
    "expired": "warn",
    "not_started": "info",
    "format_error": "bad",
    "unknown": "unknown",
    "revoked": "bad",
}

VENDOR_DISPLAY = {
    "google": ("谷歌 Google", "Google"),
    "oneplus": ("一加 OnePlus", "OnePlus"),
    "xiaomi": ("小米 Xiaomi", "Xiaomi"),
    "other": ("其他品牌", "其他"),
    "unknown": ("未知", "未知"),
}

# AOSP defines fields 1, 4, (6), 7, 8.  Fields 3 and 5 are observed in the
# supplied samples but are not in that CDDL schema; they are treated as vendor
# extension evidence, never as an official Google verdict.
PROVISIONING_FIELD_DOCS = {
    "1": ("近 30 天签发证书数（近似）", "AOSP Provisioning Information CDDL", 1.0),
    "3": ("设备厂商字符串（样本扩展字段）", "AOSP CDDL 未定义；按样本取值与一致性推断", 0.9),
    "4": ("已验证的证明实体（STRONG_BOX/TEE）", "AOSP Provisioning Information CDDL", 1.0),
    "5": ("厂商/供应扩展 map（状态、哈希、设备类型）", "AOSP CDDL 未定义；按样本观察，语义需人工确认", 0.7),
    "6": ("设备是否被报告丢失", "AOSP Provisioning Information CDDL", 1.0),
    "7": ("系统安全补丁级别 YYYYMMDD", "AOSP Provisioning Information CDDL", 1.0),
    "8": ("供应时 Verified Boot 状态", "AOSP Provisioning Information CDDL", 1.0),
}


def _prov_map(doc: ParsedDoc) -> Dict[str, Any]:
    return doc.provisioning or {}


def approval_of(doc: ParsedDoc) -> Optional[str]:
    prov = _prov_map(doc)
    meta = prov.get("5")
    if isinstance(meta, dict):
        value = meta.get("1")
        if isinstance(value, str):
            return value.strip().upper()
    return None


def device_type_of(doc: ParsedDoc) -> Optional[str]:
    prov = _prov_map(doc)
    meta = prov.get("5")
    if isinstance(meta, dict):
        value = meta.get("6")
        if isinstance(value, str):
            return value.strip().upper()
    return None


def device_hash_of(doc: ParsedDoc) -> Optional[str]:
    prov = _prov_map(doc)
    meta = prov.get("5")
    if isinstance(meta, dict):
        value = meta.get("2")
        if isinstance(value, str):
            return value
    return None


def vendor_info(doc: ParsedDoc, ref_index: Optional[ReferenceIndex]) -> Dict[str, Any]:
    prov = _prov_map(doc)
    raw_vendor = prov.get("3") if isinstance(prov.get("3"), str) else None
    vendor = normalize_vendor(raw_vendor)
    category = "unknown"
    display = VENDOR_DISPLAY["unknown"][0]
    filename_name = VENDOR_DISPLAY["unknown"][1]
    confidence = 0.15
    evidence: List[str] = []
    alternatives: List[Dict[str, Any]] = []

    if vendor:
        low = vendor.lower()
        if low == "google":
            category = "google"
        elif low == "oneplus":
            category = "oneplus"
        elif low == "xiaomi":
            category = "xiaomi"
        else:
            category = "other"
        display, filename_name = VENDOR_DISPLAY.get(category, (f"{vendor}（其他）", vendor))
        if category == "other":
            display = f"{vendor}（其他）"
            filename_name = vendor
        confidence = 0.97 if category in ("google", "oneplus", "xiaomi") else 0.9
        evidence.append(f'Provisioning 扩展字段 3 = "{raw_vendor}"（非 AOSP 标准字段，按样本一致性与取值识别）')
        if ref_index and ref_index.available:
            same = [r for r in ref_index.valid + ref_index.invalid if r.vendor == vendor]
            if same:
                evidence.append(f"参考库中同厂商标识样本 {len(same)} 个")
    else:
        # Generic text hints are weak and never override explicit metadata.
        hints = []
        if doc.generic_analysis:
            hints = [h["token"] for h in doc.generic_analysis.get("vendor_hints", [])]
        if hints:
            joined = " ".join(hints)
            hint_categories = set()
            if "xiaomi" in joined or "redmi" in joined:
                hint_categories.add("xiaomi")
            if "oneplus" in joined or "one-plus" in joined or "one_plus" in joined or "one plus" in joined:
                hint_categories.add("oneplus")
            if "pixel" in joined or "google" in joined:
                hint_categories.add("google")
            if "google one" in joined or "googleone" in joined:
                evidence.append("文本出现 Google One 服务词，但这不等于设备厂商；不作为 Google 设备定论")
            if len(hint_categories) == 1:
                cat_hint = next(iter(hint_categories))
                if cat_hint == "xiaomi":
                    category, display, filename_name, confidence = "xiaomi", "小米 Xiaomi", "Xiaomi", 0.55
                elif cat_hint == "oneplus":
                    category, display, filename_name, confidence = "oneplus", "一加 OnePlus", "OnePlus", 0.55
                else:
                    category, display, filename_name, confidence = "google", "谷歌 Google", "Google", 0.5
                evidence.append(f"文本中仅命中一个厂商提示：{', '.join(hints)}（弱证据）")
                alternatives.append({
                    "vendor": display,
                    "confidence": confidence,
                    "reason": "来自文本提示，不是 keybox 厂商字段",
                })
            elif len(hint_categories) > 1:
                evidence.append("文本同时命中多个厂商提示（" + "、".join(sorted(hint_categories)) +
                                "）；无法可靠归属，按未知处理")
                alternatives.append({
                    "vendor": "其他/未知",
                    "confidence": 0.3,
                    "reason": "多重厂商提示冲突，未采用",
                })
        if category == "unknown":
            if not evidence or not any("厂商" in e or "提示" in e for e in evidence):
                evidence.append("没有可用的厂商字段 3；证书链签发者 Google 只是 CA，不能当作设备厂商")
            if doc.certs:
                evidence.append("叶证书主题只含 TEE/设备标识，未包含品牌名")
            alternatives.append({"vendor": "其他/未知", "confidence": 0.5, "reason": "无法可靠判定"})

    if ref_index and ref_index.available and category in ("google", "oneplus", "xiaomi"):
        same = [r for r in ref_index.valid + ref_index.invalid if r.vendor == vendor]
        if same:
            evidence.append(f"同厂商标识样本分布：有效组 "
                            f"{sum(1 for r in ref_index.valid if r.vendor == vendor)}，"
                            f"无效组 {sum(1 for r in ref_index.invalid if r.vendor == vendor)}")

    market_group = {
        "google": "Google / OnePlus（合并视图）",
        "oneplus": "Google / OnePlus（合并视图）",
        "xiaomi": "小米",
        "other": "其他",
        "unknown": "未知",
    }[category]
    return {
        "category": category,
        "display": display,
        "filename_name": filename_name,
        "vendor": vendor or "未知",
        "confidence": round(confidence, 2),
        "evidence": evidence,
        "alternatives": alternatives,
        "market_group": market_group,
        "market_group_note": (
            "“Google / OnePlus”只是需求中的合并筛选视图；Google 与 OnePlus 是两个独立厂商，"
            "工具不会把二者混为一谈。"
        ),
        "field_ext": raw_vendor,
    }


def _cert_ca_flag(cert: CertificateInfo) -> Optional[bool]:
    ext = cert.extension("2.5.29.19")
    if not ext:
        return None
    try:
        children = parse_der_children(ext["value"])
        if not children:
            return None
        if children[0].tag_number == 1:
            return bool(children[0].content and children[0].content[0])
        return False
    except Exception:
        return None


def build_integrity(doc: ParsedDoc, chain: ChainAnalysis,
                    ref_index: Optional[ReferenceIndex],
                    root_info: Optional[Dict[str, Any]] = None,
                    now: Optional[datetime] = None) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def add(key: str, name: str, category: str, result: str, observed: str,
            expected: str, basis: str, severity: str = "normal") -> None:
        checks.append({
            "key": key,
            "name": name,
            "category": category,
            "result": result,
            "observed": observed,
            "expected": expected,
            "basis": basis,
            "severity": severity,
        })

    if doc.format == "generic_text":
        add("format", "输入类型", "structure", "unknown",
            "普通文本（未识别为 keybox/PEM）", "Android keybox XML 或 PEM 密钥包",
            "没有 XML Keybox 结构，无法进行证书链与私钥匹配检查")
        return {
            "applicable": False,
            "complete": False,
            "label": "不适用/未知",
            "passed": 0,
            "failed": 0,
            "unknown": 1,
            "total": 1,
            "checks": checks,
            "hard_failures": [],
            "notes": ["非 keybox 输入只做通用层分析；归属/有效性必须标记未知"],
        }

    parse_errors = [e for e in doc.parse_errors if e and "该文件包含" not in e]
    add("xml", "XML/结构", "structure", "fail" if parse_errors else "pass",
        "；".join(parse_errors[:2]) if parse_errors else "XML 可解析，找到 Keybox",
        "格式良好的 AndroidAttestation/Keybox", "Python 安全 XML 解析；拒绝 DTD/ENTITY",
        "high" if parse_errors else "normal")
    declared = doc.cert_count_declared
    add("cert_count", "证书数量", "structure",
        "pass" if declared is None or declared == len(doc.certs) else "fail",
        f"声明 {declared if declared is not None else '未声明'}，可解析 {len(doc.certs)}",
        "声明数量=实际数量，且至少 2 张", "NumberOfCertificates 与实际 PEM 块对比")
    unsupported_key = bool(doc.key_algorithm and doc.key_algorithm.lower() not in ("ecdsa", "ec", "rsa"))
    add("private_key", "私钥存在与格式", "crypto",
        "pass" if doc.private_key_info else ("unknown" if unsupported_key else "fail"),
        ("可解析：" + doc.private_key_info.format) if doc.private_key_info else (doc.private_key_error or "缺失"),
        "可解析的 EC（SEC1/PKCS#8）或 RSA（PKCS#1/PKCS#8）私钥；算法不受支持时标未知",
        "PEM/SEC1/PKCS#1/PKCS#8 解析；只比较公钥，不保留私钥标量", "high")
    add("key_match", "私钥↔叶证书公钥", "crypto",
        "pass" if chain.key_match else ("fail" if chain.key_match is False else "unknown"),
        chain.key_match_detail.get("reason", "未检查"),
        "私钥推导/模数指数与叶证书公钥相同", "EC 标量乘法或 RSA 模数/指数逐项比对",
        "critical")
    add("chain_order", "证书链名称衔接", "crypto",
        "pass" if all(link.get("ok") is not False and link.get("supported") for link in chain.links) and chain.links else
        ("fail" if chain.failed_links else "unknown"),
        f"{len(chain.links)} 个链环，失败 {chain.failed_links}，不支持 {chain.unsupported_links}",
        "child.issuer = parent.subject", "X.509 发行者/主体名称逐环比对")
    if chain.links:
        add("chain_sig", "证书链签名", "crypto",
            "pass" if chain.all_link_signatures_ok is True else
            ("fail" if chain.all_link_signatures_ok is False else "unknown"),
            f"通过 {sum(1 for l in chain.links if l.get('ok') is True)}/{len(chain.links)}；"
            f"失败 {chain.failed_links}；不支持 {chain.unsupported_links}",
            "所有链环 ECDSA/RSA 验签通过", "按证书签名算法逐环本地验签", "critical")
    else:
        add("chain_sig", "证书链签名", "crypto", "unknown", "没有可验证链环",
            "至少叶证书 + 签发者", "缺少上级证书")
    add("root_self", "根证书自签名", "crypto",
        "pass" if chain.root_self_signed is True else
        ("fail" if chain.root_self_signed is False else "unknown"),
        {True: "通过", False: "失败", None: "不支持/未知"}[chain.root_self_signed],
        "根证书自签名可验证", "根证书公钥验证自身签名")
    trusted = ref_index.root_is_trusted(chain.root_fingerprint) if ref_index else None
    add("ref_root", "根证书与参考库一致", "reference",
        "pass" if trusted is True else ("fail" if trusted is False else "unknown"),
        (chain.root_fingerprint or "缺失")[:32],
        "根指纹出现在参考库本地信任集合中",
        "参考库有效组根证书指纹（本地信任锚，不是公共 CA 信任库）",
        "high")
    if root_info is None:
        root_info = identify_root(doc.certs[-1] if doc.certs else None)
    add("root_type", "根证书类型", "crypto",
        "pass" if root_info.get("recognized") else "unknown",
        f"{root_info.get('label', 'Unknown')}；{root_info.get('note', '')}",
        "根公钥命中 Google/AOSP EC/AOSP RSA/Knox 内置指纹",
        "SPKI SHA-256 与内置根公钥指纹库比对，不联网", "high")
    add("root_trust", "根信任等级", "crypto",
        "pass" if root_info.get("trust_level") == "official" else "unknown",
        f"{root_info.get('trust_level', 'unknown')} · {root_info.get('source', '')}",
        "官方 Google 根为高信任；社区/测试根需人工确认",
        "内置根注册表（public key fingerprint）")
    cat = root_info.get("category")
    count = len(doc.certs)
    if cat in ("Google", "AOSP EC"):
        layout_ok = count >= 2 and chain.root_self_signed is not False
        expected_layout = "2–4 张：叶 + 中间 + 根（至少叶与签发者）"
    elif cat in ("AOSP RSA",):
        layout_ok = 1 <= count <= 3
        expected_layout = "1–3 张 AOSP 测试/模板链"
    elif cat == "Knox":
        layout_ok = count >= 2
        expected_layout = "通常 3 张：叶 + 中间 + 根"
    else:
        layout_ok = None
        expected_layout = "Unknown 根，无法给出典型布局"
    add("chain_layout", "链布局符合根类型", "crypto",
        "pass" if layout_ok is True else ("fail" if layout_ok is False else "unknown"),
        f"{count} 张；根类型 {cat or 'Unknown'}",
        expected_layout, "按内置根类型比较链长度与根自签名", "high" if layout_ok is False else "normal")
    if doc.certs:
        now_local = (now or dates.now_local()).astimezone()
        bad = [i for i, c in enumerate(doc.certs)
               if not (c.not_before_utc <= now_local <= c.not_after_utc)]
        add("cert_dates", "逐证书当前有效期", "metadata",
            "pass" if not bad else "fail",
            "全部证书当前有效" if not bad else f"第 {', '.join(str(i) for i in bad)} 张当前不在有效期内",
            "每张证书 notBefore ≤ 当前本地时间 ≤ notAfter",
            "逐张证书单独判断，不用整链一个勾代替")
    duplicate_certs = len(doc.certs) != len({c.sha256 for c in doc.certs})
    add("cert_duplicate", "证书重复/污染", "structure",
        "fail" if duplicate_certs else "pass",
        "存在重复证书" if duplicate_certs else "证书指纹互不重复",
        "同一链中不应重复同一证书", "SHA-256 指纹去重")
    add("device_id", "DeviceID 一致性", "metadata",
        "pass" if chain.device_id_consistent else
        ("unknown" if chain.device_id_consistent is None else "fail"),
        f"Keybox={doc.device_id or '缺失'}；叶证书 CN={doc.leaf.subject_cn if doc.leaf else '缺失'}",
        "DeviceID 与叶证书 CN 一致", "XML 属性与 X.509 CN 对比",
        "normal")
    add("dates", "有效期时间字段", "metadata",
        "pass" if doc.leaf and doc.leaf.not_before_utc and doc.leaf.not_after_utc else "unknown",
        f"notBefore={doc.leaf.not_before_iso if doc.leaf else '缺失'}；"
        f"notAfter={doc.leaf.not_after_iso if doc.leaf else '缺失'}",
        "两个时间均可解析，且 notBefore ≤ notAfter",
        "X.509 Validity 解析")
    if doc.leaf:
        all_chain_times_ok = all(
            c.not_before_utc <= now_local <= c.not_after_utc for c in doc.certs
        )
        add("chain_time", "整条链证书时间", "metadata",
            "pass" if all_chain_times_ok else "fail",
            "全部在有效期内" if all_chain_times_ok else "至少一张链证书当前不在有效期内",
            "当前本地时间位于每张证书 notBefore/notAfter 之间",
            "逐张证书有效期检查；不以根证书未来到期替代叶证书到期")
    prov_present = doc.provisioning is not None
    add("provisioning", "Provisioning 扩展", "metadata",
        "pass" if prov_present else "unknown",
        doc.provisioning_error or "CBOR 可解析，字段已索引",
        "叶证书含 OID 1.3.6.1.4.1.11129.2.1.30 且 CBOR 可读",
        "AOSP Provisioning Information 扩展")
    approval = approval_of(doc)
    add("approval", "供应状态字段", "metadata",
        "pass" if approval in ("APPROVED", "NOT_APPROVED") else "unknown",
        approval or "缺失",
        "可读取 APPROVED/NOT_APPROVED（非 AOSP 标准字段）",
        "扩展字段 5.1 的观察值；语义需人工确认", "high")
    boot_state = verified_boot_state_info(doc.provisioning)
    add("verified_boot_state", "Verified Boot State", "metadata",
        boot_state["verdict"], boot_state.get("state") or "未提供",
        "green（通过）；orange / yellow / red（不通过）",
        "Provisioning Information map[8]（字段 8）；green=通过，orange=不通过，缺失=未知",
        "normal")
    trun = False
    trun_detail = ""
    if doc.format == "android_keybox_xml":
        stripped = doc.raw_text.rstrip()
        trun = not (stripped.endswith("</AndroidAttestation>") or stripped.endswith("</Keybox>"))
        if trun:
            trun_detail = "原始文本没有正常闭合标签"
    add("truncation", "截断/拼接迹象", "structure",
        "fail" if trun else "pass",
        trun_detail or "未发现明显截断标记",
        "完整闭合的 XML/KM 结构", "检查根/Keybox 闭合标签与证书数量")
    unsupported = chain.unsupported_links
    add("unsupported", "不支持的算法", "crypto",
        "unknown" if unsupported else "pass",
        f"{unsupported} 个链环算法不受支持" if unsupported else "未发现不支持的链算法",
        "P-256/P-384 ECDSA 可本地验证",
        "不支持项明确标为未知，不做通过假设")

    failed = [c for c in checks if c["result"] == "fail"]
    unknown = [c for c in checks if c["result"] == "unknown"]
    passed = [c for c in checks if c["result"] == "pass"]
    applicable = len(checks)
    hard = [c for c in failed if c["severity"] in ("critical", "high")]
    if hard:
        label = "不完整/存在硬失败"
    elif failed:
        label = "不完整（有未通过项）"
    elif unknown:
        label = "基本完整（有未知项）"
    else:
        label = "完整"
    return {
        "applicable": True,
        "complete": not hard and not failed,
        "label": label,
        "passed": len(passed),
        "failed": len(failed),
        "unknown": len(unknown),
        "total": applicable,
        "checks": checks,
        "hard_failures": [c["name"] + "：" + c["observed"] for c in hard],
        "notes": [
            "完整性是静态检查，不等于 Google 线上验证通过。",
            "不受支持的算法/字段一律标“未知”，不会当作通过。",
        ],
    }


def build_date_candidates(doc: ParsedDoc, now: datetime) -> Dict[str, Any]:
    candidates: List[Dict[str, Any]] = []
    leaf = doc.leaf
    if leaf:
        candidates.append(dates.date_candidate(
            leaf.not_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "叶证书 notAfter（X.509）",
            confidence=1.0,
            reason="证书自身声明的截止时刻；keybox 到期判断的首选依据",
            adopted=True,
            status="采用为到期时间",
            original_format="X.509 UTCTime / GeneralizedTime (UTC)",
            converted_utc=leaf.not_after_iso,
            converted_local=dates.local_iso(leaf.not_after_utc),
        ))
        candidates.append(dates.date_candidate(
            leaf.not_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "叶证书 notBefore（X.509）",
            confidence=1.0,
            reason="证书生效时刻，用于判断“未生效”",
            adopted=False,
            status="采用为生效时间",
            original_format="X.509 UTCTime / GeneralizedTime (UTC)",
            converted_utc=leaf.not_before_iso,
            converted_local=dates.local_iso(leaf.not_before_utc),
        ))
        for i, cert in enumerate(doc.certs[1:], start=2):
            candidates.append(dates.date_candidate(
                cert.not_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
                f"第 {i} 张链证书 notAfter",
                confidence=0.65,
                reason="证书链中间/根证书的到期时间，不等于密钥本身的到期时间",
                adopted=False,
                status="链证书日期（不采用为密钥到期）",
                original_format="X.509 (UTC)",
                converted_utc=cert.not_after_iso,
                converted_local=dates.local_iso(cert.not_after_utc),
            ))
    prov = _prov_map(doc)
    patch = prov.get("7")
    if isinstance(patch, int):
        patch_parsed = dates.parse_date_like(patch)
        if patch_parsed:
            candidates.append({
                "raw": str(patch),
                "source": "Provisioning 扩展字段 7（系统安全补丁级别）",
                "original_format": "YYYYMMDD（AOSP 规定）",
                "converted_utc": patch_parsed["utc"],
                "converted_local": patch_parsed["iso_date"],
                "iso_date": patch_parsed["iso_date"],
                "confidence": 1.0,
                "reason": "AOSP 明确该字段是系统安全补丁日期，不是密钥到期日；仅作日期资料",
                "adopted": False,
                "status": "官方语义：补丁级别（不用于到期）",
            })
        else:
            candidates.append({
                "raw": str(patch), "source": "Provisioning 扩展字段 7",
                "original_format": "整数", "converted_utc": None, "converted_local": None,
                "iso_date": None, "confidence": 0.4,
                "reason": "数值不是可解析的 YYYYMMDD，可能是厂商扩展/异常值",
                "adopted": False, "status": "未知/需人工确认",
            })
    # A shallow scan of visible text; base64 DER times are not visible and are
    # already handled from parsed certificates.
    for m in re.finditer(r"(?<!\d)(20\d{2}[-/]\d{2}[-/]\d{2}|20\d{6})(?!\d)", doc.raw_text[:400_000]):
        raw = m.group(1)
        parsed = dates.parse_date_like(raw)
        if parsed and not any(c.get("iso_date") == parsed["iso_date"] for c in candidates):
            candidates.append({
                "raw": raw,
                "source": f"原文可见日期样式（位置 {m.start()}）",
                "original_format": parsed["format"],
                "converted_utc": parsed["utc"],
                "converted_local": dates.to_local(datetime.strptime(parsed["utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).strftime("%Y-%m-%d"),
                "iso_date": parsed["iso_date"],
                "confidence": 0.3,
                "reason": "仅在可见文本中发现日期样式，缺少“到期/expiry”语义，未采用",
                "adopted": False,
                "status": "候选/需人工确认",
            })
    # File mtime is a weak metadata candidate, never adopted.
    path = doc.source.get("path")
    if path:
        try:
            mtime = os.path.getmtime(path)
            dt = datetime.fromtimestamp(mtime, tz=timezone.utc)
            candidates.append({
                "raw": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": "源文件修改时间（文件系统）",
                "original_format": "Unix mtime → UTC",
                "converted_utc": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "converted_local": dates.local_iso(dt),
                "iso_date": dates.local_date(dt),
                "confidence": 0.1,
                "reason": "文件复制的 mtime 不代表密钥有效期；仅作追溯线索",
                "adopted": False,
                "status": "候选/不采用",
            })
        except OSError:
            pass
    adopted = next((c for c in candidates if c.get("adopted")), None)
    metrics = dates.validity_metrics(
        leaf.not_before_utc if leaf else None,
        leaf.not_after_utc if leaf else None,
        now,
    )
    return {
        "candidates": candidates,
        "adopted_expiry": adopted,
        "expiry_metrics": metrics,
        "rule": dates.EXPIRY_RULE,
        "notes": [
            "字段 7 是系统安全补丁级别，不是许可证到期日；不要把它当过期时间。",
            "链证书日期用于判断链是否仍有效，但不替代叶证书到期。",
            "可见文本中的日期样式没有语义时不采用，标为候选。",
        ],
    }


def determine_status(doc: ParsedDoc, integrity: Dict[str, Any],
                     approval: Optional[str], date_info: Dict[str, Any],
                     reference: Dict[str, Any], chain: ChainAnalysis,
                     revocation: Optional[Dict[str, Any]] = None,
                     mode: str = "local") -> Dict[str, Any]:
    metrics = date_info["expiry_metrics"]
    phase = metrics.get("phase")
    ref_valid = reference.get("valid_nearest_score") or 0.0
    ref_invalid = reference.get("invalid_nearest_score") or 0.0
    vfit = (reference.get("valid_fit") or {}).get("score", 0.0)
    ifit = (reference.get("invalid_fit") or {}).get("score", 0.0)
    exact_labels = set(m["label"] for m in reference.get("exact_matches", []))

    def result(key: str, reason: str, confidence: float, evidence: List[str]) -> Dict[str, Any]:
        return {
            "key": key,
            "label": STATUS_LABELS[key],
            "tone": STATUS_TONES[key],
            "reason": reason,
            "confidence": round(min(0.99, max(0.05, confidence)), 2),
            "evidence": evidence,
            "local_only": mode == "local",
            "mode": mode,
            "scope": "本地校验" if mode == "local" else "本地校验 + 联网吊销",
        }

    if doc.format == "generic_text":
        return result("unknown",
                      "输入不是 Android keybox/PEM 结构，无法验证私钥、证书链和线上状态",
                      0.35,
                      ["未识别到证书链和私钥匹配关系", "只完成了字符/编码/日期线索分析"])
    if not doc.certs:
        return result("format_error", "没有可解析证书，keybox 结构不完整", 0.9,
                      [doc.parse_errors[0] if doc.parse_errors else "证书缺失"])
    if not doc.private_key_info:
        if doc.key_algorithm and doc.key_algorithm.lower() not in ("ecdsa", "ec"):
            return result("unknown",
                          f"不支持的私钥算法（{doc.key_algorithm}），本地无法验证，需人工确认",
                          0.5, ["工具目前只解析 EC 私钥；不把不支持的算法当作通过",
                                doc.private_key_error or "私钥无法解析"])
        return result("invalid", "私钥缺失或不可解析，无法构成可用 keybox", 0.92,
                      [doc.private_key_error or "PrivateKey 元素缺失"])
    if integrity.get("hard_failures"):
        return result("invalid", "存在硬性完整性/密码学失败：" + "；".join(integrity["hard_failures"][:2]),
                      0.95, integrity["hard_failures"][:3])
    if chain.key_match is False or chain.all_link_signatures_ok is False:
        return result("invalid", "私钥或证书链验签失败", 0.97, ["私钥↔叶证书不匹配" if chain.key_match is False else "链签名失败"])
    if (revocation and revocation.get("state") == "revoked"
            and (mode == "online" or revocation.get("source") == "online")):
        source = revocation.get("source")
        src_label = "本地缓存" if source in ("local_cache", "cache") else "在线吊销列表"
        raw = f"；原始状态 {revocation.get('raw_status')}" if revocation.get("raw_status") else ""
        stale = "，缓存可能不是最新" if source in ("local_cache", "cache") else ""
        return result("revoked",
                      f"{src_label}命中已吊销{raw}{stale}",
                      0.99 if source == "online" else 0.9,
                      [revocation.get("summary", ""),
                       f"来源：{revocation.get('source_label')}" + (f" · {revocation.get('fetched_at')}" if revocation.get("fetched_at") else "")])
    if phase == "not_started":
        return result("not_started", f"叶证书尚未生效；{metrics.get('precise')}", 0.97,
                      [f"notBefore={metrics.get('not_before_local')}", metrics.get("rule", "")])
    if phase == "expired":
        return result("expired", f"叶证书已过期；{metrics.get('display')}，{metrics.get('precise')}", 0.99,
                      [f"notAfter={metrics.get('not_after_local')}", metrics.get("rule", "")])
    if phase == "unknown":
        return result("unknown", "无法从证书读取可用的到期时间", 0.55,
                      ["notAfter 缺失或不可解析"])
    boot_state = verified_boot_state_info(doc.provisioning)
    if boot_state["verdict"] == "fail":
        return result("invalid", boot_state["reason"], 0.99,
                      [boot_state["meaning"],
                       "当前检测加强要求：Verified Boot State 只有 green 才通过；orange 不通过。"])
    if not integrity.get("complete"):
        return result("unknown", "静态检查存在未通过项或未知项，不能直接判为可用", 0.7,
                      [f"完整性：{integrity.get('label')}"])
    if approval == "NOT_APPROVED":
        if "invalid" in exact_labels or (ref_invalid >= ref_valid and ref_invalid - ref_valid >= 5):
            return result("invalid",
                          "扩展供应状态为 NOT_APPROVED，且与无效参考更接近",
                          0.88,
                          ["供应状态字段 5.1 = NOT_APPROVED",
                           f"参考最近分：无效 {ref_invalid:.1f} / 有效 {ref_valid:.1f}"])
        return result("unknown",
                      "扩展供应状态为 NOT_APPROVED，但有效参考也含同类样本；存在标签冲突",
                      0.62,
                      ["字段 5.1 不是 AOSP 标准字段，不能单独定案",
                       f"有效参考拟合 {vfit:.1f}，无效参考拟合 {ifit:.1f}",
                       "需人工确认该状态在目标设备/服务上的实际含义"])
    if approval == "APPROVED":
        if "invalid" in exact_labels:
            return result("unknown",
                          "供应状态为 APPROVED，但叶证书与无效参考完全一致；参考标签冲突",
                          0.6,
                          ["叶证书指纹命中无效参考", "需人工确认参考库采集时点"])
        if ref_index_strong_conflict(ref_valid, ref_invalid, vfit, ifit):
            return result("unknown",
                          "本地结构与日期通过，但参考特征更接近无效组，存在冲突",
                          0.65,
                          [f"最近分：无效 {ref_invalid:.1f} / 有效 {ref_valid:.1f}",
                           f"组拟合：无效 {ifit:.1f} / 有效 {vfit:.1f}"])
        if boot_state["verdict"] != "pass":
            return result("unknown", boot_state["reason"], 0.68,
                          [boot_state["meaning"],
                           "不能把缺失或不可识别的 Verified Boot State 当作通过。"])
        return result("valid",
                      "本地静态检查通过：私钥匹配、证书链验签通过、未过期、Verified Boot State green、供应状态 APPROVED",
                      0.93,
                      ["有效期规则：" + dates.EXPIRY_RULE,
                       "Verified Boot State = green（Provisioning map[8]）",
                       "注意：本地通过不等于 Google 线上/吊销检查通过"])
    return result("unknown",
                  "缺少可读取的供应状态字段，无法确认是否符合实际使用要求",
                  0.55,
                  ["扩展字段 5.1 缺失或不是 APPROVED/NOT_APPROVED",
                   "本地证书链与日期检查不能替代供应/线上状态"])


def ref_index_strong_conflict(ref_valid: float, ref_invalid: float,
                              vfit: float, ifit: float) -> bool:
    return (ref_invalid >= 85 and ref_invalid - ref_valid >= 15) or (ifit - vfit >= 15)


def usage_assessment(doc: ParsedDoc, status: Dict[str, Any], vendor: Dict[str, Any],
                     device_type: Optional[str], approval: Optional[str],
                     integrity: Dict[str, Any], date_info: Dict[str, Any],
                     reference: Dict[str, Any], root_info: Dict[str, Any],
                     revocation: Dict[str, Any], mode: str) -> Dict[str, Any]:
    requirements: List[Dict[str, Any]] = []

    def add(name: str, result: str, detail: str, basis: str) -> None:
        requirements.append({"name": name, "result": result, "detail": detail, "basis": basis})

    add("可解析的 keybox 结构", "pass" if doc.certs and doc.private_key_info else "fail",
        "证书与私钥可解析" if doc.certs and doc.private_key_info else "证书或私钥缺失",
        "XML/PEM 结构与密码学对象解析")
    add("私钥与叶证书匹配", "pass" if integrity.get("checks") and any(
        c["key"] == "key_match" and c["result"] == "pass" for c in integrity["checks"]) else "unknown",
        "公钥点匹配" if any(c["key"] == "key_match" and c["result"] == "pass" for c in integrity["checks"]) else "未通过/未知",
        "私钥推导公钥 vs 证书公钥")
    add("证书链本地验签", "pass" if integrity.get("checks") and any(
        c["key"] == "chain_sig" and c["result"] == "pass" for c in integrity["checks"]) else "unknown",
        "全部链环通过" if any(c["key"] == "chain_sig" and c["result"] == "pass" for c in integrity["checks"]) else "未全部通过/未知",
        "逐环 ECDSA 验签")
    add("当前本地日期在有效期内", "pass" if status["key"] == "valid" else (
        "fail" if status["key"] in ("expired", "not_started") else "unknown"),
        date_info["expiry_metrics"].get("display", "未知"),
        "本机系统时钟；规则：" + dates.EXPIRY_RULE)
    boot_state = verified_boot_state_info(doc.provisioning)
    add("Verified Boot State 为 green", boot_state["verdict"],
        f"{boot_state.get('state') or '未提供'} · {boot_state['label']}",
        "Provisioning Information map[8]；green=通过，orange=不通过，缺失=未知")
    add("供应状态 APPROVED", "pass" if approval == "APPROVED" else "fail" if approval == "NOT_APPROVED" else "unknown",
        approval or "字段缺失/无法读取",
        "扩展字段 5.1（非 AOSP 标准，需人工确认）")
    add("手机使用（设备类型）", "pass" if device_type == "PHONE" else "fail" if device_type == "TABLET" else "unknown",
        f"设备类型 = {device_type or '未知'}", "扩展字段 5.6；缺失时不臆测")
    add("厂商归属可用于设备选择", "pass" if vendor["category"] in ("google", "oneplus", "xiaomi") else "unknown",
        vendor["display"], "扩展字段 3 与参考库同厂商样本")
    add("根类型可识别", "pass" if root_info.get("recognized") else "unknown",
        f"{root_info.get('category', 'Unknown')} · {root_info.get('label', 'Unknown')}",
        "根公钥与内置 Google/AOSP/Knox 指纹比对")
    if mode == "online":
        rev_state = revocation.get("state")
        rev_trusted = bool(revocation.get("cache_trusted"))
        rev_result = ("pass" if rev_state == "not_revoked" or (rev_state == "cache" and rev_trusted)
                      else ("fail" if rev_state == "revoked" else "unknown"))
        rev_detail = {
            "not_revoked": "联网吊销列表未命中",
            "revoked": f"联网吊销命中（{revocation.get('raw_status') or 'REVOKED'}）",
            "cache": ("使用 12 小时内的官方缓存，未命中" if rev_trusted
                      else "缓存可能不是最新/上次查询失败"),
            "query_failed": "查询失败，联网状态未知",
        }.get(rev_state, "联网状态未知")
        add("线上吊销状态", rev_result, rev_detail, "Google 官方 attestation/status；不发送 keybox")
    else:
        rev_state = revocation.get("state")
        if rev_state == "revoked":
            add("本地缓存吊销", "fail", "本地缓存命中已吊销（可能不是最新）", "只读本地缓存，未联网")
        elif rev_state == "cache":
            add("本地缓存吊销", "unknown", "本地缓存未命中（可能不是最新）", "只读本地缓存，未联网")
        else:
            add("本地缓存吊销", "unknown", "无本地吊销缓存，吊销状态未知", "本地版零远程请求")

    pass_n = sum(1 for r in requirements if r["result"] == "pass")
    fail_n = sum(1 for r in requirements if r["result"] == "fail")
    unknown_n = sum(1 for r in requirements if r["result"] == "unknown")
    phone_ok = device_type == "PHONE"
    eligible = (status["key"] == "valid" and approval == "APPROVED"
                and boot_state["verdict"] == "pass"
                and integrity.get("complete") and phone_ok
                and (root_info.get("recognized") is True)
                and revocation.get("state") != "revoked"
                and (mode == "local" or revocation.get("state") == "not_revoked"
                     or (revocation.get("state") == "cache" and revocation.get("cache_trusted") is True)))
    conditional = (status["key"] == "unknown" or (status["key"] == "valid" and device_type is None))
    if eligible:
        fit = "符合本地静态使用条件（线上状态仍需自行核验）"
    elif conditional:
        fit = "候选/需人工确认：本地证据不足以判定可用性"
    elif fail_n:
        fit = "不符合使用要求：" + "；".join(r["name"] for r in requirements if r["result"] == "fail")[:160]
    else:
        fit = "未知/需人工确认"

    risks: List[str] = []
    if approval == "NOT_APPROVED":
        risks.append("供应状态为 NOT_APPROVED（该字段非 AOSP 标准，需确认来源含义）")
    prov = _prov_map(doc)
    if boot_state["verdict"] == "fail":
        risks.append(f"Verified Boot State = {boot_state.get('state')}：当前检测不通过（要求 green）")
    elif boot_state["verdict"] == "unknown":
        risks.append("Verified Boot State 未提供/无法识别，不能确认通过（要求 green）")
    issued = prov.get("1")
    if isinstance(issued, int) and issued > 1024:
        risks.append(f"近 30 天签发证书数字段异常偏高（{issued}），AOSP 提示可能作为滥用信号")
    if device_type == "TABLET":
        risks.append("设备类型为 TABLET，不是手机；不建议作为手机主密钥")
    if device_type is None:
        risks.append("设备类型未知，是否适合手机需人工确认")
    if status["key"] == "valid" and date_info["expiry_metrics"].get("remaining_days") is not None:
        if date_info["expiry_metrics"]["remaining_days"] <= 3:
            risks.append("距离到期不超过 3 天，建议同时准备备用密钥")
    if root_info.get("trust_level") == "community":
        risks.append("根公钥属于社区/测试/第三方提供的识别项，不等同于官方生产信任锚")
    if not root_info.get("recognized"):
        risks.append("根类型 Unknown：严格模式不推荐作为主密钥")
    if reference.get("conflict"):
        risks.append("参考标签存在冲突；详情见 L9")
    if doc.warnings:
        risks.extend(doc.warnings[:3])
    if not doc.private_key_info:
        risks.append("私钥缺失/不可解析，实际使用会失败")
    return {
        "eligible": bool(eligible),
        "conditional": bool(conditional and not eligible),
        "fit": fit,
        "phone_ok": phone_ok if device_type else None,
        "requirements": requirements,
        "passed": pass_n,
        "failed": fail_n,
        "unknown": unknown_n,
        "risks": list(dict.fromkeys(risks)),
        "caveat": ("仅本地校验；未发起远程请求，吊销状态见缓存/未知，排序未包含实时吊销。"
                   if mode == "local" else
                   "本地校验 + Google 官方吊销列表；吊销未命中不等于 Play Integrity 必然通过。"),
    }


def _cert_validity(doc: ParsedDoc, now: datetime) -> List[Dict[str, Any]]:
    out = []
    total = len(doc.certs)
    for i, cert in enumerate(doc.certs):
        role = "leaf" if i == 0 else ("root" if i == total - 1 else "intermediate")
        out.append({
            "index": i,
            "role": role,
            "subject": cert.subject_text,
            "issuer": cert.issuer_text,
            "serial": cert.serial_hex,
            "not_before": dates.local_iso(cert.not_before_utc),
            "not_after": dates.local_iso(cert.not_after_utc),
            "not_before_utc": cert.not_before_iso,
            "not_after_utc": cert.not_after_iso,
            "current": ("valid" if cert.not_before_utc <= now <= cert.not_after_utc
                        else ("not_started" if now < cert.not_before_utc else "expired")),
            "sha256": cert.sha256,
            "signature_alg": cert.signature_alg_name,
            "key_type": "RSA" if cert.rsa_n else ("EC" if cert.public_point else "Unknown"),
            "curve": cert.curve_name,
        })
    return out


def _one_line(doc: ParsedDoc, vendor: Dict[str, Any], status: Dict[str, Any],
              date_info: Dict[str, Any], device_type: Optional[str],
              approval: Optional[str], mode: str = "local",
              revocation: Optional[Dict[str, Any]] = None) -> str:
    if doc.format == "generic_text":
        return "普通文本密钥，未识别为 Android keybox/PEM；归属与有效性未知，仅完成字符、编码与日期线索分析。"
    date_text = date_info["expiry_metrics"].get("display", "日期未知")
    dt = f"{device_type} " if device_type else ""
    key = status["key"]
    rev = revocation or {}
    rev_state = rev.get("state")
    if key == "revoked":
        src = "本地缓存" if rev.get("source") in ("local_cache", "cache") else "联网吊销列表"
        return (f"{vendor['display']} {dt}keybox，{src}命中已吊销"
                f"（{rev.get('raw_status') or 'REVOKED'}）；不建议使用。")
    if rev_state == "revoked":
        return (f"{vendor['display']} {dt}keybox，本地状态为「{status['label']}」，"
                f"但本地缓存命中已吊销（{rev.get('raw_status') or 'REVOKED'}，可能不是最新）；"
                f"不建议使用。")
    if key == "valid":
        vbs = verified_boot_state_info(doc.provisioning).get("state") or "未提供"
        if mode == "online":
            if rev_state == "not_revoked":
                rev_text = "联网吊销未命中；高置信度候选"
            elif rev_state == "cache" and rev.get("cache_trusted"):
                rev_text = "12 小时内官方吊销缓存未命中；可作主密钥候选（缓存）"
            elif rev_state == "cache":
                err = "（上次查询失败，已回退缓存）" if rev.get("query_error") else ""
                rev_text = f"吊销状态来自缓存，可能不是最新{err}；候选/需人工确认"
            elif rev_state == "query_failed":
                rev_text = "联网查询失败，吊销状态未知；不判无效，也不能称高置信度"
            else:
                rev_text = "联网吊销数据不可用，状态未知；候选/需人工确认"
            return (f"{vendor['display']} {dt}keybox，本地验签通过，{date_text}，"
                    f"Verified Boot State {vbs}；{rev_text}；吊销未命中 ≠ Play Integrity 必过。")
        cache_text = {
            "revoked": "本地缓存显示已吊销",
            "cache": "本地缓存未命中（可能不是最新）",
            "local_no_cache": "无本地吊销缓存",
        }.get(rev_state, "吊销状态未知")
        return (f"{vendor['display']} {dt}keybox，本地验签通过，{date_text}，"
                f"Verified Boot State {vbs}，供应状态 {approval or '未知'}；"
                f"{cache_text}，排序未包含实时吊销。")
    if key == "expired":
        return f"{vendor['display']} {dt}keybox，{date_text}，已过期，不建议使用。"
    if key == "not_started":
        return f"{vendor['display']} {dt}keybox，尚未生效（{date_text}），暂不建议使用。"
    if key == "invalid":
        return f"{vendor['display']} {dt}keybox，判定无效：{status['reason'][:72]}"
    if key == "format_error":
        return f"格式异常：{status['reason'][:90]}"
    return f"{vendor['display']} {dt}keybox，{status['reason'][:84]}"


def _keybox_source(doc: ParsedDoc, root_info: Dict[str, Any]) -> Dict[str, Any]:
    prov = doc.provisioning or {}
    cat = root_info.get("category") or "Unknown"
    candidates = []
    if cat == "Google" or (cat == "AOSP EC" and root_info.get("trust_level") == "official"):
        primary = "Google hardware root certificate"
        confidence = 0.92
        evidence = [f"根类型：{root_info.get('label')}", "根公钥命中官方 Google 指纹"]
        if prov:
            candidates.append({
                "source": "Google RKP（可能）",
                "confidence": 0.35,
                "evidence": "存在 Provisioning Information 扩展；这是供应元数据，不等于直接证明 RKP。",
            })
    elif cat in ("AOSP EC", "AOSP RSA"):
        primary = "Built-in template"
        confidence = 0.7
        evidence = [f"根类型：{root_info.get('label')}", "AOSP 测试/模板根；不是官方生产信任锚"]
    elif cat == "Knox":
        primary = "Samsung Knox"
        confidence = 0.6
        evidence = [f"根类型：{root_info.get('label')}", "社区公开公钥；未与三星官方接口交叉验证"]
    else:
        primary = "Unknown"
        confidence = 0.2
        evidence = ["根公钥不在内置 Google/AOSP/Knox 指纹集合中", "不从文件名或 CA Subject 强行推断来源"]
    return {
        "primary": primary,
        "confidence": confidence,
        "evidence": evidence,
        "candidates": candidates,
        "root_category": cat,
        "root_label": root_info.get("label"),
        "note": "来源识别基于根公钥指纹 + Provisioning 扩展；不把 CA 组织名当作设备来源。",
    }


def _online_deep(doc: ParsedDoc, result: Dict[str, Any], root_info: Dict[str, Any],
                 revocation: Dict[str, Any], mode: str) -> Dict[str, Any]:
    chain_flag = result.get("chain", {}).get("all_link_signatures_ok")
    chain_state = "pass" if chain_flag is True else ("fail" if chain_flag is False else "unknown")
    key_match = result.get("chain", {}).get("key_match")
    key_state = "pass" if key_match is True else ("fail" if key_match is False else "unknown")
    expiry_phase = result.get("expiry", {}).get("phase")
    not_expired = expiry_phase == "valid"
    root_known = bool(root_info.get("recognized"))
    rev_state = revocation.get("state")
    rev_ok = (rev_state == "not_revoked"
              or (rev_state == "cache" and revocation.get("cache_trusted") is True))
    boot = result.get("verified_boot_state") or verified_boot_state_info(doc.provisioning)
    boot_gate = {"pass": "pass", "fail": "fail"}.get(boot.get("verdict"), "unknown")
    rating_items = [
        {"key": "chain", "label": "证书链完整", "state": chain_state,
         "detail": {"pass": "逐环签名与颁发者关系通过", "fail": "链签名/结构未全部通过",
                    "unknown": "链签名算法不支持或链环不足"}[chain_state]},
        {"key": "key_match", "label": "私钥匹配", "state": key_state,
         "detail": {"pass": "私钥推导/模数指数与叶证书一致", "fail": "私钥不可用或不匹配",
                    "unknown": "私钥不可解析或无叶证书"}[key_state]},
        {"key": "expiry", "label": "未过期", "state": "pass" if not_expired else "fail",
         "detail": f"{result.get('expiry', {}).get('display', '日期未知')}"},
        {"key": "root", "label": "根类型可识别", "state": "pass" if root_known else "fail",
         "detail": root_info.get("label", "Unknown")},
        {"key": "verified_boot_state", "label": "Verified Boot State", "state": boot_gate,
         "detail": f"{boot.get('state') or '未提供'} · {boot.get('label', '未知')}（要求 green）"},
        {"key": "revocation", "label": "吊销未命中", "state": "pass" if rev_ok else ("fail" if rev_state == "revoked" else "unknown"),
         "detail": ("使用 12 小时内的官方缓存，未命中" if rev_state == "cache" and rev_ok
                    else revocation.get("summary", "联网状态未知"))},
    ]
    if rev_state == "revoked":
        rating = "已吊销（强负面）"
    elif all(x["state"] == "pass" for x in rating_items):
        rating = "高置信度可用候选"
    elif any(x["state"] == "fail" for x in rating_items):
        rating = "不建议作为主密钥"
    else:
        rating = "候选/需人工确认（部分证据未知）"
    return {
        "keybox_source": _keybox_source(doc, root_info),
        "security_level": doc.security_level or "未知",
        "chain_layout": result.get("cert_validity", []),
        "attestation": doc.attestation_public(),
        "private_key": doc.private_key_info.summary() if doc.private_key_info else {
            "format": "不可用", "error": doc.private_key_error or "私钥缺失",
        },
        "rkp_metadata": doc.provisioning_public(),
        "root": root_info,
        "revocation": revocation,
        "rating": {
            "level": rating,
            "items": rating_items,
            "note": "链完整 + 私钥匹配 + 未过期 + 根类型可识别 + Verified Boot State green + 吊销未命中；吊销未命中不等于 Play Integrity 必然通过。",
        },
        "mode": mode,
        "mode_label": "联网版",
    }


def analyze_document(doc: ParsedDoc, ref_index: Optional[ReferenceIndex],
                     now: Optional[datetime] = None, *,
                     item_id: str = "", item_index: int = 1,
                     deep: bool = False, mode: str = "local",
                     revocation_context: Optional[RevocationContext] = None) -> Dict[str, Any]:
    current = (now or dates.now_local()).astimezone()
    chain = analyze_chain(doc.certs, doc.private_key_info, doc.device_id,
                          doc.cert_count_declared)
    vendor = vendor_info(doc, ref_index)
    device_type = device_type_of(doc)
    approval = approval_of(doc)
    root_info = identify_root(doc.certs[-1] if doc.certs else None)
    integrity = build_integrity(doc, chain, ref_index, root_info, now=current)
    date_info = build_date_candidates(doc, current)
    mode = "online" if mode == "online" else "local"
    if revocation_context is None:
        revocation_context = RevocationContext(mode=mode, source="none", cache_readonly=True)
    revocation = (evaluate_certificates(doc.certs, revocation_context)
                  if doc.certs else {
                      "state": "unknown", "label": "未知", "raw_status": None,
                      "source": revocation_context.source,
                      "source_label": revocation_context.public().get("source_label"),
                      "cache_readonly": revocation_context.cache_readonly,
                      "cache_stale": revocation_context.cache_stale,
                      "cache_age_seconds": revocation_context.cache_age_seconds,
                      "fetched_at": revocation_context.fetched_at,
                      "query_error": revocation_context.error,
                      "certificates": [], "summary": "没有证书，无法查询吊销状态",
                  })
    reference = ref_index.nearest(doc) if ref_index else {
        "available": False, "applicable": False, "summary": "参考库不可用",
        "nearest_valid": None, "nearest_invalid": None, "valid_fit": {},
        "invalid_fit": {}, "conflict": False, "exact_matches": [],
        "valid_nearest_score": 0, "invalid_nearest_score": 0,
        "notes": ["参考库缺失，相关结论已降级"],
    }
    status = determine_status(doc, integrity, approval, date_info, reference, chain,
                              revocation, mode)
    usage = usage_assessment(doc, status, vendor, device_type, approval, integrity, date_info,
                             reference, root_info, revocation, mode)

    source = dict(doc.source)
    fingerprint = doc.leaf.sha256 if doc.leaf else sha256_bytes(doc.raw_bytes)
    anomalies: List[str] = []
    for check in integrity.get("checks", []):
        if check["result"] in ("fail", "unknown") and check["key"] not in ("online",):
            if check["result"] == "fail":
                anomalies.append(f"{check['name']}失败：{check['observed']}")
            elif check["key"] in ("approval", "provisioning", "ref_root", "chain_sig", "dates"):
                anomalies.append(f"{check['name']}未知：{check['observed']}")
    if reference.get("conflict"):
        anomalies.append("参考标签冲突（详见 L9）")
    if doc.private_key_error:
        anomalies.append(f"私钥：{doc.private_key_error}")
    for err in doc.cert_parse_errors:
        anomalies.append(err)
    for err in doc.parse_errors:
        anomalies.append(err)
    if approval == "NOT_APPROVED":
        anomalies.append("供应状态 NOT_APPROVED（非 AOSP 标准字段）")
    if vendor["category"] == "unknown":
        anomalies.append("厂商归属未知")
    if not date_info.get("adopted_expiry"):
        anomalies.append("没有可采用的到期日期")
    if revocation.get("state") == "revoked":
        anomalies.insert(0, f"吊销命中：{revocation.get('raw_status') or 'REVOKED'}（{revocation.get('source_label')}）")
    elif revocation.get("state") == "query_failed":
        anomalies.append("联网吊销查询失败；状态未知，未判无效")
    elif revocation.get("state") == "local_no_cache":
        anomalies.append("无本地吊销缓存；吊销状态未知")
    elif revocation.get("state") == "cache":
        anomalies.append("吊销状态来自缓存，可能不是最新")
    anomalies = list(dict.fromkeys(anomalies))[:16]

    unknowns = [
        ("Google 线上吊销/封禁状态（本地版零远程请求/不联网；缓存可能不是最新）"
         if mode == "local" else
         "Play Integrity/设备端实测结果（本工具只做吊销列表查询）"),
        "设备端实际 attestation/Play Integrity 结果（工具不做设备实测）",
    ]
    if approval not in ("APPROVED", "NOT_APPROVED"):
        unknowns.append("供应状态字段 5.1 缺失或不可识别")
    if vendor["category"] == "unknown":
        unknowns.append("厂商归属（缺少可信厂商字段）")
    if not date_info.get("adopted_expiry"):
        unknowns.append("到期日期（notAfter 不可用）")
    if doc.private_key_info is None:
        unknowns.append("私钥与叶证书匹配（私钥不可解析）")
    if device_type is None:
        unknowns.append("设备类型（扩展字段 5.6 缺失）")
    if doc.provisioning is None:
        unknowns.append("Provisioning 扩展语义（缺失/解码失败）")
    unknowns.extend(chain.unknowns[:4])
    unknowns = list(dict.fromkeys(unknowns))

    result: Dict[str, Any] = {
        "id": item_id or f"K{item_index:04d}",
        "index": item_index,
        "mode": mode,
        "mode_label": "本地版" if mode == "local" else "联网版",
        "source": source,
        "format": doc.format,
        "format_display": {
            "android_keybox_xml": "Android keybox XML",
            "pem_keybox": "PEM 密钥包",
            "generic_text": "通用文本密钥",
            "unknown": "未知/不可解析",
        }.get(doc.format, doc.format),
        "encoding": doc.encoding,
        "device_id": doc.device_id,
        "device_id_masked": (doc.device_id[:4] + "…" + doc.device_id[-4:]) if len(doc.device_id) > 10 else doc.device_id,
        "device_hash": device_hash_of(doc),
        "fingerprint_sha256": fingerprint,
        "fingerprint_short": fingerprint[:16],
        "keybox_index": doc.keybox_index,
        "keybox_total": doc.keybox_total,
        "vendor": vendor,
        "device_type": device_type,
        "approval": approval,
        "status": status,
        "date_info": date_info,
        "expiry": date_info["expiry_metrics"],
        "integrity": integrity,
        "reference": reference,
        "usage": usage,
        "chain": chain.summary(),
        "root": root_info,
        "revocation": revocation,
        "security_level": doc.security_level,
        "attestation": doc.attestation_public(),
        "cert_validity": _cert_validity(doc, current),
        "certificates": doc.certs_public(),
        "private_key": doc.public_private_key(),
        "provisioning": doc.provisioning_public(),
        "provisioning_summary": provisioning_summary(doc.provisioning),
        "verified_boot_state": verified_boot_state_info(doc.provisioning),
        "provisioning_fields": _provisioning_fields(doc),
        "xml_meta": doc.xml_meta,
        "parse_errors": doc.parse_errors,
        "warnings": doc.warnings,
        "cert_parse_errors": doc.cert_parse_errors,
        "unknowns": unknowns,
        "anomalies": anomalies,
        "one_line": _one_line(doc, vendor, status, date_info, device_type, approval, mode, revocation),
        "recommendation": {
            "role": "候选/需人工确认",
            "rank": None,
            "reason": status["reason"],
            "eligible_for_ranking": status["key"] == "valid",
        },
        "duplicate": None,
        "same_name_conflict": False,
        "compared_at": current.strftime("%Y-%m-%d %H:%M:%S %z"),
    }
    if mode == "online":
        result["online_deep"] = _online_deep(doc, result, root_info, revocation, mode)
    # Layers are built after top-level fields so they can cite evidence.
    from .layers import build_layers
    result["layers"] = build_layers(doc, result, deep=deep)
    result["layer_count"] = len(result["layers"])
    result["conclusion"] = {
        "status": status["label"],
        "status_key": status["key"],
        "one_line": result["one_line"],
        "reasons": status["evidence"],
        "confidence": status["confidence"],
        "completeness": integrity["label"],
        "usage_fit": usage["fit"],
        "unknowns": unknowns,
        "caveat": usage["caveat"],
    }
    result["_doc"] = doc
    return result


def _provisioning_fields(doc: ParsedDoc) -> List[Dict[str, Any]]:
    prov = _prov_map(doc)
    out: List[Dict[str, Any]] = []
    for key in sorted(prov.keys(), key=lambda x: (len(str(x)), str(x))):
        value = prov[key]
        meaning, basis, confidence = PROVISIONING_FIELD_DOCS.get(str(key),
            ("未公开/未识别字段", "AOSP 未定义，样本中也未出现解释", 0.2))
        if key == "5" and isinstance(value, dict):
            detail = []
            for subkey, subvalue in value.items():
                submeaning = {
                    "1": "供应状态（观察值 APPROVED/NOT_APPROVED）",
                    "2": "64 位十六进制设备/密钥关联哈希（含义未公开）",
                    "6": "设备类型（观察值 PHONE/TABLET）",
                }.get(str(subkey), "未识别的子字段")
                detail.append({
                    "subkey": str(subkey),
                    "value": subvalue,
                    "meaning": submeaning,
                    "basis": "非 AOSP 标准字段；按样本观察，语义需人工确认",
                    "confidence": 0.75 if str(subkey) in ("1", "6") else 0.45,
                })
            out.append({
                "key": str(key),
                "value": value,
                "value_type": "map",
                "meaning": meaning,
                "basis": basis,
                "confidence": confidence,
                "subfields": detail,
            })
        else:
            display = value
            if isinstance(value, str) and len(value) > 96:
                display = value[:64] + "…" + value[-16:]
            out.append({
                "key": str(key),
                "value": display,
                "value_type": type(value).__name__,
                "meaning": meaning,
                "basis": basis,
                "confidence": confidence,
            })
    return out


# ---------------------------------------------------------------------------
# Batch post-processing
# ---------------------------------------------------------------------------


def assign_ids(results: List[Dict[str, Any]]) -> None:
    for i, r in enumerate(results, start=1):
        r["index"] = i
        r["id"] = f"K{i:04d}"
        r["recommendation"]["rank"] = None


def detect_duplicates(results: List[Dict[str, Any]]) -> None:
    raw_first: Dict[str, Dict[str, Any]] = {}
    identity_first: Dict[str, Dict[str, Any]] = {}
    name_map: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in results:
        src_name = r["source"].get("display_name") or r["source"].get("name") or r["id"]
        name_map[src_name].append(r)
    for r in results:
        doc = r.get("_doc")
        if doc is None:
            continue
        raw_hash = sha256_bytes(doc.raw_bytes)
        ident = doc.identity_hash
        if raw_hash in raw_first:
            first = raw_first[raw_hash]
            r["duplicate"] = {
                "type": "内容完全相同",
                "of": first["id"],
                "group": "raw:" + raw_hash[:12],
                "note": "字节级重复；保留第一条参与主备排序",
            }
            r["recommendation"]["eligible_for_ranking"] = False
            r["recommendation"]["role"] = "重复项（不参与主备排序）"
            r["anomalies"].append(f"重复密钥（与 {first['id']} 内容完全相同）")
        else:
            raw_first[raw_hash] = r
        if ident in identity_first and r["duplicate"] is None:
            first = identity_first[ident]
            r["duplicate"] = {
                "type": "同一密钥材料/叶证书",
                "of": first["id"],
                "group": "identity:" + ident[:16],
                "note": "叶证书指纹相同但文件内容不同；可能是重排版/重新打包",
            }
            r["recommendation"]["eligible_for_ranking"] = False
            r["recommendation"]["role"] = "重复项（不参与主备排序）"
            r["anomalies"].append(f"同一密钥材料（与 {first['id']} 叶证书指纹相同）")
        else:
            identity_first.setdefault(ident, r)
        if r["duplicate"]:
            r["unknowns"] = list(dict.fromkeys(r["unknowns"] + ["重复项的独立使用价值（不参与排序）"]))
    for name, items in name_map.items():
        if len(items) > 1 and len({sha256_bytes(x["_doc"].raw_bytes) for x in items if x.get("_doc")}) > 1:
            for r in items:
                r["same_name_conflict"] = True
                r["anomalies"].append(f"同名不同内容：来源名称“{name}”出现 {len(items)} 次")


def _group_key(r: Dict[str, Any]) -> str:
    cat = r["vendor"]["category"]
    dt = r["device_type"] or "UNKNOWN"
    return f"{cat}|{dt}"


def group_and_recommend(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    job_mode = (results[0].get("mode") if results else "local") or "local"
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in results:
        groups[_group_key(r)].append(r)
    group_records: List[Dict[str, Any]] = []
    for gkey, items in groups.items():
        cat, dt = gkey.split("|", 1)
        items.sort(key=lambda r: (
            0 if r["recommendation"].get("eligible_for_ranking") else 1,
            0 if r["status"]["key"] == "valid" else 1,
            -(r["expiry"].get("remaining_days") or 0),
            -r["status"]["confidence"],
            r["id"],
        ))
        eligible = [
            r for r in items
            if r["recommendation"].get("eligible_for_ranking")
            and r["status"]["key"] == "valid"
            and r["approval"] == "APPROVED"
            and r["integrity"].get("complete")
            and (r.get("root") or {}).get("recognized") is True
            and r["usage"].get("phone_ok") is True
            and (r.get("revocation") or {}).get("state") != "revoked"
        ]
        unknown = [
            r for r in items
            if r["status"]["key"] == "unknown"
            and not r.get("duplicate")
        ]
        main = eligible[0] if eligible else None
        backup = eligible[1] if len(eligible) > 1 else None
        if main:
            main["recommendation"].update({
                "role": "主密钥建议",
                "rank": 1,
                "reason": _rank_reason(main, "main"),
            })
        if backup:
            backup["recommendation"].update({
                "role": "备用密钥建议",
                "rank": 2,
                "reason": _rank_reason(backup, "backup"),
            })
        for r in items:
            if r is main or r is backup:
                continue
            if r.get("duplicate"):
                r["recommendation"]["role"] = "重复项（不参与主备排序）"
                r["recommendation"]["rank"] = None
            elif r["status"]["key"] in ("expired", "invalid", "not_started", "format_error"):
                r["recommendation"].update({
                    "role": "不建议",
                    "rank": None,
                    "reason": r["status"]["reason"],
                })
            elif (r.get("revocation") or {}).get("state") == "revoked":
                r["recommendation"].update({
                    "role": "不建议",
                    "rank": None,
                    "reason": "吊销命中为强负面：" + (r.get("revocation") or {}).get("summary", ""),
                })
            elif (r in unknown or not (r.get("root") or {}).get("recognized")
                  or (job_mode == "online" and (
                      (r.get("revocation") or {}).get("state") in ("query_failed", "local_no_cache")
                      or ((r.get("revocation") or {}).get("state") == "cache"
                          and not (r.get("revocation") or {}).get("cache_trusted"))))):
                rev_state = (r.get("revocation") or {}).get("state")
                if job_mode == "online" and rev_state in ("cache", "query_failed", "local_no_cache"):
                    prefix = ("联网吊销使用缓存（可能不是最新），需人工确认；" if rev_state == "cache"
                              else "联网吊销查询失败/未知，需人工确认；")
                elif not (r.get("root") or {}).get("recognized"):
                    prefix = "根类型 Unknown，严格模式不推荐作为主密钥；"
                else:
                    prefix = "本地证据不足或参考冲突："
                r["recommendation"].update({
                    "role": "候选/需人工确认",
                    "rank": None,
                    "reason": prefix + r["status"]["reason"],
                })
            else:
                r["recommendation"].update({
                    "role": "候选/不参与主备",
                    "rank": None,
                    "reason": "未满足手机主密钥的全部静态条件",
                })
        vendor_display = items[0]["vendor"]["display"] if items else "未知"
        caveat = (
            "同一组按“厂商 + 设备类型”聚合；仅当 DeviceID 完全相同时才能确认是同一设备。"
            "跨 DeviceID 的主备建议属于候选排序，使用前请人工确认目标手机。"
        )
        group_records.append({
            "group_id": gkey,
            "vendor_category": cat,
            "vendor_display": vendor_display,
            "device_type": None if dt == "UNKNOWN" else dt,
            "label": f"{vendor_display} / {dt if dt != 'UNKNOWN' else '设备类型未知'}",
            "caveat": caveat,
            "main_id": main["id"] if main else None,
            "backup_id": backup["id"] if backup else None,
            "main": _recommendation_card(main, "主密钥建议") if main else None,
            "backup": _recommendation_card(backup, "备用密钥建议") if backup else None,
            "no_main": main is None,
            "no_main_text": "无可用主密钥" if main is None else None,
            "candidates": [_recommendation_card(r, r["recommendation"]["role"]) for r in items if r is not main and r is not backup][:12],
            "unknown_candidates": [r["id"] for r in unknown],
            "ranked_ids": [r["id"] for r in eligible],
            "count": len(items),
        })
    group_records.sort(key=lambda g: (g["main_id"] is None, g["vendor_display"], g["device_type"] or ""))
    return group_records


def _rank_reason(r: Dict[str, Any], role: str) -> str:
    bits = []
    if r["status"]["key"] == "valid":
        bits.append("本地静态有效")
    if r["approval"] == "APPROVED":
        bits.append("供应状态 APPROVED")
    if r["integrity"].get("complete"):
        bits.append("完整性通过")
    if r["reference"].get("valid_nearest_score"):
        bits.append(f"与有效参考相似度 {r['reference']['valid_nearest_score']:.1f}%")
    if r["expiry"].get("expiry_date"):
        bits.append(f"到期 {r['expiry']['expiry_date']}（{r['expiry'].get('display')}）")
    if r["device_type"] == "PHONE":
        bits.append("设备类型 PHONE")
    rev_state = (r.get("revocation") or {}).get("state")
    if rev_state == "not_revoked":
        bits.append("联网吊销未命中")
    elif rev_state == "cache":
        bits.append("12 小时内官方吊销缓存未命中" if r.get("revocation", {}).get("cache_trusted")
                    else "本地缓存未命中（可能不是最新）")
    elif rev_state == "local_no_cache":
        bits.append("无本地吊销缓存，吊销状态未知")
    if role == "backup":
        bits.insert(0, "在主密钥之后，按剩余有效期与置信度排序")
    return "；".join(bits) + "。"


def _recommendation_card(r: Optional[Dict[str, Any]], role: str) -> Optional[Dict[str, Any]]:
    if r is None:
        return None
    return {
        "id": r["id"],
        "role": role,
        "vendor": r["vendor"]["display"],
        "status": r["status"]["label"],
        "expiry_date": r["expiry"].get("expiry_date"),
        "remaining": r["expiry"].get("display"),
        "integrity": r["integrity"].get("label"),
        "confidence": r["status"]["confidence"],
        "reason": r["recommendation"].get("reason") or r["status"]["reason"],
        "one_line": r["one_line"],
        "risks": r["usage"].get("risks", [])[:4],
    }


def finalize_results(results: List[Dict[str, Any]], docs: Sequence[ParsedDoc],
                     now: Optional[datetime] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, ParsedDoc]]:
    """Assign stable IDs, mark duplicates, rank groups, and detach private docs."""
    current = (now or dates.now_local()).astimezone()
    for r, doc in zip(results, docs):
        if not r.get("_doc"):
            r["_doc"] = doc
    assign_ids(results)
    detect_duplicates(results)
    groups = group_and_recommend(results)
    docs_by_id: Dict[str, ParsedDoc] = {}
    for r in results:
        doc = r.pop("_doc", None)
        if doc is not None:
            docs_by_id[r["id"]] = doc
    return results, groups, docs_by_id


def analyze_batch(docs: Sequence[ParsedDoc], ref_index: Optional[ReferenceIndex],
                  now: Optional[datetime] = None, deep: bool = False,
                  progress=None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, ParsedDoc]]:
    current = (now or dates.now_local()).astimezone()
    results: List[Dict[str, Any]] = []
    for i, doc in enumerate(docs, start=1):
        try:
            result = analyze_document(doc, ref_index, current, item_index=i, deep=deep)
        except Exception as exc:  # noqa: BLE001
            result = _failed_result(doc, i, current, exc)
        results.append(result)
        if progress:
            progress(i, len(docs))
    return finalize_results(results, docs, current)


def _failed_result(doc: ParsedDoc, index: int, now: datetime, exc: Exception) -> Dict[str, Any]:
    return {
        "id": f"K{index:04d}",
        "index": index,
        "source": dict(doc.source),
        "format": doc.format,
        "format_display": "解析失败",
        "encoding": doc.encoding,
        "device_id": doc.device_id,
        "device_id_masked": "",
        "fingerprint_sha256": sha256_bytes(doc.raw_bytes),
        "fingerprint_short": sha256_bytes(doc.raw_bytes)[:16],
        "keybox_index": doc.keybox_index,
        "keybox_total": doc.keybox_total,
        "vendor": {
            "category": "unknown", "display": "未知", "filename_name": "未知",
            "vendor": "未知", "confidence": 0.1, "evidence": ["解析异常，无法识别厂商"],
            "alternatives": [], "market_group": "未知",
            "market_group_note": "解析失败", "field_ext": None,
        },
        "device_type": None,
        "approval": None,
        "status": {"key": "format_error", "label": "格式异常", "tone": "bad",
                   "reason": f"解析异常：{exc}", "confidence": 0.9,
                   "evidence": ["单个任务异常已隔离，未中断批次"], "local_only": True},
        "date_info": {"candidates": [], "adopted_expiry": None,
                      "expiry_metrics": dates.validity_metrics(None, None, now),
                      "rule": dates.EXPIRY_RULE, "notes": []},
        "expiry": dates.validity_metrics(None, None, now),
        "integrity": {"applicable": True, "complete": False, "label": "无法检查",
                      "passed": 0, "failed": 1, "unknown": 0, "total": 1,
                      "checks": [], "hard_failures": [str(exc)], "notes": []},
        "reference": {"available": False, "applicable": False, "summary": "未比对",
                      "nearest_valid": None, "nearest_invalid": None, "valid_fit": {},
                      "invalid_fit": {}, "conflict": False, "exact_matches": [],
                      "valid_nearest_score": 0, "invalid_nearest_score": 0, "notes": []},
        "usage": {"eligible": False, "conditional": False, "fit": "不符合：解析失败",
                  "phone_ok": None, "requirements": [], "passed": 0, "failed": 1,
                  "unknown": 0, "risks": ["解析异常"], "caveat": "解析失败"},
        "chain": {"links": [], "problems": [str(exc)], "unknowns": [], "key_match": None},
        "certificates": [],
        "private_key": None,
        "provisioning": None,
        "provisioning_fields": [],
        "xml_meta": {},
        "parse_errors": list(doc.parse_errors) + [f"分析异常：{exc}"],
        "warnings": list(doc.warnings),
        "cert_parse_errors": list(doc.cert_parse_errors),
        "unknowns": ["解析失败的完整原因"],
        "anomalies": [f"解析异常：{exc}"],
        "one_line": f"格式异常：{exc}",
        "recommendation": {"role": "不建议", "rank": None,
                           "reason": "解析失败", "eligible_for_ranking": False},
        "duplicate": None,
        "same_name_conflict": False,
        "compared_at": now.strftime("%Y-%m-%d %H:%M:%S %z"),
        "layers": [],
        "layer_count": 0,
        "conclusion": {"status": "格式异常", "status_key": "format_error",
                       "one_line": f"格式异常：{exc}", "reasons": [str(exc)],
                       "confidence": 0.9, "completeness": "无法检查",
                       "usage_fit": "不符合", "unknowns": [], "caveat": ""},
    }
