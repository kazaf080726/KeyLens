"""Normalised view of the Android RKP Provisioning Information extension.

The extension is CBOR on the attestation-key certificate (OID
1.3.6.1.4.1.11129.2.1.30).  The AOSP CDDL defines fields 1, 4, 6, 7 and 8.
Fields 3 (manufacturer) and 5 (approval / hash / form factor) are present in
real RKP certificates and are exposed here as observed fields, not as AOSP
requirements.  This module only shapes data; it never contacts the network.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional


REQUIRED_BOOT_STATE = "green"
BOOT_STATE_LABEL = "Verified Boot State"
BOOT_STATE_FIELD = "Provisioning Information map[8]（AOSP CDDL）"


def format_system_patch_level(value: Any) -> Optional[str]:
    """Render AOSP's YYYYMMDD integer as a readable date, without guessing.

    A few vendor certificates use YYYYMM; that is rendered as YYYY-MM.  Any
    other value is returned verbatim so the UI can show that it is non-standard.
    """
    if value is None:
        return None
    text = str(value).strip()
    if re.fullmatch(r"\d{8}", text):
        return f"{text[:4]}-{text[4:6]}-{text[6:8]}"
    if re.fullmatch(r"\d{6}", text):
        return f"{text[:4]}-{text[4:6]}"
    return text or None


def verified_boot_state_info(provisioning: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Classify the provisioning-time Verified Boot state.

    The current strengthened check requires green.  Orange means the source
    device was unlocked when RKP issued the certificate and is a rejection.
    Yellow/red are also non-green and therefore rejections.  A missing or
    unreadable value is unknown (never a silent pass).
    """
    prov = provisioning if isinstance(provisioning, dict) else {}
    raw = prov.get("8")
    state = raw.strip().lower() if isinstance(raw, str) and raw.strip() else None
    if state == "green":
        verdict, label, tone = "pass", "通过", "good"
        reason = "Verified Boot State = green；当前检测通过。"
        meaning = "供应时 Verified Boot 状态为绿色（已锁定且验证通过）。"
    elif state == "orange":
        verdict, label, tone = "fail", "不通过", "bad"
        reason = "Verified Boot State = orange；当前检测不通过（供应时 Bootloader 已解锁）。"
        meaning = "orange = Unverified；AOSP 定义为 Bootloader 已解锁。"
    elif state in ("yellow", "red"):
        verdict, label, tone = "fail", "不通过", "bad"
        reason = f"Verified Boot State = {state}；不是 green，当前检测不通过。"
        meaning = "yellow = 用户自签信任根；red = 验证失败；当前检测要求 green。"
    elif state:
        verdict, label, tone = "unknown", "未知", "unknown"
        reason = f"Verified Boot State = {state}；无法按 green/orange 判定，需人工确认。"
        meaning = "未识别的 Verified Boot 状态字符串。"
    else:
        verdict, label, tone = "unknown", "未提供", "unknown"
        reason = "未提供 Verified Boot State；不能确认通过（当前检测要求 green）。"
        meaning = "Provisioning 扩展字段 8 缺失或不是字符串。"
    return {
        "state": state,
        "raw": raw,
        "verdict": verdict,
        "label": label,
        "tone": tone,
        "reason": reason,
        "meaning": meaning,
        "required": REQUIRED_BOOT_STATE,
        "field": BOOT_STATE_FIELD,
        "note": "记录于 RKP 证书签发时；不等于当前开机状态。",
    }


def provisioning_summary(provisioning: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return the detailed, presentation-ready RKP provisioning fields."""
    prov = provisioning if isinstance(provisioning, dict) else {}
    map5 = prov.get("5") if isinstance(prov.get("5"), dict) else {}
    manufacturer = prov.get("3")
    if not isinstance(manufacturer, str) or not manufacturer.strip():
        manufacturer = None
    hash_value = map5.get("2")
    form_factor = map5.get("6")
    approval = map5.get("1")
    issued = prov.get("1")
    boot = verified_boot_state_info(prov)
    return {
        "present": bool(prov),
        "manufacturer": manufacturer,
        "certs_issued_30d": issued if isinstance(issued, int) and not isinstance(issued, bool) else None,
        "certs_issued_raw": issued,
        "system_patch_level": format_system_patch_level(prov.get("7")),
        "system_patch_level_raw": prov.get("7"),
        "verified_boot_state": boot,
        "form_factor": form_factor if isinstance(form_factor, str) and form_factor else None,
        "verified_boot_hash": hash_value if isinstance(hash_value, str) and hash_value else None,
        "approval": approval if isinstance(approval, str) and approval else None,
        "validated_attested_entity": prov.get("4"),
        "is_lost_device": prov.get("6"),
        "raw_cbor_map": prov,
    }


def boot_state_from_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """Read the boot-state verdict from an analysis result (or older result)."""
    info = result.get("verified_boot_state")
    if isinstance(info, dict) and "verdict" in info:
        return info
    summary = result.get("provisioning_summary")
    if isinstance(summary, dict) and isinstance(summary.get("verified_boot_state"), dict):
        return summary["verified_boot_state"]
    return verified_boot_state_info(result.get("provisioning") or {})


def filename_date(result: Dict[str, Any]) -> tuple[Optional[str], str]:
    """Choose the date shown in the rename pattern.

    The new requested pattern is Vendor-Date-Verified Boot State.  The date is
    the provisioning System Patch Level (map[7]) when present; if a legacy
    certificate has no map[7], use the certificate expiry date rather than
    inventing a date.  Return (YYYY-MM-DD or None, basis).
    """
    summary = result.get("provisioning_summary") or {}
    patch = summary.get("system_patch_level")
    if isinstance(patch, str) and re.fullmatch(r"20\d{2}-\d{2}(?:-\d{2})?", patch):
        return patch, "System Patch Level（Provisioning map[7]）"
    adopted = (result.get("date_info") or {}).get("adopted_expiry") or {}
    date = adopted.get("iso_date") or (result.get("expiry") or {}).get("expiry_date")
    if date and re.fullmatch(r"20\d{2}-\d{2}-\d{2}", str(date)):
        return str(date), "叶证书到期日期（无 map[7] 时回退）"
    return None, "无可用日期"


def filename_boot_state(result: Dict[str, Any]) -> str:
    """Raw state for filenames: green / orange / yellow / red, else 未提供."""
    state = (boot_state_from_result(result) or {}).get("state")
    return str(state) if state else "未提供"


def raw_cbor_text(provisioning: Optional[Dict[str, Any]]) -> str:
    """Pretty JSON rendering of the raw decoded CBOR map."""
    if not provisioning:
        return ""
    return json.dumps(provisioning, ensure_ascii=False, indent=2)
