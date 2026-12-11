"""Read-only Android KeyDescription (attestation) extension parser.

The parser is intentionally conservative: it only decodes ASN.1 into primitive
values and presents evidence.  It never executes data from the certificate.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional

from .asn1 import ASN1Error, TLV, as_int, as_octets, oid_to_str, read_tlv

OID = "1.3.6.1.4.1.11129.2.1.17"

SECURITY_LEVELS = {0: "Software", 1: "TEE", 2: "StrongBox"}
PURPOSES = {0: "ENCRYPT", 1: "DECRYPT", 2: "SIGN", 3: "VERIFY",
            4: "DERIVE_KEY", 5: "WRAP_KEY", 6: "AGREE_KEY", 7: "ATTEST_KEY"}
ALGORITHMS = {
    1: "RSA", 2: "EC", 3: "AES", 4: "HMAC", 5: "3DES", 6: "AES-GCM",
    7: "AES-CBC", 8: "AES-CTR", 9: "AES-ECB", 10: "AES-CMAC",
    11: "AES-GCM", 12: "AES-CCM", 13: "AES-CBC", 14: "AES-CTR",
    15: "AES-ECB", 16: "AES-CMAC", 17: "AES-GCM", 18: "AES-CCM",
}
DIGESTS = {0: "NONE", 1: "MD5", 2: "SHA1", 3: "SHA224", 4: "SHA256",
           5: "SHA384", 6: "SHA512"}
EC_CURVES = {0: "NONE", 1: "P-224", 2: "P-256", 3: "P-384", 4: "P-521"}
PADDINGS = {1: "NONE", 2: "RSA-OAEP", 3: "RSA-PKCS1", 4: "RSA-PSS",
            5: "PKCS7", 6: "ISO9796", 7: "X9.31", 8: "OAEP"}


def _children(data: bytes) -> List[TLV]:
    out = []
    pos = 0
    while pos < len(data):
        tlv, pos = read_tlv(data, pos)
        out.append(tlv)
        if len(out) > 512:
            raise ASN1Error("attestation 扩展字段数量异常")
    return out


def _inner(tlv: TLV) -> Optional[TLV]:
    if tlv.constructed and tlv.content:
        kids = _children(tlv.content)
        return kids[0] if kids else None
    return tlv


def _int_or_none(tlv: Optional[TLV]) -> Optional[int]:
    if tlv is None:
        return None
    try:
        if tlv.tag_class == 0 and tlv.tag_number == 10:  # ENUMERATED
            return int.from_bytes(tlv.content, "big", signed=False)
        return as_int(tlv)
    except ASN1Error:
        return None


def _decode_set_ints(value: bytes) -> List[Dict[str, Any]]:
    try:
        items = _children(value)
        out = []
        # Some encoders wrap the SET in a constructed context tag.
        if len(items) == 1 and items[0].constructed and items[0].tag_number == 17:
            items = _children(items[0].content)
        for item in items:
            n = _int_or_none(item)
            if n is not None:
                out.append({"value": n, "label": PURPOSES.get(n, f"UNKNOWN({n})")})
        return out
    except ASN1Error:
        return []


def _decode_int_set(value: bytes, labels: Dict[int, str]) -> List[Dict[str, Any]]:
    try:
        items = _children(value)
        if len(items) == 1 and items[0].constructed and items[0].tag_number == 17:
            items = _children(items[0].content)
        out = []
        for item in items:
            n = _int_or_none(item)
            if n is not None:
                out.append({"value": n, "label": labels.get(n, f"UNKNOWN({n})")})
        return out
    except ASN1Error:
        return []


def _decode_root_of_trust(tlv: TLV) -> Optional[Dict[str, Any]]:
    try:
        inner = _inner(tlv)
        if inner is None or not inner.constructed:
            return None
        items = _children(inner.content)
        if len(items) < 3:
            return None
        verified_boot_key = as_octets(items[0])
        device_locked = bool(items[1].content and items[1].content[0])
        boot_state = _int_or_none(items[2])
        boot_hash = as_octets(items[3]) if len(items) > 3 and items[3].tag_number == 4 else b""
        state_label = {0: "Verified", 1: "SelfSigned", 2: "Unverified", 3: "Failed"}.get(
            boot_state if boot_state is not None else -1, "Unknown")
        return {
            "deviceLocked": device_locked,
            "deviceLockedLabel": "已锁定" if device_locked else "未锁定",
            "verifiedBootState": boot_state,
            "verifiedBootStateLabel": state_label,
            "verifiedBootKeyLen": len(verified_boot_key),
            "verifiedBootKeySha256": hashlib.sha256(verified_boot_key).hexdigest() if verified_boot_key else None,
            "verifiedBootHashLen": len(boot_hash),
            "verifiedBootHash": boot_hash.hex() if boot_hash else None,
        }
    except (ASN1Error, ValueError):
        return None


def _decode_auth_list(tlv: TLV) -> Dict[str, Any]:
    out: Dict[str, Any] = {"fields": []}
    try:
        if not tlv.constructed:
            return out
        for field in _children(tlv.content):
            tag = field.tag_number
            raw = field.content
            entry: Dict[str, Any] = {"tag": tag}
            if tag == 1:
                entry.update({"name": "purpose", "values": _decode_set_ints(field.content if field.constructed else raw)})
            elif tag == 2:
                n = _int_or_none(_inner(field))
                entry.update({"name": "algorithm", "value": n, "label": ALGORITHMS.get(n, f"UNKNOWN({n})") if n is not None else "Unknown"})
            elif tag == 3:
                n = _int_or_none(_inner(field))
                entry.update({"name": "keySize", "value": n})
            elif tag == 5:
                entry.update({"name": "digest", "values": _decode_int_set(field.content if field.constructed else raw, DIGESTS)})
            elif tag == 6:
                entry.update({"name": "padding", "values": _decode_int_set(field.content if field.constructed else raw, PADDINGS)})
            elif tag == 10:
                entry.update({"name": "rsaPublicExponent", "value": _int_or_none(_inner(field))})
            elif tag == 11:
                n = _int_or_none(_inner(field))
                entry.update({"name": "ecCurve", "value": n, "label": EC_CURVES.get(n, f"UNKNOWN({n})") if n is not None else "Unknown"})
            elif tag == 704:
                entry.update({"name": "rootOfTrust", "value": _decode_root_of_trust(field)})
                if entry.get("value"):
                    out["root_of_trust"] = entry["value"]
            elif tag in (705, 706, 718, 719):
                labels = {705: "osVersion", 706: "osPatchLevel", 718: "vendorPatchLevel", 719: "bootPatchLevel"}
                n = _int_or_none(_inner(field))
                entry.update({"name": labels[tag], "value": n,
                              "iso_patch": _patch_date(n) if tag in (706, 718, 719) else None})
            elif tag == 709:
                inner = _inner(field)
                b = inner.content if inner is not None and inner.tag_number == 4 else raw
                entry.update({"name": "attestationApplicationId", "len": len(b),
                              "hex_preview": b[:96].hex(), "sha256": hashlib.sha256(b).hexdigest()})
            elif tag == 710:
                entry.update({"name": "brand", "value": _string(inner)})
            elif tag == 711:
                entry.update({"name": "device", "value": _string(inner)})
            elif tag == 712:
                entry.update({"name": "product", "value": _string(inner)})
            elif tag == 716:
                entry.update({"name": "manufacturer", "value": _string(inner)})
            elif tag == 717:
                entry.update({"name": "model", "value": _string(inner)})
            elif tag == 720:
                entry.update({"name": "deviceUniqueAttestation", "value": True})
            else:
                entry.update({"name": f"unknown-tag-{tag}", "len": len(field.raw),
                              "hex_preview": field.raw[:64].hex()})
            out["fields"].append(entry)
    except ASN1Error as exc:
        out["error"] = str(exc)
    return out


def _string(tlv: Optional[TLV]) -> Optional[str]:
    if tlv is None:
        return None
    try:
        return tlv.content.decode("utf-8", "replace")
    except Exception:
        return tlv.content.hex()


def _patch_date(n: Optional[int]) -> Optional[str]:
    if not n:
        return None
    s = str(n)
    if len(s) == 8:
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}"
    return None


def parse_key_description(der: bytes) -> Dict[str, Any]:
    outer, _ = read_tlv(der, 0)
    if outer.tag_class != 0 or outer.tag_number != 16:
        raise ASN1Error("KeyDescription 外层不是 SEQUENCE")
    items = _children(outer.content)
    result: Dict[str, Any] = {"fields": []}
    idx = 0
    # Six scalar fields followed by softwareEnforced / teeEnforced SEQ.
    scalar_names = ["attestationVersion", "attestationSecurityLevel",
                    "keymasterVersion", "keymasterSecurityLevel",
                    "attestationChallenge", "uniqueId"]
    for name in scalar_names:
        if idx >= len(items):
            break
        tlv = items[idx]
        if name in ("attestationVersion", "keymasterVersion"):
            result[name] = _int_or_none(tlv)
        elif name in ("attestationSecurityLevel", "keymasterSecurityLevel"):
            val = _int_or_none(tlv)
            result[name] = val
            result[name + "Label"] = SECURITY_LEVELS.get(val, "Unknown") if val is not None else "Unknown"
        else:
            try:
                b = as_octets(tlv)
                result[name] = {
                    "len": len(b),
                    "sha256": hashlib.sha256(b).hexdigest(),
                    "preview": b[:24].hex() + ("…" if len(b) > 24 else ""),
                }
            except ASN1Error:
                result[name] = {"error": "不是 OCTET STRING"}
        result["fields"].append({"name": name, "value": result.get(name)})
        idx += 1
    auth_names = ["softwareEnforced", "teeEnforced"]
    auths = []
    for name in auth_names:
        if idx < len(items):
            auth = _decode_auth_list(items[idx])
            auth["name"] = name
            result[name] = auth
            auths.append(auth)
            result["fields"].append({"name": name, "tags": [f.get("name") for f in auth.get("fields", [])]})
            idx += 1
    # Convenient flattened RootOfTrust (usually TEE-enforced).
    root = None
    for auth in auths:
        if auth.get("root_of_trust"):
            root = auth["root_of_trust"]
            break
    result["rootOfTrust"] = root
    result["securityLevelFallback"] = result.get("attestationSecurityLevelLabel") or "Unknown"
    return result


def security_label_from_subject(subject_attrs) -> Optional[str]:
    for attr in subject_attrs or []:
        if attr.get("oid") in ("2.5.4.10", "2.5.4.11", "2.5.4.3"):
            v = (attr.get("value") or "").lower()
            if "strongbox" in v:
                return "StrongBox"
            if v == "tee" or "trusted environment" in v or "trustedexecutionenvironment" in v:
                return "TEE"
    return None
