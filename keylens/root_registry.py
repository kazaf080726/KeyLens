"""Built-in attestation root public-key identifiers.

Only SHA-256 SPKI fingerprints are stored.  No private key or certificate body is
embedded.  Official roots are from Google's published attestation root endpoint;
the AOSP test/Knox entries are community-provided public keys and are marked as
such, never as official production trust anchors.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional

# Retrieved/compared 2026-12 from:
# https://android.googleapis.com/attestation/root
# and the community keybox-tools public key set.  A fingerprint only identifies
# a public key; it is not a statement about current revocation.
ROOTS: List[Dict[str, Any]] = [
    {
        "id": "google_hw_rsa",
        "category": "Google",
        "label": "Google Hardware Attestation Root (RSA)",
        "key_type": "RSA",
        "key_bits": 4096,
        "spki_sha256": "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
        "trust_level": "official",
        "source": "Google 官方 attestation/root 端点（内置公钥指纹）",
        "note": "官方 Google 硬件证明根；RSA 4096。",
    },
    {
        "id": "aosp_ec_prod",
        "category": "AOSP EC",
        "label": "Google / AOSP EC Root（Key Attestation CA1, P-384）",
        "key_type": "EC",
        "key_curve": "P-384",
        "spki_sha256": "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
        "trust_level": "official",
        "source": "Google 官方 attestation/root 端点（内置公钥指纹）",
        "note": "官方 P-384 EC 根，也是本地参考库的根证书。",
    },
    {
        "id": "aosp_ec_test",
        "category": "AOSP EC",
        "label": "AOSP EC Root（P-256，社区/测试公钥）",
        "key_type": "EC",
        "key_curve": "P-256",
        "spki_sha256": "d5100c7942ef2e8310dc30ef82729680cf48d690735c3f68179a33c7c370f286",
        "trust_level": "community",
        "source": "社区 keybox-tools 公开公钥；非 Google 官方生产根",
        "note": "仅作为模板/测试根识别，不等同于 Google 生产信任锚。",
    },
    {
        "id": "aosp_rsa_test",
        "category": "AOSP RSA",
        "label": "AOSP RSA Root（1024-bit，社区/测试公钥）",
        "key_type": "RSA",
        "key_bits": 1024,
        "spki_sha256": "f2c4746f545946c100e72297f8f946344d7052f03a2f694221f9c893b0e6f711",
        "trust_level": "community",
        "source": "社区 keybox-tools 公开公钥；非 Google 官方生产根",
        "note": "仅作为 AOSP 测试/模板根识别，密钥长度偏短，不推荐生产使用。",
    },
    {
        "id": "knox",
        "category": "Knox",
        "label": "Samsung Knox Root（社区公开公钥）",
        "key_type": "EC",
        "key_curve": "P-384",
        "spki_sha256": "6b15a74d196a6453ecc359797e37e9f3385b6190f8ce7b28100aa881b96725d8",
        "trust_level": "community",
        "source": "社区 keybox-tools 公开公钥；非三星官方文档直接提供的指纹",
        "note": "Knox 识别只作参考；需要三星官方信任链时请人工核对。",
    },
]


def identify_root(cert) -> Dict[str, Any]:
    """Match a parsed root certificate's SPKI fingerprint against the registry."""
    if cert is None:
        return {
            "recognized": False, "category": "Unknown", "label": "Unknown",
            "trust_level": "unknown", "matched_by": None,
            "spki_sha256": None, "note": "没有根证书",
        }
    spki = hashlib.sha256(cert.spki_der).hexdigest()
    for entry in ROOTS:
        if entry["spki_sha256"] == spki:
            return {
                **{k: v for k, v in entry.items() if k != "spki_sha256"},
                "recognized": True,
                "matched_by": "SPKI-SHA256 精确匹配",
                "spki_sha256": spki,
            }
    subject = (cert.subject_text or "").lower()
    hint = None
    if "knox" in subject or "samsung" in subject:
        hint = "Knox 可疑：Subject 含 Knox/Samsung，但公钥未命中内置指纹"
    elif "google" in subject:
        hint = "Google 可疑：Subject 含 Google，但公钥未命中内置指纹"
    return {
        "recognized": False,
        "category": "Unknown",
        "label": "Unknown",
        "trust_level": "unknown",
        "matched_by": None,
        "spki_sha256": spki,
        "note": hint or "根公钥不在内置 Google/AOSP/Knox 指纹集合中",
        "subject": cert.subject_text,
        "key_type": "RSA" if cert.rsa_n else ("EC" if cert.public_point else "Unknown"),
    }
