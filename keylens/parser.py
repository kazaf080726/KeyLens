"""Low-level keybox / PEM / generic-key parsing.

No key material is ever sent over a network.  Private key scalars are parsed
only long enough to prove that the key matches the leaf certificate; the scalar
is not retained or serialized.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import cbor
from .attestation import OID as ATTESTATION_OID, parse_key_description, security_label_from_subject
from .asn1 import (
    ASN1Error,
    CertificateInfo,
    PrivateKeyInfo,
    find_pem_blocks,
    parse_certificate_der,
    parse_private_key_pem,
)

MAX_TEXT_CHARS = 2_000_000
KEYBOX_EXTENSION_OID = "1.3.6.1.4.1.11129.2.1.30"
KEY_DESC_OID = "1.3.6.1.4.1.11129.2.1.17"

VENDOR_ALIASES = {
    "google": "Google",
    "pixel": "Google",
    "oneplus": "OnePlus",
    "one plus": "OnePlus",
    "xiaomi": "Xiaomi",
    "redmi": "Xiaomi",
    "poco": "Xiaomi",
    "nothing": "Nothing",
    "nubia": "nubia",
    "samsung": "Samsung",
    "oppo": "OPPO",
    "vivo": "vivo",
    "honor": "HONOR",
    "huawei": "Huawei",
    "motorola": "Motorola",
    "sony": "Sony",
}


class ParseError(ValueError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def decode_text(data: bytes) -> Tuple[str, str, List[str]]:
    warnings: List[str] = []
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace"), "UTF-8 (BOM)", warnings
    if data.startswith(b"\xff\xfe\x00\x00") or data.startswith(b"\x00\x00\xfe\xff"):
        try:
            return data.decode("utf-32"), "UTF-32", warnings
        except UnicodeDecodeError:
            pass
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16"), "UTF-16", warnings
        except UnicodeDecodeError:
            pass
    for enc in ("utf-8", "gb18030"):
        try:
            return data.decode(enc), enc.upper(), warnings
        except UnicodeDecodeError:
            continue
    warnings.append("文件不是 UTF-8/GB18030，已按 Latin-1 容错解码；非 ASCII 字节可能失真")
    return data.decode("latin-1", "replace"), "Latin-1 (fallback)", warnings


def _declared_xml_encoding(text: str) -> Optional[str]:
    m = re.match(r"\s*<\?xml[^>]*encoding=[\"']([^\"']+)[\"']", text[:300], re.I)
    return m.group(1) if m else None


def reject_dangerous_xml(text: str) -> Optional[str]:
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return "检测到 DTD/ENTITY 声明；为防止 XXE 与实体膨胀攻击，已拒绝解析该 XML"
    return None


def xml_parse(text: str) -> ET.Element:
    danger = reject_dangerous_xml(text)
    if danger:
        raise ParseError(danger)
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ParseError(f"XML 解析失败：{exc}") from exc


def xml_fragment(element: ET.Element) -> str:
    return ET.tostring(element, encoding="unicode")


def xml_attrs(element: ET.Element) -> Dict[str, str]:
    return {localname(k): v for k, v in element.attrib.items()}


def first_child(element: ET.Element, name: str) -> Optional[ET.Element]:
    for child in list(element):
        if localname(child.tag) == name:
            return child
    return None


def descendants(element: ET.Element, name: str) -> List[ET.Element]:
    return [el for el in element.iter() if localname(el.tag) == name]


def element_int(element: Optional[ET.Element]) -> Optional[int]:
    if element is None or element.text is None:
        return None
    try:
        return int(element.text.strip())
    except ValueError:
        return None


def mask_secret(value: str, visible: int = 4) -> str:
    if value is None:
        return ""
    if len(value) <= visible * 2:
        return "•" * max(4, len(value) // 2)
    return value[:visible] + "…" + value[-visible:]


def normalize_vendor(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    raw = str(value).strip()
    low = raw.lower()
    if low in VENDOR_ALIASES:
        return VENDOR_ALIASES[low]
    for key, canonical in VENDOR_ALIASES.items():
        if low == key or low.startswith(key + " ") or low.endswith(" " + key):
            return canonical
    if raw:
        return raw
    return None


@dataclass
class ParsedDoc:
    source: Dict[str, Any]
    raw_text: str
    raw_bytes: bytes
    format: str
    keybox_index: int = 0
    keybox_total: int = 1
    device_id: str = ""
    key_algorithm: str = ""
    private_key_info: Optional[PrivateKeyInfo] = None
    private_key_error: Optional[str] = None
    certs: List[CertificateInfo] = field(default_factory=list)
    cert_parse_errors: List[str] = field(default_factory=list)
    cert_count_declared: Optional[int] = None
    keybox_count_declared: Optional[int] = None
    provisioning_raw: bytes = b""
    provisioning: Optional[Dict[str, Any]] = None
    provisioning_error: Optional[str] = None
    attestation: Optional[Dict[str, Any]] = None
    attestation_error: Optional[str] = None
    security_level: Optional[str] = None
    xml_meta: Dict[str, Any] = field(default_factory=dict)
    parse_errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    keybox_fragment: str = ""
    encoding: str = ""
    source_kind: str = "file"
    generic_analysis: Optional[Dict[str, Any]] = None

    @property
    def leaf(self) -> Optional[CertificateInfo]:
        return self.certs[0] if self.certs else None

    @property
    def cert_fingerprint(self) -> Optional[str]:
        return self.leaf.sha256 if self.leaf else None

    @property
    def identity_hash(self) -> str:
        if self.leaf:
            return "cert:" + self.leaf.sha256
        return "raw:" + sha256_bytes(self.raw_bytes)

    def public_private_key(self) -> Optional[Dict[str, Any]]:
        return self.private_key_info.summary() if self.private_key_info else None

    def cert_public(self, cert: CertificateInfo, index: int) -> Dict[str, Any]:
        exts = []
        for ext in cert.extensions:
            item = {
                "oid": ext["oid"],
                "name": ext["name"],
                "critical": ext["critical"],
                "value_len": len(ext["value"]),
                "value_hex_preview": ext["value"][:96].hex(),
            }
            if ext["oid"] == KEYBOX_EXTENSION_OID:
                item["parsed_cbor"] = self.provisioning if index == 0 else None
            exts.append(item)
        data = cert.summary()
        data["index"] = index
        data["extensions"] = exts
        data["subject_cn"] = cert.subject_cn
        data["issuer_cn"] = cert.issuer_cn
        data["signature_supported"] = cert.signature_supported()
        return data

    def certs_public(self) -> List[Dict[str, Any]]:
        return [self.cert_public(cert, i) for i, cert in enumerate(self.certs)]

    def attestation_public(self) -> Optional[Dict[str, Any]]:
        if not self.attestation and not self.attestation_error:
            return None
        return {
            "present": self.attestation is not None,
            "error": self.attestation_error,
            "security_level": self.security_level,
            "fields": self.attestation,
        }

    def provisioning_public(self) -> Optional[Dict[str, Any]]:
        if not self.provisioning and not self.provisioning_raw:
            return None
        return {
            "raw_length": len(self.provisioning_raw),
            "raw_der_hex": self.provisioning_raw.hex(),
            "raw_der_sha256": hashlib.sha256(self.provisioning_raw).hexdigest(),
            "raw_hex_preview": self.provisioning_raw[:120].hex(),
            "encoding": "DER OCTET STRING → CBOR",
            "map": self.provisioning,
            "error": self.provisioning_error,
        }


def extract_attestation(cert: Optional[CertificateInfo]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if cert is None:
        return None, "没有叶证书，无法读取 attestation 扩展"
    ext = cert.extension(ATTESTATION_OID)
    if ext is None:
        return None, "叶证书没有 KeyDescription/attestation 扩展（OID 1.3.6.1.4.1.11129.2.1.17）"
    try:
        return parse_key_description(ext["value"]), None
    except (ASN1Error, ValueError) as exc:
        return None, f"attestation 扩展解析失败：{exc}"


def extract_provisioning(cert: Optional[CertificateInfo]) -> Tuple[Optional[Dict[str, Any]], bytes, Optional[str]]:
    if cert is None:
        return None, b"", "没有叶证书，无法读取扩展"
    ext = cert.extension(KEYBOX_EXTENSION_OID)
    if ext is None:
        return None, b"", "叶证书没有 Provisioning Information 扩展（OID 1.3.6.1.4.1.11129.2.1.30）"
    raw = ext["value"]
    try:
        obj = cbor.decode_object(raw)
        return obj, raw, None
    except cbor.CBORError as exc:
        return None, raw, f"CBOR 解码失败：{exc}"


def _parse_keybox_element(element: ET.Element, raw_text: str, raw_bytes: bytes,
                          source: Dict[str, Any], keybox_index: int, keybox_total: int,
                          container_errors: Optional[List[str]] = None) -> ParsedDoc:
    attrs = xml_attrs(element)
    device_id = attrs.get("DeviceID", "")
    errors: List[str] = list(container_errors or [])
    warnings: List[str] = []
    key_elements = [c for c in element if localname(c.tag) == "Key"]
    key_el = key_elements[0] if key_elements else None
    key_algorithm = xml_attrs(key_el).get("algorithm", "") if key_el is not None else ""
    if key_el is None:
        errors.append("Keybox 内缺少 <Key> 元素")
    private_key_elements = descendants(element, "PrivateKey")
    cert_elements = descendants(element, "Certificate")
    chain_el = first_child(element, "CertificateChain") if element is not None else None
    cert_count_declared = element_int(first_child(chain_el, "NumberOfCertificates")) if chain_el is not None else None

    private_info = None
    private_error = None
    if private_key_elements:
        private_text = private_key_elements[0].text or ""
        if private_text.strip():
            try:
                private_info = parse_private_key_pem(private_text)
            except (ASN1Error, ValueError) as exc:
                private_error = str(exc)
        else:
            private_error = "PrivateKey 元素为空"
    else:
        private_error = "缺少 PrivateKey 元素"

    certs: List[CertificateInfo] = []
    cert_errors: List[str] = []
    for idx, cert_el in enumerate(cert_elements):
        pem = cert_el.text or ""
        try:
            blocks = find_pem_blocks(pem)
            if not blocks:
                raise ParseError("Certificate 元素中没有 PEM 块")
            block = blocks[0]
            if not block.get("decode_ok"):
                raise ParseError(f"证书 Base64 解码失败：{block.get('decode_error')}")
            certs.append(parse_certificate_der(block["der"]))
        except (ASN1Error, ParseError, ValueError) as exc:
            cert_errors.append(f"第 {idx + 1} 张证书解析失败：{exc}")
    if not cert_elements:
        cert_errors.append("缺少 Certificate 元素")
    if cert_count_declared is not None and len(certs) != cert_count_declared:
        errors.append(f"声明的证书数为 {cert_count_declared}，实际可解析 {len(certs)} 张")

    if len(key_elements) > 1:
        warnings.append(f"发现 {len(key_elements)} 个 <Key>，本次只解析第一个")
    if not device_id:
        errors.append("Keybox 缺少 DeviceID 属性")
    elif not re.fullmatch(r"[0-9a-fA-F]{32}", device_id):
        warnings.append("DeviceID 不是常见的 32 位十六进制格式")
    if certs and device_id and certs[0].subject_cn and device_id.lower() != certs[0].subject_cn.lower():
        warnings.append("DeviceID 与叶证书 CN 不一致（应为同一设备标识，需人工确认）")

    attestation, attestation_error = extract_attestation(certs[0] if certs else None)
    security_level = None
    if attestation is not None:
        security_level = attestation.get("securityLevelFallback") or attestation.get("attestationSecurityLevelLabel")
        if security_level == "Unknown":
            security_level = None
    if not security_level and certs:
        security_level = security_label_from_subject(certs[0].subject)
    provisioning, prov_raw, prov_error = extract_provisioning(certs[0] if certs else None)
    if provisioning is not None:
        for key in provisioning.keys():
            if not re.fullmatch(r"-?\d+", str(key)):
                warnings.append(f"Provisioning 扩展含非整数键：{key!r}")

    fragment = xml_fragment(element)
    xml_meta = {
        "keybox_attributes": attrs,
        "key_algorithm": key_algorithm,
        "private_key_format": xml_attrs(private_key_elements[0]).get("format", "") if private_key_elements else None,
        "certificate_count": len(cert_elements),
        "certificate_count_declared": cert_count_declared,
        "elements": _element_tree_summary(element),
        "provisioning_extension_oid": KEYBOX_EXTENSION_OID,
        "has_key_description_extension": bool(certs and certs[0].extension(KEY_DESC_OID)),
        "attestation_extension_oid": ATTESTATION_OID,
        "security_level": security_level,
        "xml_fragment_length": len(fragment),
    }
    doc = ParsedDoc(
        source=source,
        raw_text=raw_text,
        raw_bytes=raw_bytes,
        format="android_keybox_xml",
        keybox_index=keybox_index,
        keybox_total=keybox_total,
        device_id=device_id,
        key_algorithm=key_algorithm,
        private_key_info=private_info,
        private_key_error=private_error,
        certs=certs,
        cert_parse_errors=cert_errors,
        cert_count_declared=cert_count_declared,
        keybox_count_declared=element_int(first_child(element.getroottree().getroot(), "NumberOfKeyboxes")) if False else None,
        provisioning_raw=prov_raw,
        provisioning=provisioning,
        provisioning_error=prov_error,
        attestation=attestation,
        attestation_error=attestation_error,
        security_level=security_level,
        xml_meta=xml_meta,
        parse_errors=errors,
        warnings=warnings,
        keybox_fragment=fragment,
        encoding="",
    )
    return doc


def _element_tree_summary(root: ET.Element, depth: int = 0) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if depth > 5:
        return out
    for child in list(root):
        name = localname(child.tag)
        text = (child.text or "").strip()
        out.append({
            "name": name,
            "attributes": xml_attrs(child),
            "text_length": len(text),
            "text_preview": (text[:48] + "…") if len(text) > 48 else text,
            "children": _element_tree_summary(child, depth + 1),
        })
    return out


def parse_keyboxes_from_text(text: str, data: bytes, source: Dict[str, Any]) -> Tuple[List[ParsedDoc], List[str]]:
    """Parse an AndroidAttestation document, with per-keybox error isolation."""
    errors: List[str] = []
    root: Optional[ET.Element] = None
    try:
        root = xml_parse(text)
    except ParseError as exc:
        errors.append(str(exc))
        # Attempt recovery by extracting complete <Keybox> blocks.  This helps a
        # batch survive a damaged container without pretending the XML was valid.
        fragments = re.findall(r"<Keybox\b[^>]*>.*?</Keybox>", text, re.S)
        if fragments:
            errors.append(f"容器 XML 损坏，已尝试逐段恢复 {len(fragments)} 个 Keybox")
            docs: List[ParsedDoc] = []
            for i, frag in enumerate(fragments):
                wrapper = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                           f'<AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes>{frag}</AndroidAttestation>')
                try:
                    el = xml_parse(wrapper)
                    kb = descendants(el, "Keybox")[0]
                    docs.append(_parse_keybox_element(kb, frag, frag.encode("utf-8"), source, i,
                                                      len(fragments), errors))
                except Exception as exc2:  # noqa: BLE001
                    errors.append(f"恢复第 {i + 1} 个 Keybox 失败：{exc2}")
            if docs:
                for doc in docs:
                    doc.warnings.extend(errors)
                return docs, errors
        return [], errors

    root_name = localname(root.tag)
    keybox_els: List[ET.Element] = []
    if root_name == "Keybox":
        keybox_els = [root]
    elif root_name == "AndroidAttestation":
        keybox_els = [el for el in list(root) if localname(el.tag) == "Keybox"]
        declared = element_int(first_child(root, "NumberOfKeyboxes"))
        if declared is not None and declared != len(keybox_els):
            errors.append(f"NumberOfKeyboxes 声明为 {declared}，实际发现 {len(keybox_els)} 个 Keybox")
    else:
        # Be permissive: some bundles omit the root wrapper.
        keybox_els = descendants(root, "Keybox")
        if not keybox_els:
            errors.append(f"XML 根元素为 <{root_name}>，未找到 <Keybox>")
            return [], errors

    if not keybox_els:
        errors.append("文档中没有 <Keybox> 元素")
        return [], errors
    if len(keybox_els) > 1:
        errors.append(f"该文件包含 {len(keybox_els)} 个 Keybox，已分别解析；重命名时将拆分输出")
    docs = []
    count = len(keybox_els)
    for i, kb in enumerate(keybox_els):
        # For single-keybox files keep the original whole document in L0/L1/L2.
        raw_for_item = text if count == 1 else xml_fragment(kb)
        bytes_for_item = data if count == 1 else raw_for_item.encode("utf-8")
        try:
            doc = _parse_keybox_element(kb, raw_for_item, bytes_for_item, source, i, count, errors)
            declared_root = element_int(first_child(root, "NumberOfKeyboxes")) if root_name == "AndroidAttestation" else None
            doc.keybox_count_declared = declared_root
            doc.encoding = "UTF-8"
            docs.append(doc)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"第 {i + 1} 个 Keybox 解析异常：{exc}")
            docs.append(make_error_doc(source, text, data, f"Keybox 解析异常：{exc}",
                                       keybox_index=i, total=count,
                                       fragment=xml_fragment(kb)))
    return docs, errors


def _split_pem_bundle(text: str, data: bytes, source: Dict[str, Any]) -> Tuple[List[ParsedDoc], List[str]]:
    """Parse a bundle that contains PEM private key and certificates but no XML."""
    errors: List[str] = []
    blocks = find_pem_blocks(text)
    if not blocks:
        return [], ["没有找到 PEM 块"]
    certs: List[CertificateInfo] = []
    cert_errors: List[str] = []
    for block in blocks:
        if block["label"] == "CERTIFICATE":
            try:
                if not block.get("decode_ok"):
                    raise ParseError(block.get("decode_error", "Base64 解码失败"))
                certs.append(parse_certificate_der(block["der"]))
            except (ASN1Error, ParseError) as exc:
                cert_errors.append(f"证书解析失败：{exc}")
    private_info = None
    private_error = None
    if any(b["label"] in ("EC PRIVATE KEY", "RSA PRIVATE KEY", "PRIVATE KEY") for b in blocks):
        try:
            private_info = parse_private_key_pem(text)
        except (ASN1Error, ValueError) as exc:
            private_error = str(exc)
    else:
        private_error = "PEM 包中没有 EC/RSA/PRIVATE KEY 块"

    device_id = certs[0].subject_cn if certs else ""
    attestation, attestation_error = extract_attestation(certs[0] if certs else None)
    security_level = None
    if attestation is not None:
        security_level = attestation.get("securityLevelFallback") or attestation.get("attestationSecurityLevelLabel")
        if security_level == "Unknown":
            security_level = None
    if not security_level and certs:
        security_level = security_label_from_subject(certs[0].subject)
    provisioning, prov_raw, prov_error = extract_provisioning(certs[0] if certs else None)
    meta = {
        "pem_blocks": [
            {
                "label": b["label"],
                "position": [b["start"], b["end"]],
                "decoded_length": b.get("decoded_length", 0),
                "decode_ok": b.get("decode_ok", False),
                "sha256": sha256_bytes(b.get("der") or b""),
            }
            for b in blocks
        ],
        "certificate_count": len(certs),
        "key_algorithm": "ecdsa" if private_info else None,
    }
    doc = ParsedDoc(
        source=source,
        raw_text=text,
        raw_bytes=data,
        format="pem_keybox",
        keybox_index=0,
        keybox_total=1,
        device_id=device_id,
        key_algorithm="ecdsa" if private_info else "",
        private_key_info=private_info,
        private_key_error=private_error,
        certs=certs,
        cert_parse_errors=cert_errors,
        cert_count_declared=None,
        keybox_count_declared=None,
        provisioning_raw=prov_raw,
        provisioning=provisioning,
        provisioning_error=prov_error,
        attestation=attestation,
        attestation_error=attestation_error,
        security_level=security_level,
        xml_meta=meta,
        parse_errors=errors,
        warnings=[],
        keybox_fragment=text,
        encoding="UTF-8",
        source_kind=source.get("kind", "file"),
    )
    return [doc], errors


def make_error_doc(source: Dict[str, Any], text: str, data: bytes, message: str,
                   *, keybox_index: int = 0, total: int = 1,
                   fragment: str = "") -> ParsedDoc:
    return ParsedDoc(
        source=source,
        raw_text=text,
        raw_bytes=data,
        format="unknown",
        keybox_index=keybox_index,
        keybox_total=total,
        parse_errors=[message],
        keybox_fragment=fragment or text,
        encoding="UTF-8",
        source_kind=source.get("kind", "file"),
    )


def parse_payload(data: bytes, source: Dict[str, Any]) -> Tuple[List[ParsedDoc], List[str]]:
    """Parse one uploaded/pasted payload into one or more documents.

    Individual bad keyboxes become error documents; exceptions are contained by
    the batch pipeline as well.
    """
    if data is None:
        return [], ["输入为空"]
    if len(data) > MAX_TEXT_CHARS * 4:
        return [], [f"输入过大：{len(data)} 字节，超过安全上限"]
    text, encoding, warnings = decode_text(data)
    if len(text) > MAX_TEXT_CHARS:
        return [], [f"文本超过 {MAX_TEXT_CHARS} 字符安全上限"]
    source = dict(source or {})
    source.setdefault("kind", "file")
    stripped = text.lstrip("\ufeff \t\r\n")
    if re.search(r"<AndroidAttestation\b|<Keybox\b", stripped, re.I):
        docs, errors = parse_keyboxes_from_text(text, data, source)
        for doc in docs:
            doc.encoding = encoding
            doc.warnings.extend(warnings)
        if not docs and errors:
            # Keep a traceable result item even when the container cannot be
            # parsed.  A single malformed file must not disappear from the batch
            # report/mapping.
            err_doc = make_error_doc(source, text, data, "；".join(str(e) for e in errors[:3]))
            err_doc.encoding = encoding
            err_doc.warnings.extend(warnings)
            docs = [err_doc]
        return docs, errors
    if re.search(r"-----BEGIN (?:EC PRIVATE KEY|PRIVATE KEY|CERTIFICATE)-----", text):
        docs, errors = _split_pem_bundle(text, data, source)
        for doc in docs:
            doc.warnings.extend(warnings)
        return docs, errors
    return [make_generic_doc(text, data, source, warnings)], []


def make_generic_doc(text: str, data: bytes, source: Dict[str, Any],
                     warnings: Optional[List[str]] = None) -> ParsedDoc:
    lines = text.splitlines()
    delimiters = {ch: text.count(ch) for ch in "-_.:/|@#+= \t"}
    delimiters = {k: v for k, v in delimiters.items() if v}
    segments = [s for s in re.split(r"[-_.:/|@#+=\s]+", text.strip()) if s]
    token_lengths = [len(s) for s in segments]
    hints = []
    low = text.lower()
    for token in ("google one", "googleone", "google", "oneplus", "one-plus", "one_plus", "one plus", "xiaomi", "redmi", "pixel"):
        if token in low:
            hints.append({"token": token, "position": low.find(token)})
    analysis = {
        "kind": "generic_text",
        "lines": len(lines),
        "line_lengths": [len(x) for x in lines[:100]],
        "delimiters": delimiters,
        "segments": [{"index": i + 1, "value": s[:80], "length": len(s),
                      "token_shape": _token_shape(s)} for i, s in enumerate(segments[:40])],
        "token_lengths": {"count": len(token_lengths), "min": min(token_lengths) if token_lengths else 0,
                          "max": max(token_lengths) if token_lengths else 0,
                          "average": round(sum(token_lengths) / len(token_lengths), 2) if token_lengths else 0},
        "vendor_hints": hints,
        "starts_with": text[:24],
        "ends_with": text[-24:],
    }
    return ParsedDoc(
        source=source,
        raw_text=text,
        raw_bytes=data,
        format="generic_text",
        keybox_index=0,
        keybox_total=1,
        device_id="",
        key_algorithm="",
        private_key_info=None,
        private_key_error=None,
        certs=[],
        cert_parse_errors=[],
        cert_count_declared=None,
        keybox_count_declared=None,
        provisioning_raw=b"",
        provisioning=None,
        provisioning_error=None,
        xml_meta={},
        parse_errors=[],
        warnings=warnings or [],
        keybox_fragment=text,
        encoding="UTF-8",
        source_kind=source.get("kind", "file"),
        generic_analysis=analysis,
    )


def _token_shape(token: str) -> str:
    if re.fullmatch(r"[0-9]+", token):
        return "纯数字"
    if re.fullmatch(r"[0-9a-fA-F]+", token):
        return "十六进制字符集"
    if re.fullmatch(r"[A-Za-z0-9+/=_-]+", token):
        return "Base64/URL 安全字符集"
    if re.fullmatch(r"[A-Za-z]+", token):
        return "纯字母"
    return "混合/其他"


def split_pasted_text(text: str) -> List[Tuple[str, str]]:
    """Split a pasted blob into logical key entries.

    XML docs stay whole (they may contain multiple Keyboxes).  PEM blocks stay
    whole.  Otherwise blank-line groups are preferred, then non-empty lines.
    """
    if not text.strip():
        return []
    if re.search(r"<AndroidAttestation\b|<Keybox\b", text, re.I):
        # Separate multiple XML documents if present; each is kept intact.
        starts = [m.start() for m in re.finditer(r"<\?xml\b|<AndroidAttestation\b", text, re.I)]
        if len(starts) > 1:
            starts = sorted(set(starts))
            parts = []
            for i, s in enumerate(starts):
                e = starts[i + 1] if i + 1 < len(starts) else len(text)
                chunk = text[s:e].strip()
                if chunk:
                    parts.append(chunk)
            return [(f"粘贴-XML-{i+1}", p) for i, p in enumerate(parts)]
        return [("粘贴-XML-1", text.strip())]
    if "-----BEGIN" in text and "-----END" in text:
        blocks = []
        positions = [(m.start(), m.end()) for m in re.finditer(
            r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", text, re.S)]
        if positions:
            for i, (s, e) in enumerate(positions):
                blocks.append(f"粘贴-PEM-{i+1}")
            return list(zip(blocks, [text[s:e] for s, e in positions]))
    groups = re.split(r"\n\s*\n", text.strip())
    groups = [g.strip() for g in groups if g.strip()]
    if len(groups) > 1:
        return [(f"粘贴-{i+1}", g) for i, g in enumerate(groups)]
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) > 1:
        return [(f"粘贴-行-{i+1}", ln) for i, ln in enumerate(lines)]
    return [("粘贴-1", text.strip())]
