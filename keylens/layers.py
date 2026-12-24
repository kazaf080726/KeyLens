"""Build the L0-L10 explainable layer report.

The UI renders these structures generically.  Summary mode keeps only compact
facts/tables; deep mode adds character, byte, bit and field rows for the
selected key.  Sensitive private-key bodies are masked at equal length so all
position/length evidence remains accurate without revealing the scalar.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote

from . import dates
from .parser import ParsedDoc
from .asn1 import find_pem_blocks

LAYER_TITLES = [
    ("L0", "原始层", "原始密钥的全貌"),
    ("L1", "字符层", "逐字符、码点与异常字符"),
    ("L2", "字节层", "UTF-8 字节与十六进制"),
    ("L3", "编码层", "Base64、Hex、URL、CBOR 等"),
    ("L4", "分段/字段层", "每一段是什么"),
    ("L5", "校验层", "私钥、证书链与完整性"),
    ("L6", "位级/模式层", "熵、位模式与重复"),
    ("L7", "厂商指纹层", "Google / OnePlus / 小米 / 其他"),
    ("L8", "日期候选层", "哪个日期才是到期日"),
    ("L9", "参考比对层", "与有效/无效参考的相似度"),
    ("L10", "结论层", "一句话结论与证据链"),
]


def _prov_map(doc: ParsedDoc) -> dict:
    return doc.provisioning or {}


def _confidence_label(value: float) -> str:
    if value >= 0.85:
        return "高"
    if value >= 0.6:
        return "中"
    return "低"


def _tone_for_status(status: str) -> str:
    return {
        "valid": "good",
        "invalid": "bad",
        "expired": "warn",
        "not_started": "info",
        "format_error": "bad",
        "unknown": "unknown",
        "revoked": "bad",
    }.get(status, "unknown")


def _preview(value: Any, limit: int = 120) -> str:
    s = "" if value is None else str(value)
    s = s.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    return s if len(s) <= limit else s[:limit] + "…"


def sensitive_spans(text: str) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    for m in re.finditer(
        r"(-----BEGIN (?:EC |RSA )?PRIVATE KEY-----)(.*?)(-----END (?:EC |RSA )?PRIVATE KEY-----)",
        text, re.S,
    ):
        start = m.start(2)
        end = m.end(2)
        if end > start:
            spans.append((start, end))
    return spans


def mask_sensitive_text(text: str) -> str:
    """Replace private-key body characters with same-length '*'."""
    if not text:
        return ""
    chars = list(text)
    for start, end in sensitive_spans(text):
        for i in range(start, end):
            if chars[i] not in "\r\n":
                chars[i] = "*"
    return "".join(chars)


def _masked_bytes(text: str) -> bytes:
    return mask_sensitive_text(text).encode("utf-8", "replace")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _longest_run(data: bytes) -> Tuple[int, Optional[int]]:
    if not data:
        return 0, None
    best = 1
    best_byte = data[0]
    current = 1
    for a, b in zip(data, data[1:]):
        if a == b:
            current += 1
            if current > best:
                best = current
                best_byte = a
        else:
            current = 1
    return best, best_byte


def _repeat_patterns(data: bytes, size: int = 4, limit: int = 5) -> List[Dict[str, Any]]:
    counts = Counter(data[i:i + size] for i in range(0, max(0, len(data) - size + 1), size))
    repeated = [(chunk, n) for chunk, n in counts.items() if n >= 2]
    repeated.sort(key=lambda x: (-x[1], x[0]))
    return [{"hex": chunk.hex(), "count": n, "size": size} for chunk, n in repeated[:limit]]


def _periodicity(data: bytes, max_period: int = 32) -> Dict[str, Any]:
    sample = data[:4096]
    best = {"period": None, "match": 0.0}
    for period in range(1, min(max_period, max(1, len(sample) // 2)) + 1):
        matches = sum(1 for i in range(len(sample) - period) if sample[i] == sample[i + period])
        total = max(1, len(sample) - period)
        ratio = matches / total
        if ratio > best["match"]:
            best = {"period": period, "match": round(ratio, 3)}
    return best


def _flatten_elements(elements: Sequence[Dict[str, Any]], prefix: str = "") -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for el in elements:
        name = el.get("name", "?")
        path = f"{prefix}/{name}" if prefix else f"/{name}"
        rows.append({
            "path": path,
            "name": name,
            "attributes": el.get("attributes") or {},
            "text_length": el.get("text_length", 0),
            "text_preview": el.get("text_preview", ""),
        })
        rows.extend(_flatten_elements(el.get("children") or [], path))
    return rows


def _layer(layer_id: str, title: str, subtitle: str, confidence: float, explain: str,
           facts: Sequence[Dict[str, Any]] = (),
           tables: Sequence[Dict[str, Any]] = (), unknowns: Sequence[str] = (),
           tone: str = "info", deep: Optional[Dict[str, Any]] = None,
           summary: Optional[str] = None) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "id": layer_id,
        "title": title,
        "subtitle": subtitle,
        "explain": explain,
        "confidence": round(confidence, 2),
        "confidence_label": _confidence_label(confidence),
        "summary": summary or explain,
        "facts": list(facts),
        "tables": list(tables),
        "unknowns": list(unknowns),
        "tone": tone,
    }
    if deep is not None:
        data["deep"] = deep
    return data


def _attestation_rows(att) -> List[List[Any]]:
    if not att:
        return [["不可获取", "没有 attestation 扩展"]]
    if not att.get("present"):
        return [["不可获取", att.get("error") or "没有 attestation 扩展"]]
    f = att.get("fields") or {}
    rows = [
        ["securityLevel", f.get("attestationSecurityLevelLabel")],
        ["attestationVersion", f.get("attestationVersion")],
        ["keymasterVersion", f.get("keymasterVersion")],
        ["attestationChallenge", f.get("attestationChallenge")],
        ["uniqueId", f.get("uniqueId")],
        ["rootOfTrust", f.get("rootOfTrust")],
    ]
    for name in ("softwareEnforced", "teeEnforced"):
        auth = f.get(name) or {}
        for item in (auth.get("fields") or [])[:20]:
            rows.append([f"{name}.{item.get('name')}", item.get("value", item.get("values", item.get("label", item.get("hex_preview", ""))))])
    return rows


def build_layers(doc: ParsedDoc, result: Dict[str, Any], *, deep: bool = False) -> List[Dict[str, Any]]:
    layers: List[Dict[str, Any]] = []
    raw = doc.raw_text or ""
    masked = mask_sensitive_text(raw)
    masked_b = masked.encode("utf-8", "replace")
    status = result.get("status", {})
    status_key = status.get("key", "unknown")
    tone = _tone_for_status(status_key)
    vendor = result.get("vendor", {})
    date_info = result.get("date_info", {})
    metrics = date_info.get("expiry_metrics", {})
    integrity = result.get("integrity", {})
    reference = result.get("reference", {})
    approval = result.get("approval")
    device_type = result.get("device_type")
    prov = _prov_map(doc)

    # ------------------------------------------------------------------ L0
    lines = raw.splitlines()
    separators = {ch: raw.count(ch) for ch in "\n\r\t -_.:/|,;=+" if raw.count(ch)}
    prefix = masked[:16]
    suffix = masked[-16:]
    seg_count = 0
    if doc.format == "android_keybox_xml":
        seg_count = len(re.findall(r"<Keybox\b", raw, re.I))
    elif doc.format == "pem_keybox":
        seg_count = len(re.findall(r"-----BEGIN ", raw))
    else:
        seg_count = len([x for x in re.split(r"[-_.:/|,;=+\s]+", raw.strip()) if x])
    facts0 = [
        {"label": "来源", "value": result["source"].get("display_name") or result["source"].get("name") or "粘贴内容",
         "note": result["source"].get("path") or "未保存路径"},
        {"label": "识别格式", "value": result.get("format_display", doc.format)},
        {"label": "原始长度", "value": f"{len(raw):,} 字符 / {len(doc.raw_bytes):,} 字节"},
        {"label": "行数 / 段数", "value": f"{len(lines):,} 行 / {seg_count:,} 段"},
        {"label": "前后缀", "value": f"{prefix or '（空）'} … {suffix or '（空）'}"},
        {"label": "分隔符", "value": "，".join(f"{repr(k)}×{v}" for k, v in sorted(separators.items(), key=lambda x: -x[1])[:8]) or "无"},
        {"label": "SHA-256", "value": hashlib.sha256(doc.raw_bytes).hexdigest()},
        {"label": "脱敏", "value": "私钥正文已等长脱敏", "note": "长度、位置、结构保持不变；原始文件仍在本地"},
    ]
    if result.get("duplicate"):
        facts0.append({"label": "重复标记", "value": result["duplicate"].get("type", "重复"),
                       "note": f"与 {result['duplicate'].get('of')} 重复", "tone": "warn"})
    layers.append(_layer(
        "L0", *LAYER_TITLES[0][1:], 0.99,
        "这是输入的整体“身份证”：多长、什么格式、有没有明显分隔和重复。",
        facts=facts0, tone="info",
        deep={
            "raw_masked": masked[:200_000],
            "raw_truncated": len(masked) > 200_000,
            "line_lengths": [len(x) for x in lines[:200]],
            "separator_rows": [{"char": repr(k), "count": v} for k, v in sorted(separators.items(), key=lambda x: -x[1])],
        } if deep else None,
        unknowns=[] if raw else ["输入为空"],
    ))

    # ------------------------------------------------------------------ L1
    chars = list(raw)
    counts = Counter(chars)
    invisible = 0
    controls = 0
    bidi = 0
    zero_width = 0
    non_ascii = 0
    replacement = 0
    sep_count = 0
    anomaly_rows: List[Dict[str, Any]] = []
    spans = sensitive_spans(raw)
    span_set = set()
    for s, e in spans:
        span_set.update(range(s, e))
    for i, ch in enumerate(chars):
        cp = ord(ch)
        cat = unicodedata.category(ch)
        is_sep = ch in "\n\r\t -_.:/|,;=+"
        if is_sep:
            sep_count += 1
        if not ch.isprintable():
            invisible += 1
        if cat == "Cc" or cat == "Cf":
            controls += 1
        if cp in (0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069):
            bidi += 1
        if cp in (0x200B, 0x200C, 0x200D, 0xFEFF):
            zero_width += 1
        if cp > 127:
            non_ascii += 1
        if cp == 0xFFFD:
            replacement += 1
    char_limit = 30_000
    char_rows = []
    if deep:
        for i, ch in enumerate(chars[:char_limit]):
            cp = ord(ch)
            cat = unicodedata.category(ch)
            masked_char = i in span_set and ch not in "\r\n"
            is_sep = ch in "\n\r\t -_.:/|,;=+"
            anomaly = ""
            if masked_char:
                anomaly = "私钥正文脱敏"
            elif cp in (0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069):
                anomaly = "双向控制字符"
            elif cp in (0x200B, 0x200C, 0x200D, 0xFEFF):
                anomaly = "零宽/不可见字符"
            elif cat == "Cc" and ch not in "\n\r\t":
                anomaly = "控制字符"
            elif cp == 0xFFFD:
                anomaly = "替换字符（解码可能失真）"
            elif cat in ("Co", "Cn"):
                anomaly = "私用/未分配码点"
            display = ch if ch.isprintable() and ch != " " else {
                "\n": "↵", "\r": "␍", "\t": "⇥", " ": "␠"
            }.get(ch, "·")
            char_rows.append({
                "pos": i + 1,
                "char": "*" if masked_char else display,
                "codepoint": "已脱敏" if masked_char else f"U+{cp:04X}",
                "visible": "是" if ch.isprintable() and ch != " " else "否",
                "separator": "是" if is_sep else "否",
                "anomaly": anomaly or "—",
                "masked": masked_char,
            })
    # Small anomaly table (always available), not overwhelming for beginners.
    for i, ch in enumerate(chars):
        if len(anomaly_rows) >= 24:
            break
        cp = ord(ch)
        if cp in (0x200B, 0x200C, 0x200D, 0xFEFF, 0x200E, 0x200F) or cp in range(0x202A, 0x202F) or cp == 0xFFFD:
            anomaly_rows.append({"pos": i + 1, "char": repr(ch), "codepoint": f"U+{cp:04X}",
                                 "note": "不可见/需要关注的 Unicode 字符"})
    facts1 = [
        {"label": "字符总数", "value": f"{len(chars):,}"},
        {"label": "唯一字符", "value": f"{len(counts):,}"},
        {"label": "可见/不可见", "value": f"{len(chars) - invisible:,} / {invisible:,}"},
        {"label": "控制/零宽/双向", "value": f"{controls:,} / {zero_width:,} / {bidi:,}"},
        {"label": "非 ASCII", "value": f"{non_ascii:,}"},
        {"label": "分隔符出现", "value": f"{sep_count:,}"},
        {"label": "替换字符 U+FFFD", "value": f"{replacement:,}", "tone": "warn" if replacement else "normal"},
        {"label": "脱敏字符", "value": f"{len(span_set):,}", "note": "仅私钥正文；位置不变"},
    ]
    anomalies = []
    if replacement:
        anomalies.append("存在 U+FFFD，文本可能在解码时已失真")
    if bidi:
        anomalies.append("存在双向控制字符，可能造成显示顺序误导")
    if zero_width:
        anomalies.append("存在零宽字符；可能是不可见污染")
    layers.append(_layer(
        "L1", *LAYER_TITLES[1][1:], 0.99,
        "逐字符看：长度是否正确、有没有看不见的字符、分隔符在哪里。",
        facts=facts1, tone="warn" if anomalies else "info",
        tables=[{"title": "需要关注的不可见字符", "columns": ["位置", "字符", "码点", "说明"],
                 "rows": [[r["pos"], r["char"], r["codepoint"], r["note"]] for r in anomaly_rows],
                 "note": "只列出前 24 个；完整逐字符表在“最深模式”中。"}] if anomaly_rows else [],
        unknowns=anomalies,
        deep={
            "characters": char_rows,
            "truncated": len(chars) > char_limit,
            "total_chars": len(chars),
            "char_limit": char_limit,
        } if deep else None,
    ))

    # ------------------------------------------------------------------ L2
    lines_hex = []
    byte_limit = 65_536
    if deep:
        data_for_hex = masked_b[:byte_limit]
        for offset in range(0, len(data_for_hex), 16):
            chunk = data_for_hex[offset:offset + 16]
            lines_hex.append({
                "offset": f"{offset:08x}",
                "hex": chunk.hex(" "),
                "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk),
            })
    nonprintable = sum(1 for b in masked_b if not (32 <= b < 127 or b in (9, 10, 13)))
    null_bytes = masked_b.count(0)
    high = sum(1 for b in masked_b if b >= 128)
    facts2 = [
        {"label": "字节总数（UTF-8）", "value": f"{len(masked_b):,}"},
        {"label": "可打印/不可打印", "value": f"{len(masked_b) - nonprintable:,} / {nonprintable:,}"},
        {"label": "空字节 0x00", "value": f"{null_bytes:,}", "tone": "warn" if null_bytes else "normal"},
        {"label": "高位字节 (≥0x80)", "value": f"{high:,}"},
        {"label": "字节熵", "value": f"{_entropy(masked_b):.3f} bit/byte",
         "note": "只是分布指标，不代表随机性或安全性"},
        {"label": "字节 SHA-256", "value": hashlib.sha256(doc.raw_bytes).hexdigest()},
        {"label": "十六进制预览", "value": masked_b[:32].hex(" ") + ("…" if len(masked_b) > 32 else "")},
        {"label": "字节分组", "value": "按 16 字节一行展示；偏移从 0 开始"},
    ]
    layers.append(_layer(
        "L2", *LAYER_TITLES[2][1:], 0.99,
        "把文本按 UTF-8 变成字节，检查有没有空字节、不可打印字节或异常长度。",
        facts=facts2, tone="warn" if null_bytes else "info",
        tables=[{
            "title": "十六进制转储（脱敏后）",
            "columns": ["偏移", "十六进制（16 字节）", "ASCII"],
            "rows": [[r["offset"], r["hex"], r["ascii"]] for r in lines_hex],
            "note": f"最多展示前 {byte_limit:,} 字节；私钥内容已脱敏。" + (" 当前输入已截断展示。" if len(masked_b) > byte_limit else ""),
        }] if deep else [],
        unknowns=["L2 的熵与字节分布仅是模式指标，不能证明密钥安全或随机性"],
        deep={
            "byte_rows": lines_hex,
            "truncated": len(masked_b) > byte_limit,
            "total_bytes": len(masked_b),
            "byte_limit": byte_limit,
            "histogram": [{"byte": f"0x{i:02x}", "count": c} for i, c in Counter(masked_b).most_common(16)],
        } if deep else None,
    ))

    # ------------------------------------------------------------------ L3
    decodings: List[Dict[str, Any]] = []
    if doc.format in ("android_keybox_xml", "pem_keybox"):
        decodings.append({"encoding": "XML / PEM 结构", "source": "整个输入", "result": "识别",
                          "length": len(raw), "preview": "AndroidAttestation / Keybox" if doc.format == "android_keybox_xml" else "PEM 密钥包",
                          "note": "这是外层封装，不是单独加密载荷"})
        for i, cert in enumerate(doc.certs):
            decodings.append({"encoding": "PEM → DER (Base64)", "source": f"叶证书 #{i + 1}",
                              "result": "成功", "length": len(cert.der),
                              "preview": cert.der[:16].hex() + "…", "note": "解出 X.509 DER；已解析主题、有效期、公钥"})
        if doc.private_key_info:
            decodings.append({"encoding": "PEM → DER (Base64)", "source": "私钥",
                              "result": "成功", "length": doc.private_key_info.scalar_length,
                              "preview": "已脱敏", "note": "只解析曲线与标量长度；不保留、不展示私钥标量"})
        if doc.provisioning is not None:
            decodings.append({"encoding": "CBOR", "source": "叶证书扩展 1.3.6.1.4.1.11129.2.1.30",
                              "result": "成功", "length": len(doc.provisioning_raw),
                              "preview": _preview(doc.provisioning_raw.hex(" "), 80),
                              "note": "解出 Provisioning 字段 map；字段 3/5 非 AOSP 标准"})
        elif doc.provisioning_error:
            decodings.append({"encoding": "CBOR", "source": "Provisioning 扩展",
                              "result": "失败", "length": len(doc.provisioning_raw),
                              "preview": _preview(doc.provisioning_raw.hex(" "), 80),
                              "note": doc.provisioning_error})
        if doc.device_id and re.fullmatch(r"[0-9a-fA-F]{32}", doc.device_id):
            b = bytes.fromhex(doc.device_id)
            decodings.append({"encoding": "Hex", "source": "Keybox DeviceID", "result": "成功",
                              "length": len(b), "preview": b[:8].hex() + "…",
                              "note": "32 个十六进制字符 = 16 字节设备标识；不是文本"})
    else:
        text = raw.strip()
        if re.fullmatch(r"[A-Za-z0-9+/=]+", text) and len(text) >= 8:
            try:
                import base64
                b = base64.b64decode(text + "=" * (-len(text) % 4), validate=False)
                printable = sum(1 for x in b if 32 <= x < 127) / max(1, len(b))
                decodings.append({"encoding": "Base64", "source": "整体输入", "result": "成功",
                                  "length": len(b), "preview": _preview(b[:48].hex(), 80),
                                  "note": f"可打印比例 {printable:.0%}；未执行任何解码后代码"})
            except Exception as exc:  # noqa: BLE001
                decodings.append({"encoding": "Base64", "source": "整体输入", "result": "失败",
                                  "length": 0, "preview": "", "note": f"解码失败：{exc}"})
        else:
            decodings.append({"encoding": "Base64", "source": "整体输入", "result": "未尝试/不适用",
                              "length": 0, "preview": text[:24],
                              "note": "包含非 Base64 字符，未强行解码，避免编造"})
        if re.search(r"%[0-9A-Fa-f]{2}", raw):
            try:
                decoded = unquote(raw)
                decodings.append({"encoding": "URL 百分号编码", "source": "可见 %XX", "result": "成功",
                                  "length": len(decoded), "preview": _preview(decoded, 80),
                                  "note": "仅做字符串解码，不访问网络"})
            except Exception as exc:  # noqa: BLE001
                decodings.append({"encoding": "URL 百分号编码", "source": "可见 %XX", "result": "失败",
                                  "length": 0, "preview": "", "note": str(exc)})
        else:
            decodings.append({"encoding": "URL 百分号编码", "source": "可见文本", "result": "未发现",
                              "length": 0, "preview": "", "note": "没有 %XX 模式"})
        if re.search(r"\\u[0-9A-Fa-f]{4}", raw):
            try:
                decoded = re.sub(r"\\u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), raw)
                decodings.append({"encoding": "Unicode 转义", "source": r"可见 \\uXXXX", "result": "成功",
                                  "length": len(decoded), "preview": _preview(decoded, 80),
                                  "note": "仅做字符串替换，不执行代码"})
            except Exception as exc:  # noqa: BLE001
                decodings.append({"encoding": "Unicode 转义", "source": r"可见 \\uXXXX", "result": "失败",
                                  "length": 0, "preview": "", "note": str(exc)})
    if doc.format == "generic_text":
        compact = re.sub(r"\s+", "", raw)
        if re.fullmatch(r"[A-Za-z0-9_-]{8,}", compact) and ("-" in compact or "_" in compact):
            try:
                import base64
                b = base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4))
                decodings.append({"encoding": "Base64URL", "source": "整体输入", "result": "成功",
                                  "length": len(b), "preview": _preview(b[:48].hex(), 80),
                                  "note": "URL 安全 Base64；未执行解码后的内容"})
            except Exception as exc:  # noqa: BLE001
                decodings.append({"encoding": "Base64URL", "source": "整体输入", "result": "失败",
                                  "length": 0, "preview": "", "note": f"解码失败：{exc}"})
        else:
            decodings.append({"encoding": "Base64URL", "source": "整体输入", "result": "未发现/不适用",
                              "length": 0, "preview": "", "note": "没有足够的 URL 安全 Base64 字符"})
        if re.fullmatch(r"[0-9a-fA-F]{8,}", compact) and len(compact) % 2 == 0:
            try:
                b = bytes.fromhex(compact)
                decodings.append({"encoding": "Hex", "source": "整体输入", "result": "成功",
                                  "length": len(b), "preview": _preview(b[:48].hex(), 80),
                                  "note": "成对十六进制字符解码为字节；未当作文本强解"})
            except ValueError as exc:
                decodings.append({"encoding": "Hex", "source": "整体输入", "result": "失败",
                                  "length": 0, "preview": "", "note": f"解码失败：{exc}"})
        else:
            decodings.append({"encoding": "Hex", "source": "整体输入", "result": "未发现/不适用",
                              "length": 0, "preview": "", "note": "不是完整的偶数字节十六进制串"})
    facts3 = [
        {"label": "尝试的编码", "value": f"{len(decodings)} 种/处"},
        {"label": "成功", "value": str(sum(1 for d in decodings if d["result"] == "成功"))},
        {"label": "失败/不适用", "value": str(sum(1 for d in decodings if d["result"] not in ("成功", "识别")))},
        {"label": "安全边界", "value": "只解码，不执行"},
    ]
    unknown3 = [d["note"] for d in decodings if d["result"] == "失败"]
    layers.append(_layer(
        "L3", *LAYER_TITLES[3][1:], 0.97,
        "尝试认出常见的编码并解码；失败会写原因，不会硬猜。",
        facts=facts3,
        tables=[{"title": "编码识别与解码尝试", "columns": ["编码", "来源", "结果", "解码长度", "预览/证据", "说明"],
                 "rows": [[d["encoding"], d["source"], d["result"], d["length"], d["preview"], d["note"]] for d in decodings]}],
        unknowns=unknown3,
        tone="warn" if unknown3 else "info",
    ))

    # ------------------------------------------------------------------ L4
    field_rows: List[List[Any]] = []
    if doc.format == "android_keybox_xml":
        for el in _flatten_elements(doc.xml_meta.get("elements", [])):
            attrs = ", ".join(f"{k}={v}" for k, v in (el.get("attributes") or {}).items())
            meaning = {
                "AndroidAttestation": "根节点：一个 keybox 文档",
                "NumberOfKeyboxes": "声明包含多少个 Keybox",
                "Keybox": "一个密钥箱；DeviceID 是公开设备标识",
                "Key": "算法容器",
                "PrivateKey": "EC 私钥 PEM（内容已脱敏，不作为文本展示）",
                "CertificateChain": "证书链容器",
                "NumberOfCertificates": "声明证书数量",
                "Certificate": "单张 PEM 证书；base64 解码后是 X.509",
            }.get(el["name"], "XML 元素；角色由所在路径决定")
            field_rows.append([el["path"], el["name"], attrs or "—", el["text_length"], "XML 元素", meaning, "结构解析；高"])
    for i, cert in enumerate(doc.certs):
        field_rows.append([f"cert[{i}]", f"证书 #{i + 1}", cert.subject_text, len(cert.der), "X.509 DER",
                           "叶证书" if i == 0 else "中间/根证书", "证书主题+链位置；高"])
        field_rows.append([f"cert[{i}].validity", "notBefore / notAfter", f"{cert.not_before_iso} / {cert.not_after_iso}",
                           "—", "UTCTime/GeneralizedTime", "证书有效期", "X.509 Validity；高"])
    if doc.private_key_info:
        field_rows.append(["private", "EC 私钥", "已脱敏", doc.private_key_info.scalar_length,
                           doc.private_key_info.curve_name or "未知", "私钥（仅验证匹配）",
                           "SEC1/PKCS#8 解析；不保留标量"])
    for key, value in prov.items():
        meaning, basis, conf = {
            "1": ("近 30 天签发证书数（近似）", "AOSP CDDL 字段 1", "高"),
            "3": ("设备厂商（样本扩展）", "AOSP 未定义，按样本推断", "中高"),
            "4": ("已验证证明实体", "AOSP CDDL 字段 4", "高"),
            "5": ("供应扩展 map", "AOSP 未定义，需人工确认", "中"),
            "6": ("是否丢失设备", "AOSP CDDL 字段 6", "高"),
            "7": ("系统补丁级别 YYYYMMDD", "AOSP CDDL 字段 7", "高"),
            "8": ("Verified Boot State（green=通过；orange=不通过）", "AOSP CDDL 字段 8", "高"),
        }.get(str(key), ("未识别字段", "未知/需人工确认", "低"))
        field_rows.append([f"provisioning[{key}]", f"字段 {key}", _preview(value, 120),
                           len(str(value)), type(value).__name__, meaning, f"{basis}；{conf}"])
        if key == "5" and isinstance(value, dict):
            for sk, sv in value.items():
                submeaning = {"1": "供应状态（APPROVED/NOT_APPROVED）",
                              "2": "Verified Boot Hash（64-hex，样本扩展字段）",
                              "6": "设备类型（PHONE/TABLET）"}.get(str(sk), "未识别子字段")
                field_rows.append([f"provisioning[5][{sk}]", f"字段 5.{sk}", _preview(sv, 100),
                                   len(str(sv)), type(sv).__name__, submeaning,
                                   "非 AOSP 标准字段；按样本观察，需人工确认"])
    identifiers = [
        ["XML DeviceID", doc.device_id or "缺失", "Keybox 属性"],
        ["叶证书 CN", doc.leaf.subject_cn if doc.leaf else "缺失", "X.509 Subject CN"],
        ["扩展设备哈希 5.2", _preview(result.get("device_hash") or "缺失", 80), "Provisioning 扩展 5.2"],
    ]
    model_match = result.get("model_match") or {}
    rkp = result.get("provisioning_summary") or {}
    rkp_boot = rkp.get("verified_boot_state") or {}
    rkp_fields = [
        ["Manufacturer", rkp.get("manufacturer") or "未提供", "—", "样本扩展字段 3（AOSP CDDL 未定义）"],
        ["Certs Issued (30d)", rkp.get("certs_issued_30d") if rkp.get("certs_issued_30d") is not None else "未提供",
         "—", "AOSP CDDL 字段 1（int，近似值）"],
        ["System Patch Level", rkp.get("system_patch_level") or "未提供", "—", "AOSP CDDL 字段 7（YYYYMMDD 转 YYYY-MM-DD）"],
        ["Verified Boot State", rkp_boot.get("state") or "未提供",
         rkp_boot.get("label") or "未知", "AOSP CDDL 字段 8；当前检测要求 green；orange 不通过"],
        ["Form Factor", rkp.get("form_factor") or "未提供", "—", "样本扩展字段 5.6（PHONE/TABLET）"],
        ["Verified Boot Hash", rkp.get("verified_boot_hash") or "未提供", "—", "样本扩展字段 5.2（64-hex）"],
        ["Raw CBOR Map", result.get("provisioning_summary", {}).get("raw_cbor_map") or {}, "—",
         "证书扩展 1.3.6.1.4.1.11129.2.1.30 解码后的完整 CBOR map"],
    ]
    rkp_table_rows = [
        [a, json.dumps(b, ensure_ascii=False) if isinstance(b, (dict, list)) else b, c, d]
        for a, b, c, d in rkp_fields
    ]
    facts4 = [
        {"label": "XML 元素", "value": str(len(_flatten_elements(doc.xml_meta.get("elements", []))))},
        {"label": "证书链", "value": f"{len(doc.certs)} 张"},
        {"label": "Provisioning 字段", "value": str(len(prov))},
        {"label": "Verified Boot State", "value": f"{rkp_boot.get('state') or '未提供'} · {rkp_boot.get('label') or '未知'}"},
        {"label": "Certs Issued (30d)", "value": str(rkp.get("certs_issued_30d")) if rkp.get("certs_issued_30d") is not None else "未提供"},
        {"label": "System Patch Level", "value": rkp.get("system_patch_level") or "未提供"},
        {"label": "Form Factor", "value": rkp.get("form_factor") or "未提供"},
        {"label": "DeviceID", "value": doc.device_id or "缺失"},
        {"label": "设备类型", "value": device_type or "未知"},
        {"label": "供应状态", "value": approval or "未知"},
        {"label": "机型候选（离线库，仅详情参考）", "value": (model_match.get("brand", "") + " " + model_match.get("model", "")).strip() if model_match else "未匹配"},
        {"label": "机型匹配来源", "value": model_match.get("source", "") if model_match else "未提供"},
        {"label": "根类型", "value": (result.get("root") or {}).get("label", "Unknown")},
        {"label": "安全级别", "value": result.get("security_level") or "未知"},
        {"label": "运行模式", "value": result.get("mode_label", "本地版")},
    ]
    segment_rows = []
    if doc.format == "android_keybox_xml":
        for m in re.finditer(r"<(Keybox|PrivateKey|CertificateChain|Certificate)\b[^>]*>", raw):
            tag = m.group(1)
            close = re.search(rf"</{re.escape(tag)}>", raw[m.end():])
            if not close:
                continue
            end = m.end() + close.end()
            value = raw[m.start():end]
            segment_rows.append([tag, f"{m.start()}…{end}", len(value), "XML / UTF-8",
                                 "[私钥内容已脱敏]" if tag == "PrivateKey" else _preview(value, 64),
                                 "按原始文本偏移计算；嵌套段会重复计入"])
    for block in find_pem_blocks(raw):
        segment_rows.append([f"PEM {block['label']}", f"{block['start']}…{block['end']}",
                             block.get("decoded_length", 0), "PEM / Base64", "[已脱敏]" if "PRIVATE" in block["label"] else _preview(block["pem"], 48),
                             f"解码成功={block.get('decode_ok')}；DER/CBOR 由 L3/L5 进一步处理"])
    cert_detail_rows = []
    cert_ext_rows = []
    for cert in result.get("certificates", []) or []:
        cert_detail_rows.append([
            cert.get("index"), cert.get("subject_text") or "", cert.get("issuer_text") or "",
            cert.get("serial") or "", cert.get("version") or "",
            cert.get("signature_alg") or "", cert.get("public_key_alg") or "",
            cert.get("curve") or "", cert.get("not_before_utc") or "",
            cert.get("not_after_utc") or "", cert.get("signature_supported"),
            cert.get("fingerprint_sha256") or "",
        ])
        for ext in cert.get("extensions", []) or []:
            cert_ext_rows.append([
                cert.get("index"), ext.get("oid") or "", ext.get("name") or "",
                "是" if ext.get("critical") else "否", ext.get("value_len"),
                ext.get("value_hex_preview") or "",
            ])
    tables4 = [
        {"title": "RKP Provisioning 关键字段", "columns": ["字段", "值", "判定", "依据"],
         "rows": rkp_table_rows,
         "note": "当前检测要求 Verified Boot State=green：green 通过，orange 不通过；缺失/无法识别标为未知。Raw CBOR Map 为完整未删节内容。"},
        {"title": "原始分段与起止位置", "columns": ["段", "起止字符偏移", "长度", "编码", "原始值摘要", "说明"],
         "rows": segment_rows, "note": "偏移基于原始文本（0 开始）；私钥段只显示脱敏摘要。"},
        {"title": "字段/分段总表", "columns": ["位置", "字段/段", "原始值/摘要", "长度", "编码/类型", "可能含义", "判断依据/置信度"],
         "rows": field_rows, "note": "字段含义优先引用 AOSP 公开 CDDL；非标准字段明确标注“需人工确认”。"},
        {"title": "逐证书完整摘要", "columns": ["#", "Subject", "Issuer", "Serial", "版本", "签名算法", "公钥算法", "曲线", "notBefore(UTC)", "notAfter(UTC)", "签名支持", "SHA-256"],
         "rows": cert_detail_rows, "note": "证书自身的字段；逐张有效期在另一张表。缺失项显示为空，不做猜测。"},
        {"title": "证书 X.509 扩展清单", "columns": ["证书 #", "OID", "扩展名", "Critical", "值长度", "值预览（hex）"],
         "rows": cert_ext_rows, "note": "显示证书实际存在的扩展；Provisioning/Attestation 解析见下方。"},
        {"title": "设备标识交叉核对", "columns": ["标识", "值", "来源"], "rows": identifiers,
         "note": "DeviceID 与叶证书 CN 应一致；扩展 5.2 是另一个 64-hex 值，不等于 DeviceID。"},
        {"title": "逐证书有效期与角色",
         "columns": ["#", "角色", "Subject", "notBefore（本地）", "notAfter（本地）", "当前", "密钥类型", "签名算法"],
         "rows": [[c.get("index"), c.get("role"), c.get("subject"), c.get("not_before"),
                   c.get("not_after"), c.get("current"), c.get("key_type"), c.get("signature_alg")]
                  for c in result.get("cert_validity", [])],
         "note": "每张证书单独判断；链中任一证书过期都会影响链有效性，但密钥到期仍以叶证书 notAfter 为准。"},
        {"title": "Attestation（KeyDescription）扩展",
         "columns": ["字段", "值/摘要"],
         "rows": _attestation_rows(result.get("attestation")),
         "note": "只读解析；不存在或格式异常时明确标注，不中断。"},
    ]
    layers.append(_layer(
        "L4", *LAYER_TITLES[4][1:], 0.9,
        "把 XML、证书链、私钥和扩展字段拆开，逐段说明它可能是什么。",
        facts=facts4, tables=tables4,
        unknowns=["字段 3、5 不在 AOSP Provisioning CDDL 中，语义按样本推断，需人工确认"] if prov else [],
    ))

    # ------------------------------------------------------------------ L5
    check_rows = []
    for c in integrity.get("checks", []):
        check_rows.append([c["name"], c["expected"], c["observed"],
                           {"pass": "通过", "fail": "失败", "unknown": "未知/需确认"}.get(c["result"], c["result"]),
                           c["basis"]])
    link_rows = []
    for i, link in enumerate(result.get("chain", {}).get("links", [])):
        link_rows.append([f"{i}", link.get("child_subject", "")[:44], link.get("parent_subject", "")[:44],
                          link.get("algorithm", ""),
                          {"True": "通过", "False": "失败", "None": "未知"}.get(str(link.get("ok")), "未知"),
                          link.get("reason", "")])
    facts5 = [
        {"label": "完整性", "value": integrity.get("label", "未知"),
         "note": f"通过 {integrity.get('passed', 0)}，失败 {integrity.get('failed', 0)}，未知 {integrity.get('unknown', 0)}",
         "tone": "good" if integrity.get("complete") else "warn"},
        {"label": "私钥↔叶证书", "value": {True: "匹配", False: "不匹配", None: "未知"}.get(result.get("chain", {}).get("key_match"), "未知")},
        {"label": "链签名", "value": {True: "全部通过", False: "有失败", None: "未知"}.get(result.get("chain", {}).get("all_link_signatures_ok"), "未知")},
        {"label": "根证书", "value": (result.get("chain", {}).get("root_subject") or "未知")[:64]},
        {"label": "信任锚", "value": "参考库本地根证书集合", "note": "不是公共 CA 信任库；不联网"},
        {"label": "线上状态", "value": "未知", "note": "不联网，无法核验吊销/封禁"},
    ]
    layers.append(_layer(
        "L5", *LAYER_TITLES[5][1:], 0.98,
        "检查“这把钥匙”和“这张证书”是不是一对、证书链有没有被改过。",
        facts=facts5, tone="good" if integrity.get("complete") else "warn",
        tables=[
            {"title": "校验清单", "columns": ["检查项", "期望", "实际", "结果", "依据"],
             "rows": check_rows, "note": "未知项保留为未知，不按通过处理。"},
            {"title": "证书链逐环验签", "columns": ["环", "子证书主体", "签发者主体", "算法", "结果", "说明"],
             "rows": link_rows, "note": "本地 ECDSA/RSA 验签；不联网。"},
            {"title": "逐证书有效期", "columns": ["#", "角色", "Subject", "notAfter（本地）", "当前", "SHA-256"],
             "rows": [[c.get("index"), c.get("role"), c.get("subject"), c.get("not_after"),
                       c.get("current"), (c.get("sha256") or "")[:24] + "…"] for c in result.get("cert_validity", [])],
             "note": "逐张标注是否在当前有效期内，不做“整链一勾”式笼统判断。"},
        ],
        unknowns=result.get("chain", {}).get("unknowns", [])[:6] + ["Google 线上吊销状态永远未知"],
    ))

    # ------------------------------------------------------------------ L6
    pub = (doc.leaf.public_key_bytes if doc.leaf else b"")[:16]
    dev = bytes.fromhex(doc.device_id) if re.fullmatch(r"[0-9a-fA-F]{32}", doc.device_id or "") else b""
    bit_rows: List[List[Any]] = []
    for label, data in (("DeviceID（前 8 字节）", dev[:8]), ("叶证书公钥（前 8 字节）", pub[:8])):
        for i, b in enumerate(data):
            bit_rows.append([label, i, f"{b:02x}", f"{b:08b}",
                             "1 的个数 " + str(bin(b).count("1"))])
    facts6 = [
        {"label": "整段熵", "value": f"{_entropy(masked_b):.3f} bit/byte"},
        {"label": "叶公钥熵", "value": f"{_entropy(doc.leaf.public_key_bytes):.3f} bit/byte" if doc.leaf else "未知"},
        {"label": "字节直方图峰值", "value": (f"0x{Counter(masked_b).most_common(1)[0][0]:02x}×{Counter(masked_b).most_common(1)[0][1]}"
                                              if masked_b else "无")},
        {"label": "最长相同字节串", "value": f"{_longest_run(masked_b)[0]} 字节" + (f"（0x{_longest_run(masked_b)[1]:02x}）" if masked_b else "")},
        {"label": "4 字节重复模式", "value": str(len(_repeat_patterns(masked_b)))},
        {"label": "最强周期", "value": f"{_periodicity(masked_b)['period']} 字节，吻合 {_periodicity(masked_b)['match']:.1%}" if masked_b else "未知"},
    ]
    layers.append(_layer(
        "L6", *LAYER_TITLES[6][1:], 0.65,
        "用位、熵和重复模式看结构特征；它是观察，不是随机性检测结论。",
        facts=facts6, tone="info",
        tables=[{"title": "关键字节位级信息", "columns": ["来源", "字节偏移", "十六进制", "位串", "说明"],
                 "rows": bit_rows, "note": "只展示公开设备标识/公钥字节，不展示私钥标量。"},
                {"title": "重复的 4 字节块", "columns": ["十六进制", "出现次数"],
                 "rows": [[r["hex"], r["count"]] for r in _repeat_patterns(masked_b)],
                 "note": "XML 标签/缩进天然会重复；这不代表密钥材料有规律。"}],
        unknowns=["熵只描述字节分布，不能证明随机性或安全性", "重复模式受文本/XML 结构影响，不能单独用于判真伪"],
    ))

    # ------------------------------------------------------------------ L7
    vendor_evidence = vendor.get("evidence", [])
    vendor_rows = [
        ["Google", "谷歌", "Provisioning 字段 3 = Google；证书 CA 组织为 Google LLC 但 CA 不等于设备厂商", "设备厂商字段"],
        ["OnePlus", "一加", "Provisioning 字段 3 = OnePlus；与 Google 是两个独立品牌", "设备厂商字段"],
        ["Xiaomi", "小米", "Provisioning 字段 3 = Xiaomi；参考库有较多小米样本", "设备厂商字段"],
        ["其他", "其他品牌", "字段 3 有明确品牌但不属于以上三类", "样本扩展字段"],
        ["未知", "未知", "没有可信厂商字段；不从 CA 或文件名臆测", "保守判定"],
    ]
    facts7 = [
        {"label": "归属结论", "value": vendor.get("display", "未知"), "tone": "info"},
        {"label": "置信度", "value": f"{vendor.get('confidence', 0):.0%}"},
        {"label": "厂商字段", "value": vendor.get("field_ext") or "缺失"},
        {"label": "合并视图", "value": vendor.get("market_group", "未知")},
        {"label": "参考库同厂商", "value": "见 L9"},
    ]
    layers.append(_layer(
        "L7", *LAYER_TITLES[7][1:], float(vendor.get("confidence", 0.2)),
        "判断它“属于哪家”：先从扩展字段 3 看品牌，再看参考库同厂商样本；绝不把 Google CA 当设备品牌。",
        facts=facts7,
        tables=[
            {"title": "归属证据", "columns": ["证据", "说明"], "rows": [[f"证据 {i + 1}", e] for i, e in enumerate(vendor_evidence)] or [["—", "无"]]},
            {"title": "厂商分类范围", "columns": ["内部类别", "界面显示", "识别方式", "性质"], "rows": vendor_rows,
             "note": "“Google / OnePlus 合并视图”只用于筛选，不合并厂商判断。"},
        ],
        unknowns=(["厂商无可靠字段，按未知处理"] if vendor.get("category") == "unknown" else []),
    ))

    # ------------------------------------------------------------------ L8
    candidates = date_info.get("candidates", [])
    date_rows = []
    for c in candidates:
        date_rows.append([c.get("raw"), c.get("source"), c.get("original_format"),
                          c.get("converted_local") or "—", c.get("iso_date") or "—",
                          c.get("confidence"), "采用" if c.get("adopted") else c.get("status", "候选"),
                          c.get("reason")])
    adopted = date_info.get("adopted_expiry") or {}
    facts8 = [
        {"label": "当前本地日期", "value": result.get("compared_at", "未知")},
        {"label": "采用到期日", "value": adopted.get("iso_date") or "未知"},
        {"label": "剩余/已过期", "value": metrics.get("display", "未知")},
        {"label": "精确时长", "value": metrics.get("precise", "未知")},
        {"label": "到期判定", "value": "本地时间 ≤ notAfter 有效" if metrics.get("phase") == "valid" else metrics.get("phase", "未知")},
        {"label": "补丁级别（字段7）", "value": next((c["iso_date"] for c in candidates if "字段 7" in c["source"]), "缺失"),
         "note": "不是到期日"},
    ]
    layers.append(_layer(
        "L8", *LAYER_TITLES[8][1:], 0.98 if adopted else 0.4,
        "把所有像日期的值列出来，只采用证书的 notAfter 作到期日；补丁日期不是到期日。",
        facts=facts8,
        tables=[{"title": "日期候选与采用理由", "columns": ["原始值", "来源", "原始格式", "转换后本地时间", "YYYY-MM-DD", "置信度", "状态", "理由"],
                 "rows": date_rows, "note": "日期统一显示 YYYY-MM-DD；原始值保留。"}],
        unknowns=["无法确认时到期日期标为未知，不用文件修改时间替代证书有效期"],
        tone="good" if metrics.get("phase") == "valid" else "warn",
    ))

    # ------------------------------------------------------------------ L9
    ref = reference
    ref_rows = []
    for label, m in (("有效参考最近邻", ref.get("nearest_valid")), ("无效参考最近邻", ref.get("nearest_invalid"))):
        if m:
            ref_rows.append([label, m.get("sample_id"), f"{m.get('score', 0):.1f}%", m.get("vendor") or "未知",
                             m.get("expiry") or "未知", "；".join((m.get("comparison", {}).get("differences") or [])[:2]) or "无关键差异"])
        else:
            ref_rows.append([label, "无", "—", "—", "—", "参考不可用或没有样本"])
    diff_rows = []
    for side, m in (("有效", ref.get("nearest_valid")), ("无效", ref.get("nearest_invalid"))):
        if m:
            for d in m.get("comparison", {}).get("details", [])[:10]:
                diff_rows.append([side, d.get("label"), d.get("left"), d.get("right"),
                                  {True: "相同", False: "不同", None: "未知"}.get(d.get("match"), "未知")])
    facts9 = [
        {"label": "参考库", "value": "可用" if ref.get("available") else "不可用",
         "note": "启动时只解析一次，所有线程共享只读索引"},
        {"label": "是否适用", "value": "是" if ref.get("applicable") else "否（非 keybox）"},
        {"label": "与有效参考", "value": f"{ref.get('valid_nearest_score', 0):.1f}%"},
        {"label": "与无效参考", "value": f"{ref.get('invalid_nearest_score', 0):.1f}%"},
        {"label": "有效组拟合", "value": f"{(ref.get('valid_fit') or {}).get('score', 0):.1f}%"},
        {"label": "无效组拟合", "value": f"{(ref.get('invalid_fit') or {}).get('score', 0):.1f}%"},
        {"label": "标签冲突", "value": "是" if ref.get("conflict") else "否", "tone": "warn" if ref.get("conflict") else "normal"},
    ]
    layers.append(_layer(
        "L9", *LAYER_TITLES[9][1:], 0.8,
        "与 20 个参考样本做结构对比：像有效样本还是无效样本？相似不等于有效。",
        facts=facts9,
        tables=[
            {"title": "最近邻参考", "columns": ["对比方向", "样本", "结构相似度", "厂商", "参考到期", "关键差异"], "rows": ref_rows},
            {"title": "关键特征逐项对比", "columns": ["对比方向", "特征", "本密钥", "参考样本", "结果"], "rows": diff_rows,
             "note": "相似度是加权结构吻合度，不是有效性概率。"},
        ],
        unknowns=["参考标签是本地采集快照；与参考相似不代表 Google 线上认可"] + (["当前输入不是 keybox，参考相似度不适用"] if not ref.get("applicable") else []),
        tone="warn" if ref.get("conflict") else "info",
    ))

    # ------------------------------------------------------------------ L10
    rec = result.get("recommendation", {})
    usage = result.get("usage", {})
    evidence_chain = [
        f"L4：厂商字段/设备类型；L5：{integrity.get('passed', 0)} 项通过、{integrity.get('failed', 0)} 项失败；"
        f"L8：{metrics.get('display', '日期未知')}；L9：有效参考 {ref.get('valid_nearest_score', 0):.1f}% / 无效参考 {ref.get('invalid_nearest_score', 0):.1f}%",
        f"L7：{vendor.get('display', '未知')}；L5：私钥匹配 {result.get('chain', {}).get('key_match')}；供应状态 {approval or '未知'}",
    ]
    conclusion_rows = [
        ["一句话结论", result.get("one_line", "")],
        ["综合状态", f"{status.get('label', '未知')}（置信度 {status.get('confidence', 0):.0%}）"],
        ["完整性", integrity.get("label", "未知")],
        ["使用判断", usage.get("fit", "未知")],
        ["主备建议", rec.get("role", "未排序") + (f"（{rec.get('reason')}）" if rec.get("reason") else "")],
        ["线上状态", "未知（本地工具不联网）"],
    ]
    layers.append(_layer(
        "L10", *LAYER_TITLES[10][1:], float(status.get("confidence", 0.5)),
        "把所有证据收束成一句人话；不能确认的写“未知/需人工确认”。",
        summary=result.get("one_line", ""),
        tone=tone,
        facts=[
            {"label": "运行模式", "value": result.get("mode_label", "本地版")},
            {"label": "状态", "value": status.get("label", "未知"), "tone": tone},
            {"label": "一句话", "value": result.get("one_line", "")},
            {"label": "完整性", "value": integrity.get("label", "未知")},
            {"label": "根类型", "value": (result.get("root") or {}).get("label", "Unknown")},
            {"label": "吊销状态", "value": (result.get("revocation") or {}).get("label", "未知"),
             "note": (result.get("revocation") or {}).get("summary", "")},
            {"label": "使用判断", "value": usage.get("fit", "未知")},
            {"label": "主备建议", "value": rec.get("role", "未排序")},
            {"label": "原因", "value": status.get("reason", "")},
        ],
        tables=[
            {"title": "结论证据链", "columns": ["项目", "内容"], "rows": conclusion_rows},
            {"title": "证据引用", "columns": ["引用"], "rows": [[x] for x in evidence_chain]},
            {"title": "风险与未知", "columns": ["类型", "内容"],
             "rows": ([["风险", x] for x in usage.get("risks", [])] + [["未知", x] for x in result.get("unknowns", [])])[:20]},
        ],
        unknowns=result.get("unknowns", [])[:8],
    ))
    return layers
