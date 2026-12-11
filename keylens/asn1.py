"""Minimal, dependency-free ASN.1 / X.509 / ECDSA toolkit.

The module deliberately implements only verification.  It never signs data and
never exports private scalars.  P-256 and P-384 are supported because the
Android attestation chains supplied with the tool use both curves.

This is not a general-purpose crypto library.  It is intentionally small,
readable and auditable for the local analysis use case.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


class ASN1Error(ValueError):
    """Raised when DER data is malformed or unsupported."""


# ---------------------------------------------------------------------------
# DER primitives
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TLV:
    tag_class: int          # 0=universal, 1=application, 2=context, 3=private
    constructed: bool
    tag_number: int
    content: bytes
    raw: bytes
    start: int
    end: int
    header_len: int

    @property
    def tag(self) -> int:
        return self.tag_number

    def children(self) -> List["TLV"]:
        if not self.constructed:
            raise ASN1Error("该 DER 节点不是 constructed，无法继续拆分")
        return parse_der_children(self.content)


def read_tlv(data: bytes, offset: int = 0) -> Tuple[TLV, int]:
    if offset >= len(data):
        raise ASN1Error("DER 数据意外结束")
    start = offset
    first = data[offset]
    offset += 1
    tag_class = first >> 6
    constructed = bool(first & 0x20)
    tag_number = first & 0x1F
    if tag_number == 0x1F:
        tag_number = 0
        count = 0
        while True:
            if offset >= len(data):
                raise ASN1Error("高位 tag 被截断")
            b = data[offset]
            offset += 1
            count += 1
            if count > 6:
                raise ASN1Error("tag 过长")
            tag_number = (tag_number << 7) | (b & 0x7F)
            if not b & 0x80:
                break
    if offset >= len(data):
        raise ASN1Error("缺少 DER 长度字段")
    lb = data[offset]
    offset += 1
    if lb == 0x80:
        raise ASN1Error("不支持 BER 不定长编码")
    if lb & 0x80:
        n = lb & 0x7F
        if n == 0 or n > 4:
            raise ASN1Error("DER 长度字段非法")
        if offset + n > len(data):
            raise ASN1Error("DER 长度字段被截断")
        length = int.from_bytes(data[offset:offset + n], "big")
        offset += n
    else:
        length = lb
    if length < 0 or offset + length > len(data):
        raise ASN1Error(f"DER 内容越界（声明 {length} 字节，剩余 {len(data) - offset} 字节）")
    content = data[offset:offset + length]
    end = offset + length
    tlv = TLV(tag_class, constructed, tag_number, content, data[start:end],
              start, end, offset - start)
    return tlv, end


def parse_der_children(data: bytes) -> List[TLV]:
    out: List[TLV] = []
    offset = 0
    while offset < len(data):
        tlv, offset = read_tlv(data, offset)
        out.append(tlv)
        if len(out) > 4096:
            raise ASN1Error("DER 子节点数量异常")
    return out


def expect(tlv: TLV, tag_number: int, constructed: Optional[bool] = None,
           label: str = "") -> TLV:
    if tlv.tag_class != 0 or tlv.tag_number != tag_number:
        raise ASN1Error(f"{label or '字段'} tag 不符：期望 universal {tag_number}，"
                        f"实际 class={tlv.tag_class} tag={tlv.tag_number}")
    if constructed is not None and tlv.constructed != constructed:
        raise ASN1Error(f"{label or '字段'} constructed 标志不符")
    return tlv


def der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    n = (length.bit_length() + 7) // 8
    return bytes([0x80 | n]) + length.to_bytes(n, "big")


def der_wrap(tag: int, content: bytes, *, constructed: bool = True) -> bytes:
    first = tag | (0x20 if constructed else 0)
    return bytes([first]) + der_len(len(content)) + content


def as_int(tlv: TLV, *, signed: bool = False) -> int:
    expect(tlv, 2, label="INTEGER")
    if not tlv.content:
        raise ASN1Error("空 INTEGER")
    if signed:
        return int.from_bytes(tlv.content, "big", signed=True)
    return int.from_bytes(tlv.content, "big", signed=False)


def as_octets(tlv: TLV) -> bytes:
    expect(tlv, 4, label="OCTET STRING")
    return tlv.content


def as_bool(tlv: TLV) -> bool:
    expect(tlv, 1, label="BOOLEAN")
    if len(tlv.content) != 1:
        raise ASN1Error("BOOLEAN 长度异常")
    return tlv.content[0] != 0


def as_bit_string(tlv: TLV) -> Tuple[int, bytes]:
    expect(tlv, 3, label="BIT STRING")
    if not tlv.content:
        raise ASN1Error("空 BIT STRING")
    unused = tlv.content[0]
    if unused > 7:
        raise ASN1Error("BIT STRING unused bits 非法")
    return unused, tlv.content[1:]


def oid_to_str(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    parts = [first // 40, first % 40]
    n = 0
    for b in data[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(n)
            n = 0
    return ".".join(str(p) for p in parts)


def decode_asn1_string(tlv: TLV) -> str:
    try:
        if tlv.tag_number == 0x1E:  # BMPString
            return tlv.content.decode("utf-16-be", "replace")
        if tlv.tag_number == 0x1C:  # UniversalString
            return tlv.content.decode("utf-32-be", "replace")
        return tlv.content.decode("utf-8", "replace")
    except Exception:
        return tlv.content.decode("latin-1", "replace")


# ---------------------------------------------------------------------------
# Distinguished names / time
# ---------------------------------------------------------------------------

NAME_OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.4": "SN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "street",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "2.5.4.42": "GN",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
    "1.2.840.113549.1.9.2": "unstructuredName",
}

OID_NAMES = {
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.2.840.10045.3.1.7": "prime256v1 / P-256",
    "1.3.132.0.34": "secp384r1 / P-384",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.3.6.1.4.1.11129.2.1.17": "Android KeyDescription",
    "1.3.6.1.4.1.11129.2.1.30": "Android Provisioning Information",
    "2.5.29.14": "Subject Key Identifier",
    "2.5.29.15": "Key Usage",
    "2.5.29.17": "Subject Alternative Name",
    "2.5.29.19": "Basic Constraints",
    "2.5.29.31": "CRL Distribution Points",
    "2.5.29.32": "Certificate Policies",
    "2.5.29.35": "Authority Key Identifier",
    "2.5.29.37": "Extended Key Usage",
    "1.3.6.1.5.5.7.1.1": "Authority Information Access",
}


def oid_name(oid: str) -> str:
    return OID_NAMES.get(oid, oid)


def parse_name(tlv: TLV) -> List[Dict[str, str]]:
    """Return RDN attributes in encoded order."""
    expect(tlv, 16, label="Name")
    out: List[Dict[str, str]] = []
    for set_tlv in tlv.children():
        if set_tlv.tag_class != 0 or set_tlv.tag_number != 0x11:
            continue
        for seq in set_tlv.children():
            if seq.tag_class != 0 or seq.tag_number != 16:
                continue
            parts = seq.children()
            if len(parts) < 2:
                continue
            oid = oid_to_str(parts[0].content)
            value = decode_asn1_string(parts[1])
            out.append({"oid": oid, "name": NAME_OIDS.get(oid, oid), "value": value})
    return out


def name_display(parts: Sequence[Dict[str, str]]) -> str:
    return ", ".join(f"{p.get('name', p.get('oid'))}={p.get('value', '')}" for p in parts)


def name_value(parts: Sequence[Dict[str, str]], oid: str) -> str:
    for p in parts:
        if p.get("oid") == oid:
            return p.get("value", "")
    return ""


def _parse_x509_time(tlv: TLV) -> datetime:
    if tlv.tag_class != 0 or tlv.tag_number not in (0x17, 0x18):
        raise ASN1Error("证书时间类型不是 UTCTime/GeneralizedTime")
    raw = tlv.content.decode("ascii", "strict")
    s = raw.strip()
    m = re.fullmatch(
        r"(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.(\d+))?(Z|[+-]\d{4})",
        s,
    )
    if not m:
        raise ASN1Error(f"无法解析证书时间：{raw!r}")
    year_s, month, day, hour, minute, second, frac, tz = m.groups()
    year = int(year_s)
    if tlv.tag_number == 0x17:
        year += 2000 if year < 50 else 1900
    micro = 0
    if frac:
        micro = int((frac + "000000")[:6])
    dt = datetime(year, int(month), int(day), int(hour), int(minute),
                  int(second or 0), micro, tzinfo=timezone.utc)
    if tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        offset = timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5]))
        dt -= sign * offset
    return dt


# ---------------------------------------------------------------------------
# Elliptic curves / ECDSA verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Curve:
    name: str
    oid: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int

    @property
    def size(self) -> int:
        return (self.p.bit_length() + 7) // 8


P256 = Curve(
    "P-256", "1.2.840.10045.3.1.7",
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    -3,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)
P384 = Curve(
    "P-384", "1.3.132.0.34",
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    -3,
    0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
)
CURVES = {P256.oid: P256, P384.oid: P384}


def curve_for_oid(oid: str) -> Optional[Curve]:
    return CURVES.get(oid)


def is_on_curve(point: Tuple[int, int], curve: Curve) -> bool:
    x, y = point
    if not (0 <= x < curve.p and 0 <= y < curve.p):
        return False
    return (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p == 0


# Jacobian points: (X, Y, Z), infinity = (0, 1, 0)
_J_INF = (0, 1, 0)


def _j_double(p: Tuple[int, int, int], c: Curve) -> Tuple[int, int, int]:
    x, y, z = p
    if z == 0 or y == 0:
        return _J_INF
    pmod = c.p
    yy = (y * y) % pmod
    s = (4 * x * yy) % pmod
    zz = (z * z) % pmod
    m = (3 * x * x + c.a * zz * zz) % pmod
    x3 = (m * m - 2 * s) % pmod
    y3 = (m * (s - x3) - 8 * yy * yy) % pmod
    z3 = (2 * y * z) % pmod
    return x3, y3, z3


def _j_add(p: Tuple[int, int, int], q: Tuple[int, int, int], c: Curve) -> Tuple[int, int, int]:
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    pmod = c.p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1z1 = (z1 * z1) % pmod
    z2z2 = (z2 * z2) % pmod
    u1 = (x1 * z2z2) % pmod
    u2 = (x2 * z1z1) % pmod
    s1 = (y1 * z2 * z2z2) % pmod
    s2 = (y2 * z1 * z1z1) % pmod
    if u1 == u2:
        if s1 != s2:
            return _J_INF
        return _j_double(p, c)
    h = (u2 - u1) % pmod
    i = (2 * h) ** 2 % pmod
    j = (h * i) % pmod
    r = (2 * (s2 - s1)) % pmod
    v = (u1 * i) % pmod
    x3 = (r * r - j - 2 * v) % pmod
    y3 = (r * (v - x3) - 2 * s1 * j) % pmod
    z3 = (((z1 + z2) ** 2 - z1z1 - z2z2) * h) % pmod
    return x3, y3, z3


def _to_affine(p: Tuple[int, int, int], c: Curve) -> Optional[Tuple[int, int]]:
    x, y, z = p
    if z % c.p == 0:
        return None
    zinv = pow(z, -1, c.p)
    zinv2 = zinv * zinv % c.p
    return x * zinv2 % c.p, y * zinv2 * zinv % c.p


def scalar_mult(k: int, point: Tuple[int, int], c: Curve) -> Optional[Tuple[int, int]]:
    if k % c.n == 0:
        return None
    if not is_on_curve(point, c):
        raise ASN1Error("公钥点不在声明的曲线上")
    result = _J_INF
    addend = (point[0], point[1], 1)
    while k:
        if k & 1:
            result = _j_add(result, addend, c)
        addend = _j_double(addend, c)
        k >>= 1
    return _to_affine(result, c)


def parse_public_point(data: bytes, curve: Curve) -> Tuple[int, int]:
    if not data:
        raise ASN1Error("公钥点为空")
    if data[0] != 0x04:
        raise ASN1Error("仅支持未压缩 EC 公钥点（0x04）")
    size = curve.size
    if len(data) != 1 + 2 * size:
        raise ASN1Error(f"EC 公钥点长度异常：{len(data)}，期望 {1 + 2 * size}")
    point = (int.from_bytes(data[1:1 + size], "big"),
             int.from_bytes(data[1 + size:], "big"))
    if not is_on_curve(point, curve):
        raise ASN1Error("EC 公钥点不在曲线上")
    return point


def verify_ecdsa(public_point: Tuple[int, int], signature_der: bytes,
                 message: bytes, digest_name: str, curve: Curve) -> bool:
    """Verify an ASN.1 ECDSA signature.  Raises ASN1Error on malformed input."""
    try:
        sig_seq = parse_der_children(signature_der)
        if len(sig_seq) != 1:
            raise ASN1Error("ECDSA 签名外层不是单个 SEQUENCE")
        parts = sig_seq[0].children()
        if len(parts) != 2:
            raise ASN1Error("ECDSA 签名不是 r,s 两个整数")
        r = as_int(parts[0])
        s = as_int(parts[1])
    except ASN1Error:
        raise
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False
    try:
        digest = hashlib.new(digest_name, message).digest()
    except ValueError as exc:
        raise ASN1Error(f"不支持的摘要算法：{digest_name}") from exc
    e = int.from_bytes(digest, "big")
    w = pow(s, -1, curve.n)
    u1 = (e * w) % curve.n
    u2 = (r * w) % curve.n
    p1 = scalar_mult(u1, (curve.gx, curve.gy), curve)
    p2 = scalar_mult(u2, public_point, curve)
    if p1 is None:
        p = p2
    elif p2 is None:
        p = p1
    else:
        p = _to_affine(_j_add((p1[0], p1[1], 1), (p2[0], p2[1], 1), curve), curve)
    if p is None:
        return False
    return p[0] % curve.n == r


# ---------------------------------------------------------------------------
# RSA (PKCS#1 v1.5) -- verification only
# ---------------------------------------------------------------------------

RSA_DIGEST_INFO = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def parse_rsa_public_key(data: bytes) -> Tuple[int, int]:
    outer, _ = read_tlv(data, 0)
    if outer.tag_class != 0 or outer.tag_number != 16:
        raise ASN1Error("RSA 公钥不是 SEQUENCE")
    parts = outer.children()
    if len(parts) < 2:
        raise ASN1Error("RSA 公钥字段不足")
    n = as_int(parts[0])
    e = as_int(parts[1])
    if n <= 0 or e <= 0:
        raise ASN1Error("RSA 公钥数值非法")
    return n, e


def rsa_public_der(n: int, e: int) -> bytes:
    def der_int(x: int) -> bytes:
        b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + der_len(len(b)) + b

    content = der_int(n) + der_int(e)
    return der_wrap(0x30, content)


def verify_rsa_pkcs1(public_key: Tuple[int, int], signature: bytes,
                     message: bytes, digest_name: str) -> bool:
    n, e = public_key
    if not signature or n <= 0 or e <= 0:
        return False
    try:
        digest = hashlib.new(digest_name, message).digest()
    except ValueError as exc:
        raise ASN1Error(f"不支持的摘要算法：{digest_name}") from exc
    prefix = RSA_DIGEST_INFO.get(digest_name)
    if prefix is None:
        raise ASN1Error(f"不支持的 RSA 摘要：{digest_name}")
    t = prefix + digest
    k = (n.bit_length() + 7) // 8
    if k < len(t) + 11:
        return False
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= n:
        return False
    decrypted = pow(sig_int, e, n).to_bytes(k, "big")
    return decrypted == em


# ---------------------------------------------------------------------------
# X.509
# ---------------------------------------------------------------------------

SIG_ALGORITHMS = {
    "1.2.840.10045.4.3.2": ("sha256", "ECDSA / SHA-256"),
    "1.2.840.10045.4.3.3": ("sha384", "ECDSA / SHA-384"),
    "1.2.840.10045.4.3.4": ("sha512", "ECDSA / SHA-512"),
    "1.2.840.10045.4.1": ("sha1", "ECDSA / SHA-1（弱）"),
    "1.2.840.113549.1.1.11": ("sha256", "RSA / SHA-256"),
    "1.2.840.113549.1.1.12": ("sha384", "RSA / SHA-384"),
    "1.2.840.113549.1.1.13": ("sha512", "RSA / SHA-512"),
}


@dataclass
class CertificateInfo:
    der: bytes
    subject: List[Dict[str, str]]
    issuer: List[Dict[str, str]]
    serial_hex: str
    not_before_utc: datetime
    not_after_utc: datetime
    signature_alg_oid: str
    signature_alg_name: str
    digest_name: Optional[str]
    signature: bytes
    tbs_der: bytes
    public_key_alg_oid: str
    curve_oid: Optional[str]
    curve_name: Optional[str]
    public_point: Optional[Tuple[int, int]]
    rsa_n: Optional[int]
    rsa_e: Optional[int]
    public_key_bytes: bytes
    spki_der: bytes
    extensions: List[Dict[str, Any]] = field(default_factory=list)
    sha256: str = ""
    sha1: str = ""
    version: int = 3

    @property
    def subject_cn(self) -> str:
        return name_value(self.subject, "2.5.4.3")

    @property
    def issuer_cn(self) -> str:
        return name_value(self.issuer, "2.5.4.3")

    @property
    def subject_text(self) -> str:
        return name_display(self.subject)

    @property
    def issuer_text(self) -> str:
        return name_display(self.issuer)

    @property
    def not_before_iso(self) -> str:
        return self.not_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def not_after_iso(self) -> str:
        return self.not_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    def extension(self, oid: str) -> Optional[Dict[str, Any]]:
        for ext in self.extensions:
            if ext.get("oid") == oid:
                return ext
        return None

    def signature_supported(self) -> bool:
        if not self.digest_name:
            return False
        return (self.public_key_alg_oid == "1.2.840.10045.2.1"
                or self.public_key_alg_oid == "1.2.840.113549.1.1.1")

    def summary(self) -> Dict[str, Any]:
        return {
            "subject": self.subject,
            "subject_text": self.subject_text,
            "issuer": self.issuer,
            "issuer_text": self.issuer_text,
            "serial": self.serial_hex,
            "not_before_utc": self.not_before_iso,
            "not_after_utc": self.not_after_iso,
            "signature_alg": self.signature_alg_name,
            "signature_alg_oid": self.signature_alg_oid,
            "public_key_alg": oid_name(self.public_key_alg_oid),
            "curve": self.curve_name,
            "key_type": "RSA" if self.rsa_n else ("EC" if self.public_point else "Unknown"),
            "fingerprint_sha256": self.sha256,
            "version": self.version,
        }


def _parse_alg_id(tlv: TLV) -> Tuple[str, Optional[str]]:
    parts = tlv.children()
    if not parts:
        raise ASN1Error("AlgorithmIdentifier 为空")
    oid = oid_to_str(parts[0].content)
    param_oid = None
    if len(parts) > 1 and parts[1].tag_class == 0 and parts[1].tag_number == 6:
        param_oid = oid_to_str(parts[1].content)
    return oid, param_oid


def _parse_extensions(tlv: TLV) -> List[Dict[str, Any]]:
    # [3] EXPLICIT Extensions
    if not tlv.constructed:
        raise ASN1Error("extensions 标签不是 constructed")
    seqs = tlv.children()
    if len(seqs) != 1:
        raise ASN1Error("extensions 外层结构异常")
    out: List[Dict[str, Any]] = []
    for ext_tlv in seqs[0].children():
        if ext_tlv.tag_number != 16:
            raise ASN1Error("Extension 不是 SEQUENCE")
        parts = ext_tlv.children()
        if len(parts) < 2:
            raise ASN1Error("Extension 字段不足")
        oid = oid_to_str(parts[0].content)
        critical = False
        idx = 1
        if parts[idx].tag_number == 1:
            critical = as_bool(parts[idx])
            idx += 1
        if idx >= len(parts) or parts[idx].tag_number != 4:
            raise ASN1Error("Extension 缺少 extnValue")
        value = parts[idx].content
        out.append({
            "oid": oid,
            "name": oid_name(oid),
            "critical": critical,
            "value": value,
            "value_hex": value.hex(),
        })
    return out


def parse_certificate_der(der: bytes) -> CertificateInfo:
    outer, _ = read_tlv(der, 0)
    if outer.tag_class != 0 or outer.tag_number != 16:
        raise ASN1Error("证书外层不是 SEQUENCE")
    if outer.end != len(der):
        # Some files carry trailing bytes; tolerate but the parser records it
        # via the caller if desired.
        pass
    cert_parts = outer.children()
    if len(cert_parts) < 3:
        raise ASN1Error("证书字段不足")
    tbs = cert_parts[0]
    if tbs.tag_class != 0 or tbs.tag_number != 16:
        raise ASN1Error("tbsCertificate 不是 SEQUENCE")
    sig_alg_oid, _ = _parse_alg_id(cert_parts[1])
    unused, sig_bytes = as_bit_string(cert_parts[2])
    if unused != 0:
        raise ASN1Error("证书签名 BIT STRING 存在未使用位")

    items = tbs.children()
    idx = 0
    version = 1
    if items and items[0].tag_class == 2 and items[0].tag_number == 0:
        inner = items[0].children()
        if len(inner) != 1:
            raise ASN1Error("证书 version 包装异常")
        version = as_int(inner[0]) + 1
        idx = 1
    if len(items) < idx + 6:
        raise ASN1Error("tbsCertificate 字段不足")
    serial = as_int(items[idx])
    idx += 1
    tbs_sig_alg, _ = _parse_alg_id(items[idx])
    idx += 1
    issuer = parse_name(items[idx])
    idx += 1
    validity = items[idx].children()
    if len(validity) != 2:
        raise ASN1Error("Validity 字段不是两个时间")
    not_before = _parse_x509_time(validity[0])
    not_after = _parse_x509_time(validity[1])
    idx += 1
    subject = parse_name(items[idx])
    idx += 1
    spki_tlv = items[idx]
    idx += 1
    spki_parts = spki_tlv.children()
    if len(spki_parts) != 2:
        raise ASN1Error("SubjectPublicKeyInfo 字段异常")
    pub_alg_oid, curve_oid = _parse_alg_id(spki_parts[0])
    unused_bits, pub_bytes = as_bit_string(spki_parts[1])
    if unused_bits != 0:
        raise ASN1Error("公钥 BIT STRING 存在未使用位")
    curve = curve_for_oid(curve_oid or "")
    public_point = None
    rsa_n = None
    rsa_e = None
    if curve is not None:
        public_point = parse_public_point(pub_bytes, curve)
    elif pub_alg_oid == "1.2.840.113549.1.1.1":
        try:
            rsa_n, rsa_e = parse_rsa_public_key(pub_bytes)
        except ASN1Error:
            rsa_n = rsa_e = None

    extensions: List[Dict[str, Any]] = []
    for leftover in items[idx:]:
        if leftover.tag_class == 2 and leftover.tag_number == 3:
            extensions = _parse_extensions(leftover)

    # Tie the outer signature algorithm to the TBS field; a mismatch is a red flag.
    if tbs_sig_alg != sig_alg_oid:
        raise ASN1Error("tbsCertificate 与证书外层签名算法不一致")

    digest_name, sig_name = SIG_ALGORITHMS.get(sig_alg_oid, (None, oid_name(sig_alg_oid)))
    return CertificateInfo(
        der=der,
        subject=subject,
        issuer=issuer,
        serial_hex=serial.to_bytes(max(1, (serial.bit_length() + 7) // 8), "big").hex(),
        not_before_utc=not_before,
        not_after_utc=not_after,
        signature_alg_oid=sig_alg_oid,
        signature_alg_name=sig_name,
        digest_name=digest_name,
        signature=sig_bytes,
        tbs_der=tbs.raw,
        public_key_alg_oid=pub_alg_oid,
        curve_oid=curve_oid,
        curve_name=curve.name if curve else (oid_name(curve_oid) if curve_oid else None),
        public_point=public_point,
        rsa_n=rsa_n,
        rsa_e=rsa_e,
        public_key_bytes=pub_bytes,
        spki_der=spki_tlv.raw,
        extensions=extensions,
        sha256=hashlib.sha256(der).hexdigest(),
        sha1=hashlib.sha1(der).hexdigest(),
        version=version,
    )


def certificate_signature_check(child: CertificateInfo,
                                parent: CertificateInfo) -> Dict[str, Any]:
    """Verify parent signed child.  This is a local cryptographic check only."""
    if child.issuer_text != parent.subject_text:
        return {"ok": False, "supported": True,
                "reason": "颁发者名称与上级证书主体名称不一致"}
    if child.digest_name is None:
        return {"ok": None, "supported": False,
                "reason": f"不支持的签名算法：{child.signature_alg_name}"}
    if parent.public_key_alg_oid == "1.2.840.113549.1.1.1":
        if parent.rsa_n is None or parent.rsa_e is None:
            return {"ok": None, "supported": False, "reason": "RSA 公钥不可解析"}
        try:
            ok = verify_rsa_pkcs1((parent.rsa_n, parent.rsa_e), child.signature,
                                  child.tbs_der, child.digest_name)
            return {"ok": bool(ok), "supported": True,
                    "reason": "RSA PKCS#1 v1.5 验签通过" if ok else "RSA PKCS#1 v1.5 验签失败",
                    "algorithm": child.signature_alg_name}
        except ASN1Error as exc:
            return {"ok": False, "supported": True, "reason": f"RSA 验签数据异常：{exc}"}
    if parent.public_point is None or parent.curve_oid is None:
        return {"ok": None, "supported": False,
                "reason": f"不支持的上级公钥算法：{oid_name(parent.public_key_alg_oid)}"}
    curve = curve_for_oid(parent.curve_oid)
    if curve is None:
        return {"ok": None, "supported": False,
                "reason": f"不支持的曲线：{parent.curve_oid}"}
    try:
        ok = verify_ecdsa(parent.public_point, child.signature,
                          child.tbs_der, child.digest_name, curve)
        return {"ok": bool(ok), "supported": True,
                "reason": "ECDSA 验签通过" if ok else "ECDSA 验签失败",
                "algorithm": child.signature_alg_name}
    except ASN1Error as exc:
        return {"ok": False, "supported": True, "reason": f"验签数据异常：{exc}"}
    except Exception as exc:  # pragma: no cover - defensive
        return {"ok": None, "supported": False, "reason": f"验签异常：{exc}"}


def self_signed_check(cert: CertificateInfo) -> Dict[str, Any]:
    if cert.issuer_text != cert.subject_text:
        return {"ok": False, "supported": True, "reason": "不是自签名证书"}
    return certificate_signature_check(cert, cert)


# ---------------------------------------------------------------------------
# PEM / DER helpers
# ---------------------------------------------------------------------------

PEM_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----",
    re.DOTALL,
)


def find_pem_blocks(text: str) -> List[Dict[str, Any]]:
    blocks = []
    for match in PEM_RE.finditer(text):
        label = match.group(1).strip()
        body = match.group(2)
        b64 = "".join(body.split())
        record: Dict[str, Any] = {
            "label": label,
            "pem": match.group(0),
            "b64": b64,
            "start": match.start(),
            "end": match.end(),
        }
        try:
            der = base64.b64decode(b64, validate=True)
            record["der"] = der
            record["decoded_length"] = len(der)
            record["decode_ok"] = True
        except (binascii.Error, ValueError) as exc:
            record["der"] = b""
            record["decoded_length"] = 0
            record["decode_ok"] = False
            record["decode_error"] = str(exc)
        blocks.append(record)
    return blocks


def extract_der_from_pem(text: str, label: Optional[str] = None) -> Optional[bytes]:
    for block in find_pem_blocks(text):
        if label is None or block["label"] == label:
            return block.get("der") or None
    return None


# ---------------------------------------------------------------------------
# EC private keys -- verify-only, never expose the scalar
# ---------------------------------------------------------------------------


@dataclass
class PrivateKeyInfo:
    format: str
    curve_name: Optional[str]
    curve_oid: Optional[str]
    scalar_length: int
    derived_public_point: Optional[Tuple[int, int]]
    embedded_public: Optional[Tuple[int, int]]
    embedded_matches_derived: Optional[bool]
    public_fingerprint_sha256: str
    parse_notes: List[str] = field(default_factory=list)
    algorithm: str = "EC"
    rsa_n: Optional[int] = None
    rsa_e: Optional[int] = None
    public_key_bits: Optional[int] = None

    def summary(self) -> Dict[str, Any]:
        return {
            "format": self.format,
            "algorithm": self.algorithm,
            "curve": self.curve_name,
            "key_bits": self.public_key_bits,
            "scalar_length": self.scalar_length,
            "derived_public_fingerprint_sha256": self.public_fingerprint_sha256,
            "embedded_public_present": self.embedded_public is not None,
            "embedded_public_matches_derived": self.embedded_matches_derived,
            "notes": list(self.parse_notes),
        }


def _point_fingerprint(point: Tuple[int, int], curve: Curve) -> str:
    size = curve.size
    raw = b"\x04" + point[0].to_bytes(size, "big") + point[1].to_bytes(size, "big")
    return hashlib.sha256(raw).hexdigest()


def _sec1_private_key(der: bytes, outer_curve_oid: Optional[str] = None) -> PrivateKeyInfo:
    outer, _ = read_tlv(der)
    if outer.tag_number != 16 or outer.tag_class != 0:
        raise ASN1Error("EC 私钥外层不是 SEQUENCE")
    parts = outer.children()
    if len(parts) < 2:
        raise ASN1Error("EC 私钥字段不足")
    version = as_int(parts[0])
    if version != 1:
        # RFC 5915 says 1; tolerate 0 with a note.
        pass
    scalar = as_octets(parts[1])
    curve_oid = outer_curve_oid
    embedded_pub = None
    notes: List[str] = []
    for part in parts[2:]:
        if part.tag_class == 2 and part.tag_number == 0:
            inner = part.children()
            if inner and inner[0].tag_number == 6:
                curve_oid = oid_to_str(inner[0].content)
        elif part.tag_class == 2 and part.tag_number == 1:
            _, pub_bytes = as_bit_string(part.children()[0])
            if curve_oid and curve_for_oid(curve_oid):
                try:
                    embedded_pub = parse_public_point(pub_bytes, curve_for_oid(curve_oid))  # type: ignore[arg-type]
                except ASN1Error as exc:
                    notes.append(f"内嵌公钥解析失败：{exc}")
    curve = curve_for_oid(curve_oid or "")
    if curve is None:
        raise ASN1Error(f"不支持的 EC 私钥曲线：{curve_oid or '缺失'}")
    d = int.from_bytes(scalar, "big")
    if not (1 <= d < curve.n):
        raise ASN1Error("EC 私钥标量超出曲线阶范围")
    pub = scalar_mult(d, (curve.gx, curve.gy), curve)
    if pub is None:
        raise ASN1Error("无法从私钥推导公钥")
    return PrivateKeyInfo(
        format="EC PRIVATE KEY (RFC 5915 / SEC1)",
        curve_name=curve.name,
        curve_oid=curve.oid,
        scalar_length=len(scalar),
        derived_public_point=pub,
        embedded_public=embedded_pub,
        embedded_matches_derived=(embedded_pub == pub) if embedded_pub else None,
        public_fingerprint_sha256=_point_fingerprint(pub, curve),
        parse_notes=notes,
        algorithm="EC",
        public_key_bits=curve.p.bit_length(),
    )


def _rsa_private_key(der: bytes, outer_algorithm: str = "PKCS#1") -> PrivateKeyInfo:
    outer, _ = read_tlv(der)
    if outer.tag_class != 0 or outer.tag_number != 16:
        raise ASN1Error("RSA 私钥外层不是 SEQUENCE")
    parts = outer.children()
    if len(parts) < 4:
        raise ASN1Error("RSA 私钥字段不足")
    n = as_int(parts[1])
    e = as_int(parts[2])
    d = as_int(parts[3])
    if n <= 0 or e <= 0 or d <= 0:
        raise ASN1Error("RSA 私钥数值非法")
    pub_der = rsa_public_der(n, e)
    return PrivateKeyInfo(
        format=f"RSA PRIVATE KEY ({outer_algorithm})",
        curve_name=None,
        curve_oid=None,
        scalar_length=max(1, (d.bit_length() + 7) // 8),
        derived_public_point=None,
        embedded_public=None,
        embedded_matches_derived=None,
        public_fingerprint_sha256=hashlib.sha256(pub_der).hexdigest(),
        algorithm="RSA",
        rsa_n=n,
        rsa_e=e,
        public_key_bits=n.bit_length(),
    )


def _pkcs8_private_key(der: bytes) -> PrivateKeyInfo:
    outer, _ = read_tlv(der)
    if outer.tag_number != 16:
        raise ASN1Error("PKCS#8 外层不是 SEQUENCE")
    parts = outer.children()
    if len(parts) < 3:
        raise ASN1Error("PKCS#8 字段不足")
    alg_oid, curve_oid = _parse_alg_id(parts[1])
    inner_der = as_octets(parts[2])
    if alg_oid == "1.2.840.10045.2.1":
        info = _sec1_private_key(inner_der, curve_oid)
        info.format = "EC PRIVATE KEY (PKCS#8)"
        return info
    if alg_oid == "1.2.840.113549.1.1.1":
        info = _rsa_private_key(inner_der, "PKCS#8")
        info.format = "RSA PRIVATE KEY (PKCS#8)"
        return info
    raise ASN1Error(f"PKCS#8 私钥算法不受支持：{oid_name(alg_oid)}")


def parse_private_key_der(der: bytes) -> PrivateKeyInfo:
    try:
        outer, _ = read_tlv(der)
    except ASN1Error:
        raise
    parts = outer.children() if outer.constructed else []
    if len(parts) >= 3 and parts[1].tag_number == 16:
        return _pkcs8_private_key(der)
    if len(parts) >= 4 and parts[1].tag_number == 2 and parts[2].tag_number == 2:
        return _rsa_private_key(der, "PKCS#1")
    return _sec1_private_key(der)


def parse_private_key_pem(text: str) -> PrivateKeyInfo:
    blocks = find_pem_blocks(text)
    if not blocks:
        raise ASN1Error("未找到 PEM 私钥块")
    candidates = [b for b in blocks if b["label"] in ("EC PRIVATE KEY", "RSA PRIVATE KEY", "PRIVATE KEY")]
    if not candidates:
        raise ASN1Error("PEM 中没有 EC/RSA/PRIVATE KEY 块")
    block = candidates[0]
    if not block.get("decode_ok"):
        raise ASN1Error(f"PEM Base64 解码失败：{block.get('decode_error', '未知原因')}")
    info = parse_private_key_der(block["der"])
    if block["label"] not in info.format:
        info.parse_notes.append(f"PEM 标签为 {block['label']}")
    return info


def parse_certificate_pem(text: str) -> Optional[CertificateInfo]:
    for block in find_pem_blocks(text):
        if block["label"] == "CERTIFICATE" and block.get("decode_ok"):
            return parse_certificate_der(block["der"])
    return None


def parse_certificates_from_pem(text: str) -> List[CertificateInfo]:
    out = []
    for block in find_pem_blocks(text):
        if block["label"] == "CERTIFICATE" and block.get("decode_ok"):
            out.append(parse_certificate_der(block["der"]))
    return out


def digest_hex(data: bytes, name: str = "sha256") -> str:
    return hashlib.new(name, data).hexdigest()

