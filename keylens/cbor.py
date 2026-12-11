"""Small CBOR decoder for Android provisioning-information extensions.

No network, no code execution.  Supports the deterministic subset used by
Android's keybox metadata; unknown major types are reported, never guessed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


class CBORError(ValueError):
    pass


@dataclass
class CBORResult:
    value: Any
    bytes_consumed: int
    bytes_total: int
    items: int


@dataclass
class _Node:
    value: Any
    start: int
    end: int
    type_name: str


class Decoder:
    def __init__(self, data: bytes, *, max_depth: int = 12, max_items: int = 2048):
        self.data = data
        self.pos = 0
        self.depth = 0
        self.items = 0
        self.max_depth = max_depth
        self.max_items = max_items
        self.spans: Dict[str, Tuple[int, int]] = {}

    def _take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise CBORError(f"CBOR 数据被截断：需要 {n} 字节，剩余 {len(self.data) - self.pos}")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def _arg(self, ai: int) -> Optional[int]:
        if ai < 24:
            return ai
        if ai == 24:
            return self._take(1)[0]
        if ai == 25:
            return int.from_bytes(self._take(2), "big")
        if ai == 26:
            return int.from_bytes(self._take(4), "big")
        if ai == 27:
            return int.from_bytes(self._take(8), "big")
        if ai == 31:
            return None
        raise CBORError(f"非法 CBOR additional information: {ai}")

    def read(self) -> Any:
        if self.items >= self.max_items:
            raise CBORError("CBOR 条目数量超过安全上限")
        self.items += 1
        if self.pos >= len(self.data):
            raise CBORError("CBOR 数据意外结束")
        start = self.pos
        initial = self._take(1)[0]
        major = initial >> 5
        ai = initial & 0x1F
        arg = self._arg(ai)

        if major == 0:
            value: Any = arg
            type_name = "unsigned int"
        elif major == 1:
            value = -1 - (arg or 0)
            type_name = "negative int"
        elif major == 2:
            if arg is None:
                chunks = []
                while True:
                    if self.pos >= len(self.data):
                        raise CBORError("不确定长字节串未结束")
                    if self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    chunk = self.read()
                    if not isinstance(chunk, (bytes, bytearray)):
                        raise CBORError("不确定长字节串包含非字节块")
                    chunks.append(bytes(chunk))
                value = b"".join(chunks)
            else:
                value = self._take(arg)
            type_name = "bytes"
        elif major == 3:
            if arg is None:
                chunks = []
                while True:
                    if self.pos >= len(self.data):
                        raise CBORError("不确定长文本未结束")
                    if self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    chunk = self.read()
                    if not isinstance(chunk, str):
                        raise CBORError("不确定长文本包含非文本块")
                    chunks.append(chunk)
                value = "".join(chunks)
            else:
                raw = self._take(arg)
                try:
                    value = raw.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise CBORError(f"CBOR 文本不是合法 UTF-8：{exc}") from exc
            type_name = "text"
        elif major == 4:
            if self.depth >= self.max_depth:
                raise CBORError("CBOR 嵌套过深")
            self.depth += 1
            arr: List[Any] = []
            if arg is None:
                while True:
                    if self.pos >= len(self.data):
                        raise CBORError("不确定长数组未结束")
                    if self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    arr.append(self.read())
            else:
                for _ in range(arg):
                    arr.append(self.read())
            self.depth -= 1
            value = arr
            type_name = "array"
        elif major == 5:
            if self.depth >= self.max_depth:
                raise CBORError("CBOR 嵌套过深")
            self.depth += 1
            obj: Dict[str, Any] = {}
            pairs = arg
            if pairs is None:
                while True:
                    if self.pos >= len(self.data):
                        raise CBORError("不确定长 map 未结束")
                    if self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    k = self.read()
                    v = self.read()
                    obj[_key_repr(k)] = v
            else:
                for _ in range(pairs):
                    k = self.read()
                    v = self.read()
                    obj[_key_repr(k)] = v
            self.depth -= 1
            value = obj
            type_name = "map"
        elif major == 6:
            if self.depth >= self.max_depth:
                raise CBORError("CBOR 标签嵌套过深")
            self.depth += 1
            tagged = self.read()
            self.depth -= 1
            value = {"__cbor_tag__": arg, "value": tagged}
            type_name = f"tag({arg})"
        elif major == 7:
            simple = arg
            if simple == 20:
                value, type_name = False, "false"
            elif simple == 21:
                value, type_name = True, "true"
            elif simple in (22, 23):
                value, type_name = None, "null/undefined"
            elif simple == 25:
                raise CBORError("暂不支持半精度浮点")
            elif simple == 26:
                import struct
                value = struct.unpack(">f", self._take(4))[0]
                type_name = "float32"
            elif simple == 27:
                import struct
                value = struct.unpack(">d", self._take(8))[0]
                type_name = "float64"
            elif simple == 31:
                raise CBORError("意外的 CBOR break")
            else:
                value, type_name = {"__cbor_simple__": simple}, "simple"
        else:  # pragma: no cover - major is 3 bits
            raise CBORError(f"未知 CBOR major type: {major}")
        end = self.pos
        self.spans.setdefault(str(len(self.spans)), (start + 1, end))
        return value


def _key_repr(key: Any) -> str:
    if isinstance(key, int):
        return str(key)
    if isinstance(key, str):
        return key
    if isinstance(key, bytes):
        return "0x" + key.hex()
    return str(key)


def decode(data: bytes) -> CBORResult:
    if not data:
        raise CBORError("CBOR 数据为空")
    decoder = Decoder(data)
    value = decoder.read()
    return CBORResult(value, decoder.pos, len(data), decoder.items)


def decode_object(data: bytes) -> Dict[str, Any]:
    result = decode(data)
    if result.bytes_consumed != result.bytes_total:
        raise CBORError(f"CBOR 尾部有 {result.bytes_total - result.bytes_consumed} 字节未消费")
    if not isinstance(result.value, dict):
        raise CBORError("CBOR 顶层不是 map")
    return result.value


def hex_preview(data: bytes, limit: int = 96) -> str:
    h = data[:limit].hex(" ")
    return h + (" …" if len(data) > limit else "")


def ascii_preview(data: bytes, limit: int = 160) -> str:
    out = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])
    return out + ("…" if len(data) > limit else "")
