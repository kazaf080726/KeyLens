"""Remote revocation status with strict local/online separation.

Local mode only reads the cache (never writes, never opens a socket).
Online mode may issue exactly one GET to Google's official attestation status
endpoint.  The request contains no keybox, serial, private key, or user data.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.request import Request, urlopen

from .asn1 import CertificateInfo

STATUS_URL = "https://android.googleapis.com/attestation/status"
CACHE_VERSION = 1
CACHE_MAX_AGE_SECONDS = 12 * 60 * 60
MAX_CACHE_BYTES = 32 * 1024 * 1024
DEFAULT_TIMEOUT = 20


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


@dataclass
class RevocationContext:
    mode: str
    source: str                    # online / cache / local_cache / none
    fetched_at: str = ""
    fetched_epoch: float = 0.0
    http_date: str = ""
    elapsed_ms: float = 0.0
    cache_age_seconds: Optional[float] = None
    cache_stale: Optional[bool] = None
    cache_readonly: bool = False
    cache_path: str = ""
    entries_count: int = 0
    entries: Dict[str, Any] = field(default_factory=dict)
    attempted: bool = False
    success: bool = False
    error: str = ""
    http_status: Optional[int] = None
    cache_error: str = ""
    notes: List[str] = field(default_factory=list)

    def public(self) -> Dict[str, Any]:
        age = self.cache_age_seconds
        return {
            "mode": self.mode,
            "source": self.source,
            "source_label": {
                "online": "在线查询",
                "cache": "本地缓存",
                "local_cache": "本地缓存（只读）",
                "none": "无本地缓存" if self.mode == "local" else "无可用数据",
            }.get(self.source, self.source),
            "fetched_at": self.fetched_at,
            "http_date": self.http_date,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "cache_age_seconds": round(age, 0) if age is not None else None,
            "cache_age_text": self._age_text(age),
            "cache_stale": self.cache_stale,
            "cache_expired": self.cache_stale,
            "cache_max_age_seconds": CACHE_MAX_AGE_SECONDS,
            "cache_readonly": self.cache_readonly,
            "cache_path": self.cache_path,
            "entries_count": self.entries_count,
            "attempted": self.attempted,
            "success": self.success,
            "error": self.error,
            "http_status": self.http_status,
            "cache_error": self.cache_error,
            "notes": list(self.notes),
        }

    @staticmethod
    def _age_text(age: Optional[float]) -> Optional[str]:
        if age is None:
            return None
        if age < 60:
            return "刚刚"
        if age < 3600:
            return f"{int(age // 60)} 分钟前"
        if age < 86400:
            return f"{age / 3600:.1f} 小时前"
        return f"{age / 86400:.1f} 天前"


def _normalize_serial(serial_hex: str) -> Tuple[str, Optional[str]]:
    """Return (hex-no-leading-zero, decimal-string) for a certificate serial."""
    h = (serial_hex or "").strip().lower()
    h = "".join(ch for ch in h if ch in "0123456789abcdef")
    if not h:
        return "", None
    try:
        n = int(h, 16)
    except ValueError:
        return h.lstrip("0"), None
    return format(n, "x"), str(n)


def _entry_map(entries: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in entries.items():
        key = str(k).strip().lower()
        # Official status keys are normally lowercase hex without leading zeros;
        # some deployments/snapshots use decimal serial strings.  Index both.
        if key.startswith("0x"):
            key = key[2:]
        out[key] = v
        out[key.lstrip("0") or "0"] = v
        if key.isdigit():
            try:
                out[format(int(key), "x")] = v
            except ValueError:
                pass
        else:
            try:
                out[str(int(key, 16))] = v
            except ValueError:
                pass
    return out


def lookup_serial(index: Dict[str, Any], cert: CertificateInfo) -> Dict[str, Any]:
    h, dec = _normalize_serial(cert.serial_hex)
    entry = index.get(h) if h else None
    if entry is None and dec is not None:
        entry = index.get(dec)
    if entry is None:
        return {"listed": False, "raw_status": None, "reason": None}
    status = str(entry.get("status") or "").upper() if isinstance(entry, dict) else ""
    reason = entry.get("reason") if isinstance(entry, dict) else None
    return {"listed": True, "raw_status": status or None, "reason": reason}


def _status(entry: Dict[str, Any]) -> str:
    raw = (entry.get("raw_status") or "").upper()
    return "revoked" if raw in ("REVOKED", "SUSPENDED") else "not_revoked"


class RevocationService:
    def __init__(self, base_dir: str, *, audit=None):
        self.base_dir = Path(base_dir).resolve()
        self.cache_path = self.base_dir / "缓存" / "status.json"
        self.audit = audit or (lambda event: None)
        self.lock = threading.Lock()
        self._last_context: Optional[RevocationContext] = None

    # -- cache ---------------------------------------------------------
    def _read_cache(self) -> Tuple[Optional[Dict[str, Any]], str]:
        path = self.cache_path
        if not path.exists():
            return None, "本地缓存不存在"
        try:
            size = path.stat().st_size
            if size > MAX_CACHE_BYTES:
                return None, f"本地缓存过大（{size} bytes），已拒绝读取"
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
                return None, "本地缓存格式异常：缺少 entries map"
            if len(data["entries"]) > 500_000:
                return None, "本地缓存条目数量异常"
            return data, ""
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            return None, f"本地缓存不可用：{exc}"

    def _context_from_cache(self, data: Dict[str, Any], *, readonly: bool,
                            error: str = "", stale_override: Optional[bool] = None) -> RevocationContext:
        fetched = float(data.get("fetched_epoch") or 0)
        if not fetched:
            try:
                fetched = self.cache_path.stat().st_mtime
            except OSError:
                fetched = 0
        age = max(0.0, time.time() - fetched) if fetched else None
        if stale_override is not None:
            stale = stale_override
        elif age is not None:
            stale = age > CACHE_MAX_AGE_SECONDS
        else:
            stale = None
        entries = data.get("entries") if isinstance(data.get("entries"), dict) else {}
        notes = [
            "来自本地缓存，可能不是最新；如需最新状态请使用联网版。",
            "本地版只读缓存，绝不会为刷新缓存而发起远程请求。",
        ] if readonly else ["使用本地缓存；缓存可能不是最新。"]
        if error:
            notes.insert(0, error)
        return RevocationContext(
            mode="local" if readonly else "online",
            source="local_cache" if readonly else "cache",
            fetched_at=str(data.get("fetched_at") or _iso(fetched) if fetched else ""),
            fetched_epoch=fetched,
            http_date=str(data.get("http_date") or ""),
            cache_age_seconds=age,
            cache_stale=stale,
            cache_readonly=readonly,
            cache_path=str(self.cache_path),
            entries_count=len(entries),
            entries=entries,
            attempted=False,
            success=False,
            error=error,
            notes=notes,
        )

    def local_context(self) -> RevocationContext:
        data, err = self._read_cache()
        if data is None:
            return RevocationContext(
                mode="local", source="none", cache_readonly=True,
                cache_path=str(self.cache_path), cache_error=err,
                notes=["无本地吊销缓存，吊销状态未知；本地版不会联网获取。"],
            )
        return self._context_from_cache(data, readonly=True, error=err)

    # -- network -------------------------------------------------------
    def _fetch(self) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
        started = time.perf_counter()
        event = {"ts": _iso(time.time()), "url": STATUS_URL, "mode": "online",
                 "method": "GET", "request_bytes": 0, "sent_keybox": False}
        try:
            req = Request(STATUS_URL, headers={
                "Accept": "application/json",
                "User-Agent": "KeyLens/1.0 (local keybox analyser; status check)",
            }, method="GET")
            with urlopen(req, timeout=DEFAULT_TIMEOUT) as res:
                final_url = getattr(res, "geturl", lambda: STATUS_URL)()
                if final_url != STATUS_URL:
                    raise ValueError(f"远程端点发生重定向，已拒绝：{final_url}")
                raw = res.read(MAX_CACHE_BYTES + 1)
                if len(raw) > MAX_CACHE_BYTES:
                    raise ValueError("远程吊销列表超过大小上限")
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
                    raise ValueError("远程响应格式异常：缺少 entries map")
                if len(data["entries"]) > 500_000:
                    raise ValueError("远程响应条目数量异常")
                event.update({
                    "status": getattr(res, "status", None),
                    "http_date": res.headers.get("Date"),
                    "bytes": len(raw),
                    "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
                    "ok": True,
                })
                self.audit(event)
                return data, event
        except Exception as exc:  # noqa: BLE001
            event.update({
                "status": None,
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
            })
            self.audit(event)
            return None, event

    def _save_cache(self, data: Dict[str, Any], event: Dict[str, Any]) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        now = time.time()
        payload = {
            "version": CACHE_VERSION,
            "source_url": STATUS_URL,
            "fetched_at": _iso(now),
            "fetched_epoch": now,
            "http_date": event.get("http_date") or "",
            "entries": data["entries"],
            "sha256": hashlib.sha256(
                json.dumps(data["entries"], ensure_ascii=False, sort_keys=True).encode("utf-8")
            ).hexdigest(),
        }
        tmp = self.cache_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.cache_path)

    def online_context(self, *, force: bool = False) -> RevocationContext:
        with self.lock:
            cache, cache_err = self._read_cache()
            if cache and not force:
                cached = self._context_from_cache(cache, readonly=False)
                if cached.cache_age_seconds is not None and cached.cache_age_seconds < CACHE_MAX_AGE_SECONDS:
                    cached.notes = ["使用本地已验证缓存（12 小时内）；未发起远程请求。"]
                    cached.success = True
                    self._last_context = cached
                    return cached
            data, event = self._fetch()
            if data is not None:
                try:
                    self._save_cache(data, event)
                except OSError as exc:
                    cache_err = f"缓存写入失败：{exc}"
                fetched = time.time()
                ctx = RevocationContext(
                    mode="online", source="online",
                    fetched_at=_iso(fetched), fetched_epoch=fetched,
                    http_date=event.get("http_date") or "",
                    elapsed_ms=float(event.get("elapsed_ms") or 0),
                    cache_age_seconds=0.0, cache_stale=False,
                    cache_readonly=False, cache_path=str(self.cache_path),
                    entries_count=len(data["entries"]), entries=data["entries"],
                    attempted=True, success=True,
                    http_status=event.get("status"),
                    cache_error=cache_err,
                    notes=["远程查询成功；仅访问 Google 官方 attestation/status 端点。",
                           "该端点未在响应中提供可独立验证的签名，本工具依赖 HTTPS/系统信任链；不把它当作独立签名凭证。"],
                )
                self._last_context = ctx
                return ctx
            # fallback
            if cache:
                ctx = self._context_from_cache(cache, readonly=False,
                                               error="远程查询失败，已回退本地缓存；缓存可能不是最新。",
                                               stale_override=True)
                ctx.attempted = True
                ctx.error = event.get("error") or "远程查询失败"
                ctx.http_status = event.get("status")
                ctx.elapsed_ms = float(event.get("elapsed_ms") or 0)
                self._last_context = ctx
                return ctx
            ctx = RevocationContext(
                mode="online", source="none", attempted=True, success=False,
                elapsed_ms=float(event.get("elapsed_ms") or 0),
                http_status=event.get("status"),
                error=event.get("error") or "远程查询失败，且无本地缓存",
                cache_path=str(self.cache_path), cache_error=cache_err,
                notes=["查询失败，联网吊销状态未知；不得判定为未吊销。"],
            )
            self._last_context = ctx
            return ctx

    # -- per-key lookup ------------------------------------------------
    def evaluate(self, certs: Sequence[CertificateInfo],
                 context: RevocationContext) -> Dict[str, Any]:
        return evaluate_certificates(certs, context)


def evaluate_certificates(certs: Sequence[CertificateInfo],
                          context: RevocationContext) -> Dict[str, Any]:
    """Evaluate every certificate serial and return an explainable object."""
    index = _entry_map(context.entries) if context.entries else {}
    creds = []
    leaf_status = "unknown"
    overall_revoked = False
    total = len(certs)
    for i, cert in enumerate(certs):
        role = "leaf" if i == 0 else ("root" if i == total - 1 else "intermediate")
        hit = lookup_serial(index, cert)
        listed = hit["listed"]
        raw = hit["raw_status"]
        if listed and raw in ("REVOKED", "SUSPENDED"):
            state = "revoked"
            overall_revoked = True
        elif context.source == "local_cache":
            state = "cache" if not listed else "revoked"
        elif context.source == "cache":
            state = "cache" if not listed else "revoked"
        elif context.source == "online" and context.success:
            state = "not_revoked"
        elif context.mode == "local" and context.source == "none":
            state = "local_no_cache"
        else:
            state = "query_failed"
        creds.append({
            "index": i, "role": role, "serial": cert.serial_hex,
            "subject": cert.subject_text, "listed": listed,
            "raw_status": raw, "reason": hit.get("reason"),
            "state": state, "source": context.source,
        })
        if i == 0:
            leaf_status = state if state in ("revoked", "not_revoked", "cache",
                                             "query_failed", "local_no_cache") else "unknown"
    if overall_revoked:
        leaf_status = "revoked"
    label = {
        "revoked": "已吊销", "not_revoked": "未吊销", "cache": "使用缓存",
        "query_failed": "查询失败", "local_no_cache": "无本地缓存",
    }.get(leaf_status, "未知")
    cache_trusted = bool(context.source == "cache" and context.cache_stale is False
                         and not context.error)
    return {
        "state": leaf_status,
        "label": label,
        "cache_fresh": bool(context.source in ("cache", "local_cache") and context.cache_stale is False),
        "cache_trusted": cache_trusted,
        "raw_status": next((c["raw_status"] for c in creds if c["role"] == "leaf" and c["raw_status"]), None),
        "source": context.source,
        "source_label": context.public()["source_label"],
        "cache_readonly": context.cache_readonly,
        "cache_stale": context.cache_stale,
        "cache_age_seconds": context.cache_age_seconds,
        "fetched_at": context.fetched_at,
        "query_error": context.error,
        "aborted": False,
        "certificates": creds,
        "summary": _summary_text(leaf_status, context, creds),
    }


def _summary_text(status: str, ctx: RevocationContext, creds: Sequence[Dict[str, Any]]) -> str:
    if status == "revoked":
        leaf = next((c for c in creds if c["role"] == "leaf"), None)
        raw = (leaf or {}).get("raw_status") or ""
        if ctx.source == "local_cache":
            return f"本地缓存命中已吊销（原始状态 {raw}；缓存可能不是最新）。"
        if ctx.source == "cache":
            return f"缓存命中已吊销（原始状态 {raw}；缓存可能不是最新）。"
        return f"在线吊销列表命中已吊销（原始状态 {raw}）。"
    if status == "not_revoked":
        return "在线吊销列表未命中该证书序列号。"
    if status == "cache":
        if ctx.source == "cache" and ctx.cache_stale is False and not ctx.error:
            return "使用 12 小时内的 Google 官方吊销缓存，未命中；缓存仍可能不是最新。"
        return "使用本地吊销缓存，未命中；缓存可能不是最新，不能视为当前未吊销。"
    if status == "query_failed":
        return "查询失败，联网吊销状态未知；未判定为未吊销。"
    if status == "local_no_cache":
        return "无本地吊销缓存，吊销状态未知；本地版不会联网获取。"
    return "吊销状态未知。"


def load_local_status_only(base_dir: str) -> Dict[str, Any]:
    """Convenience helper used by tests; never performs network I/O."""
    svc = RevocationService(base_dir)
    ctx = svc.local_context()
    return ctx.public()
