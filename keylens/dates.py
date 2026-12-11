"""Local-date rules and readable duration formatting.

All decisions use the machine's local clock/timezone.  No network time service
is contacted anywhere in this project.
"""
from __future__ import annotations

import math
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

EXPIRY_RULE = (
    "以证书 notAfter 的精确时刻换算成本地时间为准：本地当前时间 ≤ notAfter 时有效（含相等瞬间），"
    "超过即过期；到期日当天并非整天有效。剩余/过期天数按本地日历日期差显示，0 天表示当天，"
    "并另附精确剩余或已过时长。"
)
START_RULE = "以证书 notBefore 的精确时刻为准：本地当前时间 < notBefore 时尚未生效。"


def now_local() -> datetime:
    """Current local time with timezone information."""
    return datetime.now().astimezone()


def to_local(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone()


def to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def local_iso(dt: datetime) -> str:
    loc = to_local(dt)
    return loc.strftime("%Y-%m-%d %H:%M:%S %z")


def local_date(dt: datetime) -> str:
    return to_local(dt).strftime("%Y-%m-%d")


def utc_iso(dt: datetime) -> str:
    return to_utc(dt).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_payload(now: Optional[datetime] = None) -> Dict[str, str]:
    current = (now or now_local()).astimezone()
    return {
        "local_datetime": current.strftime("%Y-%m-%d %H:%M:%S"),
        "local_date": current.strftime("%Y-%m-%d"),
        "timezone": current.strftime("%Z") or current.tzname() or "本地时区",
        "utc_offset": current.strftime("%z"),
        "utc_datetime": to_utc(current).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "本机系统时钟（未联网校时）",
    }


def human_duration(seconds: float) -> str:
    seconds = max(0, int(round(seconds)))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    pieces = []
    if days:
        pieces.append(f"{days} 天")
    if hours:
        pieces.append(f"{hours} 小时")
    if minutes and len(pieces) < 2:
        pieces.append(f"{minutes} 分钟")
    if not pieces:
        if secs:
            pieces.append(f"{secs} 秒")
        else:
            pieces.append("不足 1 秒")
    return " ".join(pieces[:2])


def date_diff_days(a: date, b: date) -> int:
    return (a - b).days


def validity_metrics(not_before_utc: Optional[datetime],
                     not_after_utc: Optional[datetime],
                     now: Optional[datetime] = None) -> Dict[str, Any]:
    """Compute local-time phase, remaining/expired days, and evidence strings."""
    current = (now or now_local()).astimezone()
    out: Dict[str, Any] = {
        "now_local": current.strftime("%Y-%m-%d %H:%M:%S %z"),
        "now_utc": to_utc(current).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rule": EXPIRY_RULE,
        "start_rule": START_RULE,
        "phase": "unknown",
        "expiry_date": None,
        "start_date": None,
        "not_before_local": None,
        "not_after_local": None,
        "not_before_utc": None,
        "not_after_utc": None,
        "remaining_days": None,
        "expired_days": None,
        "remaining_seconds": None,
        "expired_seconds": None,
        "display": "日期未知",
        "precise": "无法计算",
        "today_is_expiry_day": False,
    }
    if not_after_utc is not None:
        nb = to_local(not_before_utc) if not_before_utc else None
        na = to_local(not_after_utc)
        out["expiry_date"] = na.strftime("%Y-%m-%d")
        out["start_date"] = nb.strftime("%Y-%m-%d") if nb else None
        out["not_before_local"] = nb.strftime("%Y-%m-%d %H:%M:%S %z") if nb else None
        out["not_after_local"] = na.strftime("%Y-%m-%d %H:%M:%S %z")
        out["not_before_utc"] = to_utc(not_before_utc).strftime("%Y-%m-%dT%H:%M:%SZ") if not_before_utc else None
        out["not_after_utc"] = to_utc(not_after_utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        out["today_is_expiry_day"] = current.date() == na.date()
        if nb is not None and current < nb:
            out["phase"] = "not_started"
            delta = (nb - current).total_seconds()
            calendar_days = (nb.date() - current.date()).days
            out["remaining_days"] = max(0, calendar_days)
            out["remaining_seconds"] = int(delta)
            out["display"] = f"未生效（还有 {max(0, calendar_days)} 天）"
            out["precise"] = f"距离 notBefore 还有 {human_duration(delta)}"
        elif current <= na:
            out["phase"] = "valid"
            delta = (na - current).total_seconds()
            calendar_days = (na.date() - current.date()).days
            out["remaining_days"] = max(0, calendar_days)
            out["remaining_seconds"] = int(delta)
            if calendar_days == 0:
                out["display"] = "今天到期"
            else:
                out["display"] = f"剩余 {calendar_days} 天"
            out["precise"] = f"距离 notAfter 还有 {human_duration(delta)}"
        else:
            out["phase"] = "expired"
            delta = (current - na).total_seconds()
            calendar_days = (current.date() - na.date()).days
            out["expired_days"] = max(0, calendar_days)
            out["expired_seconds"] = int(delta)
            if calendar_days == 0:
                out["display"] = "已过期不足 1 天"
            else:
                out["display"] = f"已过期 {calendar_days} 天"
            out["precise"] = f"已超过 notAfter {human_duration(delta)}"
    elif not_before_utc is not None:
        nb = to_local(not_before_utc)
        out["start_date"] = nb.strftime("%Y-%m-%d")
        out["not_before_local"] = nb.strftime("%Y-%m-%d %H:%M:%S %z")
        out["not_before_utc"] = to_utc(not_before_utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        out["phase"] = "unknown"
        out["display"] = "到期日期未知"
        out["precise"] = "有 notBefore，但没有可解析的 notAfter"
    return out


_DATE_PATTERNS = [
    (re.compile(r"^(?P<y>20\d{2})[-/](?P<m>\d{2})[-/](?P<d>\d{2})(?:[T ](?P<H>\d{2}):(?P<M>\d{2})(?::(?P<S>\d{2}))?)?$"), "YYYY-MM-DD"),
    (re.compile(r"^(?P<y>20\d{2})(?P<m>\d{2})(?P<d>\d{2})(?P<H>\d{2})(?P<M>\d{2})(?P<S>\d{2})?$"), "YYYYMMDDHHMMSS"),
    (re.compile(r"^(?P<y>20\d{2})(?P<m>\d{2})(?P<d>\d{2})$"), "YYYYMMDD"),
]


def parse_date_like(value: Any, *, timezone_name: str = "UTC") -> Optional[Dict[str, Any]]:
    """Parse common date encodings without pretending ambiguous values are dates."""
    if value is None or isinstance(value, bool):
        return None
    raw = str(value).strip()
    if not raw:
        return None
    iso_m = re.match(
        r"^(?P<y>20\d{2})-(?P<m>\d{2})-(?P<d>\d{2})[T ](?P<H>\d{2}):(?P<M>\d{2})(?::(?P<S>\d{2}))?(?P<tz>Z|[+-]\d{2}:?\d{2})$",
        raw,
    )
    if iso_m:
        try:
            parts = iso_m.groupdict()
            tz = parts.get("tz") or "Z"
            dt = datetime(int(parts["y"]), int(parts["m"]), int(parts["d"]),
                          int(parts["H"]), int(parts["M"]), int(parts.get("S") or 0),
                          tzinfo=timezone.utc)
            if tz != "Z":
                sign = 1 if tz[0] == "+" else -1
                compact = tz[1:].replace(":", "")
                dt -= sign * timedelta(hours=int(compact[:2]), minutes=int(compact[2:]))
            return {
                "iso_date": dt.strftime("%Y-%m-%d"),
                "utc": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "format": "ISO 8601 日期时间",
                "raw": raw,
                "has_time": True,
            }
        except ValueError:
            pass
    for pattern, fmt in _DATE_PATTERNS:
        m = pattern.match(raw)
        if not m:
            continue
        try:
            parts = m.groupdict()
            year = int(parts["y"])
            month = int(parts["m"])
            day = int(parts["d"])
            hour = int(parts.get("H") or 0)
            minute = int(parts.get("M") or 0)
            second = int(parts.get("S") or 0)
            if not (2000 <= year <= 2100):
                return None
            dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
            return {
                "iso_date": dt.strftime("%Y-%m-%d"),
                "utc": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "format": fmt,
                "raw": raw,
                "has_time": bool(parts.get("H")),
            }
        except ValueError:
            continue
    if re.fullmatch(r"\d{10}", raw):
        try:
            dt = datetime.fromtimestamp(int(raw), tz=timezone.utc)
            if 2000 <= dt.year <= 2100:
                return {"iso_date": dt.strftime("%Y-%m-%d"), "utc": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "format": "Unix 秒时间戳", "raw": raw, "has_time": True}
        except (OverflowError, OSError, ValueError):
            pass
    if re.fullmatch(r"\d{13}", raw):
        try:
            dt = datetime.fromtimestamp(int(raw) / 1000, tz=timezone.utc)
            if 2000 <= dt.year <= 2100:
                return {"iso_date": dt.strftime("%Y-%m-%d"), "utc": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "format": "Unix 毫秒时间戳", "raw": raw, "has_time": True}
        except (OverflowError, OSError, ValueError):
            pass
    return None


def date_candidate(raw: Any, source: str, *, confidence: float,
                   reason: str, adopted: bool = False,
                   status: str = "候选", original_format: Optional[str] = None,
                   converted_utc: Optional[str] = None,
                   converted_local: Optional[str] = None) -> Dict[str, Any]:
    parsed = parse_date_like(raw)
    local_date = converted_local
    if local_date and len(local_date) >= 10 and re.match(r"20\d{2}-\d{2}-\d{2}", local_date):
        local_date_out = local_date[:10]
    else:
        local_date_out = None
    iso = local_date_out or (parsed or {}).get("iso_date")
    if not iso and converted_utc:
        try:
            iso = datetime.strptime(converted_utc, "%Y-%m-%dT%H:%M:%SZ").strftime("%Y-%m-%d")
        except ValueError:
            iso = None
    return {
        "raw": str(raw),
        "source": source,
        "original_format": original_format or (parsed or {}).get("format", "未知"),
        "converted_utc": converted_utc or (parsed or {}).get("utc"),
        "converted_local": converted_local,
        "iso_date": iso,
        "confidence": round(float(confidence), 3),
        "reason": reason,
        "adopted": adopted,
        "status": status,
    }
