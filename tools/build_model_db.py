#!/usr/bin/env python3
"""Build the bundled offline phone/tablet model catalog.

Development-only script: it fetches public upstream datasets and writes
data/device_models.json.  The packaged application never performs these
network requests.

Sources:
  * androidtrackers/certified-android-devices (MIT)
  * KHwang9883/MobileModels (data CC BY-NC-SA 4.0)
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "device_models.json"
UA = "KeyLens-model-db-builder/1.0 (+https://github.com/kazaf080726/KeyLens)"

MM_BRANDS = {
    "huawei": ("huawei", "华为", ["HUAWEI", "Huawei", "华为"]),
    "honor": ("honor", "荣耀", ["HONOR", "Honor", "荣耀"]),
    "xiaomi": ("xiaomi", "小米", ["Xiaomi", "xiaomi", "小米"]),
    "oneplus": ("oneplus", "OnePlus", ["OnePlus", "OnePlus", "一加"]),
    "redmi": ("redmi", "红米", ["Redmi", "redmi", "红米"]),
    "poco": ("poco", "POCO", ["POCO", "Poco"]),
    "iqoo": ("iqoo", "iQOO", ["iQOO", "iQOO"]),
    "redmagic": ("redmagic", "红魔", ["RedMagic", "Red Magic", "红魔"]),
    "oppo": ("oppo", "OPPO", ["OPPO", "Oppo"]),
    "vivo": ("vivo", "vivo", ["vivo", "Vivo"]),
    "realme": ("realme", "realme", ["realme", "Realme"]),
    "samsung": ("samsung", "三星", ["Samsung", "SAMSUNG", "三星"]),
    "google": ("google", "Google", ["Google", "google"]),
    "motorola": ("motorola", "摩托罗拉", ["Motorola", "MOTOROLA", "摩托罗拉"]),
    "sony": ("sony", "索尼", ["Sony", "SONY", "索尼"]),
    "nokia": ("nokia", "诺基亚", ["Nokia", "NOKIA", "诺基亚"]),
    "nothing": ("nothing", "Nothing", ["Nothing", "NOTHING"]),
    "nubia": ("nubia", "努比亚", ["nubia", "Nubia", "努比亚"]),
    "zte": ("zte", "中兴", ["ZTE", "Zte", "中兴"]),
    "meizu": ("meizu", "魅族", ["Meizu", "MEIZU", "魅族"]),
    "lenovo": ("lenovo", "联想", ["Lenovo", "LENOVO", "联想"]),
    "asus": ("asus", "华硕", ["ASUS", "Asus", "华硕"]),
    "blackshark": ("blackshark", "黑鲨", ["Black Shark", "BlackShark", "黑鲨"]),
    "coolpad": ("coolpad", "酷派", ["Coolpad", "COOLPAD", "酷派"]),
    "letv": ("letv", "乐视", ["LeTV", "Letv", "乐视"]),
    "smartisan": ("smartisan", "锤子", ["Smartisan", "锤子"]),
    "360shouji": ("360", "360", ["360", "360手机"]),
    "zhixuan": ("zhixuan", "华为智选", ["华为智选"]),
}

# Names that should never enter a phone/tablet model picker.
EXCLUDE_WORDS = (
    "watch", "手环", "手表", "智慧屏", "电视", "tv", "matebook", "magicbook",
    "笔记本", "laptop", "耳机", "眼镜", "音箱", "路由", "路由器", "空调",
    "冰箱", "洗衣机", "投影", "打印机", "扫地", "车机", "游戏手柄", "键盘",
    "鼠标", "充电", "移动电源", "band", "eyewear", "glass", "router",
    "speaker", "headphone", "earbud", "projector", "printer", "camera",
    "chromebook", "chromebase", "chromebox", "emulator", "emualtor", "pixelbook", "android emulator",
)
TABLET_WORDS = ("平板", "pad", "tab", "tablet", "matepad", "mediapad")
BRAND_STRIP = (
    "HUAWEI", "Huawei", "华为", "HONOR", "Honor", "荣耀", "Xiaomi", "xiaomi",
    "小米", "Redmi", "红米", "POCO", "OnePlus", "一加", "OPPO", "Oppo", "vivo",
    "Vivo", "realme", "Realme", "Samsung", "三星", "Google", "Motorola",
    "摩托罗拉", "Sony", "索尼", "Nokia", "诺基亚", "Nothing", "努比亚", "nubia",
    "中兴", "ZTE", "魅族", "Meizu", "联想", "Lenovo", "ASUS", "华硕", "黑鲨",
    "Black Shark", "乐视", "锤子", "华为智选",
)


def get(url: str, timeout: int = 40) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as res:
        return res.read()


def norm(value: str) -> str:
    value = (value or "").casefold()
    value = value.replace("（", "(").replace("）", ")")
    value = re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", value)
    return value


def subbrand_of(bid: str, name: str) -> Tuple[str, str]:
    low = (name or "").casefold()
    if bid == "huawei" and low.startswith(("honor", "荣耀")):
        return "honor", "荣耀"
    if bid == "xiaomi":
        if low.startswith(("redmi", "红米")):
            return "redmi", "红米"
        if low.startswith("poco"):
            return "poco", "POCO"
    if bid == "vivo" and low.startswith("iqoo"):
        return "iqoo", "iQOO"
    if bid == "nubia" and (low.startswith("redmagic") or low.startswith("red magic") or low.startswith("红魔")):
        return "redmagic", "红魔"
    return bid, None


def canonical_brand(raw: str) -> Tuple[str, str]:
    value = (raw or "").strip()
    low = value.casefold()
    for key, (bid, name, aliases) in MM_BRANDS.items():
        if low == key or low in {a.casefold() for a in aliases}:
            return bid, name
    # Some certified-list brand spellings.
    mappings = {
        "black shark": ("blackshark", "黑鲨"),
        "blackshark": ("blackshark", "黑鲨"),
        "360": ("360", "360"),
        "honor": ("honor", "荣耀"),
        "huawei": ("huawei", "华为"),
        "xiaomi": ("xiaomi", "小米"),
        "oneplus": ("oneplus", "OnePlus"),
        "samsung": ("samsung", "三星"),
        "google": ("google", "Google"),
        "asus": ("asus", "华硕"),
        "zte": ("zte", "中兴"),
        "nubia": ("nubia", "努比亚"),
    }
    if low in mappings:
        return mappings[low]
    return ("brand-" + norm(value) or "unknown", value or "其他")


def model_type(name: str, section: str = "") -> Optional[str]:
    blob = f"{name} {section}".casefold()
    if any(w in blob for w in EXCLUDE_WORDS):
        return None
    if any(w in blob for w in TABLET_WORDS):
        return "tablet"
    return "phone"


def strip_brand(name: str) -> str:
    value = name.strip()
    changed = True
    while changed:
        changed = False
        for b in sorted(BRAND_STRIP, key=len, reverse=True):
            if value.casefold().startswith(b.casefold()):
                value = value[len(b):].strip(" -_")
                changed = True
                break
    return value or name


def certified_models() -> List[Dict[str, Any]]:
    raw = json.loads(get("https://raw.githubusercontent.com/androidtrackers/certified-android-devices/master/by_brand.json"))
    out: List[Dict[str, Any]] = []
    for brand_raw, devices in raw.items():
        if not brand_raw or not isinstance(devices, list):
            continue
        bid, brand = canonical_brand(brand_raw)
        for dev in devices:
            name = str(dev.get("name") or "").strip()
            model = str(dev.get("model") or "").strip()
            device = str(dev.get("device") or "").strip()
            full = name or model
            if not full:
                continue
            new_bid, new_brand = subbrand_of(bid, full)
            if new_brand:
                bid, brand = new_bid, new_brand
            kind = model_type(full)
            if not kind:
                continue
            alias = [x for x in [model, device, name] if x and x != full]
            out.append({
                "brand_id": bid, "brand": brand, "name": full,
                "aliases": alias, "region": "Global", "type": kind,
                "source": "certified-android-devices",
            })
    return out


def mobilemodels_brands() -> List[str]:
    # The repository has a stable brands directory; list via API so new brands
    # are picked up automatically.
    data = json.loads(get("https://api.github.com/repos/KHwang9883/MobileModels/contents/brands"))
    names = []
    for item in data:
        n = item.get("name", "")
        if n.endswith(".md") and not n.startswith("apple"):
            if any(k in n for k in ("wear", "mitv")):
                continue
            names.append(n)
    return sorted(set(names))


def parse_mobilemodels_file(filename: str, text: str) -> List[Dict[str, Any]]:
    base = filename[:-3]
    if base.endswith("_global_en"):
        group, region, region_code = base[:-10], "Global", "Global"
    elif base.endswith("_cn"):
        group, region, region_code = base[:-3], "CN", "CN"
    else:
        group, region, region_code = base, "CN,Global", "CN,Global"
    if group not in MM_BRANDS:
        return []
    bid, brand, _ = MM_BRANDS[group]
    out: List[Dict[str, Any]] = []
    section = ""
    current: Optional[Dict[str, Any]] = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("## "):
            section = line[3:].strip()
            current = None
            continue
        if line.startswith("### "):
            section = line[4:].strip()
            current = None
            continue
        m = re.match(r"^\*\*(.+?):\*\*$", line)
        if m:
            title = m.group(1)
            # Extract bracketed/backticked codes, then the marketing names.
            codes = re.findall(r"`([^`]+)`", title)
            title = re.sub(r"\[[^\]]*\]", " ", title)
            title = re.sub(r"\([^)]*\)", " ", title)
            title = re.sub(r"`[^`]*`", " ", title)
            title = title.replace("**", "").strip(" :")
            names = [p.strip() for p in re.split(r"\s+/\s+", title) if p.strip()]
            current = {"codes": codes, "names": names, "section": section}
            for name in names:
                kind = model_type(name, section)
                if not kind:
                    continue
                full = name
                item_bid, item_brand = subbrand_of(bid, full)
                if item_brand:
                    item_bid, item_brand = item_bid, item_brand
                else:
                    item_bid, item_brand = bid, brand
                out.append({
                    "brand_id": item_bid, "brand": item_brand, "name": full,
                    "aliases": [name] if name != full else [],
                    "codes": list(dict.fromkeys(codes)),
                    "region": region_code, "type": kind,
                    "source": "MobileModels", "section": section,
                })
            continue
        # Variant codes such as: `CODE`: description
        m = re.match(r"^`([^`]+)`: (.+)$", line)
        if m and current is not None:
            code, desc = m.group(1).strip(), m.group(2).strip()
            for item in out:
                if item["brand_id"] in (bid, subbrand_of(bid, item["name"])[0]) and item["name"] in current["names"] and item["region"] == region_code and item["section"] == section:
                    item.setdefault("model_codes", []).append(code)
                    if desc:
                        item.setdefault("variants", []).append(desc)
            continue
    return out


def mobilemodels_models() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for filename in mobilemodels_brands():
        url = f"https://raw.githubusercontent.com/KHwang9883/MobileModels/master/brands/{filename}"
        try:
            text = get(url).decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            print(f"skip {filename}: {exc}", file=sys.stderr)
            continue
        out.extend(parse_mobilemodels_file(filename, text))
    return out


def merge(entries: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    brands: Dict[str, Dict[str, Any]] = {}
    models: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for e in entries:
        bid = e["brand_id"]
        brand = e["brand"]
        name = e["name"].strip()
        if not name:
            continue
        # Display name without a redundant vendor prefix.
        model = strip_brand(name)
        key = (bid, norm(model))
        if not key[1]:
            continue
        target = models.get(key)
        if target is None:
            target = {
                "brand_id": bid, "brand": brand, "model": model,
                "full_name": name, "aliases": [], "codes": [],
                "regions": set(), "type": e.get("type", "phone"),
                "sources": set(),
            }
            models[key] = target
        elif len(name) < len(target["full_name"]):
            target["full_name"] = name
        for region_item in str(e.get("region") or "Global").split(","):
            target["regions"].add(region_item.strip() or "Global")
        target["type"] = "tablet" if (target.get("type") == "tablet" or e.get("type") == "tablet") else "phone"
        target["sources"].add(e.get("source", ""))
        for a in e.get("aliases", []) + e.get("codes", []) + e.get("model_codes", []):
            a = str(a).strip()
            if a and a.casefold() != model.casefold() and a not in target["aliases"]:
                target["aliases"].append(a)
        if e.get("full_name") and e["full_name"] != target["full_name"]:
            if e["full_name"] not in target["aliases"]:
                target["aliases"].append(e["full_name"])
        b = brands.setdefault(bid, {"id": bid, "name": brand, "aliases": [], "regions": set()})
        b["regions"].update(target["regions"])

    model_list = []
    for target in models.values():
        target["regions"] = sorted(target["regions"])
        target["sources"] = sorted(x for x in target["sources"] if x)
        target["brand"] = brands[target["brand_id"]]["name"]
        target["aliases"] = target["aliases"][:32]
        target["codes"] = target["codes"][:32]
        model_list.append(target)
    model_list.sort(key=lambda x: (x["brand"].casefold(), x["model"].casefold()))
    brand_list = []
    for bid, b in sorted(brands.items(), key=lambda kv: kv[1]["name"].casefold()):
        count = sum(1 for m in model_list if m["brand_id"] == bid)
        brand_list.append({"id": bid, "name": b["name"], "aliases": b["aliases"],
                           "regions": sorted(b["regions"]), "count": count})
    return {
        "schema": 1,
        "generated": time.strftime("%Y-%m-%d"),
        "sources": [
            {"name": "certified-android-devices", "url": "https://github.com/androidtrackers/certified-android-devices", "license": "MIT"},
            {"name": "MobileModels", "url": "https://github.com/KHwang9883/MobileModels", "license": "CC BY-NC-SA 4.0"},
        ],
        "license": "Model data: CC BY-NC-SA 4.0 (MobileModels) + MIT (certified-android-devices). Code: MIT.",
        "brands": brand_list,
        "models": model_list,
    }


def main() -> int:
    print("fetching certified Android devices ...")
    cert = certified_models()
    print("certified entries:", len(cert))
    print("fetching MobileModels ...")
    mobile = mobilemodels_models()
    print("MobileModels entries:", len(mobile))
    data = merge(cert + mobile)
    out = OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print("brands:", len(data["brands"]), "models:", len(data["models"]))
    print("wrote", out, out.stat().st_size)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
