"""CSV / JSON / Markdown / text exports with Chinese headers."""
from __future__ import annotations

import csv
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import dates
from .naming import expiry_date_of, sanitize_component, vendor_name_of

TERM_EXPLAIN = [
    ("密钥编号", "本批次内的稳定编号，便于追溯。" ),
    ("状态", "本地静态结论：有效/无效/已过期/未生效/格式异常/未知；当前检测还要求 Verified Boot State=green。"),
    ("Verified Boot State", "RKP Provisioning Information 字段 8（供应时状态）：green=通过；orange=不通过；未提供/无法识别=未知。"),
    ("System Patch Level", "RKP Provisioning Information 字段 7，是供应时的系统安全补丁级别（YYYYMMDD），不是证书到期日期。"),
    ("Verified Boot Hash", "RKP Provisioning 样本扩展字段 5.2 的 Verified Boot Hash（64-hex）；不是当前开机状态。"),
    ("Raw CBOR Map", "证书 RKP Provisioning 扩展解码后的原始 CBOR map。"),
    ("完整性", "结构、私钥、证书链和元数据的检查结果，不等于线上可用。"),
    ("主密钥建议", "同厂商+设备类型组内，满足本地静态条件且剩余有效期更长、置信度更高的候选。"),
    ("置信度", "对当前静态结论的把握；不是 Google 线上通过率。"),
    ("到期日期", "叶证书 notAfter 换算成本地时区后的 YYYY-MM-DD；同一天具体时刻仍以本地时间为准。"),
    ("APPROVED", "Provisioning 扩展中的供应状态观察值；不是 AOSP 标准字段，需人工确认其实际含义。"),
    ("Unknown", "无法本地确认，绝不按通过处理。"),
]


def _safe_name(value: str, fallback: str = "报告") -> str:
    value = sanitize_component(value, fallback, 80)
    return value or fallback


def _unique_path(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    stem, ext = os.path.splitext(name)
    n = 1
    while path.exists():
        n += 1
        path = directory / f"{stem}_{n}{ext}"
    return path


def _csv_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def summary_row(result: Dict[str, Any]) -> List[str]:
    expiry = result.get("expiry") or {}
    date = expiry_date_of(result) or "未知"
    remaining = expiry.get("display") or "未知"
    anomalies = "；".join((result.get("anomalies") or [])[:3])
    boot = result.get("verified_boot_state") or {}
    rkp = result.get("provisioning_summary") or {}
    return [
        result.get("id", ""),
        result.get("mode_label") or "本地版",
        (result.get("source") or {}).get("display_name") or (result.get("source") or {}).get("name") or "",
        (result.get("vendor") or {}).get("display") or "未知",
        (result.get("vendor") or {}).get("market_group") or "未知",
        result.get("device_type") or "未知",
        (result.get("status") or {}).get("label") or "未知",
        date,
        remaining,
        (result.get("integrity") or {}).get("label") or "未知",
        (result.get("recommendation") or {}).get("role") or "未排序",
        f"{((result.get('status') or {}).get('confidence') or 0):.0%}",
        anomalies,
        result.get("one_line") or "",
        result.get("fingerprint_short") or "",
        (result.get("duplicate") or {}).get("type", "") if result.get("duplicate") else "",
        result.get("device_id") or "",
        expiry.get("not_after_local") or "",
        (result.get("revocation") or {}).get("label") or "未知",
        (result.get("revocation") or {}).get("source_label") or "无",
        (result.get("revocation") or {}).get("fetched_at") or "",
        boot.get("state") or "未提供",
        boot.get("label") or "未知",
        rkp.get("manufacturer") or "未提供",
        rkp.get("certs_issued_30d") if rkp.get("certs_issued_30d") is not None else "未提供",
        rkp.get("system_patch_level") or "未提供",
        rkp.get("form_factor") or "未提供",
        rkp.get("verified_boot_hash") or "未提供",
    ]


CSV_HEADERS = [
    "密钥编号", "运行模式", "来源名称", "厂商", "厂商分组", "设备类型", "状态", "到期日期",
    "剩余/已过期天数", "完整性", "吊销状态", "主备建议", "置信度", "异常摘要",
    "一句话结论", "指纹短号", "重复标记", "设备ID", "到期本地时刻",
    "吊销来源", "吊销数据时间",
    "Verified Boot State", "VBS 判定", "Manufacturer", "Certs Issued (30d)",
    "System Patch Level", "Form Factor", "Verified Boot Hash",
]


def export_summary_csv(job, directory: Optional[Path] = None) -> Path:
    directory = directory or Path(job.output_dir or "输出") / "报告"
    path = _unique_path(directory, f"密钥总览_{job.id}.csv")
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_HEADERS)
        for r in job.results:
            writer.writerow(summary_row(r))
    return path


def export_summary_json(job, manager, directory: Optional[Path] = None) -> Path:
    directory = directory or Path(job.output_dir or "输出") / "报告"
    path = _unique_path(directory, f"密钥结果_{job.id}.json")
    payload = {
        "schema": "keylens/export/v1",
        "generated_at": dates.now_local().strftime("%Y-%m-%d %H:%M:%S %z"),
        "job": job.public(),
        "results": job.results,
        "groups": job.groups,
        "reference": manager.ref_index.to_public(),
        "rules": {
            "expiry": dates.EXPIRY_RULE,
            "date_source": "本机系统时钟（未联网校时）",
            "privacy": "未导出私钥标量；私钥 PEM 正文在分层文本中脱敏。",
        },
    }
    with path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    return path


def _md_escape(value: Any) -> str:
    s = "" if value is None else str(value)
    return s.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _table_md(columns: Sequence[str], rows: Sequence[Sequence[Any]], limit: Optional[int] = None) -> str:
    rows = list(rows)
    truncated = False
    if limit is not None and len(rows) > limit:
        rows = rows[:limit]
        truncated = True
    out = "| " + " | ".join(_md_escape(c) for c in columns) + " |\n"
    out += "| " + " | ".join("---" for _ in columns) + " |\n"
    for row in rows:
        out += "| " + " | ".join(_md_escape(x) for x in row) + " |\n"
    if truncated:
        out += f"\n> 表格过长，仅显示前 {limit} 行；完整数据请查看界面或 JSON/CSV。\n"
    return out


def _format_layer_md(layer: Dict[str, Any], table_limit: int = 12) -> str:
    out = [f"### {layer.get('id')} {layer.get('title')}",
           f"*{layer.get('subtitle')}* · 置信度 {layer.get('confidence_label')}（{layer.get('confidence')}）",
           "", f"**解释：** {layer.get('explain', '')}", f"**摘要：** {layer.get('summary', '')}", ""]
    facts = layer.get("facts") or []
    if facts:
        out.append("**关键事实**")
        for f in facts:
            tone = f"（{f.get('tone')}）" if f.get("tone") and f.get("tone") not in ("normal",) else ""
            note = f" — {f.get('note')}" if f.get("note") else ""
            out.append(f"- **{f.get('label')}**：{f.get('value')}{tone}{note}")
        out.append("")
    for table in layer.get("tables") or []:
        out.append(f"**{table.get('title')}**")
        if table.get("note"):
            out.append(f"> {table.get('note')}")
        rows = table.get("rows") or []
        out.append(_table_md(table.get("columns") or [], rows, limit=table_limit))
        out.append("")
    if layer.get("unknowns"):
        out.append("**未知/需确认**")
        out.extend(f"- {x}" for x in layer["unknowns"])
        out.append("")
    return "\n".join(out)


def export_summary_markdown(job, manager, directory: Optional[Path] = None) -> Path:
    directory = directory or Path(job.output_dir or "输出") / "报告"
    path = _unique_path(directory, f"密钥分析报告_{job.id}.md")
    now = dates.now_local()
    lines = [
        f"# 密钥归属与有效性深度解析报告 · {job.mode_label} · "
        f"{'严格校验报告' if job.mode == 'local' else '完整诊断报告'}",
        "",
        f"- 运行模式：**{job.mode_label}**",
        f"- 任务编号：`{job.id}`",
        f"- 生成时间：{now.strftime('%Y-%m-%d %H:%M:%S %z')}",
        f"- 日期来源：{dates.now_payload(now)['source']}",
        f"- 到期规则：{dates.EXPIRY_RULE}",
        f"- 运行配置：{job.plan.workers if job.plan else '?'} 解析线程 / "
        f"{job.plan.batch_size if job.plan else '?'} 批大小 / "
        f"{job.plan.mode if job.plan else '?'} 模式；耗时 {job.public().get('elapsed_seconds')} 秒；"
        f"吞吐 {job.public().get('throughput_keys_per_second')} keys/s",
        (f"- 隐私：本地版零远程请求；未上传任何内容。私钥标量不导出，私钥 PEM 正文按等长星号脱敏。"
         if job.mode == "local" else
         f"- 隐私：未上传 keybox；仅向 Google 官方 attestation/status 发出无内容的 GET。"
         f"私钥标量不导出，私钥 PEM 正文按等长星号脱敏。"),
        "",
        "## 总览统计",
        "",
        _table_md(["指标", "数量"], [
            ["总密钥数", job.summary_counts.get("total", 0)],
            ["有效", job.summary_counts.get("valid", 0)],
            ["无效", job.summary_counts.get("invalid", 0)],
            ["已过期", job.summary_counts.get("expired", 0)],
            ["未生效", job.summary_counts.get("not_started", 0)],
            ["格式异常", job.summary_counts.get("format_error", 0)],
            ["未知/需人工确认", job.summary_counts.get("unknown", 0)],
            ["已吊销", job.summary_counts.get("revoked", 0)],
            ["Verified Boot State = green（通过）", job.summary_counts.get("vbs_green", 0)],
            ["Verified Boot State = orange（不通过）", job.summary_counts.get("vbs_orange", 0)],
            ["Verified Boot State 其他/缺失", job.summary_counts.get("vbs_other", 0)],
            ["重复项", job.summary_counts.get("duplicates", 0)],
        ]),
        "",
        "## 主备建议",
        "",
    ]
    if not job.groups:
        lines.append("无分组。")
    for g in job.groups:
        lines.append(f"### {g.get('label')}")
        if g.get("no_main"):
            lines.append(f"**{g.get('no_main_text') or '无可用主密钥'}**")
        else:
            lines.append(f"**主密钥：** {g['main']['id']} {g['main']['one_line']}  ")
            lines.append(f"理由：{g['main'].get('reason')}")
        if g.get("backup"):
            lines.append(f"**备用密钥：** {g['backup']['id']} {g['backup']['one_line']}  ")
            lines.append(f"理由：{g['backup'].get('reason')}")
        else:
            lines.append("**备用密钥：** 无可用备用密钥")
        lines.append(f"> {g.get('caveat')}\n")
    remote = getattr(job, "remote_info", {}) or {}
    lines += [
        "## " + ("远程吊销信息" if job.mode == "online" else "本地吊销缓存状态（只读）"),
        "",
        _table_md(["项目", "值"], [
            ["运行模式", job.mode_label],
            ["数据来源", remote.get("source_label", "无")],
            ["获取时间", remote.get("fetched_at") or "—"],
            ["查询耗时", f"{remote.get('elapsed_ms', 0)} ms"],
            ["缓存年龄", remote.get("cache_age_text") or "—"],
            ["缓存是否过期", "未知" if remote.get("cache_stale") is None else ("是" if remote.get("cache_stale") else "否")],
            ["查询是否失败", "是" if remote.get("error") else "否"],
            ["失败原因", remote.get("error") or "—"],
            ["说明", "查询失败不判定为未吊销" if remote.get("error") else "吊销未命中不等于 Play Integrity 必然通过"],
        ]),
        "",
        "## 总览表",
        "",
        _table_md(CSV_HEADERS[:13], [summary_row(r)[:13] for r in job.results]),
        "",
        "## 分类结果",
        "",
    ]
    for k, v in (job.category_counts or {}).items():
        lines.append(f"### {k}")
        lines.append(_table_md(["分类", "数量"], list(v.items())))
        lines.append("")
    lines += ["## 逐密钥摘要", ""]
    for r in job.results:
        status = r.get("status") or {}
        boot = r.get("verified_boot_state") or {}
        rkp = r.get("provisioning_summary") or {}
        lines += [
            f"### {r.get('id')} · {(r.get('vendor') or {}).get('display', '未知')} · {status.get('label', '未知')}",
            "",
            f"**一句话：** {r.get('one_line', '')}",
            "",
            f"- 状态原因：{status.get('reason', '')}",
            f"- 到期日期：{expiry_date_of(r) or '未知'}（{r.get('expiry', {}).get('display', '未知')}）",
            f"- 完整性：{(r.get('integrity') or {}).get('label', '未知')}",
            f"- Verified Boot State：{boot.get('state') or '未提供'} · {boot.get('label') or '未知'}（当前检测要求 green）",
            f"- RKP Provisioning：Manufacturer={rkp.get('manufacturer') or '未提供'}；"
            f"Certs Issued (30d)={rkp.get('certs_issued_30d') if rkp.get('certs_issued_30d') is not None else '未提供'}；"
            f"System Patch Level={rkp.get('system_patch_level') or '未提供'}；"
            f"Form Factor={rkp.get('form_factor') or '未提供'}；"
            f"Verified Boot Hash={rkp.get('verified_boot_hash') or '未提供'}；"
            f"Raw CBOR Map={json.dumps(rkp.get('raw_cbor_map') or {}, ensure_ascii=False)}",
            f"- 主备建议：{(r.get('recommendation') or {}).get('role', '未排序')}",
            f"- 吊销状态：{(r.get('revocation') or {}).get('label', '未知')}（{(r.get('revocation') or {}).get('source_label', '无')}）",
            f"- 置信度：{status.get('confidence', 0):.0%}",
            f"- 异常：{'；'.join((r.get('anomalies') or [])[:4]) or '无'}",
            f"- 未知：{'；'.join((r.get('unknowns') or [])[:4]) or '无'}",
            "",
        ]
        for layer in (r.get("layers") or []):
            lines.append(f"- **{layer.get('id')} {layer.get('title')}**：{layer.get('summary')}")
        lines.append("")
    lines += ["## 术语解释", ""]
    lines += [f"- **{a}**：{b}" for a, b in TERM_EXPLAIN]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def export_summary_text(job, manager, directory: Optional[Path] = None) -> Path:
    directory = directory or Path(job.output_dir or "输出") / "报告"
    path = _unique_path(directory, f"密钥分析报告_{job.id}.txt")
    now = dates.now_local()
    lines = [
        f"密钥归属与有效性深度解析报告 · {job.mode_label} · "
        f"{'严格校验报告' if job.mode == 'local' else '完整诊断报告'}",
        "=" * 48,
        f"运行模式：{job.mode_label}",
        f"任务编号：{job.id}",
        f"生成时间：{now.strftime('%Y-%m-%d %H:%M:%S %z')}",
        f"日期来源：{dates.now_payload(now)['source']}",
        f"到期规则：{dates.EXPIRY_RULE}",
        "",
        "【总览】",
    ]
    for r in job.results:
        boot = r.get("verified_boot_state") or {}
        lines.append(
            f"{r.get('id')} | {(r.get('vendor') or {}).get('display', '未知')} | "
            f"{(r.get('status') or {}).get('label', '未知')} | "
            f"{expiry_date_of(r) or '未知'} | {r.get('expiry', {}).get('display', '未知')} | "
            f"{boot.get('state') or '未提供'}（{boot.get('label') or '未知'}） | "
            f"{(r.get('recommendation') or {}).get('role', '未排序')}"
        )
        lines.append(f"  {r.get('one_line', '')}")
    lines.append("")
    lines.append("【主备建议】")
    for g in job.groups:
        if g.get("no_main"):
            lines.append(f"{g.get('label')}：{g.get('no_main_text') or '无可用主密钥'}")
        else:
            lines.append(f"{g.get('label')}：主 {g['main']['id']}；备 {g.get('backup', {}).get('id') if g.get('backup') else '无'}")
            lines.append(f"  主密钥理由：{g['main'].get('reason')}")
    lines.append("")
    lines.append("【术语】")
    for a, b in TERM_EXPLAIN:
        lines.append(f"{a}：{b}")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def export_key_report(job, manager, key_id: str, fmt: str = "md",
                      directory: Optional[Path] = None) -> Path:
    detail = manager.key_detail(job.id, key_id, deep=True)
    directory = directory or Path(job.output_dir or "输出") / "报告"
    base = f"{key_id}_{vendor_name_of(detail)}_{expiry_date_of(detail) or '日期未知'}_详细报告"
    if fmt == "json":
        path = _unique_path(directory, _safe_name(base, "报告") + ".json")
        with path.open("w", encoding="utf-8") as fh:
            json.dump({
                "schema": "keylens/key-report/v1",
                "generated_at": dates.now_local().strftime("%Y-%m-%d %H:%M:%S %z"),
                "job_id": job.id,
                "detail": detail,
                "rules": {"expiry": dates.EXPIRY_RULE},
            }, fh, ensure_ascii=False, indent=2)
        return path
    if fmt == "txt":
        path = _unique_path(directory, _safe_name(base, "报告") + ".txt")
        boot = detail.get("verified_boot_state") or {}
        rkp = detail.get("provisioning_summary") or {}
        lines = [
            f"{key_id} 密钥详细报告",
            "=" * 48,
            f"一句话：{detail.get('one_line')}",
            f"运行模式：{detail.get('mode_label', '本地版')}",
            f"状态：{detail.get('status', {}).get('label')}；原因：{detail.get('status', {}).get('reason')}",
            f"吊销：{(detail.get('revocation') or {}).get('label', '未知')}；{(detail.get('revocation') or {}).get('source_label', '')}",
            f"厂商：{(detail.get('vendor') or {}).get('display')}；设备：{detail.get('device_type') or '未知'}",
            f"到期：{expiry_date_of(detail) or '未知'}（{detail.get('expiry', {}).get('display')}）",
            f"完整性：{(detail.get('integrity') or {}).get('label')}",
            f"Verified Boot State：{boot.get('state') or '未提供'} · {boot.get('label') or '未知'}（当前检测要求 green；green=通过，orange=不通过）",
            f"Manufacturer：{rkp.get('manufacturer') or '未提供'}；Certs Issued (30d)：{rkp.get('certs_issued_30d') if rkp.get('certs_issued_30d') is not None else '未提供'}；System Patch Level：{rkp.get('system_patch_level') or '未提供'}；Form Factor：{rkp.get('form_factor') or '未提供'}；Verified Boot Hash：{rkp.get('verified_boot_hash') or '未提供'}",
            f"Raw CBOR Map：{json.dumps(rkp.get('raw_cbor_map') or {}, ensure_ascii=False)}",
            f"主备：{(detail.get('recommendation') or {}).get('role')}",
            "",
        ]
        deep = detail.get("online_deep") or {}
        if deep:
            lines.append("[ON 联网版深度信息]")
            lines.append(f"  Keybox 来源: {(deep.get('keybox_source') or {}).get('primary')}")
            lines.append(f"  安全级别: {deep.get('security_level')}")
            lines.append(f"  评级: {(deep.get('rating') or {}).get('level')}")
            lines.append(f"  Attestation: {'存在' if (deep.get('attestation') or {}).get('present') else '不可获取'}")
            lines.append(f"  RKP 元数据: {'存在' if deep.get('rkp_metadata') else '不可获取'}")
        for layer in detail.get("layers", []):
            lines.append(f"[{layer.get('id')} {layer.get('title')}]")
            lines.append(layer.get("explain", ""))
            for f in layer.get("facts", []):
                lines.append(f"  {f.get('label')}: {f.get('value')}")
            for t in layer.get("tables", []):
                lines.append(f"  -- {t.get('title')} --")
                for row in (t.get("rows") or [])[:20]:
                    lines.append("  " + " | ".join(str(x) for x in row))
            if layer.get("unknowns"):
                lines.append("  未知：" + "；".join(layer["unknowns"]))
            lines.append("")
        path.write_text("\n".join(lines), encoding="utf-8")
        return path
    path = _unique_path(directory, _safe_name(base, "报告") + ".md")
    boot = detail.get("verified_boot_state") or {}
    rkp = detail.get("provisioning_summary") or {}
    lines = [
        f"# {key_id} 密钥详细报告 · {detail.get('mode_label', '本地版')}",
        "",
        f"> {detail.get('one_line', '')}",
        "",
        f"- 状态：{(detail.get('status') or {}).get('label')}（置信度 {(detail.get('status') or {}).get('confidence', 0):.0%}）",
        f"- 原因：{(detail.get('status') or {}).get('reason')}",
        f"- 厂商：{(detail.get('vendor') or {}).get('display')}；设备类型：{detail.get('device_type') or '未知'}",
        f"- 到期：{expiry_date_of(detail) or '未知'}；{detail.get('expiry', {}).get('display', '未知')}",
        f"- 完整性：{(detail.get('integrity') or {}).get('label')}",
        f"- 主备建议：{(detail.get('recommendation') or {}).get('role')}",
        f"- 到期规则：{dates.EXPIRY_RULE}",
        "",
        "## RKP Provisioning 关键字段",
        "",
        "| 字段 | 值 |",
        "|---|---|",
        f"| Manufacturer | {_md_escape(rkp.get('manufacturer') or '未提供')} |",
        f"| Certs Issued (30d) | {_md_escape(rkp.get('certs_issued_30d') if rkp.get('certs_issued_30d') is not None else '未提供')} |",
        f"| System Patch Level | {_md_escape(rkp.get('system_patch_level') or '未提供')} |",
        f"| Verified Boot State | {_md_escape(boot.get('state') or '未提供')} · {_md_escape(boot.get('label') or '未知')}（当前检测要求 green；green=通过，orange=不通过） |",
        f"| Form Factor | {_md_escape(rkp.get('form_factor') or '未提供')} |",
        f"| Verified Boot Hash | {_md_escape(rkp.get('verified_boot_hash') or '未提供')} |",
        "",
        "**Raw CBOR Map**",
        "",
        "```json",
        json.dumps(rkp.get("raw_cbor_map") or {}, ensure_ascii=False, indent=2),
        "```",
        "",
    ]
    deep = detail.get("online_deep") or {}
    if deep:
        src = deep.get("keybox_source") or {}
        rating = deep.get("rating") or {}
        lines += [
            "## 联网深度信息",
            "",
            f"- Keybox 来源：**{src.get('primary', 'Unknown')}**（置信度 {round((src.get('confidence') or 0) * 100)}%）",
            f"- 安全级别：{deep.get('security_level') or '未知'}",
            f"- 可解释评级：**{rating.get('level') or '未知'}**",
            f"- 证书链布局：{len(deep.get('chain_layout') or [])} 张；私钥：{(deep.get('private_key') or {}).get('format', '不可用')}",
            f"- Attestation：{'存在' if (deep.get('attestation') or {}).get('present') else ((deep.get('attestation') or {}).get('error') or '不可获取')}",
            f"- RKP/Provisioning：{'存在' if deep.get('rkp_metadata') else '不可获取'}",
            "",
        ]
        for item in rating.get("items") or []:
            lines.append(f"- [{item.get('state')}] {item.get('label')}：{item.get('detail')}")
        lines.append("")
    for layer in detail.get("layers", []):
        lines.append(_format_layer_md(layer, table_limit=20))
    lines += ["## 风险与未知", ""]
    lines += [f"- {x}" for x in (detail.get("usage", {}).get("risks") or [])[:20]]
    lines += [f"- 未知：{x}" for x in (detail.get("unknowns") or [])[:20]]
    lines += ["", "## 术语解释", ""]
    lines += [f"- **{a}**：{b}" for a, b in TERM_EXPLAIN]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def export_job(job, manager, fmt: str = "csv",
               directory: Optional[Path] = None) -> Dict[str, Any]:
    fmt = (fmt or "csv").lower()
    if fmt == "csv":
        path = export_summary_csv(job, directory)
    elif fmt == "json":
        path = export_summary_json(job, manager, directory)
    elif fmt in ("md", "markdown"):
        path = export_summary_markdown(job, manager, directory)
    elif fmt in ("txt", "text"):
        path = export_summary_text(job, manager, directory)
    else:
        raise ValueError("不支持的导出格式，请使用 csv/json/md/txt")
    return {
        "ok": True,
        "format": fmt,
        "path": str(path),
        "name": path.name,
        "size": path.stat().st_size,
        "download_url": f"/api/download?job={job.id}&path={path.name}",
    }
