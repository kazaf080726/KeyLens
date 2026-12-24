"""Batch pipeline: bounded waves, separate I/O and CPU pools, progress and benchmark."""
from __future__ import annotations

import base64
import concurrent.futures as futures
import hashlib
import json
import os
import random
import threading
import time
import traceback
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import dates
from .classify import analyze_document, _failed_result, finalize_results
from .parser import ParsedDoc, parse_payload, sha256_bytes, split_pasted_text
from .refs import ReferenceIndex
from .resources import Plan, make_plan, system_profile
from .remote import RevocationService, RevocationContext
from .rename_ops import build_preview, start_task, RenameTask

from . import paths

ROOT = paths.data_root()
OUTPUT_DIR = ROOT / "输出"
LOG_DIR = ROOT / "日志"
MAX_SOURCES = 5000
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_SINGLE_BYTES = 16 * 1024 * 1024
ALLOWED_FILE_EXTENSIONS = {
    ".xml", ".pem", ".txt", ".key", ".crt", ".cer", ".json", ".csv", ".text", ""
}


@dataclass
class InputSource:
    seq: int
    name: str
    path: Optional[str] = None
    data: Optional[bytes] = None
    kind: str = "file"
    display_name: str = ""
    size: int = 0
    error: Optional[str] = None

    def public(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "name": self.name,
            "display_name": self.display_name or self.name,
            "path": self.path,
            "kind": self.kind,
            "size": self.size,
            "error": self.error,
        }


@dataclass
class JobLog:
    ts: str
    level: str
    stage: str
    message: str
    detail: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {"ts": self.ts, "level": self.level, "stage": self.stage,
                "message": self.message, "detail": self.detail}


class Job:
    def __init__(self, job_id: str, sources: Sequence[InputSource], config: Dict[str, Any],
                 ref_index: ReferenceIndex, manager: "JobManager", mode: str = "local"):
        self.id = job_id
        self.sources = list(sources)
        self.config = dict(config or {})
        self.mode = mode if mode in ("local", "online") else "local"
        self.mode_label = "本地版" if self.mode == "local" else "联网版"
        self.revocation_context = None
        self.remote_info: Dict[str, Any] = {}
        self.ref_index = ref_index
        self.manager = manager
        self.created_at = time.time()
        self.started_at: Optional[float] = None
        self.finished_at: Optional[float] = None
        self.status = "queued"
        self.stage = "queued"
        self.progress = 0.0
        self.total_sources = len(self.sources)
        self.processed_sources = 0
        self.total_keys = 0
        self.input_bytes = 0
        self.avg_key_length = 0
        self.processed_keys = 0
        self.failed_keys = 0
        self.success_keys = 0
        self.plan: Optional[Plan] = None
        self.profile: Dict[str, Any] = {}
        self.results: List[Dict[str, Any]] = []
        self.groups: List[Dict[str, Any]] = []
        self.docs_by_id: Dict[str, ParsedDoc] = {}
        self.logs: List[JobLog] = []
        self.errors: List[Dict[str, Any]] = []
        self.warnings: List[str] = []
        self.summary_counts: Dict[str, Any] = {}
        self.category_counts: Dict[str, Any] = {}
        self.output_dir: Optional[str] = None
        self.summary_path: Optional[str] = None
        self.cancel_event = threading.Event()
        self.lock = threading.RLock()
        self.thread: Optional[threading.Thread] = None
        self._started_perf = 0.0
        self._processed_times: List[float] = []
        self._last_eta: Optional[float] = None

    # -- logging / progress ------------------------------------------------
    def log(self, level: str, message: str, detail: str = "", stage: Optional[str] = None) -> None:
        # Keep logs free of key material.  Callers pass IDs/names/reasons only.
        entry = JobLog(time.strftime("%H:%M:%S"), level, stage or self.stage,
                       str(message)[:500], str(detail)[:1000])
        with self.lock:
            self.logs.append(entry)
            if len(self.logs) > 600:
                self.logs = self.logs[-600:]
        self.manager._append_log(self.id, entry)

    def record_error(self, stage: str, name: str, message: str, detail: str = "") -> None:
        with self.lock:
            if len(self.errors) < 200:
                self.errors.append({"stage": stage, "name": name, "message": str(message)[:500],
                                    "detail": str(detail)[:800]})
        self.log("error", message, f"{name} {detail}", stage)

    def _set(self, **kwargs: Any) -> None:
        with self.lock:
            for k, v in kwargs.items():
                setattr(self, k, v)

    def _progress(self, *, stage: str, progress: float, processed_sources: Optional[int] = None,
                  total_keys: Optional[int] = None, processed_keys: Optional[int] = None,
                  success_keys: Optional[int] = None, failed_keys: Optional[int] = None) -> None:
        with self.lock:
            self.stage = stage
            self.progress = max(self.progress, min(100.0, progress))
            if processed_sources is not None:
                self.processed_sources = processed_sources
            if total_keys is not None:
                self.total_keys = total_keys
            if processed_keys is not None:
                self.processed_keys = processed_keys
                self._processed_times.append(time.time())
                if len(self._processed_times) > 200:
                    self._processed_times = self._processed_times[-200:]
            if success_keys is not None:
                self.success_keys = success_keys
            if failed_keys is not None:
                self.failed_keys = failed_keys
            if self.total_keys and self.processed_keys:
                elapsed = max(0.001, time.time() - (self.started_at or self.created_at))
                rate = self.processed_keys / elapsed
                remaining = max(0, self.total_keys - self.processed_keys)
                self._last_eta = round(remaining / rate, 1) if rate > 0 else None

    # -- public snapshots ------------------------------------------------
    def public(self, include_logs: bool = False) -> Dict[str, Any]:
        with self.lock:
            elapsed = (self.finished_at or time.time()) - (self.started_at or self.created_at)
            elapsed = max(0.0, elapsed)
            rate = self.processed_keys / elapsed if elapsed > 0 and self.processed_keys else 0.0
            eta = None
            if self.status == "running" and self.total_keys and self.processed_keys:
                eta = max(0.0, (self.total_keys - self.processed_keys) / rate) if rate else None
            payload = {
                "id": self.id,
                "mode": self.mode,
                "mode_label": self.mode_label,
                "remote": self.remote_info,
                "network_events": list(self.manager.network_events[-20:]),
                "status": self.status,
                "stage": self.stage,
                "stage_label": {
                    "queued": "排队中", "reading": "读取文件", "parsing": "解析结构",
                    "analyzing": "深度分析", "finalizing": "分类排序", "saving": "保存结果",
                    "done": "完成", "cancelled": "已取消", "error": "失败",
                }.get(self.stage, self.stage),
                "progress": round(self.progress, 1),
                "total_sources": self.total_sources,
                "processed_sources": self.processed_sources,
                "total_keys": self.total_keys,
                "input_bytes": self.input_bytes,
                "avg_key_length": self.avg_key_length,
                "processed_keys": self.processed_keys,
                "success_keys": self.success_keys,
                "failed_keys": self.failed_keys,
                "elapsed_seconds": round(elapsed, 2),
                "throughput_keys_per_second": round(rate, 2),
                "eta_seconds": round(eta, 1) if eta is not None else None,
                "created_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.created_at)),
                "finished_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.finished_at)) if self.finished_at else None,
                "plan": self.plan.as_dict() if self.plan else None,
                "profile": self.profile,
                "summary_counts": self.summary_counts,
                "category_counts": self.category_counts,
                "errors": list(self.errors[:12]),
                "failed_inputs": sum(1 for e in self.errors if e.get("stage") in ("input", "reading")),
                "warnings": list(self.warnings[:12]),
                "output_dir": self.output_dir,
                "log_count": len(self.logs),
            }
            if include_logs:
                payload["logs"] = [x.as_dict() for x in self.logs[-80:]]
            return payload

    # -- main pipeline ---------------------------------------------------
    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, name=f"job-{self.id}", daemon=True)
        self.thread.start()

    def cancel(self) -> None:
        self.cancel_event.set()
        self.log("warn", "收到取消请求；当前分片完成后停止")
        with self.lock:
            if self.status in ("queued", "running"):
                self.status = "cancelled"
                self.stage = "cancelled"

    def _run(self) -> None:
        self._started_perf = time.perf_counter()
        self.started_at = time.time()
        self.status = "running"
        self.stage = "preparing"
        self.log("info", "开始检测本机配置并建立参考索引快照", stage="preparing")
        try:
            if self.ref_index is None:
                raise RuntimeError("参考索引未初始化")
            self.profile = system_profile(detect_load=True)
            total_bytes = sum(s.size for s in self.sources if s.size)
            avg_len = int(total_bytes / max(1, len(self.sources)))
            self.input_bytes = total_bytes
            self.avg_key_length = avg_len
            deep = bool(self.config.get("deep") or self.config.get("mode") == "deep")
            self.plan = make_plan(
                tasks=max(1, len(self.sources)), avg_key_length=avg_len,
                ref_bytes=self.ref_index.bytes_seen, deep=deep,
                profile=self.profile, override=self.config,
            )
            if self.config.get("workers"):
                self.plan.workers = max(1, min(64, int(self.config["workers"])))
            if self.config.get("batch_size"):
                self.plan.batch_size = max(1, min(2048, int(self.config["batch_size"])))
            if self.config.get("timeout_seconds"):
                self.plan.timeout_seconds = max(3, min(600, int(self.config["timeout_seconds"])))
            if self.config.get("retries") is not None:
                self.plan.retries = max(0, min(5, int(self.config["retries"])))
            self.log("info", "自适应配置完成",
                     f"{self.plan.workers} 线程 / 批大小 {self.plan.batch_size} / {self.plan.mode}",
                     stage="preparing")
            # Mode is snapshotted on the job; local never enters the network branch.
            self.remote_info = {"mode": self.mode, "mode_label": self.mode_label,
                                "status": "preparing"}
            self.revocation_context = self.manager.revocation_context(self.mode)
            self.remote_info = self.revocation_context.public()
            self.log("info", f"{self.mode_label}远程状态准备完成",
                     f"{self.remote_info.get('source_label')} / {self.remote_info.get('fetched_at') or '无时间'}")
            for reason in self.plan.reasons:
                self.log("info", reason)
            self._progress(stage="reading", progress=2.0)
            if self.cancel_event.is_set():
                raise _Cancelled()

            io_workers = max(1, self.plan.io_workers)
            cpu_workers = max(1, self.plan.workers)
            with futures.ThreadPoolExecutor(max_workers=io_workers,
                                            thread_name_prefix=f"io-{self.id}") as io_pool, \
                    futures.ThreadPoolExecutor(max_workers=cpu_workers,
                                               thread_name_prefix=f"cpu-{self.id}") as cpu_pool:
                # Stage 1: bounded waves through the I/O pool, then the CPU pool.
                # Only metadata/docs are retained after a wave; raw bytes are released.
                parsed: List[Tuple[int, int, ParsedDoc]] = []
                source_done = 0
                waves = [self.sources[i:i + self.plan.batch_size]
                         for i in range(0, len(self.sources), self.plan.batch_size)]
                for wave in waves:
                    if self.cancel_event.is_set():
                        raise _Cancelled()
                    self._progress(stage="reading",
                                   progress=3.0 + 42.0 * source_done / max(1, len(self.sources)),
                                   processed_sources=source_done)
                    read_futs = {io_pool.submit(self._read_source, src): src for src in wave}
                    read_payloads: Dict[int, Tuple[Optional[bytes], Optional[str]]] = {}
                    for fut in futures.as_completed(read_futs):
                        src = read_futs[fut]
                        try:
                            read_payloads[src.seq] = fut.result()
                        except Exception as exc:  # noqa: BLE001
                            read_payloads[src.seq] = (None, f"读取异常：{exc}")
                    parse_futs = {}
                    for src in wave:
                        data, err = read_payloads.get(src.seq, (None, "未知读取错误"))
                        if err or data is None:
                            self.record_error("reading", src.display_name or src.name, err or "读取失败")
                            source_done += 1
                            self._progress(stage="parsing",
                                           progress=3.0 + 42.0 * source_done / max(1, len(self.sources)),
                                           processed_sources=source_done)
                            continue
                        parse_futs[cpu_pool.submit(self._parse_source, src, data)] = src
                    for fut in futures.as_completed(parse_futs):
                        src = parse_futs[fut]
                        try:
                            docs, errors = fut.result()
                        except Exception as exc:  # noqa: BLE001
                            docs, errors = [], [f"解析异常：{exc}"]
                            self.record_error("parsing", src.display_name or src.name, str(exc),
                                              traceback.format_exc(limit=2))
                        for err in errors:
                            self.record_error("parsing", src.display_name or src.name, err)
                        for i, doc in enumerate(docs):
                            doc.source.setdefault("seq", src.seq)
                            doc.source.setdefault("display_name", src.display_name or src.name)
                            parsed.append((src.seq, i, doc))
                        source_done += 1
                        self._progress(stage="parsing",
                                       progress=3.0 + 42.0 * source_done / max(1, len(self.sources)),
                                       processed_sources=source_done)
                    if self.cancel_event.is_set():
                        raise _Cancelled()

                if not parsed:
                    raise RuntimeError("没有任何可分析的密钥；请检查输入格式或日志中的解析错误")
                parsed.sort(key=lambda x: (x[0], x[1]))
                docs_all = [x[2] for x in parsed]
                self.total_keys = len(docs_all)
                # Deep layers are materialized for small batches only.  For large
                # batches the table stays summary-sized; any key can still be
                # opened/exported in full deep mode on demand.
                if self.plan and self.plan.mode == "deep" and len(docs_all) > 120:
                    self.plan.mode = "summary"
                    self.log("warn", "密钥数量超过 120，最深模式已自动降级为摘要；详情/单密钥导出仍可按需生成完整 L0–L10")
                self._progress(stage="analyzing", progress=48.0, total_keys=len(docs_all))

                # Stage 2: analysis in bounded waves.  This keeps queue depth and
                # memory bounded while the CPU pool works through all keys.
                analyzed: List[Dict[str, Any]] = []
                analysis_docs: List[ParsedDoc] = []
                for i in range(0, len(docs_all), self.plan.batch_size):
                    if self.cancel_event.is_set():
                        raise _Cancelled()
                    wave_docs = [(seq, idx, doc) for seq, idx, doc in parsed[i:i + self.plan.batch_size]]
                    self._analyze_wave(wave_docs, cpu_pool, analyzed, analysis_docs)
                    self._progress(stage="analyzing",
                                   progress=48.0 + 46.0 * len(analyzed) / max(1, len(docs_all)),
                                   processed_keys=len(analyzed), total_keys=len(docs_all),
                                   success_keys=sum(1 for r in analyzed if r.get("status", {}).get("key") != "format_error"))
            # End pools
            if self.cancel_event.is_set():
                raise _Cancelled()
            self._progress(stage="finalizing", progress=94.0,
                           processed_keys=len(analyzed), total_keys=len(docs_all),
                           success_keys=sum(1 for r in analyzed if r.get("status", {}).get("key") != "format_error"))
            # Align results/docs by source order and keybox index.
            combined = []
            for result, doc in zip(analyzed, analysis_docs):
                combined.append((result.get("source", {}).get("seq", 0), result.get("keybox_index", 0),
                                 result, doc))
            combined.sort(key=lambda x: (x[0], x[1]))
            results = [x[2] for x in combined]
            docs = [x[3] for x in combined]
            # finalize_results expects docs in same order; it re-assigns IDs.
            self._progress(stage="finalizing", progress=96.0)
            results, groups, docs_by_id = finalize_results(results, docs, dates.now_local())
            self.results = results
            self.groups = groups
            self.docs_by_id = docs_by_id
            self.processed_keys = len(results)
            self.total_keys = len(results)
            self.success_keys = sum(1 for r in results if r.get("status", {}).get("key") != "format_error")
            self.failed_keys = len(results) - self.success_keys
            self.summary_counts = self._summary_counts(results)
            self.category_counts = self._category_counts(results)
            self.stage = "saving"
            self.progress = 98.0
            self.log("info", "分析完成，正在保存结果",
                     f"{len(results)} 个密钥，成功 {self.success_keys}，异常 {self.failed_keys}")
            self.results = [compact_result(r) for r in results]
            self.manager._save_job(self)
            self.progress = 100.0
            self.stage = "done"
            self.status = "done"
            self.finished_at = time.time()
            self.log("info", "任务完成",
                     f"耗时 {self.finished_at - (self.started_at or self.created_at):.2f}s，"
                     f"吞吐 {self.public()['throughput_keys_per_second']} keys/s")
        except _Cancelled:
            self.status = "cancelled"
            self.stage = "cancelled"
            self.finished_at = time.time()
            self._progress(stage="cancelled", progress=self.progress)
            self.log("warn", "任务已取消")
        except Exception as exc:  # noqa: BLE001
            self.status = "error"
            self.stage = "error"
            self.finished_at = time.time()
            self.record_error("fatal", "job", str(exc), traceback.format_exc(limit=4))
            self.progress = min(99.0, self.progress)
            self.log("error", f"任务失败：{exc}")

    def _analyzed_ids(self) -> set:
        return getattr(self, "_analyzed_doc_ids", set())

    @staticmethod
    def _wave_contains(wave: Sequence[InputSource], seq: int) -> bool:
        return any(s.seq == seq for s in wave)

    def _analyze_wave(self, wave_docs, cpu_pool, analyzed: List[Dict[str, Any]],
                      analysis_docs: List[ParsedDoc]) -> None:
        if not hasattr(self, "_analyzed_doc_ids"):
            self._analyzed_doc_ids = set()
        if not wave_docs:
            return
        self._progress(stage="analyzing", progress=48.0 + 45.0 * len(analyzed) / max(1, len(wave_docs) + len(analyzed)),
                       processed_keys=len(analyzed), total_keys=max(self.total_keys, len(analyzed) + len(wave_docs)))
        fut_map = {}
        for seq, idx, doc in wave_docs:
            if id(doc) in self._analyzed_doc_ids:
                continue
            fut_map[cpu_pool.submit(self._analyze_doc, doc)] = doc
        deadline = time.time() + max(5, self.plan.timeout_seconds + 5)
        remaining = set(fut_map)
        try:
            for fut in futures.as_completed(fut_map, timeout=max(1, deadline - time.time())):
                doc = fut_map[fut]
                remaining.discard(fut)
                try:
                    result = fut.result()
                except Exception as exc:  # noqa: BLE001
                    result = _failed_result(doc, 0, dates.now_local(), exc)
                    self.record_error("analyzing", doc.source.get("display_name") or doc.source.get("name") or "key",
                                      f"分析异常：{exc}")
                analyzed.append(result)
                analysis_docs.append(doc)
                self._analyzed_doc_ids.add(id(doc))
                self._progress(stage="analyzing",
                               progress=48.0 + 45.0 * len(analyzed) / max(1, len(analyzed) + len(remaining)),
                               processed_keys=len(analyzed), total_keys=max(self.total_keys, len(analyzed) + len(remaining)),
                               success_keys=sum(1 for r in analyzed if r.get("status", {}).get("key") != "format_error"))
        except futures.TimeoutError:
            self.record_error("analyzing", "分片", "分片分析超时；未完成任务已隔离")
        # Timed-out tasks are isolated, not allowed to abort the whole batch.
        for fut in remaining:
            doc = fut_map[fut]
            fut.cancel()
            result = _failed_result(doc, 0, dates.now_local(),
                                    TimeoutError(f"分析超时（>{self.plan.timeout_seconds}s/分片）"))
            analyzed.append(result)
            analysis_docs.append(doc)
            self._analyzed_doc_ids.add(id(doc))
            self.record_error("analyzing", doc.source.get("display_name") or "key", "分析超时，已隔离")
        self._progress(stage="analyzing",
                       progress=48.0 + 45.0 * len(analyzed) / max(1, len(analyzed) + 1),
                       processed_keys=len(analyzed), total_keys=max(self.total_keys, len(analyzed)),
                       success_keys=sum(1 for r in analyzed if r.get("status", {}).get("key") != "format_error"))

    def _read_source(self, src: InputSource) -> Tuple[Optional[bytes], Optional[str]]:
        if src.error:
            return None, src.error
        if src.data is not None:
            return src.data, None
        if not src.path:
            return None, "没有文件数据或路径"
        try:
            size = os.path.getsize(src.path)
            if size > MAX_SINGLE_BYTES:
                return None, f"文件超过 {MAX_SINGLE_BYTES // 1024 // 1024} MB 上限"
            with open(src.path, "rb") as fh:
                data = fh.read(MAX_SINGLE_BYTES + 1)
            if len(data) > MAX_SINGLE_BYTES:
                return None, "文件读取超过上限"
            src.size = len(data)
            return data, None
        except OSError as exc:
            return None, f"读取失败：{exc}"

    def _parse_source(self, src: InputSource, data: bytes) -> Tuple[List[ParsedDoc], List[str]]:
        attempts = 0
        last_exc: Optional[Exception] = None
        while attempts <= max(0, self.plan.retries if self.plan else 0):
            try:
                return parse_payload(data, {
                    "name": src.name,
                    "display_name": src.display_name or src.name,
                    "path": src.path,
                    "kind": src.kind,
                    "seq": src.seq,
                })
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                attempts += 1
                if attempts <= (self.plan.retries if self.plan else 0):
                    self.log("warn", f"解析重试 {attempts}/{self.plan.retries}", src.display_name or src.name)
                    time.sleep(0.03 * attempts)
        raise last_exc or RuntimeError("解析失败")

    def _analyze_doc(self, doc: ParsedDoc) -> Dict[str, Any]:
        attempts = 0
        last_exc: Optional[Exception] = None
        while attempts <= max(0, self.plan.retries if self.plan else 0):
            try:
                return analyze_document(doc, self.ref_index, dates.now_local(),
                                        deep=bool(self.plan and self.plan.mode == "deep"),
                                        mode=self.mode,
                                        revocation_context=self.revocation_context)
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                attempts += 1
                if attempts <= (self.plan.retries if self.plan else 0):
                    time.sleep(0.03 * attempts)
        raise last_exc or RuntimeError("分析失败")

    @staticmethod
    def _summary_counts(results: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        status_counts = Counter(r.get("status", {}).get("key", "unknown") for r in results)
        role_counts = Counter(r.get("recommendation", {}).get("role", "未排序") for r in results)
        vendor_counts = Counter(r.get("vendor", {}).get("category", "unknown") for r in results)
        integrity_counts = Counter("完整" if r.get("integrity", {}).get("complete") else "不完整/未知" for r in results)
        boot_counts = Counter(
            ((r.get("verified_boot_state") or {}).get("state") or "unknown")
            for r in results
        )
        return {
            "total": len(results),
            "valid": status_counts.get("valid", 0),
            "invalid": status_counts.get("invalid", 0),
            "expired": status_counts.get("expired", 0),
            "not_started": status_counts.get("not_started", 0),
            "format_error": status_counts.get("format_error", 0),
            "unknown": status_counts.get("unknown", 0),
            "revoked": sum(1 for r in results
                               if r.get("status", {}).get("key") == "revoked"
                               or (r.get("revocation") or {}).get("state") == "revoked"),
            "vbs_green": boot_counts.get("green", 0),
            "vbs_orange": boot_counts.get("orange", 0),
            "vbs_other": sum(v for k, v in boot_counts.items() if k not in ("green", "orange")),
            "main": role_counts.get("主密钥建议", 0),
            "backup": role_counts.get("备用密钥建议", 0),
            "candidates": role_counts.get("候选/需人工确认", 0) + role_counts.get("候选/不参与主备", 0),
            "not_recommended": role_counts.get("不建议", 0),
            "duplicates": sum(1 for r in results if r.get("duplicate")),
            "by_vendor": dict(vendor_counts),
            "by_role": dict(role_counts),
            "integrity": dict(integrity_counts),
        }

    @staticmethod
    def _category_counts(results: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        def bucket(key_fn) -> Dict[str, int]:
            c = Counter(key_fn(r) for r in results)
            return dict(sorted(c.items(), key=lambda x: (-x[1], x[0])))
        def anomaly_type(r):
            text = " ".join(r.get("anomalies") or [])
            if not text:
                return "无异常"
            rules = [
                ("供应状态", "供应状态"),
                ("参考标签冲突", "参考冲突"),
                ("参考", "参考冲突"),
                ("DeviceID", "设备标识不一致"),
                ("私钥", "私钥/证书"),
                ("重复", "重复密钥"),
                ("过期", "日期/过期"),
                ("日期未知", "日期未知"),
                ("格式", "格式异常"),
                ("NOT_APPROVED", "供应状态"),
            ]
            for needle, label in rules:
                if needle in text:
                    return label
            return "其他异常"
        return {
            "vendor": bucket(lambda r: r.get("vendor", {}).get("display", "未知")),
            "status": bucket(lambda r: r.get("status", {}).get("label", "未知")),
            "vbs": bucket(lambda r: ((r.get("verified_boot_state") or {}).get("state") or "未提供")),
            "device": bucket(lambda r: r.get("device_type") or "未知"),
            "role": bucket(lambda r: r.get("recommendation", {}).get("role", "未排序")),
            "anomaly": bucket(lambda r: "有异常" if r.get("anomalies") else "无异常"),
            "anomaly_type": bucket(anomaly_type),
            "duplicate": bucket(lambda r: "重复" if r.get("duplicate") else "非重复"),
            "market_group": bucket(lambda r: r.get("vendor", {}).get("market_group", "未知")),
        }


class _Cancelled(Exception):
    pass


def compact_result(r: Dict[str, Any]) -> Dict[str, Any]:
    """Small summary record for batch tables; full layers are fetched on demand."""
    out = dict(r)
    out.pop("_doc", None)
    out["layers"] = [
        {"id": l.get("id"), "title": l.get("title"), "summary": l.get("summary"),
         "confidence": l.get("confidence"), "confidence_label": l.get("confidence_label"),
         "tone": l.get("tone")}
        for l in (r.get("layers") or [])
    ]
    out["layers_brief"] = out["layers"]
    out["layers_available"] = True
    out.pop("certificates", None)
    out.pop("provisioning_fields", None)
    out.pop("xml_meta", None)
    chain = dict(out.get("chain") or {})
    chain.pop("links", None)
    out["chain"] = chain
    integrity = dict(out.get("integrity") or {})
    integrity.pop("checks", None)
    out["integrity"] = integrity
    usage = dict(out.get("usage") or {})
    usage.pop("requirements", None)
    out["usage"] = usage
    date_info = dict(out.get("date_info") or {})
    date_info.pop("candidates", None)
    out["date_info"] = date_info
    ref = dict(out.get("reference") or {})
    ref.pop("features", None)
    ref.pop("top_valid", None)
    ref.pop("top_invalid", None)
    ref["valid_fit"] = {"score": (ref.get("valid_fit") or {}).get("score", 0)}
    ref["invalid_fit"] = {"score": (ref.get("invalid_fit") or {}).get("score", 0)}
    for side in ("nearest_valid", "nearest_invalid"):
        if isinstance(ref.get(side), dict):
            m = dict(ref[side])
            comp = dict(m.get("comparison") or {})
            comp.pop("details", None)
            comp["matches"] = (comp.get("matches") or [])[:6]
            comp["differences"] = (comp.get("differences") or [])[:6]
            m["comparison"] = comp
            ref[side] = m
    out["reference"] = ref
    return out


class JobManager:
    def __init__(self, base_dir: str, ref_index: ReferenceIndex):
        self.base_dir = Path(base_dir).resolve()
        self.ref_index = ref_index
        self.jobs: Dict[str, Job] = {}
        self.lock = threading.RLock()
        self.last_job_id: Optional[str] = None
        self.mode: Optional[str] = None
        self.network_events: List[Dict[str, Any]] = []
        self._net_lock = threading.Lock()
        self.rename_tasks: Dict[str, RenameTask] = {}
        self._rename_lock = threading.Lock()
        self.revocation = RevocationService(str(base_dir), audit=self._audit_network)
        self.log_lock = threading.Lock()
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        LOG_DIR.mkdir(parents=True, exist_ok=True)

    def set_mode(self, mode: str) -> None:
        if mode not in ("local", "online"):
            raise ValueError("非法模式")
        self.mode = mode

    def _audit_network(self, event: Dict[str, Any]) -> None:
        with self._net_lock:
            self.network_events.append(dict(event))
            if len(self.network_events) > 80:
                self.network_events = self.network_events[-80:]

    def revocation_context(self, mode: Optional[str] = None) -> RevocationContext:
        use_mode = mode or self.mode or "local"
        if use_mode == "online":
            return self.revocation.online_context()
        return self.revocation.local_context()

    # -- source building -------------------------------------------------
    def build_sources_from_uploads(self, uploads: Sequence[Dict[str, Any]],
                                  paste_texts: Sequence[str] = (),
                                  local_paths: Sequence[str] = ()) -> Tuple[List[InputSource], List[str]]:
        sources: List[InputSource] = []
        errors: List[str] = []
        seq = 0
        for up in uploads:
            name = str(up.get("name") or f"上传-{seq + 1}")
            data_b64 = up.get("data_base64")
            if not data_b64:
                errors.append(f"{name}：上传内容为空")
                continue
            try:
                data = base64.b64decode(str(data_b64), validate=True)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{name}：Base64 解码失败：{exc}")
                continue
            if len(data) > MAX_SINGLE_BYTES:
                errors.append(f"{name}：超过单文件上限")
                continue
            seq += 1
            sources.append(InputSource(seq=seq, name=name, data=data, kind="upload",
                                       display_name=up.get("relative_path") or name, size=len(data)))
        for i, text in enumerate(paste_texts):
            if not str(text).strip():
                continue
            entries = split_pasted_text(str(text))
            for j, (label, value) in enumerate(entries):
                data = value.encode("utf-8")
                if len(data) > MAX_SINGLE_BYTES:
                    errors.append(f"粘贴内容 {label} 超过单条上限")
                    continue
                seq += 1
                sources.append(InputSource(seq=seq, name=f"{label}.txt", data=data, kind="paste",
                                           display_name=f"{label}", size=len(data)))
        for p in local_paths:
            if not p:
                continue
            path = Path(p).expanduser()
            if not path.is_absolute():
                path = (self.base_dir / path)
            if not path.exists():
                errors.append(f"本地路径不存在：{p}")
                continue
            if path.is_dir():
                found = self._scan_directory(path, errors)
                for f in found:
                    seq += 1
                    try:
                        rel_display = (path.name + "/" + f.relative_to(path).as_posix())
                    except ValueError:
                        rel_display = f.name
                    sources.append(InputSource(seq=seq, name=f.name, path=str(f), kind="file",
                                               display_name=rel_display, size=f.stat().st_size))
            elif path.is_file():
                seq += 1
                sources.append(InputSource(seq=seq, name=path.name, path=str(path), kind="file",
                                           display_name=path.name, size=path.stat().st_size))
            else:
                errors.append(f"不支持的本机路径类型：{p}")
        total = sum(s.size for s in sources)
        if len(sources) > MAX_SOURCES:
            errors.append(f"输入数量 {len(sources)} 超过上限 {MAX_SOURCES}，只保留前 {MAX_SOURCES} 条")
            sources = sources[:MAX_SOURCES]
        if total > MAX_TOTAL_BYTES:
            errors.append(f"输入总大小超过 {MAX_TOTAL_BYTES // 1024 // 1024} MB，部分任务可能被截断")
        return sources, errors

    def _scan_directory(self, directory: Path, errors: List[str]) -> List[Path]:
        out: List[Path] = []
        for root, dirs, files in os.walk(directory):
            dirs[:] = [d for d in dirs if not d.startswith(".")
                       and d not in ("输出", "日志", "重命名输出", "__pycache__", "node_modules")]
            for name in files:
                if name.startswith("."):
                    continue
                path = Path(root) / name
                if path.suffix.lower() not in ALLOWED_FILE_EXTENSIONS:
                    continue
                try:
                    if path.stat().st_size > MAX_SINGLE_BYTES:
                        errors.append(f"{path.name}：超过单文件上限，已跳过")
                        continue
                except OSError:
                    continue
                out.append(path)
                if len(out) >= MAX_SOURCES:
                    break
            if len(out) >= MAX_SOURCES:
                break
        return out

    # -- job lifecycle ---------------------------------------------------
    def submit(self, sources: Sequence[InputSource], config: Dict[str, Any],
               errors: Optional[Sequence[str]] = None, mode: str = "local") -> Job:
        if not sources:
            raise ValueError("没有可处理的输入。请粘贴密钥、上传文件或指定本机目录。")
        if mode not in ("local", "online"):
            mode = self.mode or "local"
        with self.lock:
            job_id = time.strftime("%Y%m%d-%H%M%S") + "-" + "".join(random.choice("abcdef0123456789") for _ in range(4))
            job = Job(job_id, sources, config, self.ref_index, self, mode=mode)
            if errors:
                job.errors.extend({"stage": "input", "name": "输入", "message": e, "detail": ""} for e in errors[:12])
                job.warnings.extend(errors[:12])
            self.jobs[job_id] = job
            self.last_job_id = job_id
            # Bound memory: keep the most recent 20 job result sets.
            if len(self.jobs) > 20:
                oldest = sorted(self.jobs.values(), key=lambda j: j.created_at)[0]
                if oldest.status in ("done", "error", "cancelled"):
                    self.jobs.pop(oldest.id, None)
        job.start()
        return job

    def get(self, job_id: str) -> Job:
        with self.lock:
            job = self.jobs.get(job_id)
        if job is None:
            raise KeyError("任务不存在或已被清理")
        return job

    def list_jobs(self) -> List[Dict[str, Any]]:
        with self.lock:
            jobs = sorted(self.jobs.values(), key=lambda j: j.created_at, reverse=True)
        return [j.public() for j in jobs]

    def cancel(self, job_id: str) -> Dict[str, Any]:
        job = self.get(job_id)
        job.cancel()
        return job.public()

    def forget(self, job_id: str) -> Dict[str, Any]:
        """Drop a finished job from memory/UI history without deleting files.

        The user's original keys/references and any generated reports/copies stay
        on disk; this only clears the in-process result set and the last-job
        pointer so a refresh does not resurrect the cleared result.
        """
        job = self.get(job_id)
        if job.status not in ("done", "error", "cancelled"):
            raise ValueError("任务仍在运行，不能清空")
        with self.lock:
            self.jobs.pop(job_id, None)
            if self.last_job_id == job_id:
                self.last_job_id = None
            with job.lock:
                job.results = []
                job.groups = []
                job.docs_by_id.clear()
                job._detail_cache = {}
        return {
            "ok": True,
            "job_id": job_id,
            "files_kept": True,
            "message": "已清空内存中的检查记录；原始文件、参考文件、日志/导出/重命名文件未删除。",
        }

    def results_payload(self, job_id: str, *, offset: int = 0, limit: int = 500) -> Dict[str, Any]:
        job = self.get(job_id)
        with job.lock:
            total = len(job.results)
            items = job.results[offset:offset + limit]
            groups = job.groups if offset == 0 else []
            payload = {
                "job": job.public(),
                "total": total,
                "offset": offset,
                "limit": limit,
                "items": items,
                "groups": groups,
                "summary_counts": job.summary_counts,
                "category_counts": job.category_counts,
                "reference": self.ref_index.to_public() if offset == 0 else None,
            }
        return payload

    def key_detail(self, job_id: str, key_id: str, *, deep: bool = True) -> Dict[str, Any]:
        job = self.get(job_id)
        if not job.docs_by_id:
            raise KeyError("任务尚无可用详情（任务未完成或已被清理）")
        doc = job.docs_by_id.get(key_id)
        if doc is None:
            raise KeyError("密钥编号不存在")
        base = next((r for r in job.results if r.get("id") == key_id), None)
        cache_key = f"{key_id}:{1 if deep else 0}"
        cached = job.__dict__.setdefault("_detail_cache", {}).get(cache_key)
        if cached is not None:
            return cached
        from .classify import analyze_document
        detail = analyze_document(doc, self.ref_index, dates.now_local(), item_id=key_id, deep=deep,
                                  mode=job.mode, revocation_context=job.revocation_context)
        detail.pop("_doc", None)
        if base:
            detail["recommendation"] = base.get("recommendation") or detail.get("recommendation")
            detail["duplicate"] = base.get("duplicate")
            detail["same_name_conflict"] = base.get("same_name_conflict")
            detail["source"] = base.get("source") or detail.get("source")
            detail["layers_brief"] = base.get("layers") or []
        # The detail analysis is independent; re-apply the batch role (main/backup/
        # duplicate) and rebuild the layers so L10 never shows a stale "candidate".
        from .models import catalog
        model_hit = catalog().infer_from_doc(detail, doc)
        if model_hit:
            detail["model_match"] = {
                "id": model_hit.get("id"), "brand": model_hit.get("brand"),
                "model": model_hit.get("model"), "full_name": model_hit.get("full_name"),
                "aliases": (model_hit.get("aliases") or [])[:12],
                "regions": model_hit.get("regions") or [], "type": model_hit.get("type"),
                "source": "离线型号库自动匹配",
            }
        else:
            detail["model_match"] = {}
        from .layers import build_layers
        detail["layers"] = build_layers(doc, detail, deep=deep)
        detail["deep"] = bool(deep)
        job._detail_cache[cache_key] = detail
        if len(job._detail_cache) > 12:
            for old in list(job._detail_cache.keys())[:4]:
                job._detail_cache.pop(old, None)
        return detail

    def _append_log(self, job_id: str, entry: JobLog) -> None:
        # Keep log full of metadata, never raw keys.  Write synchronously with a
        # lock is cheap at one line per event and avoids a shared file race.
        try:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            path = LOG_DIR / f"{job_id}.log"
            with self.log_lock:
                with path.open("a", encoding="utf-8") as fh:
                    fh.write(f"{entry.ts}\t{entry.level}\t{entry.stage}\t{entry.message}\t{entry.detail}\n")
        except OSError:
            pass

    def build_rename_preview(self, job_id: str, *, mode: str = "copy",
                             selected_ids: Optional[Sequence[str]] = None,
                             copy_dir: Optional[str] = None,
                             model_assignments: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        job = self.get(job_id)
        return build_preview(job, mode=mode, selected_ids=selected_ids, copy_dir=copy_dir,
                             model_assignments=model_assignments)

    def start_rename(self, job_id: str, *, mode: str, selected_ids: Optional[Sequence[str]] = None,
                     copy_dir: Optional[str] = None, confirm_inplace: bool = False,
                     model_assignments: Optional[Dict[str, str]] = None) -> RenameTask:
        if mode == "inplace" and not confirm_inplace:
            raise ValueError("原地重命名需要二次确认")
        job = self.get(job_id)
        preview = build_preview(job, mode=mode, selected_ids=selected_ids, copy_dir=copy_dir,
                                model_assignments=model_assignments)
        task = start_task(job, preview)
        with self._rename_lock:
            self.rename_tasks[task.id] = task
            if len(self.rename_tasks) > 20:
                oldest = sorted(self.rename_tasks.values(), key=lambda x: x.started_at)[0]
                self.rename_tasks.pop(oldest.id, None)
        return task

    def get_rename(self, task_id: str) -> RenameTask:
        with self._rename_lock:
            task = self.rename_tasks.get(task_id)
        if task is None:
            raise KeyError("重命名任务不存在")
        return task

    def _save_job(self, job: Job) -> None:
        out_dir = OUTPUT_DIR / job.id
        out_dir.mkdir(parents=True, exist_ok=True)
        job.output_dir = str(out_dir)
        payload = {
            "job": job.public(),
            "results": job.results,
            "groups": job.groups,
            "reference": self.ref_index.to_public(),
            "remote": job.remote_info,
            "network_events": list(self.network_events),
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "schema": "keylens/job/v1",
        }
        path = out_dir / "summary.json"
        try:
            with path.open("w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False, indent=2)
            job.summary_path = str(path)
            job.log("info", f"结果已保存：{path.name}", str(path), stage="saving")
        except OSError as exc:
            job.record_error("saving", "summary.json", f"保存失败：{exc}")

    # -- benchmark -------------------------------------------------------
    def benchmark(self, job_id: Optional[str] = None, sample_limit: int = 4) -> Dict[str, Any]:
        job = None
        if job_id:
            try:
                job = self.get(job_id)
            except KeyError:
                job = None
        sample_docs: List[ParsedDoc] = []
        if job and job.docs_by_id:
            sample_docs = list(job.docs_by_id.values())[:sample_limit]
        if not sample_docs:
            for rec in (self.ref_index.valid + self.ref_index.invalid):
                sample_docs.append(rec.doc)
                if len(sample_docs) >= sample_limit:
                    break
        if not sample_docs:
            return {"ok": False, "message": "没有可用于基准测试的样本；请先完成一次解析或确保参考库可用"}
        sample_docs = sample_docs[:max(1, min(8, sample_limit))]
        profile = system_profile(detect_load=True)
        plan = make_plan(tasks=len(sample_docs), avg_key_length=6000,
                         ref_bytes=self.ref_index.bytes_seen, profile=profile)
        candidates = []
        for w in (1, 2, max(1, plan.workers), min(8, max(1, profile["logical_cores"]))):
            if w not in candidates:
                candidates.append(w)
        measurements = []
        start_all = time.perf_counter()
        # Warm up caches (certificate signature cache).
        try:
            analyze_document(sample_docs[0], self.ref_index, dates.now_local(), deep=False)
        except Exception:
            pass
        best = None
        for w in candidates:
            if time.perf_counter() - start_all > 12:
                break
            result = self._bench_once(sample_docs, w, max(4, len(sample_docs)), deep=False)
            measurements.append(result)
            if best is None or result["keys_per_second"] > best["keys_per_second"]:
                best = result
            if result["keys_per_second"] <= 0:
                continue
        if best is None:
            return {"ok": False, "message": "基准测试未能完成"}
        batch_measurements = []
        for b in (max(2, len(sample_docs) // 2), max(4, len(sample_docs)), max(8, len(sample_docs) * 2)):
            if time.perf_counter() - start_all > 16:
                break
            if b in [x["batch_size"] for x in batch_measurements]:
                continue
            r = self._bench_once(sample_docs, best["workers"], b, deep=False)
            r["batch_size"] = b
            batch_measurements.append(r)
        best_batch = max(batch_measurements, key=lambda x: x["keys_per_second"]) if batch_measurements else {
            "batch_size": plan.batch_size, "keys_per_second": best["keys_per_second"]}
        safe_cap = max(1, min(profile["logical_cores"] - 1 if profile["logical_cores"] >= 4 else profile["logical_cores"],
                               max(1, round(profile["logical_cores"] * 0.75))))
        recommended_workers = min(best["workers"], safe_cap)
        recommended_batch = best_batch.get("batch_size") or plan.batch_size
        reasons = [
            f"在 {len(sample_docs)} 个样本上实测 {len(measurements)} 种线程配置；"
            f"最佳吞吐 {best['keys_per_second']} keys/s；推荐 {recommended_workers} 线程"
            + (f"（实测最快为 {best['workers']} 线程，但按核心安全比例限制为 {safe_cap}）" if best["workers"] > safe_cap else "") + "。",
            f"批大小测试选择 {recommended_batch}（吞吐 {best_batch.get('keys_per_second', 0)} keys/s）；"
            "批大小主要影响内存占用与队列争用，不是越大越好。",
            f"系统约束：{profile['logical_cores']} 逻辑核心 / {profile.get('available_memory_mb')} MB 可用内存 / "
            f"负载 {profile.get('cpu_load_percent')}%。",
            "基准是短样本估计；大批量时建议用推荐线程数并保留 1-2 个核心给界面/系统。",
        ]
        return {
            "ok": True,
            "sample_count": len(sample_docs),
            "profile": profile,
            "measurements": measurements,
            "batch_measurements": batch_measurements,
            "recommended": {
                "workers": recommended_workers,
                "io_workers": max(1, min(4, recommended_workers // 2 + 1)),
                "batch_size": recommended_batch,
                "mode": "summary",
                "reasons": reasons,
            },
            "default_plan": plan.as_dict(),
            "elapsed_seconds": round(time.perf_counter() - start_all, 2),
        }

    def _bench_once(self, docs: Sequence[ParsedDoc], workers: int, batch_size: int,
                    deep: bool = False) -> Dict[str, Any]:
        tasks = list(docs) * max(1, math_ceil(8 / max(1, len(docs))))
        start = time.perf_counter()
        errors = 0
        with futures.ThreadPoolExecutor(max_workers=max(1, workers),
                                        thread_name_prefix="bench") as pool:
            for i in range(0, len(tasks), max(1, batch_size)):
                wave = tasks[i:i + max(1, batch_size)]
                fs = [pool.submit(analyze_document, doc, self.ref_index, dates.now_local(), deep=deep)
                      for doc in wave]
                for f in futures.as_completed(fs):
                    try:
                        f.result()
                    except Exception:
                        errors += 1
        elapsed = max(0.001, time.perf_counter() - start)
        return {
            "workers": workers,
            "batch_size": batch_size,
            "keys": len(tasks),
            "elapsed_seconds": round(elapsed, 3),
            "keys_per_second": round(len(tasks) / elapsed, 2),
            "errors": errors,
        }


def math_ceil(value: float) -> int:
    return int(-(-value // 1))


def load_local_file_bytes(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()
