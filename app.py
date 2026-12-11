#!/usr/bin/env python3
"""KeyLens launcher: local web UI by default, optional CLI batch mode."""
from __future__ import annotations

import argparse
import multiprocessing
import os
import sys
import time
import traceback
import webbrowser
from pathlib import Path

SOURCE_ROOT = Path(__file__).resolve().parent
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from keylens import APP_NAME, paths, __version__
from keylens.exports import export_job
from keylens.jobs import JobManager
from keylens.refs import ReferenceIndex
from keylens.server import LocalServer


BANNER = r"""
  ██╗  ██╗███████╗██╗   ██╗██╗     ███████╗███╗   ██╗███████╗
  ██║ ██╔╝██╔════╝╚██╗ ██╔╝██║     ██╔════╝████╗  ██║██╔════╝
  █████╔╝ █████╗   ╚████╔╝ ██║     █████╗  ██╔██╗ ██║███████╗
  ██╔═██╗ ██╔══╝    ╚██╔╝  ██║     ██╔══╝  ██║╚██╗██║╚════██║
  ██║  ██╗███████╗   ██║   ███████╗███████╗██║ ╚████║███████║
  ╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝╚══════╝╚═╝  ╚═══╝╚══════╝
              密钥解剖台 · LOCAL FORENSICS · MODE-GATED
"""


def _utf8_console() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


DATA_ROOT = paths.data_root()


def load_reference() -> ReferenceIndex:
    print("正在读取本地参考库（有效/无效参考）…", flush=True)
    t0 = time.perf_counter()
    ref = ReferenceIndex(str(DATA_ROOT),
                         fallback_base_dir=str(paths.resource_root()))
    print(f"参考库：有效 {len(ref.valid)} 个 / 无效 {len(ref.invalid)} 个；"
          f"文件 {ref.files_seen} 个；{time.perf_counter() - t0:.2f}s", flush=True)
    if ref.errors:
        print(f"参考库提示：{len(ref.errors)} 条读取/解析告警（不会中断任务）", flush=True)
    return ref


def cli(paths, *, format="md", deep=False, workers=None, batch=None,
        timeout=None, retries=None, wait=True) -> int:
    ref = load_reference()
    mgr = JobManager(str(DATA_ROOT), ref)
    sources, errors = mgr.build_sources_from_uploads([], [], paths)
    if not sources:
        print("没有可处理文件。", file=sys.stderr)
        for e in errors:
            print(" -", e, file=sys.stderr)
        return 2
    cfg = {"mode": "deep" if deep else "summary"}
    if workers:
        cfg["workers"] = workers
    if batch:
        cfg["batch_size"] = batch
    if timeout:
        cfg["timeout_seconds"] = timeout
    if retries is not None:
        cfg["retries"] = retries
    job = mgr.submit(sources, cfg, errors)
    print(f"任务 {job.id} 已启动；等待完成（可以按 Ctrl+C 取消）…", flush=True)
    try:
        last = -1
        while job.status not in ("done", "error", "cancelled"):
            p = int(job.progress)
            if p != last:
                print(f"\r进度 {p:3d}% · {job.processed_keys}/{job.total_keys or '?'} keys · "
                      f"{job.stage}", end="", flush=True)
                last = p
            time.sleep(0.25)
        print()
    except KeyboardInterrupt:
        job.cancel()
        print("已请求取消。", file=sys.stderr)
        return 130
    if job.status != "done":
        print(f"任务未完成：{job.status}", file=sys.stderr)
        for e in job.errors[:8]:
            print(f" - {e.get('message')}", file=sys.stderr)
        return 1
    print()
    print(f"{'编号':<7}{'厂商':<18}{'状态':<12}{'到期':<12}{'剩余/过期':<14}{'主备':<14}一句话")
    print("-" * 128)
    for r in job.results:
        print(f"{r['id']:<7}{r['vendor']['display']:<18}{r['status']['label']:<12}"
              f"{(r['date_info'].get('adopted_expiry') or {}).get('iso_date', '未知'):<12}"
              f"{r['expiry'].get('display', '未知'):<14}{r['recommendation']['role']:<14}{r['one_line'][:60]}")
    print()
    for g in job.groups:
        if g.get("no_main"):
            print(f"[{g['label']}] 无可用主密钥")
        else:
            print(f"[{g['label']}] 主密钥 {g['main_id']} / 备用 {g.get('backup_id') or '无'}")
            print(f"  理由：{g['main']['reason']}")
    out = export_job(job, mgr, fmt=format)
    print()
    print(f"已导出：{out['path']}")
    print(f"结果目录：{job.output_dir}")
    if job.errors:
        print(f"有 {len(job.errors)} 个输入/解析告警，详见任务日志。")
    return 0


def gui(port: int = 0, open_browser: bool = True) -> int:
    print(BANNER, flush=True)
    ref = load_reference()
    server = LocalServer(str(DATA_ROOT), port=port, ref_index=ref)
    url = server.start()
    print(f"本地界面：{url}", flush=True)
    print("绑定地址：127.0.0.1（仅本机可访问）", flush=True)
    print("提示：关闭此窗口或按 Ctrl+C 即停止服务。", flush=True)
    print()
    if open_browser:
        try:
            webbrowser.open(url, new=2)
        except Exception:
            print("浏览器未能自动打开，请手动访问上面的地址。")
    try:
        while not server.shutdown_event.is_set():
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n正在停止…")
    finally:
        server.stop()
    return 0


def _fatal(exc: BaseException) -> None:
    """Windowed builds have no console; persist and show a native error."""
    try:
        paths.data_path("日志").mkdir(parents=True, exist_ok=True)
        log = paths.data_path("日志", "launcher-error.log")
        with log.open("a", encoding="utf-8") as fh:
            fh.write(time.strftime("%Y-%m-%d %H:%M:%S") + "\n")
            fh.write("".join(traceback.format_exception(exc)) + "\n")
    except Exception:
        pass
    message = f"KeyLens 启动失败：\n{exc}\n\n请查看 日志/launcher-error.log"
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, message, "KeyLens · 启动失败", 0x10)
    except Exception:
        print(message, file=sys.stderr)


def main() -> int:
    _utf8_console()
    multiprocessing.freeze_support()
    parser = argparse.ArgumentParser(description="KeyLens · 密钥解剖台（仅本地）")
    parser.add_argument("--cli", action="store_true", help="命令行模式（不启动图形界面）")
    parser.add_argument("--check", action="store_true", help="只检查参考库并退出")
    parser.add_argument("--port", type=int, default=0, help="本地 HTTP 端口（默认自动）")
    parser.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    parser.add_argument("--format", default="md", choices=["csv", "json", "md", "txt"], help="CLI 导出格式")
    parser.add_argument("--deep", action="store_true", help="CLI 最深模式")
    parser.add_argument("--workers", type=int, default=None, help="覆盖解析线程数")
    parser.add_argument("--batch", type=int, default=None, help="覆盖批大小")
    parser.add_argument("--timeout", type=int, default=None, help="覆盖单分片超时秒数")
    parser.add_argument("--retries", type=int, default=None, help="覆盖重试次数")
    parser.add_argument("paths", nargs="*", help="CLI 模式下的文件或目录")
    args = parser.parse_args()
    if args.check:
        ref = load_reference()
        for w in ref.warnings:
            print(f"[{w.level}] {w.message}")
        for e in ref.errors[:20]:
            print(f"[error] {e.get('file')}: {e.get('error')}")
        return 0 if ref.valid or ref.invalid else 1
    if args.cli:
        if not args.paths:
            print("CLI 模式需要至少一个文件或目录路径。", file=sys.stderr)
            return 2
        return cli(args.paths, format=args.format, deep=args.deep, workers=args.workers,
                   batch=args.batch, timeout=args.timeout, retries=args.retries)
    return gui(port=args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001
        _fatal(exc)
        raise SystemExit(1)
