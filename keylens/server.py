"""Local-only HTTP UI server.

Binds to 127.0.0.1, requires a per-process token, sets a strict same-origin
Content-Security-Policy, and never makes outbound requests.
"""
from __future__ import annotations

import hmac
import html
import json
import mimetypes
import os
import secrets
import threading
import time
import traceback
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import __version__, dates
from .exports import export_job, export_key_report
from .jobs import JobManager, OUTPUT_DIR, LOG_DIR
from .naming import create_renamed_copies, RENAME_ROOT
from .models import catalog
from .refs import ReferenceIndex
from .resources import system_profile
from . import paths

ROOT = paths.data_root()
WEB_DIR = paths.resource_path("web")
TOKEN_PLACEHOLDER = "__KEYLENS_TOKEN__"
MAX_REQUEST_BYTES = 160 * 1024 * 1024


def _json_default(obj):
    if isinstance(obj, Path):
        return str(obj)
    return str(obj)


class LocalServer:
    def __init__(self, base_dir: Optional[str] = None, *, port: int = 0,
                 ref_index: Optional[ReferenceIndex] = None):
        self.base_dir = Path(base_dir or paths.data_root()).resolve()
        self.ref_index = ref_index or ReferenceIndex(str(self.base_dir))
        self.manager = JobManager(str(self.base_dir), self.ref_index)
        self.token = secrets.token_urlsafe(32)
        self.session_id = secrets.token_urlsafe(12)
        self.mode: Optional[str] = None
        self.mode_selected_at: Optional[str] = None
        self.port = port
        self.shutdown_event = threading.Event()
        self.httpd: Optional[ThreadingHTTPServer] = None
        self.thread: Optional[threading.Thread] = None
        self._profile_cache: Tuple[float, Dict[str, Any]] = (0, {})
        self._bench_lock = threading.Lock()

    def start(self) -> str:
        handler = self._make_handler()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       name="keylens-http", daemon=True)
        self.thread.start()
        return self.url

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def stop(self) -> None:
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()

    def profile(self, refresh: bool = False) -> Dict[str, Any]:
        now = time.time()
        if not refresh and now - self._profile_cache[0] < 8:
            return self._profile_cache[1]
        profile = system_profile(detect_load=True)
        self._profile_cache = (now, profile)
        return profile

    @property
    def mode_label(self) -> str:
        return "本地版" if self.mode == "local" else ("联网版" if self.mode == "online" else "未选择")

    def session_payload(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "mode": self.mode,
            "mode_label": self.mode_label,
            "selected_at": self.mode_selected_at,
            "needs_selection": self.mode is None,
            "network_policy": {
                "local": "严格零远程请求；只读本地参考/缓存与本地密码学校验",
                "online": "仅访问 Google 官方 attestation/status 端点；不发送 keybox 内容",
            }.get(self.mode, "未选择模式：所有解析 API 均被阻止"),
            "network_events": list(self.manager.network_events[-30:]),
        }

    def select_mode(self, mode: str) -> Dict[str, Any]:
        if self.mode is not None:
            raise ValueError("本次会话已选择模式；如需重新选择，请重启工具")
        if mode not in ("local", "online"):
            raise ValueError("模式必须是 local 或 online")
        self.mode = mode
        self.manager.set_mode(mode)
        self.mode_selected_at = dates.now_local().strftime("%Y-%m-%d %H:%M:%S %z")
        return self.session_payload()

    def request_shutdown(self) -> None:
        """Ask the launcher's main loop to stop the local server cleanly."""
        self.shutdown_event.set()

    def _make_handler(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            server_version = f"KeyLens/{__version__}"
            sys_version = ""
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                # Avoid logging query strings that might contain local paths.
                try:
                    path = urllib.parse.urlsplit(self.path).path
                    print(f"[keylens] {self.address_string()} {self.command} {path} {args[1] if len(args) > 1 else ''}")
                except Exception:
                    pass

            def _headers(self, status: int, content_type: str, length: int,
                         extra: Optional[Dict[str, str]] = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(length))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                    "script-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; "
                    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
                )
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)
                self.end_headers()

            def _send_bytes(self, data: bytes, content_type: str = "application/octet-stream",
                            status: int = 200, extra: Optional[Dict[str, str]] = None) -> None:
                self._headers(status, content_type, len(data), extra)
                if self.command != "HEAD":
                    self.wfile.write(data)

            def _json(self, payload: Any, status: int = 200) -> None:
                data = json.dumps(payload, ensure_ascii=False, default=_json_default).encode("utf-8")
                self._send_bytes(data, "application/json; charset=utf-8", status)

            def _error(self, status: int, message: str, detail: str = "") -> None:
                # Closing on an error avoids request-body desynchronization on
                # HTTP/1.1 keep-alive connections.
                self.close_connection = True
                self._json({"ok": False, "error": message, "detail": detail}, status)

            def _check_token(self) -> bool:
                supplied = self.headers.get("X-KeyLens-Token", "")
                return bool(supplied) and hmac.compare_digest(supplied, server.token)

            def _origin_ok(self) -> bool:
                origin = self.headers.get("Origin")
                if not origin:
                    return True
                try:
                    parsed = urllib.parse.urlsplit(origin)
                    return parsed.hostname in ("127.0.0.1", "localhost") and parsed.port == server.port
                except Exception:
                    return False

            def _require_api(self) -> bool:
                if not self._origin_ok():
                    self._error(403, "跨站请求被拒绝")
                    return False
                if not self._check_token():
                    self._error(401, "本地会话令牌无效；请从工具启动页面访问")
                    return False
                return True

            def _require_mode(self) -> bool:
                if server.mode is None:
                    self._error(428, "尚未选择运行模式", "请先在启动模式页选择本地版或联网版；未选择前不会进入主界面或执行解析")
                    return False
                return True

            def _read_json(self) -> Optional[Dict[str, Any]]:
                length = int(self.headers.get("Content-Length") or 0)
                if length <= 0:
                    self._error(400, "请求体为空")
                    return None
                if length > MAX_REQUEST_BYTES:
                    self._error(413, "请求体过大", "请改用“本机目录”导入，或分批处理")
                    return None
                raw = self.rfile.read(length)
                try:
                    data = json.loads(raw.decode("utf-8"))
                except Exception as exc:  # noqa: BLE001
                    self._error(400, f"JSON 解析失败：{exc}")
                    return None
                if not isinstance(data, dict):
                    self._error(400, "JSON 顶层必须是对象")
                    return None
                return data

            # -- GET --------------------------------------------------
            def do_HEAD(self):
                self.do_GET()

            def do_GET(self):
                try:
                    parsed = urllib.parse.urlsplit(self.path)
                    path = urllib.parse.unquote(parsed.path)
                    query = urllib.parse.parse_qs(parsed.query)
                    if path == "/":
                        return self._serve_index()
                    if path.startswith("/assets/"):
                        return self._serve_static(path[len("/assets/"):])
                    if path == "/favicon.ico":
                        return self._send_bytes(b"", "image/x-icon", 204)
                    if path == "/api/health":
                        return self._json({"ok": True, "version": __version__,
                                           "local_time": dates.now_payload(),
                                           "reference": {
                                               "available": server.ref_index.available,
                                               "valid": len(server.ref_index.valid),
                                               "invalid": len(server.ref_index.invalid),
                                               "errors": len(server.ref_index.errors),
                                           }})
                    if path == "/api/session":
                        if not self._require_api():
                            return
                        return self._json({"ok": True, "session": server.session_payload()})
                    if path.startswith("/api/"):
                        if not self._require_api():
                            return
                        if not self._require_mode():
                            return
                        return self._handle_api_get(path, query)
                    return self._error(404, "页面不存在")
                except BrokenPipeError:
                    return
                except Exception as exc:  # noqa: BLE001
                    traceback.print_exc()
                    self._error(500, f"服务器异常：{exc}")

            def _serve_index(self):
                index = WEB_DIR / "index.html"
                if not index.exists():
                    return self._send_bytes("<h1>web/index.html 缺失</h1>".encode("utf-8"),
                                            "text/html; charset=utf-8", 500)
                text = index.read_text(encoding="utf-8")
                text = text.replace(TOKEN_PLACEHOLDER, html.escape(server.token, quote=True))
                data = text.encode("utf-8")
                self._send_bytes(data, "text/html; charset=utf-8")

            def _serve_static(self, rel: str):
                if not rel or ".." in rel or "\x00" in rel:
                    return self._error(400, "非法静态路径")
                path = (WEB_DIR / "assets" / rel).resolve()
                try:
                    path.relative_to((WEB_DIR / "assets").resolve())
                except ValueError:
                    return self._error(403, "路径越界")
                if not path.is_file():
                    return self._error(404, "静态文件不存在")
                ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
                if path.suffix in (".js", ".css", ".html", ".svg"):
                    ctype += "; charset=utf-8"
                self._send_bytes(path.read_bytes(), ctype)

            def _handle_api_get(self, path: str, query: Dict[str, list]):
                if path == "/api/profile":
                    return self._json({"ok": True, "profile": server.profile(
                        refresh=query.get("refresh", ["0"])[0] == "1")})
                if path == "/api/models/info":
                    return self._json({"ok": True, "models": catalog().info()})
                if path == "/api/models":
                    result = catalog().search(
                        query.get("q", [""])[0],
                        region=query.get("region", [""])[0],
                        kind=query.get("type", [""])[0],
                        brand=query.get("brand", [""])[0],
                        limit=max(1, min(200, int(query.get("limit", ["50"])[0] or 50))),
                    )
                    return self._json({"ok": True, **result})
                if path == "/api/reference":
                    return self._json({"ok": True, "reference": server.ref_index.to_public()})
                if path == "/api/jobs":
                    return self._json({"ok": True, "jobs": server.manager.list_jobs()})
                if path == "/api/last":
                    return self._json({"ok": True, "job_id": server.manager.last_job_id})
                if path.startswith("/api/jobs/"):
                    rest = path[len("/api/jobs/"):].strip("/")
                    parts = rest.split("/")
                    job_id = parts[0]
                    if len(parts) == 1:
                        job = server.manager.get(job_id)
                        return self._json({"ok": True, "job": job.public(include_logs=True)})
                    if len(parts) == 2 and parts[1] == "results":
                        offset = int(query.get("offset", ["0"])[0])
                        limit = max(1, min(2000, int(query.get("limit", ["500"])[0])))
                        return self._json({"ok": True, **server.manager.results_payload(
                            job_id, offset=offset, limit=limit)})
                    if len(parts) == 2 and parts[1] == "detail":
                        key_id = query.get("key", [""])[0]
                        deep = query.get("deep", ["1"])[0] not in ("0", "false", "False")
                        detail = server.manager.key_detail(job_id, key_id, deep=deep)
                        return self._json({"ok": True, "detail": detail})
                    if len(parts) == 2 and parts[1] == "logs":
                        job = server.manager.get(job_id)
                        return self._json({"ok": True, "logs": [x.as_dict() for x in job.logs[-300:]],
                                           "errors": job.errors, "warnings": job.warnings})
                if path.startswith("/api/rename/"):
                    rest = path[len("/api/rename/"):].strip("/")
                    parts = rest.split("/")
                    task_id = parts[0]
                    try:
                        task = server.manager.get_rename(task_id)
                    except KeyError:
                        return self._error(404, "重命名任务不存在")
                    if len(parts) == 1:
                        return self._json({"ok": True, "task": task.public()})
                    if len(parts) == 2 and parts[1] == "download":
                        fmt = (query.get("format", ["csv"])[0] or "csv").lower()
                        if fmt not in ("csv", "json", "md"):
                            return self._error(400, "格式必须是 csv/json/md")
                        mapping = task.mapping or {}
                        target = mapping.get(f"mapping_{fmt}")
                        if not target:
                            return self._error(409, "映射表尚未生成")
                        target = Path(target).resolve()
                        base = Path(mapping.get("output_dir") or "").resolve()
                        try:
                            target.relative_to(base)
                        except ValueError:
                            return self._error(403, "下载路径越界")
                        if not target.is_file():
                            return self._error(404, "映射文件不存在")
                        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
                        if target.suffix in (".csv", ".json", ".md"):
                            ctype += "; charset=utf-8"
                        return self._send_bytes(target.read_bytes(), ctype,
                                                extra={"Content-Disposition":
                                                       f"attachment; filename*=UTF-8''{urllib.parse.quote(target.name)}"})
                    return self._error(404, "API 不存在")
                if path == "/api/download":
                    return self._download(query)
                return self._error(404, "API 不存在")

            # -- POST -------------------------------------------------
            def do_POST(self):
                try:
                    parsed = urllib.parse.urlsplit(self.path)
                    path = parsed.path
                    if not path.startswith("/api/"):
                        return self._error(404, "API 不存在")
                    if path == "/api/session/mode":
                        if not self._require_api():
                            return
                        body = self._read_json()
                        if body is None:
                            return
                        try:
                            sess = server.select_mode(str(body.get("mode") or ""))
                        except ValueError as exc:
                            return self._error(400, str(exc))
                        return self._json({"ok": True, "session": sess})
                    if not self._require_api():
                        return
                    if path == "/api/shutdown":
                        if int(self.headers.get("Content-Length") or 0) > 0:
                            self._read_json()
                        server.request_shutdown()
                        return self._json({"ok": True, "message": "KeyLens 已退出，可以关闭此标签页。"})
                    if not self._require_mode():
                        return
                    if path == "/api/jobs":
                        return self._create_job()
                    if path.startswith("/api/jobs/"):
                        rest = path[len("/api/jobs/"):].strip("/")
                        parts = rest.split("/")
                        job_id = parts[0]
                        if len(parts) == 2 and parts[1] == "cancel":
                            if int(self.headers.get("Content-Length") or 0) > 0:
                                self._read_json()
                            return self._json({"ok": True, "job": server.manager.cancel(job_id)})
                        if len(parts) == 3 and parts[1] == "rename" and parts[2] in ("preview", "execute"):
                            body = self._read_json()
                            if body is None:
                                return
                            mode = str(body.get("mode") or ("copy" if parts[2] == "preview" else "")).lower()
                            if mode not in ("copy", "inplace"):
                                return self._error(400, "请选择复制副本或原地重命名")
                            ids = body.get("ids")
                            if ids is not None and not isinstance(ids, list):
                                return self._error(400, "ids 必须是数组")
                            models = body.get("models")
                            if models is not None and not isinstance(models, dict):
                                return self._error(400, "models 必须是对象")
                            copy_dir = body.get("copy_dir") or None
                            try:
                                if parts[2] == "preview":
                                    preview = server.manager.build_rename_preview(
                                        job_id, mode=mode, selected_ids=ids, copy_dir=copy_dir,
                                        model_assignments=models)
                                    return self._json({"ok": True, "preview": preview})
                                task = server.manager.start_rename(
                                    job_id, mode=mode, selected_ids=ids, copy_dir=copy_dir,
                                    confirm_inplace=bool(body.get("confirm_inplace")),
                                    model_assignments=models)
                                return self._json({"ok": True, "task": task.public()}, 202)
                            except ValueError as exc:
                                return self._error(400, str(exc))
                            except KeyError:
                                return self._error(404, "任务不存在")
                        if len(parts) == 2 and parts[1] == "rename":
                            if int(self.headers.get("Content-Length") or 0) > 0:
                                self._read_json()
                            return self._rename(job_id)
                        if len(parts) == 2 and parts[1] == "forget":
                            if int(self.headers.get("Content-Length") or 0) > 0:
                                self._read_json()
                            return self._json(server.manager.forget(job_id))
                        if len(parts) == 2 and parts[1] == "export":
                            return self._export(job_id, False)
                        if len(parts) == 2 and parts[1] == "export-key":
                            return self._export(job_id, True)
                    if path == "/api/revocation/refresh":
                        if int(self.headers.get("Content-Length") or 0) > 0:
                            self._read_json()
                        if server.mode != "online":
                            return self._error(403, "本地版严格禁止远程请求", "只有联网版可以刷新吊销列表")
                        try:
                            ctx = server.manager.revocation.online_context(force=True)
                        except Exception as exc:  # noqa: BLE001
                            return self._json({"ok": False, "error": f"吊销列表刷新失败：{exc}"}, 502)
                        return self._json({"ok": bool(ctx.success), "remote": ctx.public(),
                                           "session": server.session_payload(),
                                           "message": "吊销缓存已更新；当前已显示的结果不会自动重算，请重新解析本批以应用新状态。"})
                    if path == "/api/benchmark":
                        body = self._read_json()
                        if body is None:
                            return
                        if not server._bench_lock.acquire(blocking=False):
                            return self._error(409, "已有基准测试在运行，请稍后再试")
                        try:
                            result = server.manager.benchmark(job_id=body.get("job_id"),
                                                              sample_limit=int(body.get("sample_limit") or 4))
                        finally:
                            server._bench_lock.release()
                        return self._json({"ok": bool(result.get("ok")), **result})
                    return self._error(404, "API 不存在")
                except KeyError as exc:
                    self._error(404, str(exc))
                except ValueError as exc:
                    self._error(400, str(exc))
                except BrokenPipeError:
                    return
                except Exception as exc:  # noqa: BLE001
                    traceback.print_exc()
                    self._error(500, f"服务器异常：{exc}")

            def _create_job(self):
                body = self._read_json()
                if body is None:
                    return
                uploads = body.get("uploads") or []
                paste_texts = body.get("paste_texts") or []
                local_paths = body.get("local_paths") or []
                if not isinstance(uploads, list) or not isinstance(paste_texts, list) or not isinstance(local_paths, list):
                    return self._error(400, "uploads/paste_texts/local_paths 必须是数组")
                sources, errors = server.manager.build_sources_from_uploads(
                    uploads, [str(x) for x in paste_texts if x], [str(x) for x in local_paths if x])
                if not sources:
                    return self._error(400, "没有可处理的输入", "；".join(errors[:5]))
                cfg = body.get("config") if isinstance(body.get("config"), dict) else {}
                clean_cfg = {}
                for k in ("deep", "mode"):
                    if k in cfg:
                        clean_cfg[k] = cfg[k]
                for k in ("workers", "batch_size", "timeout_seconds", "retries"):
                    if k in cfg and cfg[k] not in (None, ""):
                        try:
                            clean_cfg[k] = int(cfg[k])
                        except (TypeError, ValueError):
                            pass
                try:
                    job = server.manager.submit(sources, clean_cfg, errors, mode=server.mode)
                except ValueError as exc:
                    return self._error(400, str(exc))
                return self._json({"ok": True, "job": job.public()}, 201)

            def _rename(self, job_id: str):
                job = server.manager.get(job_id)
                if job.status != "done":
                    return self._error(409, "任务尚未完成，不能生成重命名副本")
                try:
                    mapping = create_renamed_copies(job)
                except Exception as exc:  # noqa: BLE001
                    return self._error(500, f"生成重命名副本失败：{exc}")
                return self._json({"ok": True, "mapping": mapping})

            def _export(self, job_id: str, per_key: bool):
                body = self._read_json()
                if body is None:
                    return
                job = server.manager.get(job_id)
                if job.status != "done":
                    return self._error(409, "任务尚未完成，不能导出")
                fmt = str(body.get("format") or "csv").lower()
                try:
                    if per_key:
                        key_id = str(body.get("key_id") or "")
                        if not key_id:
                            return self._error(400, "缺少 key_id")
                        path = export_key_report(job, server.manager, key_id, fmt=fmt)
                        rel = path.relative_to(Path(job.output_dir)).as_posix() if job.output_dir else path.name
                        return self._json({"ok": True, "format": fmt, "path": str(path),
                                           "name": path.name, "size": path.stat().st_size,
                                           "download_url": f"/api/download?job={job.id}&path={urllib.parse.quote(rel)}"})
                    result = export_job(job, server.manager, fmt=fmt)
                    path = Path(result["path"])
                    rel = path.relative_to(Path(job.output_dir)).as_posix() if job.output_dir else path.name
                    result["download_url"] = f"/api/download?job={job.id}&path={urllib.parse.quote(rel)}"
                    return self._json(result)
                except ValueError as exc:
                    return self._error(400, str(exc))
                except Exception as exc:  # noqa: BLE001
                    traceback.print_exc()
                    return self._error(500, f"导出失败：{exc}")

            def _download(self, query: Dict[str, list]):
                job_id = query.get("job", [""])[0]
                rel = query.get("path", [""])[0]
                scope = query.get("scope", ["output"])[0]
                if not job_id or not rel:
                    return self._error(400, "缺少 job 或 path")
                try:
                    job = server.manager.get(job_id)
                except KeyError:
                    return self._error(404, "任务不存在")
                base = Path(job.output_dir or (OUTPUT_DIR / job.id)).resolve()
                if scope == "rename":
                    base = (RENAME_ROOT / job_id).resolve()
                    rel = Path(rel).name
                target = (base / rel).resolve()
                try:
                    target.relative_to(base)
                except ValueError:
                    return self._error(403, "下载路径越界")
                if not target.is_file():
                    return self._error(404, "文件不存在")
                ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
                if target.suffix in (".csv", ".json", ".md", ".txt"):
                    ctype += "; charset=utf-8"
                self._send_bytes(target.read_bytes(), ctype,
                                 extra={"Content-Disposition":
                                        f"attachment; filename*=UTF-8''{urllib.parse.quote(target.name)}"})

        return Handler


def serve(base_dir: Optional[str] = None, port: int = 0) -> LocalServer:
    server = LocalServer(base_dir, port=port)
    server.start()
    return server
