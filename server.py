"""Browser/Server 架构：标准库 HTTP 服务器 + SSE 实时推送 + 静态前端。

接口：
- GET  /               前端仪表盘页面
- GET  /api/events     SSE 事件流（node / round / anomaly / status / heartbeat）
- GET  /api/status     运行状态 JSON
- POST /api/control    控制：{"action": "start"|"stop", "interval": 秒}
"""

from __future__ import annotations

import json
import mimetypes
import queue
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STATIC_DIR = Path(__file__).parent / "static"


class SSEHub:
    """SSE 客户端订阅管理 + 广播。"""

    def __init__(self):
        self._clients: set[queue.Queue] = set()
        self._lock = threading.Lock()

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=200)
        with self._lock:
            self._clients.add(q)
        return q

    def unsubscribe(self, q: queue.Queue):
        with self._lock:
            self._clients.discard(q)

    def broadcast(self, event: str, data: dict | list):
        payload = f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
        dead = []
        with self._lock:
            for q in list(self._clients):
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._clients.discard(q)

    @property
    def client_count(self) -> int:
        with self._lock:
            return len(self._clients)


class _App:
    """全局应用状态（单例容器）。"""

    def __init__(self):
        self.hub = SSEHub()
        self.status = {
            "running": False,
            "round": 0,
            "total_logs": 0,
            "total_anomalies": 0,
            "poll_interval": 2.0,
            "by_level": {},
            "started": None,
        }
        self.runner = None
        self.stop_event = None
        self.graph = None
        self._lock = threading.Lock()


APP = _App()

# LLM 分析结果落盘文件（与 server.py 同目录）
LLM_LOG_FILE = Path(__file__).parent / "llm_analysis.log"
_llm_log_lock = threading.Lock()


def _append_llm_analysis(round_no: int, llm_text: str):
    """将 LLM 分析结果追加保存到 llm_analysis.log，每条记录前先写入当前时间。"""
    if not llm_text:
        return
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    with _llm_log_lock:
        with open(LLM_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{stamp}] 第 {round_no} 轮 LLM 分析结果\n")
            f.write(llm_text.rstrip() + "\n")
            f.write("-" * 60 + "\n")


# ---------------- 运行时回调（接入 SSE 广播） ----------------
def _clean(payload: dict) -> dict:
    """清洗不可 JSON 序列化的字段（如 set 类型的 seen_ids），仅保留可展示数据。"""
    return {k: v for k, v in payload.items() if not isinstance(v, set)}


def _on_node(node: str, payload: dict):
    # 格式化节点：把结构化日志实时推给前端表格
    if node == "format":
        for log in payload.get("formatted", []):
            APP.hub.broadcast("log", log)
    APP.hub.broadcast("node", {"node": node, "payload": _clean(payload)})


def _on_round(round_no: int, report: str, anomalies: list, stats: dict, llm_text: str = ""):
    # LLM 分析结果落盘（先写当前时间，再写分析内容）
    _append_llm_analysis(round_no, llm_text)
    with APP._lock:
        APP.status["round"] = round_no
        APP.status["total_logs"] = stats.get("total", 0)
        APP.status["total_anomalies"] = stats.get("anomalies", 0)
        APP.status["by_level"] = stats.get("by_level", {})
        APP.status["started"] = stats.get("started")
    APP.hub.broadcast("round", {"round": round_no, "report": report, "stats": stats})
    # 异常单独推送，前端弹提醒
    for a in anomalies:
        APP.hub.broadcast("anomaly", a)


def _on_error(exc: Exception):
    print(f"[server] 运行器异常: {exc}")


# ---------------- HTTP Handler ----------------
class Handler(BaseHTTPRequestHandler):
    server_version = "LogAgent/1.0"

    def log_message(self, fmt, *args):  # 静默访问日志
        pass

    # -- 路由 --
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/" or path == "/index.html":
            self._serve_file(STATIC_DIR / "index.html")
        elif path.startswith("/static/"):
            self._serve_file(STATIC_DIR / path[len("/static/"):])
        elif path == "/api/events":
            self._sse_stream()
        elif path == "/api/status":
            self._send_json(200, APP.status)
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/control":
            try:
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid json"})
                return
            self._handle_control(body)
        else:
            self._send_json(404, {"error": "not found"})

    # -- 实现 --
    def _serve_file(self, file_path: Path):
        if not file_path.is_file():
            self._send_json(404, {"error": "file not found"})
            return
        data = file_path.read_bytes()
        ctype = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, code: int, obj: dict):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _sse_stream(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        q = APP.hub.subscribe()
        try:
            # 首次连接立即推送当前状态
            self.wfile.write(
                f"event: status\ndata: {json.dumps(APP.status, ensure_ascii=False)}\n\n".encode()
            )
            self.wfile.flush()
            last_beat = time.time()
            while True:
                try:
                    msg = q.get(timeout=1.0)
                    self.wfile.write(msg.encode("utf-8"))
                    self.wfile.flush()
                except queue.Empty:
                    # 心跳，防止代理/浏览器断连
                    if time.time() - last_beat > 15:
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
                        last_beat = time.time()
        except ConnectionError:
            # 客户端断开（刷新/关闭页面/网络中断）。Windows 上可能是 BrokenPipeError、
            # ConnectionResetError(10054) 或 ConnectionAbortedError(10053)，基类统一处理
            pass
        except OSError:
            # 其他 socket 级错误（超时等）：连接已不可用，静默退出流
            pass
        finally:
            APP.hub.unsubscribe(q)

    def _handle_control(self, body: dict):
        action = body.get("action", "")
        if action == "start":
            if APP.runner and APP.runner.is_alive():
                self._send_json(200, {"ok": True, "msg": "已在运行"})
                return
            from .graph import LogRunner, build_graph
            from .analyzer import build_analyzer
            from .collector import get_collector
            mode = body.get("mode", "demo")
            interval = float(body.get("interval", APP.status["poll_interval"]))
            use_llm = bool(body.get("llm", False))

            APP.status["poll_interval"] = interval
            collector = get_collector(mode)
            analyzer = build_analyzer(use_llm)
            graph, stop_event = build_graph(
                collector=collector, analyzer=analyzer, poll_interval=interval
            )
            APP.graph, APP.stop_event = graph, stop_event
            runner = LogRunner(
                graph, stop_event, on_node=_on_node, on_round=_on_round, on_error=_on_error,
                poll_interval=interval,
            )
            APP.runner = runner
            runner.start()
            APP.status["running"] = True
            APP.hub.broadcast("status", APP.status)
            self._send_json(200, {"ok": True, "msg": "已启动"})
        elif action == "stop":
            if APP.runner and APP.runner.is_alive():
                APP.runner.stop()
            APP.status["running"] = False
            APP.hub.broadcast("status", APP.status)
            self._send_json(200, {"ok": True, "msg": "已发送停止信号（下一轮生效）"})
        else:
            self._send_json(400, {"error": f"unknown action: {action}"})


def create_server(port: int = 8080) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def start_server(port: int = 8080):
    """启动 HTTP 服务（阻塞）。控制台先打印访问地址。"""
    server = create_server(port)
    url = f"http://127.0.0.1:{port}"
    print("=" * 56)
    print("  Windows 日志分析智能体 (LangGraph + Browser/Server)")
    print(f"  前端仪表盘: {url}")
    print(f"  SSE 事件流: {url}/api/events")
    print("  按 Ctrl+C 停止")
    print("=" * 56)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止...")
        if APP.runner and APP.runner.is_alive():
            APP.runner.stop()
        server.server_close()
