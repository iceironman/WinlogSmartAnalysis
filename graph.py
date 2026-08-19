"""LangGraph 图编排与持续运行器。

图结构（单趟流水线，每轮执行一次）：
    START -> collect -> format -> analyze -> report -> END

持续分析机制：
- LogRunner 后台线程循环驱动：每轮 sleep(poll_interval) 后执行一次图（stream 逐节点输出，
  实现"流式处理"），本轮输出回写累积状态（seen_ids / stats / round_no），下一轮带状态继续；
- 停止：while 循环检查 stop_event，即时生效，不依赖图内循环，无 recursion_limit 风险；
- 每轮即使有数据也保持轮询间隔，防止高频空转刷爆日志源与 API。
"""

from __future__ import annotations

import threading
import time

from langgraph.graph import END, START, StateGraph

from .analyzer import LogAnalyzer
from .nodes import LogState, analyze_node, collect_node, format_node, initial_state, report_node


def build_graph(
    collector=None,
    analyzer: LogAnalyzer | None = None,
    poll_interval: float = 2.0,
    stop_event: threading.Event | None = None,
):
    """构建日志分析流水线图。"""
    stop_event = stop_event or threading.Event()
    analyzer = analyzer or LogAnalyzer()

    def _collect(state: LogState) -> dict:
        # 节点内不 sleep（sleep 由 LogRunner 外层统一控制轮询间隔）
        return collect_node(state, collector=collector, poll_interval=0)

    def _analyze(state: LogState) -> dict:
        return analyze_node(state, analyzer=analyzer)

    def _report(state: LogState) -> dict:
        return report_node(state, analyzer=analyzer)

    g = StateGraph(LogState)
    g.add_node("collect", _collect)
    g.add_node("format", format_node)
    g.add_node("analyze", _analyze)
    g.add_node("report", _report)

    g.add_edge(START, "collect")
    g.add_edge("collect", "format")
    g.add_edge("format", "analyze")
    g.add_edge("analyze", "report")
    g.add_edge("report", END)

    return g.compile(), stop_event


class LogRunner(threading.Thread):
    """后台线程：按轮询间隔持续运行流水线，并把节点事件回调出去。"""

    def __init__(
        self,
        graph,
        stop_event,
        on_node=None,
        on_round=None,
        on_error=None,
        poll_interval: float = 2.0,
    ):
        super().__init__(daemon=True, name="log-agent-runner")
        self.graph = graph
        self.stop_event = stop_event
        self.on_node = on_node      # fn(node_name, payload)
        self.on_round = on_round    # fn(round_no, report, anomalies, stats)
        self.on_error = on_error    # fn(exception)
        self.poll_interval = poll_interval
        self.round_no = 0

    def run(self):
        state = initial_state()
        while not self.stop_event.is_set():
            try:
                for update in self.graph.stream(state, stream_mode="updates"):
                    for node_name, payload in update.items():
                        # 累积状态回写（seen_ids / stats / round_no 均为完整值）
                        state.update(payload)
                        if node_name == "report":
                            self.round_no += 1
                            if self.on_round:
                                self.on_round(
                                    self.round_no,
                                    payload.get("report", ""),
                                    payload.get("anomalies", []),
                                    payload.get("stats", {}),
                                    payload.get("llm_text", ""),
                                )
                        elif self.on_node:
                            self.on_node(node_name, payload)
            except Exception as e:  # 单轮异常不杀死线程：记录后照常 sleep，下一轮重试
                if self.on_error:
                    self.on_error(e)
                else:
                    print(f"[runner] 运行异常: {e}")
            time.sleep(self.poll_interval)

    def stop(self):
        """请求停止（下一轮 sleep 结束即退出）。"""
        self.stop_event.set()
