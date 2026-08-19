"""LangGraph 四个处理节点：采集 -> 格式化 -> 分析 -> 报告。

State 通过带注释字段在节点间传递；节点保持"纯函数+依赖注入"，便于测试与替换。
"""

from __future__ import annotations

import time
from typing import TypedDict

from .analyzer import LogAnalyzer
from .collector import get_collector


class LogState(TypedDict):
    new_entries: list      # 本批采集到的原始日志
    formatted: list        # 格式化后的结构化日志
    analysis: list         # 分析结果（带 anomaly 标记）
    anomalies: list        # 本批异常列表
    report: str            # 本批报告文本
    seen_ids: set          # 已采集的 record_id 集合（增量游标）
    stats: dict            # 累计统计：total / anomalies / by_level
    round_no: int          # 处理轮次
    llm_text: str          # 本批 LLM 深度分析结果（未启用/无异常时为空串）


def initial_state() -> LogState:
    return {
        "new_entries": [],
        "formatted": [],
        "analysis": [],
        "anomalies": [],
        "report": "",
        "seen_ids": set(),
        "stats": {"total": 0, "anomalies": 0, "by_level": {}, "started": None},
        "round_no": 0,
        "llm_text": "",
    }


# ---------------- Node 1: 日志采集 ----------------
def collect_node(state: LogState, collector=None, poll_interval: float = 2.0) -> dict:
    """轮询采集增量日志。无新日志时短暂休眠（轮询间隔），避免空转。"""
    new_entries, seen_ids = collector.collect(state.get("seen_ids", set()))
    if not new_entries:
        time.sleep(poll_interval)
    return {"new_entries": new_entries, "seen_ids": seen_ids}


# ---------------- Node 2: 日志格式化 ----------------
def format_node(state: LogState) -> dict:
    """将原始日志规范化为统一结构（字段清洗、消息截断）。"""
    formatted = []
    for e in state.get("new_entries", []):
        formatted.append({
            "time": str(e.get("time", "")),
            "level": str(e.get("level", "Info")),
            "source": str(e.get("source", "Unknown")),
            "event_id": int(e.get("event_id", 0)),
            "channel": str(e.get("channel", "")),
            "message": str(e.get("message", "")).strip()[:500],
        })
    return {"formatted": formatted}


# ---------------- Node 3: 日志分析 ----------------
def analyze_node(state: LogState, analyzer: LogAnalyzer | None = None) -> dict:
    """规则引擎判定异常（可扩展 LLM 深度分析）。"""
    if analyzer is None:
        analyzer = LogAnalyzer()
    formatted = state.get("formatted", [])
    results = analyzer.analyze(formatted)
    anomalies = [r for r in results if r["anomaly"]]
    return {"analysis": results, "anomalies": anomalies}


# ---------------- Node 4: 日志报告 ----------------
def report_node(state: LogState, analyzer: LogAnalyzer | None = None) -> dict:
    """汇总本批结果生成报告；存在异常时输出提醒内容并累计统计。"""
    results = state.get("analysis", [])
    anomalies = state.get("anomalies", [])
    round_no = state.get("round_no", 0) + 1

    # 累计统计
    stats = dict(state.get("stats", {}))
    stats["total"] = stats.get("total", 0) + len(results)
    stats["anomalies"] = stats.get("anomalies", 0) + len(anomalies)
    by_level = dict(stats.get("by_level", {}))
    for r in results:
        lv = r["level"]
        by_level[lv] = by_level.get(lv, 0) + 1
    stats["by_level"] = by_level
    if stats.get("started") is None:
        stats["started"] = time.strftime("%H:%M:%S")

    # 生成报告文本
    llm_text = ""
    lines = [f"--- 第 {round_no} 轮日志分析报告 ---"]
    if not results:
        lines.append("本批无新增日志。")
    else:
        lines.append(f"本批处理 {len(results)} 条日志，其中异常 {len(anomalies)} 条：")
        for a in anomalies[:10]:
            lines.append(
                f"  [异常] {a['time']} {a['level']} {a['source']} "
                f"(事件{a['event_id']}, 严重度:{a['severity']}) {a['message'][:80]}"
            )
        llm_text = analyzer.llm_summary(anomalies) if analyzer else ""
        if llm_text:
            lines.append("LLM 深度分析: " + llm_text)
    report = "\n".join(lines)

    return {
        "report": report,
        "stats": stats,
        "round_no": round_no,
        "anomalies": anomalies,  # 用于条件边判断
        "llm_text": llm_text,    # LLM 深度分析结果（未启用/无异常时为空串），供落盘
    }
