"""日志分析器：规则引擎 + 可选 LLM 深度分析。

规则引擎保证实时与零成本（毫秒级判定），覆盖：
- 事件级别：Critical / Error 直接判为异常，Warning 按关键字加权；
- 高危事件 ID 库：蓝屏(1001/41)、意外关机(6008)、服务崩溃(7031/7034)、登录失败(4625)等；
- 异常关键字：failed / exception / timeout / out of memory / access denied / 0x... 等；
- 同源频发：同一来源在单批中高频出现视为异常（风暴检测）。

LLM 深度分析（可选开关）：将本批异常日志批量交给大模型，生成根因与建议摘要。
"""
from __future__ import annotations

from datetime import datetime

# 事件级别 -> 基础严重度分数
LEVEL_SCORE = {"Critical": 100, "Error": 60, "Warning": 30, "Info": 0, "Verbose": 0}

# 高危事件 ID 库：(事件ID, 说明, 严重度加成)
EVENT_ID_RULES: dict[int, tuple[str, int]] = {
    41: ("内核电源异常，系统未正常关机（断电/崩溃重启）", 30),
    1001: ("系统发生蓝屏/崩溃转储", 30),
    6008: ("系统上次未正常关机", 30),
    1074: ("进程主动重启系统", 10),
    7031: ("Windows 服务意外终止", 25),
    7034: ("Windows 服务异常终止", 25),
    4625: ("账户登录失败（可能暴力破解）", 25),
    4624: ("账户成功登录", 5),
    153: ("磁盘写入/读取错误，注意 SMART 状态", 25),
    1014: ("DNS 解析失败", 10),
    98: ("卷损坏扇区，正在修复", 20),
    1000: ("应用程序崩溃", 20),
}

# 异常关键字 -> 严重度加成
KEYWORD_RULES: dict[str, int] = {
    "failed": 20, "failure": 20, "error": 15, "exception": 20,
    "unhandled": 20, "timeout": 15, "timed out": 15, "crash": 25,
    "out of memory": 30, "disk full": 25, "access denied": 15,
    "corrupt": 25, "无法解析": 10, "登录失败": 25, "意外终止": 25,
    "未正常关机": 30, "崩溃": 25, "错误": 10, "失败": 10,
}

# 风暴检测：同一来源在单批内超过该条数视为异常
STORM_THRESHOLD = 5


class LogAnalyzer:
    def __init__(self, use_llm: bool = False, llm_factory=None):
        self.use_llm = use_llm
        self._llm_factory = llm_factory  # 惰性构造 ChatOpenAI，避免无配置时报错
        self._llm = None

    # ---------- 规则引擎 ----------
    def _rule_score(self, entry: dict) -> tuple[int, list[str]]:
        """返回 (严重度分数, 命中原因列表)。"""
        score = LEVEL_SCORE.get(entry.get("level", "Info"), 0)
        reasons = []
        if score >= 60:
            reasons.append(f"级别为 {entry['level']}")

        eid = entry.get("event_id")
        if eid in EVENT_ID_RULES:
            desc, add = EVENT_ID_RULES[eid]
            score += add
            reasons.append(f"事件 {eid}: {desc}")

        msg_lower = (entry.get("message") or "").lower()
        for kw, add in KEYWORD_RULES.items():
            if kw in msg_lower:
                score += add
                reasons.append(f"命中关键字「{kw}」")

        return score, reasons

    def analyze(self, formatted: list[dict]) -> list[dict]:
        """对一批已格式化日志做异常判定，返回带 anomaly 标记的结果。"""
        results = []
        # 风暴检测：统计同一 source 出现次数
        from collections import Counter
        src_counter = Counter(e.get("source", "") for e in formatted)

        for e in formatted:
            score, reasons = self._rule_score(e)
            if src_counter.get(e.get("source", ""), 0) >= STORM_THRESHOLD:
                score += 20
                reasons.append(f"来源 {e['source']} 单批出现 {src_counter[e['source']]} 次（疑似风暴）")
            is_anomaly = score >= 40
            results.append({
                **e,
                "anomaly": is_anomaly,
                "severity": "high" if score >= 80 else ("medium" if score >= 40 else "low"),
                "score": score,
                "reasons": reasons,
                "analyzed_at": datetime.now().strftime("%H:%M:%S"),
            })
        return results

    # ---------- LLM 深度分析（可选） ----------
    def llm_summary(self, anomalies: list[dict]) -> str:
        """将本批异常日志交给大模型，生成根因分析 + 处理建议摘要。"""
        if not anomalies or not self.use_llm:
            return ""
        if self._llm is None:
            if self._llm_factory is None:
                return ""
            self._llm = self._llm_factory()
            try:  # 防止模型响应过慢导致轮询长时间阻塞
                self._llm.request_timeout = 60
            except Exception:
                pass
        try:
            lines = []
            for a in anomalies[:30]:
                lines.append(
                    f"- [{a['time']}] {a['level']} | {a['source']} | 事件{a['event_id']} "
                    f"| {a['message'][:150]} | 命中: {'; '.join(a['reasons'])}"
                )
            channels = "、".join(sorted({a.get("channel", "未知") for a in anomalies}))
            prompt = (
                "你是资深 Windows 系统运维与日志分析专家。以下是本轮监控窗口内检测到的"
                f"{len(lines)} 条异常日志（来源通道：{channels}）。\n\n"
                "请输出：\n"
                "1. 根因分析：按可能性排序，逐条说明最可能的根因；\n"
                "2. 影响评估：这些异常可能对系统造成的影响；\n"
                "3. 处理建议：按优先级列出可执行的处理步骤。\n\n"
                "要求：简洁、专业、中文回答，控制在 400 字以内。\n\n异常日志：\n"
                + "\n".join(lines)
            )
            resp = self._llm.invoke(prompt)
            return (resp.content or "").strip()
        except Exception as e:
            return f"(LLM 分析失败，已跳过: {e})"


def build_analyzer(use_llm: bool = False) -> LogAnalyzer:
    analyzer = LogAnalyzer(use_llm=use_llm)
    if use_llm:
        try:
            import bigmodel
            analyzer._llm_factory = bigmodel.llm
        except ImportError:
            print("[analyzer] 未找到 bigmodel 模块，LLM 分析不可用")
            analyzer.use_llm = False
    return analyzer
