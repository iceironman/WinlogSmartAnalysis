"""入口：启动 Windows 日志分析智能体 Web 服务。

用法：
    uv run python -m winlog_agent.main --mode demo --port 8080 --poll 2
    uv run python -m winlog_agent.main --mode real --port 8080 --llm

参数：
    --mode demo|real   日志来源（默认 demo，无权限/演示用；real 读取真实 Windows 事件日志）
    --port 端口号       HTTP 服务端口（默认 8080）
    --poll 秒           轮询间隔（默认 2 秒）
    --llm               开启大模型深度分析（需配置 API_KEY/API_BASE_URL/MODEL_NAME 环境变量）
"""

from __future__ import annotations

import argparse


def parse_args():
    p = argparse.ArgumentParser(description="Windows 日志分析智能体")
    p.add_argument("--mode", choices=["demo", "real"], default="demo",
                   help="日志来源：demo=模拟日志(默认) / real=真实Windows事件日志")
    p.add_argument("--port", type=int, default=8080, help="HTTP 端口（默认 8080）")
    p.add_argument("--poll", type=float, default=2.0, help="轮询间隔秒（默认 2）")
    p.add_argument("--llm", action="store_true", help="启用大模型深度分析")
    return p.parse_args()


def main():
    args = parse_args()
    # 启动前先注入初始配置，前端打开页面即可在"启动"时读取
    from . import server
    from .server import APP
    APP.status["poll_interval"] = args.poll
    APP.status["use_llm"] = args.llm
    server.start_server(port=args.port)


if __name__ == "__main__":
    main()
