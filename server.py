"""
proc-sniffer-mcp — 将「按进程名抓本机报文」封装为 MCP Server (stdio)

供 Claude Desktop / Cursor / 任意支持 MCP 的客户端调用。
运行(需管理员): python server.py
"""
import threading

import psutil
from fastmcp import FastMCP
from proc_sniffer import ProcSniffer, L3Policy, L7_PROXY_PORT

mcp = FastMCP("proc-sniffer-mcp")
sniffer = ProcSniffer()
# FastMCP runs synchronous tools in workers; serialize compound capture calls.
# The core also locks timer callbacks, conversion and export against each other.
_capture_lock = threading.RLock()


@mcp.tool
def list_monitorable_apps() -> list[str]:
    """列出当前有网络连接的进程名(可监控的软件列表)"""
    names: set[str] = set()
    for c in psutil.net_connections(kind="inet"):
        if c.pid:
            try:
                names.add(psutil.Process(c.pid).name())
            except Exception:
                pass
    return sorted(names)


@mcp.tool
def start_capture(app_name: str, duration: int = 30, layers: str = "full",
                  l3_policy: L3Policy = "inclusive") -> str:
    """启动本机抓取（需管理员）。layers 可选 l3、l7 或 full；duration=0 表示手动停止。l3_policy=exact-only 仅保留最强 ETW 元组证据，可能漏包；只影响 L3/L4 导出。"""
    with _capture_lock:
        pids = sniffer.resolve_pids(app_name)
        if not pids:
            return f"未找到匹配 '{app_name}' 的进程, 可用 list_monitorable_apps() 查看"
        sniffer.start_capture(pids, duration=duration, layers=layers, l3_policy=l3_policy)
    timing = f"{duration}s 后自动停止" if duration else "请手动停止"
    proxy = f"；目标需走代理 127.0.0.1:{L7_PROXY_PORT}" if layers in ("l7", "full") else ""
    return f"已为 PID={pids} 启动抓取({layers}), {timing}{proxy}"


@mcp.tool
def stop_capture() -> str:
    """手动停止抓取(若未用 duration 自动停止), 转换+按进程过滤+L7落盘"""
    with _capture_lock:
        r = sniffer.stop_capture()
    if not r:
        return "当前无活动抓取或未生成输出文件"
    if r.endswith(".pcapng"):
        return f"已停止。原始 PCAPNG（可能含其他进程的报文）: {r}。请用 export_last 获取按 L3/L4 策略过滤的 PCAP。"
    return f"已停止，L7 输出: {r}"


@mcp.tool
def export_last(app_name: str) -> dict:
    """导出最近一次结果为 requests.json / index.md / filtered.pcap / streams/ / http_traffic.jsonl"""
    with _capture_lock:
        # app_name labels the export; target exit/restart must not rewrite its PID history.
        return sniffer.export(app_name, sniffer.capture_pids)


@mcp.tool(annotations={"readOnlyHint": True})
def audit_last(invocation_id: str) -> dict:
    """Read scoped outbound endpoint metadata and attribution counts for a completed invocation window."""
    with _capture_lock:
        return sniffer.audit_last(invocation_id)


if __name__ == "__main__":
    mcp.run()  # 默认 stdio 传输
