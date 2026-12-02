# -*- coding: utf-8 -*-
"""值守模式 CLI —— 防守内核常驻巡检

用法：
    python tools/daemon_watch.py <目标URL> [--interval 60] [--once]

行为：
  每轮巡检执行轻量探测（1 次连通 + 1 次完整头采样 + 1 次脚本 UA 采样），
  读取本地 round_log 的处置统计，追加写入 data/watch/status.jsonl，
  发现 HIGH 级异常（目标失联/防御回显/UA过滤失效）时终端告警。
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx

from core.attack.health_probe import CHROME_UA, full_headers
from core.storage.db import RoundLog

WATCH_DIR = ROOT / "data" / "watch"


def tick(base: str) -> dict:
    status = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "alerts": []}
    try:
        r = httpx.get(f"{base}/health", timeout=5.0)
        status["alive"] = r.status_code == 200
        status["products"] = r.json().get("products")
    except httpx.HTTPError as e:
        status["alive"] = False
        status["alerts"].append(f"HIGH: 目标失联 {e}")
        return status

    # 采样1：完整浏览器头应放行
    h = full_headers()
    h["referer"] = base + "/"
    r1 = httpx.get(f"{base}/api/products", params={"page": 1, "page_size": 5},
                   headers=h, timeout=5.0)
    v1 = r1.headers.get("X-Defense-Verdict", "")
    status["browser_sample"] = f"{r1.status_code}/{v1 or '-'}"
    if r1.status_code in (401, 403):
        status["alerts"].append("HIGH: 完整浏览器头被拦，防守可能误杀升级")

    # 采样2：脚本 UA 应被拦
    r2 = httpx.get(f"{base}/api/products", params={"page": 1, "page_size": 5},
                   headers={"user-agent": "python-requests/2.31.0"}, timeout=5.0)
    status["script_sample"] = f"{r2.status_code}/" + (
        r2.headers.get("X-Defense-Verdict", "-"))
    if r2.status_code == 200 and r2.headers.get("X-Defense-Verdict", "BLOCK") == "PASS":
        status["alerts"].append("HIGH: 脚本 UA 畅通，UA 过滤失效")

    # 采样3：调试头回显检查
    if "X-Defense-Verdict" in r1.headers:
        status["alerts"].append("MED: X-Defense-* 调试头在线（生产需关闭）")
    return status


def main() -> int:
    ap = argparse.ArgumentParser(description="防守内核值守巡检")
    ap.add_argument("target", help="目标基址")
    ap.add_argument("--interval", type=int, default=60, help="巡检间隔秒")
    ap.add_argument("--once", action="store_true", help="仅巡检一次")
    args = ap.parse_args()

    WATCH_DIR.mkdir(parents=True, exist_ok=True)
    out = WATCH_DIR / "status.jsonl"
    log = RoundLog()

    while True:
        st = tick(args.target.rstrip("/"))
        st["round_stats"] = {
            r: log.stats(r) for r in ("smoke-s1", "train-disc")
        } if out else {}
        with open(out, "a", encoding="utf-8") as f:
            f.write(json.dumps(st, ensure_ascii=False) + "\n")
        flag = "⚠ " + "; ".join(st["alerts"]) if st["alerts"] else "正常"
        print(f"[{st['ts']}] {st.get('alive')} | {flag}")
        if args.once:
            break
        time.sleep(args.interval)

    log.close()
    print(f"[+] 巡检日志: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
