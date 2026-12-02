# -*- coding: utf-8 -*-
"""一键体检 CLI

用法：
    python tools/health_check.py <目标URL> [--api /api/products] [--budget 120]

示例：
    python tools/health_check.py http://127.0.0.1:8300
    python tools/health_check.py https://target-site.com --api /v1/items

输出：data/reports/health_<target>.html + 终端摘要
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.attack.health_probe import HealthProbe
from core.report.html_report import compute_score, write_report


def main() -> int:
    ap = argparse.ArgumentParser(description="反爬风控一键体检")
    ap.add_argument("target", help="目标基址，如 http://127.0.0.1:8300")
    ap.add_argument("--api", default="/api/products", help="探测的数据接口路径")
    ap.add_argument("--budget", type=int, default=120, help="探测请求预算上限")
    args = ap.parse_args()

    print(f"[*] 体检目标: {args.target}{args.api} (预算 {args.budget} 请求)")
    probe = HealthProbe(args.target, api_path=args.api, max_requests=args.budget)
    try:
        result = probe.run_all()
    except SystemExit:
        print("[!] 目标不可达，体检中止")
        return 2

    report_path = write_report(result, ROOT / "data" / "reports")
    score, grade, _ = compute_score(result["findings"])

    print(f"\n{'=' * 58}")
    print(f"体检完成 ｜ 防御力评分: {score}/100 ｜ {grade}")
    print(f"{'=' * 58}")
    for f in result["findings"]:
        mark = {"HIGH": "!!", "MED": " !", "LOW": " .", "PASS": " +", "INFO": " i"}
        print(f" [{mark[f.risk]}] [{f.layer:<6s}] {f.title}")
        if f.risk in ("HIGH", "MED") and f.advice:
            print(f"      └─ 建议: {f.advice}")
    print(f"{'=' * 58}")
    print(f"[+] 完整报告: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
