# -*- coding: utf-8 -*-
"""攻防互搏 CLI

用法：
    python tools/run_adversary.py [--rounds 5] [--no-llm] [--budget 150]

输出：终端回合摘要 + data/reports/adversary_<ts>.html
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.orchestrator.engine import Orchestrator
from core.report.adversary_report import write_report


def main() -> int:
    ap = argparse.ArgumentParser(description="攻防 Agent 互搏")
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--no-llm", action="store_true", help="纯启发式模式")
    ap.add_argument("--budget", type=int, default=150)
    args = ap.parse_args()

    print(f"[*] 攻防互搏启动：{args.rounds} 回合，"
          f"LLM={'关闭' if args.no_llm else 'OpenAI兼容'}")
    orch = Orchestrator(rounds=args.rounds, use_llm=not args.no_llm,
                        budget_per_round=args.budget)
    report = orch.run()

    path = write_report(report, ROOT / "data" / "reports")
    final = report.final
    print("\n" + "=" * 60)
    print(f"互搏完成 ｜ 终局: {final['grade']}")
    print("=" * 60)
    for name, ok in final["dimensions"].items():
        print(f"  {'✓' if ok else '✗'} {name}")
    print("=" * 60)
    print(f"[+] 完整报告: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
