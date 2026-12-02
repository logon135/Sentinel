# -*- coding: utf-8 -*-
"""P0 验收脚本：拉起沙箱靶场 → SandboxAdapter 跑 S1 剧本 → 全量落库 → 打印判定

用法：python tools/smoke_test.py
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import yaml

from core.adapter.base import RequestSpec
from core.adapter.sandbox_adapter import (
    BROWSER_ACCEPT_ENCODING,
    UA_PRESETS,
    SandboxAdapter,
)
from core.storage.db import RoundLog

BASE = "http://127.0.0.1:8300"


def browser_headers() -> dict[str, str]:
    return {
        "User-Agent": UA_PRESETS["chrome"],
        "Accept-Encoding": BROWSER_ACCEPT_ENCODING,
        "Accept": "application/json",
    }


def main() -> int:
    proc = subprocess.Popen(
        [sys.executable, "manage.py", "runserver", "127.0.0.1:8300",
         "--noreload", "--skip-checks"],
        cwd=str(ROOT / "sandbox"),
    )
    log = RoundLog()
    adapter = SandboxAdapter(BASE, log=log, round_id="smoke-s1")
    try:
        # 等待靶场就绪
        meta = None
        for _ in range(60):
            try:
                meta = adapter.probe()
                break
            except Exception:
                time.sleep(0.5)
        if meta is None:
            print("[!] 沙箱启动失败")
            return 1
        print(f"[+] 沙箱就绪: {meta}")

        scen = yaml.safe_load(
            (ROOT / "config" / "scenarios" / "s1_basic.yaml")
            .read_text(encoding="utf-8")
        )
        results = []
        for step in scen["steps"]:
            adapter.current_step = step["name"]
            n = int(step.get("requests", 1))
            headers = {} if step["ua_preset"] == "httpx" else browser_headers()
            specs = [
                RequestSpec(
                    url="/api/products",
                    params={"page": 1, "page_size": step.get("page_size", 20)},
                    headers=dict(headers),
                )
                for _ in range(n)
            ]
            outcome = adapter.batch(specs)
            results.append((step, outcome))
            print(
                f"[step {step['name']:<12}] total={outcome.total:<3}"
                f" pass={outcome.passed:<3} block={outcome.blocked:<3}"
                f" challenge={outcome.challenged:<3} expect={step.get('expect')}"
            )

        ok = True
        if results[0][1].blocked < 1:
            ok = False
            print("[-] 失败: naive 步骤未被 UA 黑名单拦截")
        # browser_like 只验 L1 层放行：ML 层可能因「连发同页」判风险而下水印，
        # 那是内核正常工作，不算失败。真正的失败是 UA 黑名单误伤浏览器头。
        bl = results[1][1]
        l1_misfire = [r for r in bl.records
                      if r.verdict_reason and "ua_blacklist" in r.verdict_reason]
        if l1_misfire:
            ok = False
            print("[-] 失败: 浏览器头被 UA 黑名单误伤")
        if results[2][1].blocked < 1:
            ok = False
            print("[-] 失败: flood 步骤未触发频率限制")

        print(f"[DB 落库统计] {log.stats('smoke-s1')}")
        print(f"[+] P0 验收: {'通过' if ok else '未通过'}")
        return 0 if ok else 1
    finally:
        adapter.close()
        log.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
