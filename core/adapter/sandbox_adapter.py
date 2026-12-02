# -*- coding: utf-8 -*-
"""沙箱适配器：httpx 实现 TargetAdapter 契约，请求-响应-处置结论全量落库"""
from __future__ import annotations

import time
from typing import Any, Optional

import httpx

from ..storage.db import RoundLog
from .base import Action, RequestSpec, ResponseRecord, RoundOutcome, TargetAdapter

# UA 预设：P1 攻击武器库的雏形，先覆盖"裸奔/仿真"两端
UA_PRESETS: dict[str, Optional[str]] = {
    "httpx": None,   # 不覆盖，暴露 httpx 默认 UA
    "requests": "python-requests/2.31.0",
    "chrome": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
}

# 真实 Chrome 的 Accept-Encoding 必含 br/zstd，纯脚本客户端通常没有
BROWSER_ACCEPT_ENCODING = "gzip, deflate, br, zstd"


class SandboxAdapter(TargetAdapter):
    def __init__(self, base_url: str, log: Optional[RoundLog] = None,
                 round_id: str = "default"):
        self.base = base_url.rstrip("/")
        self.client = httpx.Client(timeout=10.0)
        self.log = log
        self.round_id = round_id
        self.current_step = ""

    def probe(self) -> dict[str, Any]:
        r = self.client.get(f"{self.base}/health")
        r.raise_for_status()
        return r.json()

    def request(self, spec: RequestSpec) -> ResponseRecord:
        url = spec.url if spec.url.startswith("http") else f"{self.base}{spec.url}"
        t0 = time.perf_counter()
        try:
            r = self.client.request(
                spec.method, url,
                headers=spec.headers or None,
                params=spec.params or None,
                json=spec.json_body,
                timeout=spec.timeout,
            )
            latency = round((time.perf_counter() - t0) * 1000, 1)
            rec = ResponseRecord(
                status_code=r.status_code,
                headers=dict(r.headers),
                latency_ms=latency,
                verdict=Action(r.headers["X-Defense-Verdict"])
                if r.headers.get("X-Defense-Verdict") in Action._value2member_map_ else None,
                verdict_reason=r.headers.get("X-Defense-Reason") or None,
            )
            try:
                rec.body = r.json()
            except ValueError:
                rec.body = r.text[:500]
        except httpx.HTTPError as e:
            rec = ResponseRecord(
                status_code=0,
                latency_ms=round((time.perf_counter() - t0) * 1000, 1),
                error=str(e),
            )
        self._record(spec, url, rec)
        return rec

    def batch(self, specs: list[RequestSpec]) -> RoundOutcome:
        outcome = RoundOutcome()
        for s in specs:
            rec = self.request(s)
            outcome.records.append(rec)
            outcome.total += 1
            if rec.error:
                outcome.errored += 1
            elif rec.verdict == Action.PASS:
                outcome.passed += 1
            elif rec.verdict == Action.BLOCK:
                outcome.blocked += 1
            elif rec.verdict == Action.CHALLENGE:
                outcome.challenged += 1
            elif rec.verdict == Action.DEGRADE:
                outcome.degraded += 1
        return outcome

    def _record(self, spec: RequestSpec, url: str, rec: ResponseRecord) -> None:
        if not self.log:
            return
        self.log.write(
            round_id=self.round_id, step=self.current_step,
            method=spec.method, url=url,
            req_headers=spec.headers, status=rec.status_code,
            verdict=rec.verdict.value if rec.verdict else None,
            reason=rec.verdict_reason, latency_ms=rec.latency_ms,
            body=rec.body, error=rec.error,
        )

    def close(self) -> None:
        self.client.close()
