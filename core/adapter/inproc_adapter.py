# -*- coding: utf-8 -*-
"""进程内适配器：Django test Client 直接打中间件，不走网络

攻防互搏时 Orchestrator 在进程内拉起 Django，用本适配器代替 httpx——
1. 零端口占用、零启动延迟，回合间防御参数演进无需重启
2. 中间件完整执行（L1+ML+毒数据），攻击 Agent 视角仍只有 HTTP 响应
3. 全量留痕通过 RoundLog 落库，复盘/报告弹药齐全
"""
from __future__ import annotations

import time
from typing import Optional

from ..storage.db import RoundLog
from .base import Action, RequestSpec, ResponseRecord, RoundOutcome, TargetAdapter


class InProcAdapter(TargetAdapter):
    def __init__(self, log: Optional[RoundLog] = None,
                 round_id: str = "default"):
        from django.test import Client
        self.client = Client()
        self.log = log
        self.round_id = round_id
        self.current_step = ""

    def probe(self) -> dict:
        r = self.client.get("/health")
        r.raise_for_status()
        return r.json()

    def request(self, spec: RequestSpec) -> ResponseRecord:
        url = spec.url if spec.url.startswith("/") else spec.url
        t0 = time.perf_counter()
        try:
            r = self.client.get(url, spec.params or {},
                                headers=spec.headers or {})
            latency = round((time.perf_counter() - t0) * 1000, 1)
            rec = ResponseRecord(
                status_code=r.status_code,
                headers=dict(r.headers),
                latency_ms=latency,
                verdict=Action(r.headers["X-Defense-Verdict"])
                if r.headers.get("X-Defense-Verdict") in Action._value2member_map_
                else None,
                verdict_reason=r.headers.get("X-Defense-Reason") or None,
            )
            try:
                rec.body = r.json()
            except ValueError:
                rec.body = r.content.decode("utf-8", errors="replace")[:500]
        except Exception as e:
            rec = ResponseRecord(status_code=0,
                                 latency_ms=round((time.perf_counter() - t0) * 1000, 1),
                                 error=str(e))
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
            elif rec.verdict == Action.POISON:
                outcome.degraded += 1   # 归入"被处置"统计
        return outcome

    def _record(self, spec, url, rec):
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
        return None
