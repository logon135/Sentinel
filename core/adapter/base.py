# -*- coding: utf-8 -*-
"""TargetAdapter 抽象层契约（定稿版）

设计铁律：
1. 攻击 Agent 与防守 Agent 只能通过本接口与目标系统交互，禁止读取目标内部变量作弊；
2. 每次请求必须产出全量 ResponseRecord（状态码/响应头/处置结论/延迟），这是
   Orchestrator 复盘与量化验收的唯一弹药；
3. 未来对接子财自研 Django 业务系统时，只需新写一个 TargetAdapter 子类，
   上层攻防逻辑零改动。
"""
from __future__ import annotations

import abc
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Action(str, Enum):
    """处置分级——绝不是"封/放"二元，中间态才是风控的真正武器"""

    PASS = "PASS"            # 正常放行
    DEGRADE = "DEGRADE"      # 静默降权：返回缓存旧数据/字段缺失
    POISON = "POISON"        # 蜜罐毒数据
    CHALLENGE = "CHALLENGE"  # 弹 PoW / 验证码 / JS 挑战
    TRACE = "TRACE"          # 放行但打水印溯源
    BLOCK = "BLOCK"          # 直接拒绝


class RequestSpec(BaseModel):
    url: str
    method: str = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, Any] = Field(default_factory=dict)
    json_body: Any = None
    timeout: float = 10.0


class ResponseRecord(BaseModel):
    status_code: int
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any = None
    latency_ms: float = 0.0
    verdict: Optional[Action] = None
    verdict_reason: Optional[str] = None
    error: Optional[str] = None


class RoundOutcome(BaseModel):
    """一轮批量请求的结果汇总，供 Orchestrator 计算拦截率/绕过率"""

    total: int = 0
    passed: int = 0
    blocked: int = 0
    challenged: int = 0
    degraded: int = 0
    errored: int = 0
    records: list[ResponseRecord] = Field(default_factory=list)


class TargetAdapter(abc.ABC):
    @abc.abstractmethod
    def probe(self) -> dict[str, Any]:
        """目标系统连通性与元信息（产品总数、防护版本等）"""

    @abc.abstractmethod
    def request(self, spec: RequestSpec) -> ResponseRecord:
        """单次请求，产出全量留痕记录"""

    @abc.abstractmethod
    def batch(self, specs: list[RequestSpec]) -> RoundOutcome:
        """批量请求（一个攻击回合）"""

    def close(self) -> None:  # 子类按需覆盖
        return None
