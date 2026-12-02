# -*- coding: utf-8 -*-
"""LLM 适配层：OpenAI 兼容格式，配置驱动不锁厂商

铁律：
1. 所有进入策略管道的输出必须过 Pydantic Schema 校验，失败重试后返回 None
   （调用方降级为启发式），绝不让幻觉污染风控/攻击管道
2. 未配置 api_key 时 available=False，全系统自动跑启发式模式——
   智能体是增强件，不是依赖件，没网也能闭环
3. 用 httpx 直连 /chat/completions，不引入 openai SDK 依赖
"""
from __future__ import annotations

import json
import os

import httpx
from pydantic import BaseModel

from ..config import LLMConfig

# 环境变量兜底（按 base_url 常见厂商探测）
_ENV_KEYS = ("LLM_API_KEY", "DEEPSEEK_API_KEY", "DASHSCOPE_API_KEY",
             "MOONSHOT_API_KEY", "ZHIPUAI_API_KEY")


class StrategyProposal(BaseModel):
    """攻击侧策略提案（全部带取值域，引擎侧再钳制一次）"""
    interval_mu: float
    interval_sigma: float
    pause_prob: float
    identities: int
    page_order: str
    rationale: str = ""


class DefenseProposal(BaseModel):
    """防守侧参数提案"""
    t_block: float
    t_challenge: float
    t_poison: float
    ghosts_per_page: int
    notes: str = ""


class LLMClient:
    def __init__(self, cfg: LLMConfig):
        self.cfg = cfg
        self.api_key = cfg.api_key or next(
            (os.environ[k] for k in _ENV_KEYS if os.environ.get(k)), "")

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    def propose(self, system: str, context: dict,
                schema: type[BaseModel]) -> BaseModel | None:
        """结构化提案：Schema 强约束 + 重试 + 失败返回 None"""
        if not self.available:
            return None
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": json.dumps(
                {"context": context,
                 "output_schema": schema.model_json_schema(),
                 "rules": "只输出符合 schema 的 JSON，数值必须在标注的取值域内"}
            )},
        ]
        for _ in range(self.cfg.max_retries):
            try:
                r = httpx.post(
                    f"{self.cfg.base_url.rstrip('/')}/chat/completions",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    json={
                        "model": self.cfg.model,
                        "messages": messages,
                        "temperature": self.cfg.temperature,
                        "response_format": {"type": "json_object"},
                    },
                    timeout=self.cfg.timeout_seconds,
                )
                r.raise_for_status()
                content = r.json()["choices"][0]["message"]["content"]
                return schema.model_validate(json.loads(content))
            except (httpx.HTTPError, KeyError, json.JSONDecodeError,
                    ValueError):
                continue
        return None
