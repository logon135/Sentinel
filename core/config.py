# -*- coding: utf-8 -*-
"""全局配置加载：YAML 外置 + Pydantic 强校验，规则/剧本/模型参数零硬编码"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"


class LLMConfig(BaseModel):
    """OpenAI 兼容端点配置，api_key 留空时由调用方读环境变量兜底"""

    base_url: str = "https://api.deepseek.com/v1"
    api_key: str = ""
    model: str = "deepseek-chat"
    temperature: float = 0.2
    max_retries: int = 3
    timeout_seconds: int = 60


class FrequencyRule(BaseModel):
    window_seconds: int = 60
    max_requests: int = 30


class HeaderOrderSig(BaseModel):
    action: str = "BLOCK"
    sequence: list[str] = []


class DefenseRules(BaseModel):
    version: str = "0.1.0"
    ua_blacklist: list[str] = []
    header_order_sigs: dict[str, HeaderOrderSig] = {}
    frequency: FrequencyRule = FrequencyRule()
    encoding_mismatch_challenge: bool = True
    verdict_header_debug: bool = True


class ScenarioStep(BaseModel):
    name: str
    ua_preset: str = "chrome"
    requests: int = 10
    page_size: int = 20
    flood: bool = False
    expect: str = ""


class Scenario(BaseModel):
    id: str
    title: str = ""
    goal: str = ""
    steps: list[ScenarioStep] = []


def load_yaml(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_defense_rules(path: Path | None = None) -> DefenseRules:
    return DefenseRules(**load_yaml(path or CONFIG_DIR / "defense_rules.yaml"))


def load_llm_config(path: Path | None = None) -> LLMConfig:
    return LLMConfig(**load_yaml(path or CONFIG_DIR / "llm.yaml"))


def load_scenario(name: str) -> Scenario:
    return Scenario(**load_yaml(CONFIG_DIR / "scenarios" / f"{name}.yaml"))
