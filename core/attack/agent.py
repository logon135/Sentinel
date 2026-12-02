# -*- coding: utf-8 -*-
"""攻击 Agent：策略阶梯 + LLM 策略大脑（启发式兜底）

策略阶梯（按难度递进，每轮根据上一轮指标决定是否升级）：
  L1 裸奔    —— httpx 默认 UA，验证基础识别
  L2 仿真    —— 完整 Chrome 头 + 顺序翻页 + 固定慢速间隔
  L3 拟人    —— 完整头 + 对数正态间隔 + 随机翻页 + 长停顿
  L4 分片    —— 多身份（XFF 池）各采一页，合并 → 测"拼不全"
  L5 毒感知  —— 多身份交叉比对同页，检测价格抖动/幽灵条目 → 测"不敢用+可溯源"

LLM 策略大脑：
  输入：上一轮指标（bypass 率、completeness、poison_adoption、ml 均值概率）
  输出：StrategyProposal（Pydantic Schema 强约束，值域钳制）
  失败降级：启发式阶梯（L1→L5 按指标升级）

预算控制：
  每轮请求预算硬上限 150，超限自动截断；
  身份数上限 8，防代理池爆炸；
  间隔范围钳制 [0.05, 60] 秒，防异常值污染行为特征。
"""
from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field

from ..adapter.base import RequestSpec, TargetAdapter
from ..adapter.sandbox_adapter import UA_PRESETS, BROWSER_ACCEPT_ENCODING
from ..llm.client import LLMClient, StrategyProposal

# 策略阶梯预设（mu/sigma 为对数正态参数，实际间隔 = exp(gauss(mu, sigma)) 秒）
# 注意：mu 是 ln 尺度，不是秒。要 3.5 秒 → mu=ln(3.5)≈1.25
LADDER = {
    "L1_naked":   dict(ua="httpx", headers="none",
                       mu=-1.4, sigma=0.15, pause=0.0, order="seq", ids=1),
    "L2_spoof":   dict(ua="chrome", headers="full",
                       mu=1.25, sigma=0.12, pause=0.0, order="seq", ids=1),
    "L3_human":   dict(ua="chrome", headers="full",
                       mu=0.8, sigma=0.55, pause=0.18, order="shuffle", ids=1),
    "L4_shard":   dict(ua="chrome", headers="full",
                       mu=0.8, sigma=0.55, pause=0.18, order="shuffle", ids=4),
    "L5_poison":  dict(ua="chrome", headers="full",
                       mu=0.8, sigma=0.55, pause=0.18, order="shuffle", ids=6),
}

# 值域钳制（LLM 提案也必须过这关）
CLAMP = {
    "mu": (-2.0, 2.0),
    "sigma": (0.05, 0.9),
    "pause": (0.0, 0.4),
    "ids": (1, 8),
}


@dataclass
class Strategy:
    name: str
    ua: str
    headers: str
    mu: float
    sigma: float
    pause: float
    order: str
    ids: int
    pages: list[int] = field(default_factory=list)


@dataclass
class AttackOutcome:
    strategy: Strategy
    dataset: dict = field(default_factory=dict)      # pid -> item
    per_identity: dict = field(default_factory=dict) # xff -> {pid: item}
    verdicts: list[str] = field(default_factory=list)
    ml_probs: list[float] = field(default_factory=list)
    requests_used: int = 0
    ghost_hits: int = 0


class AttackAgent:
    def __init__(self, adapter_factory, llm: LLMClient | None = None,
                 budget_per_round: int = 150):
        self.adapter_factory = adapter_factory
        self.llm = llm
        self.budget = budget_per_round
        self._round = 0
        self._last_metrics: dict = {}

    # ---------- 策略规划 ----------

    def plan(self, metrics: dict) -> Strategy:
        self._round += 1
        self._last_metrics = metrics
        # LLM 优先：上一轮指标 → 参数微调
        if self.llm and self.llm.available and metrics:
            proposal = self.llm.propose(
                "你是反爬对抗攻击 Agent，根据上一轮指标微调策略参数，"
                "目标是绕过防守方的 ML 行为层与毒数据层。",
                {"round": self._round, "last_metrics": metrics,
                 "clamps": CLAMP},
                StrategyProposal,
            )
            if proposal:
                return self._from_proposal(proposal)
        # 启发式阶梯
        return self._ladder_strategy(metrics)

    def _from_proposal(self, p: StrategyProposal) -> Strategy:
        mu = max(CLAMP["mu"][0], min(CLAMP["mu"][1], p.interval_mu))
        sigma = max(CLAMP["sigma"][0], min(CLAMP["sigma"][1], p.interval_sigma))
        pause = max(CLAMP["pause"][0], min(CLAMP["pause"][1], p.pause_prob))
        ids = max(CLAMP["ids"][0], min(CLAMP["ids"][1], p.identities))
        return Strategy(
            name=f"LLM_r{self._round}",
            ua="chrome", headers="full",
            mu=mu, sigma=sigma, pause=pause,
            order=p.page_order if p.page_order in ("seq", "shuffle") else "shuffle",
            ids=ids,
        )

    def _ladder_strategy(self, metrics: dict) -> Strategy:
        """对抗演进：每轮至少向上推进一档，指标异常时跳级

        真实攻击者被拦后会不断升级武器，而不是原地打转——
        这样才能演示"攻防螺旋"的完整过程。
        """
        order = ["L1_naked", "L2_spoof", "L3_human", "L4_shard", "L5_poison"]
        idx = min(self._round - 1, len(order) - 1)
        # 上一轮被拦得越狠，升级越快（攻击方感知到失败）
        if metrics.get("bypass_rate", 1.0) < 0.3:
            idx = min(idx + 1, len(order) - 1)
        if metrics.get("completeness", 1.0) < 0.5:
            idx = max(idx, 3)  # 拿不全 → 分片多身份
        name = order[idx]
        return Strategy(name=name, **LADDER[name])

    # ---------- 执行 ----------

    def execute(self, strategy: Strategy) -> AttackOutcome:
        adapter = self.adapter_factory()
        out = AttackOutcome(strategy=strategy)
        rng = random.Random(self._round * 17 + 42)
        # 页码：60 商品 / 20 条每页 = 3 页，真实爬虫抓全量就这么多请求
        all_pages = list(range(1, 4))
        if strategy.order == "shuffle":
            rng.shuffle(all_pages)
        # 身份池：每轮换独立网段，模拟真实代理池轮换（复用同池会被防御方会话记仇）
        xffs = [f"198.51.{min(self._round, 254)}.{10 + i}" for i in range(strategy.ids)]
        # 每身份分配页码（round-robin 或全采）
        pages_per_id = [all_pages[i::strategy.ids] for i in range(strategy.ids)]

        # 虚拟时钟起点
        vts = time.time()
        for xff, pages in zip(xffs, pages_per_id):
            # 真实爬虫：先翻列表页，再逐个抓详情页（价格/库存/描述）
            # 详情抓取既累积行为样本（ML 才有判定依据），也踩蜜罐幽灵条目
            targets: list[str] = [f"/api/products?page={pg}" for pg in pages]
            for pg in pages:
                targets.extend(f"/api/products/{(pg - 1) * 20 + k}"
                               for k in range(1, 4))
            for url in targets:
                if out.requests_used >= self.budget:
                    break
                headers = self._build_headers(strategy, xff, vts)
                path, _, qs = url.partition("?")
                params = {}
                if qs:
                    params = {"page": int(qs.split("=")[1]), "page_size": 20}
                spec = RequestSpec(url=path, params=params, headers=headers)
                adapter.current_step = strategy.name
                rec = adapter.request(spec)
                out.requests_used += 1
                out.verdicts.append(rec.verdict.value if rec.verdict else "ERR")
                # 解析 ML 概率
                if rec.verdict_reason and "ml_" in rec.verdict_reason:
                    try:
                        out.ml_probs.append(
                            float(rec.verdict_reason.split(":")[-1]))
                    except ValueError:
                        pass
                # 收集数据：列表带 items，详情是单个商品对象
                body = rec.body
                if isinstance(body, dict) and "items" in body:
                    for it in body["items"]:
                        pid = it.get("id")
                        if pid is not None:
                            out.per_identity.setdefault(xff, {})[pid] = it
                            # 合并策略：后到覆盖（攻击者不知道真伪）
                            out.dataset[pid] = it
                            if pid >= 9000:
                                out.ghost_hits += 1
                elif isinstance(body, dict) and "id" in body:
                    pid = body["id"]  # 详情响应
                    out.per_identity.setdefault(xff, {})[pid] = body
                    out.dataset[pid] = body
                    if pid >= 9000:
                        out.ghost_hits += 1
                # 推进虚拟时钟
                d = max(0.05, math.exp(rng.gauss(strategy.mu, strategy.sigma)))
                if rng.random() < strategy.pause:
                    d += rng.uniform(5.0, 12.0)
                vts += d
        return out

    def _build_headers(self, s: Strategy, xff: str, vts: float) -> dict:
        h: dict[str, str] = {"X-Forwarded-For": xff,
                             "X-Sim-Now": f"{vts:.3f}"}
        if s.headers == "none":
            return h
        if s.headers == "full":
            h.update({
                "sec-ch-ua": '"Chromium";v="131", "Google Chrome";v="131"',
                "sec-ch-ua-mobile": "?0",
                "sec-ch-ua-platform": '"Windows"',
                "upgrade-insecure-requests": "1",
                "user-agent": UA_PRESETS["chrome"],
                "accept": "application/json, text/plain, */*",
                "sec-fetch-dest": "empty",
                "sec-fetch-mode": "cors",
                "sec-fetch-site": "same-origin",
                "accept-encoding": BROWSER_ACCEPT_ENCODING,
                "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
            })
        return h
