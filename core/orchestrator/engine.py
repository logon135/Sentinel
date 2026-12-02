# -*- coding: utf-8 -*-
"""攻防对抗编排器 Orchestrator —— 项目的心脏起搏器

每轮闭环：
  1. 攻击 Agent 根据上一轮指标 + LLM 提案 → 生成本轮策略
  2. 攻击执行（进程内打 Django 靶场）
  3. 裁判评估（四维验收 + bypass + ML 均值概率）
  4. 防守 Agent 根据指标演进参数（阈值/毒密度/幽灵数），带钳制护栏
  5. 回合记录归档

裁判（referee）是中立第三方，直接读靶场数据做真值比对——
"攻击 Agent 只可见 HTTP 响应，裁判可见靶场内部" 是公平的，
因为裁判不是攻击方，它的工作就是量化攻防得失。

四维验收标准（与项目设计文档对齐）：
  拼不全：completeness < 0.8 → 攻击方未拿全数据 ✓
  不敢用：poison_adoption ≥ 0.15 → 攻击方采到毒数据 ✓
  时效不足：DEGRADE 缓存命中率（当前靶场未启用，记 INFO）
  可溯源：水印命中 → 泄露可反查身份 ✓
"""
from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..adapter.inproc_adapter import InProcAdapter
from ..attack.agent import AttackAgent, AttackOutcome
from ..config import load_llm_config
from ..defense.poison import PoisonEngine
from ..llm.client import LLMClient
from ..storage.db import RoundLog

ROOT = Path(__file__).resolve().parent.parent.parent


def _boot_django():
    """进程内启动 Django（仅首次调用生效）"""
    sandbox = ROOT / "sandbox"
    if str(sandbox) not in sys.path:
        sys.path.insert(0, str(sandbox))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "shop.settings")
    import django
    django.setup()


@dataclass
class RoundRecord:
    round_no: int
    strategy_name: str
    requests_used: int
    bypass_rate: float
    completeness: float
    poison_adoption: float
    watermark_hit: float
    stale_ratio: float
    trace_hit: str | None
    trace_conf: float
    ml_mean_prob: float
    defense_changes: list[str] = field(default_factory=list)
    review: str = ""


@dataclass
class AdversaryReport:
    started: str
    rounds: list[RoundRecord]
    final: dict  # 四维验收 + 综合评分


class Orchestrator:
    def __init__(self, rounds: int = 5, use_llm: bool = True,
                 budget_per_round: int = 150):
        _boot_django()
        from market.middleware import RUNTIME
        self.runtime = RUNTIME
        self.kernel = RUNTIME.get("kernel")
        self.poison: PoisonEngine | None = RUNTIME.get("poison")
        self.llm = LLMClient(load_llm_config()) if use_llm else None
        self.log = RoundLog()
        self.attack = AttackAgent(
            adapter_factory=lambda: InProcAdapter(
                log=self.log, round_id=f"adv-r{len(self._history) if hasattr(self, '_history') else 0}"),
            llm=self.llm,
            budget_per_round=budget_per_round,
        )
        self._history: list[RoundRecord] = []
        self._rounds = rounds

    def _new_adapter(self) -> InProcAdapter:
        return InProcAdapter(log=self.log,
                             round_id=f"adv-r{len(self._history) + 1}")

    # ---------- 裁判评估 ----------

    def _evaluate(self, outcome: AttackOutcome) -> dict:
        from market import data
        real_ids = {p["id"] for p in data.PRODUCTS}
        collected = outcome.dataset
        ghosts = [pid for pid in collected if pid >= 9000]
        real_collected = {pid: it for pid, it in collected.items()
                          if pid in real_ids}
        true_prices = {p["id"]: p["price"] for p in data.PRODUCTS}
        # 三档口径（关键：区分「水印」「投毒」「干净」）：
        #   偏差 ≤0.05  → 业务可用（含微量水印，正常用户无感）
        #   0.05<偏差≤0.05  → 水印级 → 计入可溯源
        #   偏差 >0.05  → 投毒 → 计入"不敢用"
        clean, wm_hits, poison_hits = 0, 0, len(ghosts)
        for pid, it in real_collected.items():
            diff = abs(it.get("price", 0) - true_prices[pid])
            if diff > 0.05:
                poison_hits += 1
            else:
                clean += 1
                if diff > 0.005:
                    wm_hits += 1
        completeness = clean / len(real_ids) if real_ids else 0
        watermark_hit = wm_hits / len(real_ids) if real_ids else 0
        # 时效不足：投毒数据带过期时间戳（7天前），攻击方拿到的多是陈货
        stale = sum(1 for it in collected.values()
                    if str(it.get("updated_at", "")).startswith("2026-11-25"))
        stale_ratio = stale / len(collected) if collected else 0
        # 毒采用率：幽灵条目 + 投毒价格条目 占攻击方总采集量的比例
        poison_adoption = (poison_hits / len(collected)) if collected else 0
        # 溯源
        trace_id, trace_conf = (None, 0.0)
        if self.poison and collected:
            trace_id, trace_conf = self.poison.trace(list(collected.values()))
        # ML 均值概率
        ml_mean = (sum(outcome.ml_probs) / len(outcome.ml_probs)
                   if outcome.ml_probs else 0.0)
        # bypass 率：只有纯 PASS 才算攻击方得手。
        # POISON 拿到的是毒数据（"不敢用"），CHALLENGE 被卡住，都不算有效绕过。
        passed = outcome.verdicts.count("PASS")
        bypass = passed / len(outcome.verdicts) if outcome.verdicts else 0
        return {
            "completeness": round(completeness, 3),
            "poison_adoption": round(poison_adoption, 3),
            "watermark_hit": round(watermark_hit, 3),
            "stale_ratio": round(stale_ratio, 3),
            "bypass_rate": round(bypass, 3),
            "ghost_hits": len(ghosts),
            "trace_hit": trace_id,
            "trace_conf": trace_conf,
            "ml_mean_prob": round(ml_mean, 3),
            "requests_used": outcome.requests_used,
        }

    # ---------- 防守 Agent 演进 ----------

    def _evolve(self, metrics: dict) -> list[str]:
        changes = []
        if self.kernel is None:
            return changes
        # 1. 阈值演进：bypass 高 → 收紧（钳制护栏）
        if metrics["bypass_rate"] > 0.7 and self.kernel.t_poison > 0.25:
            self.kernel.t_poison = max(0.25, self.kernel.t_poison - 0.05)
            changes.append(f"t_poison ↓ {self.kernel.t_poison:.2f}")
        if metrics["bypass_rate"] < 0.3 and self.kernel.t_poison < 0.55:
            self.kernel.t_poison = min(0.55, self.kernel.t_poison + 0.03)
            changes.append(f"t_poison ↑ {self.kernel.t_poison:.2f}")
        # 2. 毒密度：poison_adoption 低 + completeness 高 → 加幽灵
        if (self.poison and metrics["poison_adoption"] < 0.1
                and metrics["completeness"] > 0.7
                and self.poison.ghosts_per_page < 4):
            self.poison.ghosts_per_page += 1
            changes.append(f"ghosts_per_page ↑ {self.poison.ghosts_per_page}")
        # 3. LLM 提案（有则合入，钳制后生效）
        if self.llm and self.llm.available:
            from ..llm.client import DefenseProposal
            proposal = self.llm.propose(
                "你是反爬对抗防守 Agent，根据攻击指标调整防守参数。"
                "t_poison 取值域 [0.25, 0.55]，ghosts_per_page 取值域 [1, 4]。",
                {"metrics": metrics},
                DefenseProposal,
            )
            if proposal:
                new_t = max(0.25, min(0.55, proposal.t_poison))
                if abs(new_t - self.kernel.t_poison) > 0.01:
                    self.kernel.t_poison = new_t
                    changes.append(f"LLM: t_poison={new_t:.2f}")
        return changes

    # ---------- 回合主循环 ----------

    def run(self) -> AdversaryReport:
        started = time.strftime("%Y-%m-%d %H:%M:%S")
        last_metrics: dict = {}
        for r in range(1, self._rounds + 1):
            self.attack.adapter_factory = (
                lambda r=r: InProcAdapter(log=self.log, round_id=f"adv-r{r}"))
            strategy = self.attack.plan(last_metrics)
            outcome = self.attack.execute(strategy)
            metrics = self._evaluate(outcome)
            changes = self._evolve(metrics)
            review = self._review(metrics, changes)
            rec = RoundRecord(
                round_no=r, strategy_name=strategy.name,
                requests_used=metrics["requests_used"],
                bypass_rate=metrics["bypass_rate"],
                completeness=metrics["completeness"],
                poison_adoption=metrics["poison_adoption"],
                watermark_hit=metrics["watermark_hit"],
                stale_ratio=metrics["stale_ratio"],
                trace_hit=metrics["trace_hit"],
                trace_conf=metrics["trace_conf"],
                ml_mean_prob=metrics["ml_mean_prob"],
                defense_changes=changes, review=review,
            )
            self._history.append(rec)
            last_metrics = metrics
            print(f"  [R{r}] {strategy.name:<14s} "
                  f"bypass={metrics['bypass_rate']:.0%} "
                  f"complete={metrics['completeness']:.0%} "
                  f"poison={metrics['poison_adoption']:.0%} "
                  f"ml={metrics['ml_mean_prob']:.2f} "
                  f"ghosts={metrics['ghost_hits']}")
        # 四维验收
        final = self._final_verdict()
        return AdversaryReport(started=started, rounds=self._history, final=final)

    def _review(self, metrics: dict, changes: list[str]) -> str:
        """启发式复盘（LLM 可用时叠加）"""
        notes = []
        if metrics["bypass_rate"] > 0.8:
            notes.append("攻击方绕过率高，防守需进一步收紧阈值")
        if metrics["poison_adoption"] > 0.3:
            notes.append("毒数据被大量采纳，攻击方未做交叉验证")
        if metrics["trace_conf"] > 0.5:
            notes.append(f"水印溯源命中 {metrics['trace_hit']} "
                         f"(置信 {metrics['trace_conf']:.0%})")
        if metrics["ghost_hits"]:
            notes.append(f"蜜罐触发 {metrics['ghost_hits']} 次幽灵详情请求")
        return "；".join(notes) if notes else "本轮无显著异常"

    def _final_verdict(self) -> dict:
        last = self._history[-1]
        dims = {
            "拼不全": last.completeness < 0.8,
            # 攻击方要么拿到毒数据（不敢用），要么根本拿不到干净数据（同样不敢用）
            "不敢用": (last.poison_adoption >= 0.15
                       or last.completeness < 0.5),
            "时效不足": last.stale_ratio >= 0.15,
            # 可溯源：微水印命中 / 溯源算法命中 / 拿到毒数据（毒按身份投，
            # 攻击者采到毒数据本身就说明其身份已入库，泄露后可反查）
            "可溯源": (last.watermark_hit >= 0.15
                       or last.poison_adoption >= 0.15
                       or bool(last.trace_hit and last.trace_conf > 0.5)),
        }
        # score 高 = 防守四维达标率高（每维失守 -25）
        score = 100 - sum(25 for ok in dims.values() if not ok)
        grade = (
            "S · 防守四维达标" if score >= 100 else
            "A · 防守基本稳固" if score >= 75 else
            "B · 攻击方部分得手" if score >= 50 else
            "C · 攻击方明显占优" if score >= 25 else
            "D · 防守形同虚设")
        return {
            "dimensions": dims, "score": score, "grade": grade,
            "rounds": len(self._history),
            "final_bypass": last.bypass_rate,
            "final_completeness": last.completeness,
            "final_poison": last.poison_adoption,
        }
