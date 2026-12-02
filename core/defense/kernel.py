# -*- coding: utf-8 -*-
"""防守内核 DefenseKernel —— 项目的心脏

规则快路径（中间件层）之后接 ML 慢路径（本模块），融合产出 6 级处置：

    BLOCK(规则硬命中) > BLOCK(ML高危) > CHALLENGE > DEGRADE > PASS

设计要点：
1. 会话状态按 IP 隔离，SessionFeatureExtractor 逐请求累计行为特征，
   与训练管线共用同一套代码——训练/值守特征空间绝对一致，杜绝偏移
2. 阈值全部外置 defense_rules.yaml，LLM 规则生成器（P4）后续直接调这些阈值
3. 模型缺失时内核整体降级为 None，靶场回退纯 L1 规则模式，不影响启动
"""
from __future__ import annotations

import time
from collections import OrderedDict, deque

from ..models.discriminator import load_model, score as ml_score
from .features import SessionFeatureExtractor

# 会话状态上限，防长跑值守内存膨胀（LRU 淘汰最久未活跃会话）
MAX_SESSIONS = 5000


class DefenseKernel:
    def __init__(self, thresholds: dict | None = None, idle_timeout: float = 300.0):
        self.model, self.meta = load_model()
        th = thresholds or {}
        self.t_block = float(th.get("block", 0.85))
        self.t_challenge = float(th.get("challenge", 0.60))
        # 灰色区处置：POISON（投毒数据，"不敢用"主力）优先，兼容旧 degrade 键
        self.t_poison = float(th.get("poison", th.get("degrade", 0.40)))
        # 会话空闲超时：真实风控必备，防僵尸会话稀释行为特征
        self.idle_timeout = idle_timeout
        # 冷启动规则开关与阈值（新会话样本不足时的机械特征判据）
        self.t_cold_start = float(th.get("cold_start", 1))
        self.t_cold_cv = float(th.get("cold_cv", 0.15))
        # 集体指纹：跨身份聚合检测（专治"多身份分片采集"绕过单会话检测）
        self.t_collective = float(th.get("collective", 1))
        self.collective_window = float(th.get("collective_window", 30))
        self._global: deque = deque(maxlen=3000)  # (ts, ip, path)
        self._sessions: OrderedDict[str, tuple[SessionFeatureExtractor, float]] = OrderedDict()

    def _extractor(self, ip: str, ts: float | None = None) -> SessionFeatureExtractor:
        now = ts if ts is not None else time.time()
        item = self._sessions.get(ip)
        # 空闲超时 → 重置会话，防跨轮次/跨天僵尸会话稀释行为特征
        if item is None or now - item[1] > self.idle_timeout:
            if len(self._sessions) >= MAX_SESSIONS:
                self._sessions.popitem(last=False)
            ext = SessionFeatureExtractor()
        else:
            ext = item[0]
        self._sessions[ip] = (ext, now)
        self._sessions.move_to_end(ip)
        return ext

    def decide(self, ip: str, headers: dict, path: str,
               page: int | None = None,
               ts: float | None = None) -> tuple[str, str, float]:
        """返回 (action, reason, bot_score)；ts 支持沙箱虚拟时钟"""
        ext = self._extractor(ip, ts)
        ts = ts if ts is not None else time.time()
        feats = ext.feed(ts, headers, path, page)
        p = ml_score(self.model, self.meta, feats)

        # --- 集体指纹（跨身份聚合）---
        # 单个身份样本不足时，把视野拉到全局：短时间内多个身份都在
        # 抓同一批详情页 = 分片采集的代理池，单会话看不出来，聚合就现形。
        self._global.append((ts, ip, path))
        if self.t_collective > 0:
            window = [(t, i, pa) for t, i, pa in self._global
                      if ts - t <= self.collective_window]
            ips = {i for _, i, _ in window}
            n_detail = sum(1 for _, _, pa in window
                           if pa.rstrip("/").rsplit("/", 1)[-1].isdigit())
            if len(ips) >= 3 and n_detail >= 6:
                return "POISON", f"collective_shard:{len(ips)}ids", max(p, 0.9)

        # --- 冷启动机械规则 ---
        # 真实风控铁律：新会话样本不足时 ML 不可靠，必须靠规则兜底。
        # 连续顺序翻页 + 间隔变异系数趋零 + 只抓单一接口 = 典型脚本，
        # 用 POISON 而非 BLOCK（投毒误伤成本远低于封禁）。
        if (self.t_cold_start > 0
                and feats["session_n"] <= 5
                and feats["seq_page_ratio"] >= 0.99
                and feats["interval_cv"] < self.t_cold_cv
                and feats["path_diversity"] <= 0.34
                and p < self.t_block):
            return "POISON", f"mech_coldstart:{p:.2f}", max(p, 0.5)

        if p >= self.t_block:
            return "BLOCK", f"ml_high_risk:{p:.2f}", p
        if p >= self.t_challenge:
            return "CHALLENGE", f"ml_suspicious:{p:.2f}", p
        if p >= self.t_poison:
            return "POISON", f"ml_gray:{p:.2f}", p
        return "PASS", f"ml_clean:{p:.2f}", p
