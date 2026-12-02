# -*- coding: utf-8 -*-
"""特征提取管线

两层特征，全部无状态可实时计算（P3 决策引擎直接复用同一套代码）：

1. 请求级特征（req_features）：单条请求的头指纹——UA 特征、头数量、
   sec-ch-ua/sec-fetch 等浏览器专属头存在性、Accept-Encoding 完整度
2. 会话级行为特征（SessionFeatureExtractor）：滑动窗口内的请求间隔统计
   （均值/变异系数/最小值）、翻页顺序度、路径多样性、停顿比例——
   这是行为熵检测的雏形，专门打"固定间隔 + 顺序翻页"的脚本

设计约束：每个请求产出一行特征（label 取会话标签），会话内累计统计，
保证实时打分时不需要未来信息，杜绝特征穿越。
"""
from __future__ import annotations

import math

# 已知脚本库 UA 特征（与 config/defense_rules.yaml 黑名单同源）
BOT_UA_PATTERNS = (
    "python-requests", "python-httpx", "curl/", "wget/", "scrapy",
    "go-http-client", "java/", "okhttp",
)

INTERVAL_WINDOW = 8  # 行为特征滑动窗口


def req_features(headers: dict) -> dict:
    """请求级头指纹特征"""
    h = {k.lower(): v for k, v in headers.items()}
    ua = h.get("user-agent", "").lower()
    ae = h.get("accept-encoding", "")
    return {
        "ua_known_bot": int(any(p in ua for p in BOT_UA_PATTERNS)),
        "ua_len": len(ua),
        "header_count": len(h),
        "has_br": int("br" in ae),
        "has_zstd": int("zstd" in ae),
        "has_sec_ch_ua": int("sec-ch-ua" in h),
        "has_sec_fetch": int("sec-fetch-mode" in h),
        "has_accept_lang": int("accept-language" in h),
        "has_referer": int("referer" in h),
        "has_upgrade_insecure": int("upgrade-insecure-requests" in h),
    }


def _stats(vals: list[float]) -> tuple[float, float, float, float]:
    """返回 (mean, std, cv, min)，空列表给中性值"""
    if not vals:
        return 0.0, 0.0, 0.0, 0.0
    mean = sum(vals) / len(vals)
    var = sum((v - mean) ** 2 for v in vals) / len(vals)
    std = math.sqrt(var)
    cv = std / mean if mean > 1e-9 else 0.0
    return mean, std, cv, min(vals)


class SessionFeatureExtractor:
    """按会话喂请求流，每条请求实时产出一行累计特征"""

    def __init__(self):
        self.prev_ts: float | None = None
        self.intervals: list[float] = []
        self.n = 0
        self.paths: set[str] = set()
        self.seq_hits = 0        # 页码恰好+1的次数
        self.seq_candidates = 0  # 可比较的相邻请求数
        self.last_page: int | None = None
        self.pauses = 0          # 间隔>5s 的长停顿次数
        self.t0: float | None = None
        self.detail_n = 0        # 详情页请求数（区分"人类逛"与"爬虫全抓"的关键）

    def feed(self, ts: float, headers: dict, path: str,
             page: int | None = None) -> dict:
        if self.t0 is None:
            self.t0 = ts
        if self.prev_ts is not None:
            d = ts - self.prev_ts
            self.intervals.append(d)
            if d > 5.0:
                self.pauses += 1
        if page is not None:
            if self.last_page is not None:
                self.seq_candidates += 1
                if page == self.last_page + 1:
                    self.seq_hits += 1
            self.last_page = page
        self.paths.add(path)
        # 详情页判定：/api/products/<数字>
        if path.rstrip("/").rsplit("/", 1)[-1].isdigit():
            self.detail_n += 1
        self.prev_ts = ts
        self.n += 1

        win = self.intervals[-INTERVAL_WINDOW:]
        imean, istd, icv, imin = _stats(win)
        span = max(ts - self.t0, 1e-6)

        feats = req_features(headers)
        feats.update({
            "interval_mean": round(imean, 4),
            "interval_cv": round(icv, 4),
            "interval_min": round(imin, 4),
            "seq_page_ratio": round(self.seq_hits / self.seq_candidates, 4)
            if self.seq_candidates else 0.0,
            "path_diversity": round(len(self.paths) / self.n, 4),
            "pause_ratio": round(self.pauses / max(len(self.intervals), 1), 4),
            "req_rate": round(self.n / span, 4),
            "session_n": self.n,
            # 详情占比：人类通常 <15%（只点感兴趣的），全量爬虫 >50%
            "detail_ratio": round(self.detail_n / self.n, 4),
        })
        return feats
