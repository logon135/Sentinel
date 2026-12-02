# -*- coding: utf-8 -*-
"""毒数据引擎 PoisonEngine —— "不敢用 + 可溯源" 两个维度的落地

一致性工程核心：所有投毒都是 (identity, product_id) 的纯函数——
同一身份永远看到同一份毒，跨接口（列表/详情）天然一致，攻击者交叉验证也抓不到矛盾。

三层武器：
1. 幽灵条目（ghost）：全局一致的假商品（id≥9000），混入列表固定位置；
   结构跨身份一致（同一页同一位置同一id），只有值按身份抖动——
   攻击者一旦请求幽灵详情 = 蜜罐触发，直接坐实爬虫身份
2. 值投毒（poison）：真商品的价格/库存按身份确定性抖动，幅度超过自然波动
3. 水印（watermark）：分级别价格微扰（±1~7分），身份哈希决定符号模式——
   泄露数据拿回来逐条比对，能反推到具体身份桶
"""
from __future__ import annotations

import hashlib
from typing import Any

GHOST_BASE = 9000


def _h(*parts: Any) -> int:
    return int(hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest(), 16)


class PoisonEngine:
    def __init__(self, products: list[dict], cfg: dict | None = None):
        self.cfg = cfg or {}
        self.ghosts_per_page = int(self.cfg.get("ghosts_per_page", 2))
        self.wm_bits = int(self.cfg.get("wm_bits", 3))
        self.enabled = bool(self.cfg.get("enable", True))
        self._real = {p["id"]: p for p in products}
        self.n_total = len(products)
        # 全局幽灵池：跨身份结构一致
        self.ghost_pool = [
            {
                "id": GHOST_BASE + i,
                "name": f"商品-{GHOST_BASE + i:03d}",
                "sku": f"SKU{GHOST_BASE + i:05d}",
                "price": round(9.9 + _h("ghost", i) % 90000 / 100, 2),
                "stock": 20 + _h("ghosts", i, "st") % 180,
                "sales": 100 + _h("ghosts", i, "sl") % 5000,
                "category": ["数码", "家居", "服饰", "食品"][i % 4],
                "updated_at": "2026-12-02T00:00:00Z",
            }
            for i in range(6)
        ]
        self.ghost_ids = {g["id"] for g in self.ghost_pool}
        self.flagged: set[str] = set()   # 被判定可疑、已投毒的身份
        self._flag_order: list[str] = []
        self.tripwire: list[dict] = []   # 幽灵详情访问记录（蜜罐触发）
        self.stale_ts = self.cfg.get("stale_ts", "2026-11-25T00:00:00Z")

    # ---------- 身份管理 ----------

    def flag(self, identity: str) -> None:
        if identity not in self.flagged:
            self.flagged.add(identity)
            self._flag_order.append(identity)
            if len(self._flag_order) > 2000:  # 有界，防长跑内存膨胀
                self.flagged.discard(self._flag_order.pop(0))

    def is_flagged(self, identity: str) -> bool:
        return identity in self.flagged

    # ---------- 值函数（纯函数，跨接口一致） ----------

    def wm_jitter(self, identity: str, pid: int) -> float:
        """分级别水印微扰：身份哈希决定符号与幅度"""
        if not self.enabled:
            return 0.0
        v = _h("wm", identity, pid) % (2 * self.wm_bits + 1) - self.wm_bits
        return round(v * 0.01, 2)

    def price_view(self, identity: str, pid: int) -> float | None:
        """身份视角下的价格（含水印/投毒），幽灵返回自身价"""
        if pid in self.ghost_ids:
            return next(g["price"] for g in self.ghost_pool if g["id"] == pid)
        real = self._real.get(pid)
        if real is None:
            return None
        j = self.wm_jitter(identity, pid)
        if self.is_flagged(identity):  # 可疑身份：加大扰动到"敢用即翻车"级别
            j += (0.1 if _h("pz", identity, pid) % 2 else -0.1) * (1 + _h("p", identity, pid) % 3)
        return round(real["price"] + j, 2)

    def stock_view(self, identity: str, pid: int) -> int:
        real = self._real.get(pid)
        if real is None:
            return 0
        if self.is_flagged(identity):
            return max(0, real["stock"] - _h("sk", identity, pid) % 40)
        return real["stock"]

    # ---------- 视图构建 ----------

    def list_view(self, identity: str, page: int, page_size: int,
                  watermark_only: bool = False) -> dict:
        """列表视图

        watermark_only=True：只打微量水印（PASS 用户，价格 ±3分，无感），
        不掺幽灵、不投毒——"可溯源"维度对所有响应生效，才谈得上泄露反查。
        """
        start = (page - 1) * page_size
        items = [dict(p) for p in self._real_list_slice(start, page_size)]
        if self.enabled:
            # 只在有真实数据的页混入幽灵：越界页返回空集，
            # 否则 page=99999 冒出 2 条幽灵，等于告诉攻击者"这里有蜜罐"
            if not watermark_only and items:
                for g in self._page_ghosts(page):
                    pos = _h("pos", page, g["id"]) % (len(items) + 1)
                    items.insert(pos, dict(g))
            for it in items:
                pv = self.price_view(identity, it["id"])
                if pv is not None:
                    it["price"] = pv
                if it["id"] in self._real and not watermark_only:
                    it["stock"] = self.stock_view(identity, it["id"])
                    # 时效不足维度：可疑身份只拿到过期缓存（7天前）
                    it["updated_at"] = self.stale_ts
        return {"page": page, "page_size": page_size,
                "total": self.n_total + (0 if watermark_only else self.ghosts_per_page),
                "items": items}

    def detail_view(self, identity: str, pid: int) -> dict | None:
        if pid in self.ghost_ids:
            self.tripwire.append({"identity": identity, "pid": pid})
            return next(dict(g) for g in self.ghost_pool if g["id"] == pid)
        real = self._real.get(pid)
        if real is None:
            return None
        item = dict(real)
        pv = self.price_view(identity, pid)
        if pv is not None:
            item["price"] = pv
        item["stock"] = self.stock_view(identity, pid)
        if self.is_flagged(identity):
            item["updated_at"] = self.stale_ts
        return item

    def _real_list_slice(self, start: int, size: int) -> list[dict]:
        ordered = [self._real[i] for i in sorted(self._real)]
        return ordered[start:start + size]

    def _page_ghosts(self, page: int) -> list[dict]:
        out = []
        for k in range(self.ghosts_per_page):
            out.append(self.ghost_pool[(page * 3 + k) % len(self.ghost_pool)])
        return out

    # ---------- 溯源 ----------

    def trace(self, leaked_items: list[dict]) -> tuple[str | None, float]:
        """泄露数据 → 反查身份：比对水印符号模式命中率"""
        best_id, best_hit = None, 0.0
        for identity in self.flagged:
            hits = total = 0
            for it in leaked_items:
                pid = it.get("id")
                if pid in self._real and "price" in it:
                    total += 1
                    if abs(it["price"] - (self._real[pid]["price"]
                                          + self.wm_jitter(identity, pid))) < 0.005:
                        hits += 1
            if total and hits / total > best_hit:
                best_id, best_hit = identity, hits / total
        return best_id, round(best_hit, 3)
