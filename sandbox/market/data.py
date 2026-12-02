# -*- coding: utf-8 -*-
"""沙箱商品数据：60 条，确定性随机生成"""
import random

_rng = random.Random(20261202)

PRODUCTS = [
    {
        "id": i,
        "name": f"商品-{i:03d}",
        "sku": f"SKU{i:05d}",
        "price": round(_rng.uniform(9.9, 999.9), 2),
        "stock": _rng.randint(0, 500),
        "sales": _rng.randint(0, 20000),
        "category": _rng.choice(["数码", "家居", "服饰", "食品"]),
        "updated_at": "2026-12-02T00:00:00Z",
    }
    for i in range(1, 61)
]
