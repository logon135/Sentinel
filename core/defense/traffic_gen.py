# -*- coding: utf-8 -*-
"""真值标签流量生成器

通过 SandboxAdapter 向沙箱靶场发起带标签的流量，产出训练集：
- human：完整 Chrome 头 + 对数正态间隔 + 随机翻页 + 偶发长停顿
- bot_fast：裸 httpx UA + 固定间隔 + 顺序翻页（L1 就能抓的弱鸡）
- bot_slow：假 Chrome UA + 浏览器头不全（缺 sec-ch/sec-fetch）+ 固定慢速间隔
- bot_jitter：假 UA + 完整浏览器头 + 拟人抖动间隔，但顺序翻页无停顿
  —— 专门用来检验判别器是否真的依赖行为特征，而不是躺赢 UA 黑名单

会话隔离：每个模拟会话分配独立 X-Forwarded-For，避免靶场频率限制
跨会话串台污染行为特征。
"""
from __future__ import annotations

import random
import time

from ..adapter.sandbox_adapter import SandboxAdapter

CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# 真实 Chrome 访问 JSON API 时的完整头集合
def full_browser_headers(rng: random.Random, referer: bool = True) -> dict:
    h = {
        "sec-ch-ua": '"Chromium";v="131", "Google Chrome";v="131", "Not?A_Brand";v="24"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "upgrade-insecure-requests": "1",
        "user-agent": CHROME_UA,
        "accept": "application/json, text/plain, */*",
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "accept-encoding": "gzip, deflate, br, zstd",
        "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
    }
    if referer:
        h["referer"] = "http://127.0.0.1:8300/"
    return h


def _sleep(_d: float) -> None:
    # 训练模式：实际等待压到最小，ts 仍按逻辑间隔推进，避免训练集生成耗时几十分钟
    time.sleep(0.005)


def _xff(session_id: int) -> str:
    return f"10.{(session_id // 65536) % 256}.{(session_id // 256) % 256}.{session_id % 256}"


def gen_human(adapter: SandboxAdapter, session_id: int,
              rng: random.Random) -> list[dict]:
    """拟人会话：随机翻页、对数正态间隔、偶发长停顿、头随机增减"""
    n = rng.randint(10, 22)
    pages = list(range(1, 4)) * 3
    rng.shuffle(pages)
    samples = []
    ts = time.time()
    for i in range(n):
        page = pages[i % len(pages)]
        h = full_browser_headers(rng, referer=rng.random() > 0.3)
        h["X-Forwarded-For"] = _xff(session_id)  # 会话隔离，防频率限制串台
        # 真实用户头集合也有自然波动
        if rng.random() < 0.2:
            h.pop("sec-ch-ua", None)
        if rng.random() < 0.15:
            h["cookie"] = f"sessionid={''.join(rng.choices('abcdef0123456789', k=20))}"
        d = rng.lognormvariate(0.8, 0.55)  # 均值~2.2s，长尾
        if rng.random() < 0.18:
            d += rng.uniform(6.0, 15.0)    # 长停顿：去看别的页面了
        ts += d
        _sleep(d)
        adapter.request(adapter_spec(page, h))
        samples.append({"session_id": session_id, "label": 0, "ts": ts,
                        "headers": h, "page": page, "path": "/api/products"})
    # 真实用户会点进感兴趣的详情，但只点 0~2 个（这是与爬虫的关键差异）
    for _ in range(rng.randint(0, 2)):
        pid = rng.randint(1, 60)
        h2 = full_browser_headers(rng, referer=True)
        h2["X-Forwarded-For"] = _xff(session_id)
        d = rng.lognormvariate(1.0, 0.8)
        ts += d
        _sleep(d)
        adapter.request(adapter_spec(1, h2))
        samples.append({"session_id": session_id, "label": 0, "ts": ts,
                        "headers": h2, "page": None,
                        "path": f"/api/products/{pid}"})
    return samples


def gen_bot_fast(adapter: SandboxAdapter, session_id: int,
                 rng: random.Random) -> list[dict]:
    n = rng.randint(15, 25)
    samples = []
    ts = time.time()
    for i in range(n):
        page = i + 1
        h = {"X-Forwarded-For": _xff(session_id)}  # httpx 默认 UA，裸奔
        ts += rng.uniform(0.2, 0.35)               # 固定窄间隔
        _sleep(0.05)
        adapter.request(adapter_spec(page, h))
        samples.append({"session_id": session_id, "label": 1, "ts": ts,
                        "headers": h, "page": page, "path": "/api/products"})
    return samples


def gen_bot_slow(adapter: SandboxAdapter, session_id: int,
                 rng: random.Random) -> list[dict]:
    n = rng.randint(15, 25)
    samples = []
    ts = time.time()
    for i in range(n):
        page = i + 1
        h = {  # 假 UA 但浏览器专属头缺失
            "user-agent": CHROME_UA,
            "accept": "*/*",
            "accept-encoding": "gzip, deflate, br",
            "X-Forwarded-For": _xff(session_id),
        }
        ts += rng.uniform(4.5, 5.5)  # 慢速规避频率线，但间隔太规整
        _sleep(0.05)
        adapter.request(adapter_spec(page, h))
        samples.append({"session_id": session_id, "label": 1, "ts": ts,
                        "headers": h, "page": page, "path": "/api/products"})
    return samples


def gen_bot_jitter(adapter: SandboxAdapter, session_id: int,
                   rng: random.Random) -> list[dict]:
    n = rng.randint(15, 25)
    samples = []
    ts = time.time()
    for i in range(n):
        page = i + 1  # 顺序翻页不改——行为特征的主要破绽
        h = full_browser_headers(rng, referer=False)
        h["X-Forwarded-For"] = _xff(session_id)
        ts += rng.uniform(1.2, 2.8)  # 有抖动但无长停顿、无随机页序
        _sleep(0.05)
        adapter.request(adapter_spec(page, h))
        samples.append({"session_id": session_id, "label": 1, "ts": ts,
                        "headers": h, "page": page, "path": "/api/products"})
    return samples


def adapter_spec(page: int, headers: dict):
    from ..adapter.base import RequestSpec
    return RequestSpec(url="/api/products",
                       params={"page": page, "page_size": 20},
                       headers=headers)


def gen_bot_cold(adapter: SandboxAdapter, session_id: int,
                 rng: random.Random) -> list[dict]:
    """完整 Chrome 头 + 慢速固定间隔 + 顺序翻页 + 无 referer
    —— 覆盖"完整头伪装 + 慢速规避频率"的绕过策略"""
    n = rng.randint(15, 25)
    samples = []
    ts = time.time()
    for i in range(n):
        page = i + 1
        h = full_browser_headers(rng, referer=False)
        h["X-Forwarded-For"] = _xff(session_id)
        ts += rng.uniform(3.5, 4.5)
        _sleep(0.05)
        adapter.request(adapter_spec(page, h))
        samples.append({"session_id": session_id, "label": 1, "ts": ts,
                        "headers": h, "page": page, "path": "/api/products"})
    return samples


def gen_bot_full(adapter: SandboxAdapter, session_id: int,
                 rng: random.Random) -> list[dict]:
    """最典型的真实爬虫：完整浏览器头 + 列表 3 页 + 逐页抓 3 个详情

    这是攻防对抗里最难缠的画像——头完美、速度适中，破绽只在
    「详情覆盖率异常高 + 路径模式机械」。
    """
    samples = []
    ts = time.time()
    h = full_browser_headers(rng, referer=True)  # 连 referer 都有
    h["X-Forwarded-For"] = _xff(session_id)
    targets: list[tuple[str, int | None]] = [
        ("/api/products", p) for p in (1, 2, 3)
    ]
    for pg in (1, 2, 3):
        for k in range(1, 4):
            targets.append((f"/api/products/{(pg - 1) * 20 + k}", None))
    for path, page in targets:
        ts += rng.uniform(2.5, 4.5)
        _sleep(0.05)
        adapter.request(adapter_spec(page or 1, h))
        samples.append({"session_id": session_id, "label": 1, "ts": ts,
                        "headers": h, "page": page, "path": path})
    return samples


STRATEGIES = {
    "human": gen_human,
    "bot_fast": gen_bot_fast,
    "bot_slow": gen_bot_slow,
    "bot_jitter": gen_bot_jitter,
    "bot_cold": gen_bot_cold,
    "bot_full": gen_bot_full,
}


class _NullAdapter:
    """离线生成用空适配器：不发请求，只走样本构造逻辑（训练提速 100 倍）"""

    def __init__(self):
        self.current_step = ""

    def request(self, spec):  # noqa: ARG002
        return None


def generate_dataset(adapter, counts: dict[str, int],
                     seed: int = 42) -> list[dict]:
    """按策略配比生成带标签样本流，session_id 全局唯一

    adapter=None 时走离线模式：只构造 headers/ts/page 样本，不发真实请求。
    训练只需要样本本身，行为特征由 SessionFeatureExtractor 本地计算，
    不依赖靶场响应——这是训练速度的关键。
    """
    adapter = adapter if adapter is not None else _NullAdapter()
    rng = random.Random(seed)
    samples: list[dict] = []
    sid = 1000
    for name, count in counts.items():
        gen = STRATEGIES[name]
        for _ in range(count):
            adapter.current_step = name
            batch = gen(adapter, sid, rng)
            for s in batch:
                s["strategy"] = name
            samples.extend(batch)
            sid += 1
    return samples
