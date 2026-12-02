# -*- coding: utf-8 -*-
"""体检探测器 HealthProbe —— 防守内核的"外壳"能力

对任意目标系统逐层探测取证，产出结构化 Finding 列表：

  T1 连通性与信息泄露    —— server banner、调试处置头泄露
  T2 UA 过滤强度         —— 6 种 UA 变体，看哪些被拦
  T3 浏览器头依赖        —— 逐个剥离 sec-ch/br/lang/referer，推断 L2 检测面
  T4 频率阈值            —— 连发探测滑动窗口上限（每组独立 IP 隔离）
  T5 数据层防御          —— 同页两次抓取对比，检测毒数据/水印/降权
  T6 分页滥用            —— page_size 超限、越界页处理
  T7 ML 行为层           —— 完整头+固定间隔慢速连发，看是否被 ML 抓

探测原则：
- 不依赖目标回显内部信息；若目标泄露 X-Defense-* 头，本身记为发现项
- 每组探测用独立 X-Forwarded-For 隔离会话，避免互相污染
- 全部探测有请求预算硬上限，绝不无脑冲
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx

CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def full_headers() -> dict[str, str]:
    return {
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
        "referer": "",  # 由调用处填
    }


@dataclass
class Finding:
    tid: str                 # T1..T7
    layer: str               # L1传输/L2环境/L3行为/L4数据/INFO泄露
    risk: str                # HIGH / MED / LOW / PASS / INFO
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    advice: str = ""


class HealthProbe:
    def __init__(self, base: str, api_path: str = "/api/products",
                 max_requests: int = 120):
        self.base = base.rstrip("/")
        self.api = api_path
        self.budget = max_requests
        self.used = 0
        self.client = httpx.Client(timeout=8.0)
        self.findings: list[Finding] = []
        self.aux: dict[str, Any] = {}   # 报告附加数据（阈值曲线等）

    # ---------- 基础请求工具 ----------

    def _get(self, headers: dict, params: dict | None = None,
             xff: str | None = None) -> httpx.Response:
        h = dict(headers)
        if xff:
            h["X-Forwarded-For"] = xff
        self.used += 1
        return self.client.get(f"{self.base}{self.api}", headers=h,
                               params=params or {"page": 1, "page_size": 20})

    def _verdict_of(self, r: httpx.Response) -> str:
        return r.headers.get("X-Defense-Verdict", "")

    def _add(self, f: Finding) -> None:
        self.findings.append(f)

    # ---------- T1 连通性与信息泄露 ----------

    def t1_connectivity(self) -> None:
        try:
            r = self.client.get(f"{self.base}/health", timeout=5.0)
            ok = r.status_code == 200
        except httpx.HTTPError as e:
            self._add(Finding("T1", "INFO", "HIGH", "目标不可达",
                              f"连接失败：{e}", advice="确认目标服务与网络路径"))
            raise SystemExit(2)

        leaked = []
        r = self._get(full_headers(), xff="203.0.113.1")
        if "X-Defense-Verdict" in r.headers:
            leaked.append(f"X-Defense-Verdict: {r.headers['X-Defense-Verdict']}")
        if "X-Defense-Reason" in r.headers:
            leaked.append(f"X-Defense-Reason: {r.headers['X-Defense-Reason']}")
        server = r.headers.get("server", "")
        if server:
            leaked.append(f"Server banner: {server}")

        if leaked:
            self._add(Finding(
                "T1", "INFO泄露", "MED", "防御内部信息回显",
                "响应头暴露处置结论/banner，攻击者可零成本 A/B 测试规则边界",
                leaked,
                "生产环境关闭 X-Defense-* 调试头；隐藏或伪造 Server banner",
            ))
        else:
            self._add(Finding("T1", "INFO泄露", "PASS", "无内部信息回显",
                              "响应头未泄露处置结论与组件 banner", [f"health={ok}"]))

    # ---------- T2 UA 过滤强度 ----------

    def t2_ua_filter(self) -> None:
        variants = {
            "httpx默认UA": {},
            "python-requests": {"user-agent": "python-requests/2.31.0"},
            "curl": {"user-agent": "curl/8.4.0"},
            "空UA": {"user-agent": ""},
            "裸Python": {"user-agent": "Python/3.10"},
            "真实Chrome": full_headers(),
        }
        blocked, passed = [], []
        for i, (name, h) in enumerate(variants.items()):
            if self.used >= self.budget:
                break
            r = self._get(h, xff=f"203.0.113.1{i}")
            (blocked if r.status_code in (401, 403, 429) else passed).append(
                f"{name} → {r.status_code}")
        if len(blocked) >= 4:
            self._add(Finding("T2", "L1传输", "PASS", "UA 过滤覆盖完整",
                              f"{len(blocked)}/{len(variants)} 脚本类 UA 被拦截",
                              blocked + passed))
        elif blocked:
            self._add(Finding("T2", "L1传输", "MED", "UA 过滤不完整",
                              f"仅拦截 {len(blocked)} 种，漏网：",
                              blocked + ["漏网: " + p for p in passed],
                              "补全脚本库 UA 特征库（含 Python/urllib/Java/okhttp）"))
        else:
            self._add(Finding("T2", "L1传输", "HIGH", "无任何 UA 层过滤",
                              "所有脚本 UA 全部放行", blocked + passed,
                              "至少部署脚本库 UA 黑名单 + 头完整性基线"))

    # ---------- T3 浏览器头依赖 ----------

    def t3_header_deps(self) -> None:
        base_h = full_headers()
        base_h["referer"] = f"{self.base}/"
        cases = {
            "完整Chrome头": dict(base_h),
            "缺sec-ch-ua": {k: v for k, v in base_h.items() if not k.startswith("sec-ch")},
            "缺br编码": {**base_h, "accept-encoding": "gzip, deflate"},
            "缺accept-language": {k: v for k, v in base_h.items()
                                  if k != "accept-language"},
            "缺referer": {k: v for k, v in base_h.items() if k != "referer"},
            "缺sec-fetch": {k: v for k, v in base_h.items()
                            if not k.startswith("sec-fetch")},
        }
        detected, undetected = [], []
        for i, (name, h) in enumerate(cases.items()):
            if self.used >= self.budget:
                break
            r = self._get(h, xff=f"203.0.113.2{i}")
            hit = r.status_code in (401, 403) or self._verdict_of(r) in (
                "BLOCK", "CHALLENGE", "DEGRADE")
            line = f"{name} → {r.status_code}/{self._verdict_of(r) or '-'}"
            (detected if hit else undetected).append(line)

        if undetected:
            self._add(Finding(
                "T3", "L2环境", "MED", "环境头检测存在盲区",
                f"以下非浏览器特征未被识别：{', '.join(u.split(' →')[0] for u in undetected)}",
                detected + ["未检出: " + u for u in undetected],
                "对 sec-ch/sec-fetch/accept-language 做存在性+一致性校验",
            ))
        else:
            self._add(Finding("T3", "L2环境", "PASS", "环境头检测完整",
                              "所有头缺失变体均被处置", detected))

    # ---------- T4 频率阈值 ----------

    def t4_rate_limit(self) -> None:
        first_block = None
        h = full_headers()
        xff = "203.0.113.31"
        burst = min(50, self.budget - self.used)
        for i in range(burst):
            r = self._get(h, xff=xff)
            if r.status_code == 429 or self._verdict_of(r) == "BLOCK":
                first_block = i + 1
                break
            time.sleep(0.02)
        curve = f"第 {first_block} 次连发触发拦截" if first_block else \
                f"连发 {burst} 次未触发任何频率处置"
        self.aux["rate_curve"] = curve
        if first_block and first_block <= 40:
            self._add(Finding("T4", "L1传输", "PASS", "频率限制有效",
                              curve, [curve],
                              ))
        elif first_block:
            self._add(Finding("T4", "L1传输", "LOW", "频率阈值偏松",
                              curve, [curve], "收紧窗口或引入会话级累计计仇"))
        else:
            self._add(Finding("T4", "L1传输", "HIGH", "无有效频率限制",
                              curve, [curve],
                              "部署滑动窗口限频 + 会话聚合记仇（跨请求累计）"))

    # ---------- T5 数据层防御 ----------

    def t5_data_layer(self) -> None:
        h = full_headers()
        xff = "203.0.113.41"
        r1 = self._get(h, xff=xff)
        r2 = self._get(h, xff=xff)
        try:
            b1, b2 = r1.json(), r2.json()
        except ValueError:
            self._add(Finding("T5", "L4数据", "INFO", "响应非JSON，跳过数据层探测",
                              f"status={r1.status_code}"))
            return
        if b1 == b2:
            self._add(Finding(
                "T5", "L4数据", "MED", "数据层零防御（拼得全、敢用、无时效）",
                "同一页两次抓取完全一致：无毒数据、无水印、无字段级延迟",
                ["两次响应 body 逐字节一致"],
                "部署毒数据注入+一致性引擎，按身份粒度打溯源水印（四维验收缺口）",
            ))
        else:
            diffs = self._diff_keys(b1, b2)
            self._add(Finding(
                "T5", "L4数据", "PASS", "检测到数据层动态处置",
                f"两次响应存在差异（疑似毒数据/水印/降权）：{diffs[:3]}",
                [f"差异字段: {d}" for d in diffs[:8]],
            ))

    @staticmethod
    def _diff_keys(a: Any, b: Any) -> list[str]:
        diffs = []
        if isinstance(a, dict) and isinstance(b, dict):
            for k in a:
                if k not in b or a[k] != b[k]:
                    diffs.append(str(k))
        elif isinstance(a, list) and isinstance(b, list):
            if len(a) != len(b):
                diffs.append(f"len:{len(a)}vs{len(b)}")
            else:
                for i, (x, y) in enumerate(zip(a, b)):
                    if x != y:
                        diffs.append(f"[{i}]")
                        if len(diffs) > 8:
                            break
        return diffs or ["<root>"]

    # ---------- T6 分页滥用 ----------

    def t6_pagination(self) -> None:
        h = full_headers()
        r_big = self._get(h, params={"page": 1, "page_size": 1000}, xff="203.0.113.51")
        r_far = self._get(h, params={"page": 99999, "page_size": 20}, xff="203.0.113.52")
        issues, good = [], []
        try:
            n = len(r_big.json().get("items", []))
            (issues if n > 100 else good).append(
                f"page_size=1000 实际返回 {n} 条")
        except ValueError:
            good.append(f"page_size=1000 → {r_big.status_code}（非JSON/被拦截）")
        try:
            far = r_far.json()
            items = far.get("items", [])
            (issues if len(items) > 0 else good).append(
                f"page=99999 返回 {len(items)} 条")
        except ValueError:
            good.append(f"page=99999 → {r_far.status_code}")
        if issues:
            self._add(Finding("T6", "L4数据", "HIGH", "分页切割失效",
                              "单请求可拉取超量数据，'拼不全'维度失守",
                              issues + good,
                              "page_size 服务端硬上限 + 越界页返回蜜罐而非空集"))
        else:
            self._add(Finding("T6", "L4数据", "PASS", "分页切割有效",
                              "page_size 有上限、越界页无数据泄露", good))

    # ---------- T7 ML 行为层 ----------

    def t7_ml_behavior(self) -> None:
        """完整浏览器头 + 固定间隔慢速连发：规则层全过，专测 ML 层"""
        h = full_headers()
        xff = "203.0.113.61"
        caught = None
        n = min(12, self.budget - self.used)
        for i in range(n):
            r = self._get(h, params={"page": i + 1, "page_size": 20}, xff=xff)
            v = self._verdict_of(r)
            if v in ("CHALLENGE", "DEGRADE", "BLOCK") or r.status_code in (401, 403):
                caught = f"第 {i + 1} 次请求被处置：{v or r.status_code}"
                break
            time.sleep(0.03)  # 固定间隔——行为特征破绽
        if caught:
            self._add(Finding("T7", "L3行为", "PASS", "ML 行为层有效",
                              "规则层伪装完美的慢速爬虫被 ML 层捕获",
                              [caught, "该流量 UA/头/频率全部合规，仅行为特征异常"]))
        else:
            self._add(Finding(
                "T7", "L3行为", "HIGH", "ML 行为层缺位或可绕过",
                f"完整头+固定间隔顺序翻页连发 {n} 次全部放行",
                [f"{n} 次请求均 PASS"],
                "接入行为熵判别（间隔CV/顺序翻页度/停顿分布），部署会话聚合记仇",
            ))

    # ---------- 汇总 ----------

    def run_all(self) -> dict:
        t0 = time.time()
        for probe in (self.t1_connectivity, self.t2_ua_filter,
                      self.t3_header_deps, self.t4_rate_limit,
                      self.t5_data_layer, self.t6_pagination,
                      self.t7_ml_behavior):
            if self.used >= self.budget:
                self._add(Finding("!", "-", "INFO", "请求预算耗尽，后续探测跳过",
                                  f"budget={self.budget}"))
                break
            try:
                probe()
            except httpx.HTTPError as e:
                self._add(Finding(probe.__name__[1].upper(), "-", "INFO",
                                  "探测异常", str(e)))
        self.client.close()
        return {
            "target": self.base,
            "api_path": self.api,
            "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)),
            "duration_s": round(time.time() - t0, 1),
            "requests_used": self.used,
            "findings": self.findings,
            "aux": self.aux,
        }
