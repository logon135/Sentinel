# -*- coding: utf-8 -*-
"""L1+ML+毒数据 融合防御中间件

防护栈（按顺序）：
1. 频率限制：单IP滑动窗口，超限 → BLOCK 429
2. UA 黑名单：子串匹配，命中 → BLOCK 403
3. Header 顺序指纹：ASGI 模式下识别 python-requests/httpx 特征 → BLOCK/CHALLENGE
4. Accept-Encoding 一致性：UA 声称 Mozilla 但 AE 不含 br → CHALLENGE
5. ML 层融合：DefenseKernel 实时打分 → BLOCK / CHALLENGE / POISON / PASS
6. 毒数据层：POISON 档返回幽灵条目+身份水印数据（"不敢用+可溯源"）

调试模式：响应附带 X-Defense-Verdict / X-Defense-Reason 头
（生产对抗必须关闭，否则等于把规则白送给攻击 Agent）

虚拟时钟：sandbox.sim_clock=true 时接受 X-Sim-Now 头驱动行为时间，
攻防互搏秒级完成拟人节奏的流量；生产环境务必关闭。

RUNTIME 句柄：Orchestrator 通过 market.middleware.RUNTIME 拿到
kernel/poison 实例做防守侧策略演进（防守 Agent 是靶场主人，合法通道；
攻击 Agent 仍然只见 HTTP 响应，黑盒公平）。
"""
from __future__ import annotations

import time
from collections import defaultdict, deque

import yaml
from django.conf import settings
from django.http import JsonResponse

RUNTIME: dict = {}
_SINGLETONS: dict = {}


def _singleton(key: str, factory):
    """模块级单例：中间件实例每请求重建，重组件必须跨请求共享"""
    if key not in _SINGLETONS:
        _SINGLETONS[key] = factory()
    return _SINGLETONS[key]


def _load_rules() -> dict:
    path = settings.BASE_DIR.parent / "config" / "defense_rules.yaml"
    try:
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {}


def _client_ip(request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "unknown")


class L1DefenseMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        self.rules = _load_rules()
        self.ua_blacklist = [s.lower() for s in self.rules.get("ua_blacklist", [])]
        self.order_sigs = self.rules.get("header_order_sigs", {}) or {}
        freq = self.rules.get("frequency", {})
        self.window = freq.get("window_seconds", 60)
        self.max_req = freq.get("max_requests", 30)
        self.encoding_challenge = self.rules.get("encoding_mismatch_challenge", True)
        self.debug_header = self.rules.get("verdict_header_debug", True)
        self.sim_clock = self.rules.get("sandbox", {}).get("sim_clock", False)
        self._hits = _singleton("hits", lambda: defaultdict(deque))  # 限频窗口必须跨请求共享

        # ML 内核 + 毒数据引擎：Django 中间件是「每请求新建实例」，
        # 必须做模块级单例，否则会话行为状态/毒数据状态每请求清零，
        # ML 层等于形同虚设（这是踩过的坑，别再踩）
        self.kernel = _singleton("kernel", lambda: self._build_kernel())
        self.poison = _singleton("poison", lambda: self._build_poison())

        RUNTIME.update(middleware=self, kernel=self.kernel, poison=self.poison)

    def _build_kernel(self):
        ml_cfg = self.rules.get("ml", {})
        if not ml_cfg.get("enable", False):
            return None
        try:
            from core.defense.kernel import DefenseKernel
            k = DefenseKernel(thresholds=ml_cfg.get("thresholds"))
            print("[+] DefenseKernel 已加载 (ML 融合启用)")
            return k
        except Exception as e:
            print(f"[!] DefenseKernel 加载失败，降级为纯 L1: {e}")
            return None

    def _build_poison(self):
        p_cfg = self.rules.get("poison", {})
        if not (p_cfg.get("enable") and self.kernel):
            return None
        from core.defense.poison import PoisonEngine
        from . import data
        p = PoisonEngine(data.PRODUCTS, p_cfg)
        print("[+] PoisonEngine 已加载 (幽灵+水印+溯源启用)")
        return p

    # ---------- 入口 ----------

    def __call__(self, request):
        if not request.path.startswith("/api/"):
            return self.get_response(request)

        now = self._now(request)
        verdict, reason, status = self._decide(request, now)
        ip = _client_ip(request)

        if verdict == "BLOCK":
            return self._json_block(reason, status)
        if verdict == "CHALLENGE":
            return self._json_challenge(reason)
        if verdict == "POISON":
            if self.poison:
                self.poison.flag(ip)
            if request.path == "/api/products":
                return self._json_poison(request, ip, reason)
            request._poison_identity = ip  # 详情接口交给 view 处理
        elif verdict == "PASS" and self.poison and request.path == "/api/products":
            # PASS 也打微量水印：正常用户无感，但泄露数据可反查身份
            return self._json_view(request, ip, "PASS", reason, watermark_only=True)

        response = self.get_response(request)
        if self.debug_header:
            response["X-Defense-Verdict"] = verdict
            response["X-Defense-Reason"] = reason
        return response

    # ---------- 决策链 ----------

    def _now(self, request) -> float:
        if self.sim_clock:
            v = request.headers.get("X-Sim-Now")
            if v:
                try:
                    return float(v)
                except ValueError:
                    pass
        return time.time()

    def _decide(self, request, now: float):
        ip = _client_ip(request)

        # 1. 频率限制
        dq = self._hits[ip]
        while dq and now - dq[0] > self.window:
            dq.popleft()
        if len(dq) >= self.max_req:
            return "BLOCK", "rate_limit", 429
        dq.append(now)

        # 2. UA 黑名单
        ua = (request.headers.get("User-Agent") or "").lower()
        for sig in self.ua_blacklist:
            if sig in ua:
                return "BLOCK", f"ua_blacklist:{sig}", 403

        # 3. Header 顺序指纹（仅 ASGI）
        order = self._header_order(request)
        if order is not None:
            for name, spec in self.order_sigs.items():
                seq = spec.get("sequence", [])
                if seq and self._subsequence(seq, order):
                    return spec.get("action", "BLOCK"), f"header_order:{name}", 403

        # 4. Accept-Encoding 一致性
        ae = request.headers.get("Accept-Encoding", "")
        if self.encoding_challenge and "mozilla" in ua and "br" not in ae:
            return "CHALLENGE", "encoding_mismatch", 401

        # 5. ML 融合
        if self.kernel:
            page = None
            try:
                page = int(request.GET.get("page"))
            except (TypeError, ValueError):
                pass
            ml_verdict, ml_reason, _ = self.kernel.decide(
                ip, dict(request.headers), request.path, page, ts=now)
            if ml_verdict != "PASS":
                return ml_verdict, ml_reason, 403 if ml_verdict == "BLOCK" else (
                    401 if ml_verdict == "CHALLENGE" else 200)
            # PASS 也保留 ML 分数，否则打分端完全看不见内核判定
            return "PASS", ml_reason, 200

        return "PASS", "", 200

    @staticmethod
    def _header_order(request) -> list[str] | None:
        scope = getattr(request, "scope", None)
        if scope and "headers" in scope:
            return [name.decode().lower() for name, _ in scope["headers"]]
        return None

    @staticmethod
    def _subsequence(seq: list[str], target: list[str]) -> bool:
        it = iter(target)
        return all(s in it for s in seq)

    # ---------- 响应构造 ----------

    def _json_block(self, reason, status):
        resp = JsonResponse({"detail": "forbidden", "reason": reason},
                            status=status, json_dumps_params={"ensure_ascii": False})
        return self._tag(resp, "BLOCK", reason)

    def _json_challenge(self, reason):
        resp = JsonResponse({"detail": "challenge required", "type": "pow",
                             "reason": reason}, status=401,
                            json_dumps_params={"ensure_ascii": False})
        return self._tag(resp, "CHALLENGE", reason)

    def _json_poison(self, request, ip, reason):
        return self._json_view(request, ip, "POISON", reason, watermark_only=False)

    def _json_view(self, request, ip, verdict, reason, watermark_only):
        try:
            page = max(1, int(request.GET.get("page", 1)))
            size = min(50, max(1, int(request.GET.get("page_size", 20))))
        except ValueError:
            page, size = 1, 20
        resp = JsonResponse(
            self.poison.list_view(ip, page, size, watermark_only=watermark_only),
            json_dumps_params={"ensure_ascii": False})
        return self._tag(resp, verdict, reason)

    def _tag(self, resp, verdict, reason):
        if self.debug_header:
            resp["X-Defense-Verdict"] = verdict
            resp["X-Defense-Reason"] = reason
        return resp
