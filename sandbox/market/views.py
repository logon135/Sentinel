# -*- coding: utf-8 -*-
"""沙箱商品接口：列表/详情/下单（POST stub）"""
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods

from . import data


def health(request):
    return JsonResponse({"status": "ok", "products": len(data.PRODUCTS)})


def product_list(request):
    try:
        page = max(1, int(request.GET.get("page", 1)))
        size = min(50, max(1, int(request.GET.get("page_size", 20))))
    except ValueError:
        return JsonResponse({"error": "invalid pagination"}, status=400)
    start = (page - 1) * size
    items = data.PRODUCTS[start : start + size]
    return JsonResponse({
        "page": page,
        "page_size": size,
        "total": len(data.PRODUCTS),
        "items": items,
    }, json_dumps_params={"ensure_ascii": False})


def product_detail(request, pid):
    # 毒数据身份：详情接口走 PoisonEngine 视角，与列表跨接口一致；
    # 请求幽灵详情 = 蜜罐触发（真实用户永远不会访问不存在的商品）
    identity = getattr(request, "_poison_identity", None)
    if identity is not None:
        from .middleware import RUNTIME
        poison = RUNTIME.get("poison")
        if poison:
            item = poison.detail_view(identity, pid)
            if item is not None:
                return JsonResponse(item, json_dumps_params={"ensure_ascii": False})
    for p in data.PRODUCTS:
        if p["id"] == pid:
            return JsonResponse(p, json_dumps_params={"ensure_ascii": False})
    return JsonResponse({"error": "not found"}, status=404)


@require_http_methods(["POST"])
def order(request, pid):
    for p in data.PRODUCTS:
        if p["id"] == pid:
            return JsonResponse({
                "ok": True,
                "order_id": f"ORD-{pid:06d}-001",
                "product_id": pid,
                "price": p["price"],
            }, json_dumps_params={"ensure_ascii": False})
    return JsonResponse({"error": "not found"}, status=404)
