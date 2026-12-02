# -*- coding: utf-8 -*-
"""Sentinel 本地服务后端 —— FastAPI + SSE 实时任务流

桌面壳（pywebview）与浏览器共用同一套 API。
所有任务（体检/对抗/训练）在后台线程执行，通过 SSE 把日志实时推给前端。
"""
from __future__ import annotations

import asyncio
import json
import queue
import sys
import threading
import time
import traceback
import uuid
from dataclasses import asdict
from pathlib import Path

import httpx
import yaml

# ---- 路径适配：开发态 / PyInstaller 打包态 ----
if getattr(sys, "frozen", False):
    ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    OUT_DIR = Path(sys.executable).parent / "reports"
    LLM_CONFIG_PATH = Path(sys.executable).parent / "config" / "llm.yaml"
else:
    ROOT = Path(__file__).resolve().parent.parent
    OUT_DIR = ROOT / "data" / "reports"
    LLM_CONFIG_PATH = ROOT / "config" / "llm.yaml"
sys.path.insert(0, str(ROOT))

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from core.attack.health_probe import HealthProbe
from core.config import LLMConfig, load_llm_config
from core.report.html_report import compute_score, write_report

APP_VERSION = "1.0.0"
WEB_DIR = ROOT / "app" / "web"

app = FastAPI(title="Sentinel", version=APP_VERSION)
TASKS: dict[str, dict] = {}
TASK_LOCK = threading.Lock()

# 体检步骤：名称 + 方法名，前端用来画进度
SCAN_STEPS = [
    ("连通性与信息泄露", "t1_connectivity"),
    ("UA 过滤有效性", "t2_ua_filter"),
    ("请求头依赖检测", "t3_header_deps"),
    ("频率限制强度", "t4_rate_limit"),
    ("数据层防御", "t5_data_layer"),
    ("分页切割", "t6_pagination"),
    ("ML 行为层", "t7_ml_behavior"),
]


# ---------------- 任务基础设施 ----------------

def _new_task(kind: str, meta: dict) -> str:
    tid = uuid.uuid4().hex[:12]
    with TASK_LOCK:
        TASKS[tid] = {"kind": kind, "meta": meta, "queue": queue.Queue(),
                      "status": "running", "result": None, "created": time.time()}
    return tid


def _emit(tid: str, event: str, data: dict) -> None:
    TASKS[tid]["queue"].put({"event": event, "data": data})


def _finish(tid: str, result: dict) -> None:
    TASKS[tid]["status"] = "done"
    TASKS[tid]["result"] = result
    _emit(tid, "done", result)


def _fail(tid: str, err: str) -> None:
    TASKS[tid]["status"] = "error"
    _emit(tid, "task_error", {"message": err})


# ---------------- 体检任务 ----------------

def _run_scan(tid: str, target: str, api: str, budget: int) -> None:
    try:
        _emit(tid, "log", {"tag": "info",
                           "msg": f"目标 {target}{api} · 预算 {budget} 请求"})
        probe = HealthProbe(target, api_path=api, max_requests=budget)
        total = len(SCAN_STEPS)
        for idx, (label, fname) in enumerate(SCAN_STEPS, 1):
            if probe.used >= budget:
                _emit(tid, "log", {"tag": "dim", "msg": "请求预算耗尽，后续跳过"})
                break
            _emit(tid, "step", {"index": idx, "total": total, "label": label})
            before = len(probe.findings)
            try:
                getattr(probe, fname)()
            except Exception as e:  # noqa: BLE001
                _emit(tid, "log", {"tag": "err", "msg": f"{label} 异常: {e}"})
            for f in probe.findings[before:]:
                _emit(tid, "finding", asdict(f))
        probe.client.close()

        result = {
            "target": probe.base, "api_path": probe.api,
            "started": time.strftime("%Y-%m-%d %H:%M:%S"),
            "duration_s": round(time.time() - TASKS[tid]["created"], 1),
            "requests_used": probe.used,
            "findings": probe.findings,          # 报告渲染需要 Finding 对象
            "aux": probe.aux,
        }
        path = write_report(result, OUT_DIR)
        score, grade, tone = compute_score(probe.findings)
        _finish(tid, {
            "score": score, "grade": grade, "tone": tone,
            "report": str(path), "report_name": path.name,
            "findings": [asdict(f) for f in probe.findings],  # 前端用 dict
            "requests_used": result["requests_used"],
            "duration_s": result["duration_s"],
            "target": result["target"],
        })
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        _fail(tid, str(e))


# ---------------- 对抗任务 ----------------

def _run_adversary(tid: str, rounds: int, use_llm: bool) -> None:
    try:
        from core.orchestrator.engine import Orchestrator
        _emit(tid, "log", {"tag": "info",
                           "msg": f"启动攻防互搏 · {rounds} 回合 · "
                                  f"{'LLM 加持' if use_llm else '启发式策略'}"})
        orch = Orchestrator(rounds=rounds, use_llm=use_llm)

        def on_round(r):
            _emit(tid, "round", {
                "no": r.round_no, "strategy": r.strategy_name,
                "requests": r.requests_used,
                "bypass": r.bypass_rate, "complete": r.completeness,
                "poison": r.poison_adoption, "watermark": r.watermark_hit,
                "stale": r.stale_ratio, "ml": r.ml_mean_prob,
            })

        report = orch.run(on_round=on_round)
        _finish(tid, report)
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        _fail(tid, str(e))


# ---------------- 训练任务 ----------------

def _run_train(tid: str) -> None:
    try:
        from core.defense.features import SessionFeatureExtractor
        from core.defense.traffic_gen import generate_dataset
        from core.models.discriminator import save_model, train_discriminator

        counts = {"human": 40, "bot_fast": 20, "bot_slow": 20,
                  "bot_jitter": 20, "bot_cold": 20, "bot_full": 25}
        _emit(tid, "log", {"tag": "info", "msg": f"离线生成训练流量 {counts}"})
        samples = generate_dataset(None, counts, seed=int(time.time()) & 0xffff)
        _emit(tid, "log", {"tag": "info",
                           "msg": f"样本 {len(samples)} 条，提取特征中..."})

        sessions: dict[int, list] = {}
        for s in samples:
            sessions.setdefault(s["session_id"], []).append(s)
        feats, labels, groups, tags = [], [], [], []
        for sid, sess in sessions.items():
            ext = SessionFeatureExtractor()
            for s in sess:
                feats.append(ext.feed(s["ts"], s["headers"], s["path"], s.get("page")))
                labels.append(s["label"])
                groups.append(sid)
                tags.append(s.get("strategy", "unknown"))

        _emit(tid, "log", {"tag": "info", "msg": "训练 XGBoost 判别器..."})
        model, report = train_discriminator(feats, labels, groups, tags=tags)
        save_model(model, report)
        _finish(tid, {
            "auc": report["auc"], "gate_passed": report["gate_passed"],
            "precision": report["precision_bot"], "recall": report["recall_bot"],
            "false_block": report["false_block_rate_human"],
            "per_strategy": report.get("per_strategy", {}),
            "top_features": report["top_features"][:8],
            "n_sessions": report["n_train_sessions"] + report["n_test_sessions"],
        })
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        _fail(tid, str(e))


# ---------------- API 路由 ----------------

@app.get("/api/health")
def api_health():
    return {"ok": True, "version": APP_VERSION}


@app.get("/api/stats")
def api_stats():
    model_meta = None
    meta_path = (ROOT / "data" / "model" / "meta.json")
    if not meta_path.exists():
        meta_path = Path(sys.executable).parent / "data" / "model" / "meta.json"
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text("utf-8"))
            model_meta = {"auc": meta.get("auc"), "feature_count":
                          len(meta.get("feature_names", [])),
                          "trained": meta.get("trained_at")}
        except Exception:  # noqa: BLE001
            pass
    reports = list_reports()
    return {
        "version": APP_VERSION,
        "model": model_meta,
        "report_count": len(reports),
        "recent_reports": reports[:5],
        "layers": ["L1 传输", "L2 环境", "L3 行为", "L4 数据"],
    }


@app.post("/api/scan/start")
def api_scan_start(cfg: dict):
    target = str(cfg.get("target", "")).strip()
    if not target:
        return JSONResponse({"error": "缺少目标地址"}, status_code=400)
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    api = str(cfg.get("api_path", "/api/products"))
    budget = int(cfg.get("budget", 120))
    tid = _new_task("scan", {"target": target, "api": api, "budget": budget})
    threading.Thread(target=_run_scan, args=(tid, target, api, budget),
                     daemon=True).start()
    return {"task_id": tid}


@app.post("/api/adversary/start")
def api_adversary_start(cfg: dict):
    rounds = max(2, min(20, int(cfg.get("rounds", 6))))
    use_llm = bool(cfg.get("use_llm", False))
    tid = _new_task("adversary", {"rounds": rounds, "use_llm": use_llm})
    threading.Thread(target=_run_adversary, args=(tid, rounds, use_llm),
                     daemon=True).start()
    return {"task_id": tid}


@app.post("/api/train/start")
def api_train_start():
    tid = _new_task("train", {})
    threading.Thread(target=_run_train, args=(tid,), daemon=True).start()
    return {"task_id": tid}


@app.get("/api/task/{tid}/stream")
async def api_task_stream(tid: str):
    if tid not in TASKS:
        return JSONResponse({"error": "任务不存在"}, status_code=404)
    q = TASKS[tid]["queue"]

    async def gen():
        yield f"event: open\ndata: {json.dumps({'task_id': tid})}\n\n"
        while True:
            try:
                item = await asyncio.to_thread(q.get, True, 45)
            except queue.Empty:
                yield ": keepalive\n\n"
                continue
            payload = json.dumps(item["data"], ensure_ascii=False)
            yield f"event: {item['event']}\ndata: {payload}\n\n"
            if item["event"] in ("done", "task_error"):
                break

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


@app.get("/api/task/{tid}/result")
def api_task_result(tid: str):
    t = TASKS.get(tid)
    if not t:
        return JSONResponse({"error": "任务不存在"}, status_code=404)
    return {"status": t["status"], "result": t["result"]}


def list_reports() -> list[dict]:
    if not OUT_DIR.exists():
        return []
    items = []
    for p in sorted(OUT_DIR.glob("*.html"), key=lambda x: -x.stat().st_mtime)[:50]:
        items.append({"name": p.name, "size_kb": round(p.stat().st_size / 1024, 1),
                      "mtime": time.strftime("%Y-%m-%d %H:%M",
                                             time.localtime(p.stat().st_mtime)),
                      "path": str(p)})
    return items


@app.get("/api/reports")
def api_reports():
    return {"reports": list_reports()}


@app.get("/api/report/{name}")
def api_report_file(name: str):
    p = (OUT_DIR / name).resolve()
    if not str(p).startswith(str(OUT_DIR.resolve())) or not p.exists():
        return JSONResponse({"error": "报告不存在"}, status_code=404)
    return FileResponse(p)


# ---------------- LLM 配置 ----------------

def _load_llm() -> LLMConfig:
    # 优先读可写路径（用户保存的），否则回退只读默认配置
    if LLM_CONFIG_PATH.exists():
        return load_llm_config(LLM_CONFIG_PATH)
    return load_llm_config()


def _save_llm(cfg: LLMConfig) -> None:
    LLM_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "base_url": cfg.base_url,
        "api_key": cfg.api_key,
        "model": cfg.model,
        "temperature": cfg.temperature,
        "max_retries": cfg.max_retries,
        "timeout_seconds": cfg.timeout_seconds,
    }
    LLM_CONFIG_PATH.write_text(
        yaml.safe_dump(data, allow_unicode=True, sort_keys=False),
        encoding="utf-8")


@app.get("/api/llm/config")
def api_llm_get():
    cfg = _load_llm()
    return {
        "base_url": cfg.base_url,
        "api_key": cfg.api_key,
        "model": cfg.model,
        "temperature": cfg.temperature,
        "max_retries": cfg.max_retries,
        "timeout_seconds": cfg.timeout_seconds,
        "has_key": bool(cfg.api_key),
        "config_path": str(LLM_CONFIG_PATH),
    }


@app.post("/api/llm/config")
def api_llm_save(cfg: dict):
    try:
        cur = _load_llm()
        api_key = str(cfg.get("api_key", ""))
        # 前端密码框留空 → 视为"不修改"，保留旧 key
        if api_key == "":
            api_key = cur.api_key
        new_cfg = LLMConfig(
            base_url=str(cfg.get("base_url", cur.base_url)).strip(),
            api_key=api_key,
            model=str(cfg.get("model", cur.model)).strip(),
            temperature=float(cfg.get("temperature", cur.temperature)),
            max_retries=int(cfg.get("max_retries", cur.max_retries)),
            timeout_seconds=int(cfg.get("timeout_seconds", cur.timeout_seconds)),
        )
        _save_llm(new_cfg)
        return {"ok": True, "has_key": bool(new_cfg.api_key)}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)


@app.post("/api/llm/test")
def api_llm_test(cfg: dict):
    base_url = str(cfg.get("base_url", "")).strip().rstrip("/")
    api_key = str(cfg.get("api_key", "")).strip()
    model = str(cfg.get("model", "")).strip()
    if not base_url or not api_key:
        return JSONResponse({"ok": False, "error": "缺少 base_url 或 api_key"},
                            status_code=400)
    try:
        r = httpx.post(
            f"{base_url}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"model": model,
                  "messages": [{"role": "user", "content": "ping"}],
                  "max_tokens": 5},
            timeout=15.0,
        )
        if r.status_code == 200:
            return {"ok": True, "status": r.status_code}
        return {"ok": False, "status": r.status_code,
                "error": r.text[:200]}
    except httpx.HTTPError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=502)


# ---------------- 静态资源 ----------------

@app.get("/")
def index():
    return FileResponse(WEB_DIR / "index.html")


if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


def serve(host: str = "127.0.0.1", port: int = 8787) -> None:
    import uvicorn
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    serve()
