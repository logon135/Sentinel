# -*- coding: utf-8 -*-
"""XGBoost 判别器：bot/human 二分类 + AUC 量化验收

工程要点：
1. 按会话分组切分训练/测试集（GroupShuffleSplit）——同一会话的请求
   行为高度相关，随机按行切分等于数据泄漏，AUC 会虚高到骗自己
2. AUC_GATE = 0.90：基线判别器必须过这道门禁才算可用；
   后续攻防对抗阶段的目标是攻击 Agent 把对抗后 AUC 压到 ≤0.55
3. 特征列表随模型一起序列化，打分端强制对齐，防止特征错位静默失效
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

AUC_GATE = 0.90
MODEL_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "model"


def train_discriminator(
    features: list[dict], labels: list[int], groups: list[int],
    seed: int = 7, tags: list[str] | None = None,
) -> tuple[XGBClassifier, dict]:
    """训练 + 留出集评估，返回 (model, report)

    tags：可选的策略标签，用于输出逐策略识别率——验证每一档 bot 是否真被抓到，
    而不是整体 AUC 高就蒙混过关。
    """
    feat_names = sorted(features[0].keys())
    X = np.array([[f.get(k, 0.0) for k in feat_names] for f in features], dtype=np.float32)
    y = np.array(labels, dtype=int)
    g = np.array(groups, dtype=int)

    gss = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=seed)
    tr_idx, te_idx = next(gss.split(X, y, g))

    model = XGBClassifier(
        n_estimators=200, max_depth=4, learning_rate=0.1,
        subsample=0.85, colsample_bytree=0.85,
        eval_metric="auc", random_state=seed, n_jobs=4,
    )
    model.fit(X[tr_idx], y[tr_idx])

    proba = model.predict_proba(X[te_idx])[:, 1]
    pred = (proba >= 0.5).astype(int)
    auc = float(roc_auc_score(y[te_idx], proba))
    tn, fp, fn, tp = confusion_matrix(y[te_idx], pred).ravel()

    report = {
        "auc": round(auc, 4),
        "auc_gate": AUC_GATE,
        "gate_passed": auc >= AUC_GATE,
        "precision_bot": round(precision_score(y[te_idx], pred, pos_label=1, zero_division=0), 4),
        "recall_bot": round(recall_score(y[te_idx], pred, pos_label=1, zero_division=0), 4),
        "false_block_rate_human": round(fp / max(fp + tn, 1), 4),  # 误杀率
        "n_train_sessions": len(set(g[tr_idx])),
        "n_test_sessions": len(set(g[te_idx])),
        "top_features": [
            {"feature": n, "importance": round(float(i), 4)}
            for n, i in sorted(
                zip(feat_names, model.feature_importances_),
                key=lambda t: -t[1],
            )[:10]
        ],
    }
    if tags:
        # 逐策略识别率：测试集内每个策略的样本被判为 bot 的平均比例
        per: dict[str, list[int]] = {}
        for idx, p in zip(te_idx, pred):
            per.setdefault(tags[idx], []).append(int(p))
        report["per_strategy"] = {
            name: {"recall": round(sum(v) / len(v), 3), "n": len(v)}
            for name, v in sorted(per.items())
        }
    return model, {"feature_names": feat_names, **report}


def save_model(model: XGBClassifier, meta: dict) -> None:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    model.save_model(MODEL_DIR / "discriminator.json")
    (MODEL_DIR / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")


def load_model() -> tuple[XGBClassifier, dict]:
    model = XGBClassifier()
    model.load_model(MODEL_DIR / "discriminator.json")
    meta = json.loads((MODEL_DIR / "meta.json").read_text(encoding="utf-8"))
    return model, meta


def score(model: XGBClassifier, meta: dict, feats: dict) -> float:
    """单请求实时打分：返回 bot 概率"""
    names = meta["feature_names"]
    x = np.array([[float(feats.get(k, 0.0)) for k in names]], dtype=np.float32)
    return float(model.predict_proba(x)[0, 1])
