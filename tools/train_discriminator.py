# -*- coding: utf-8 -*-
"""训练判别器：离线生成带标签样本 → 提取特征 → 训练 → AUC 门禁验收

用法：python tools/train_discriminator.py

全离线，不发真实请求——行为特征由 SessionFeatureExtractor 本地计算，
五档 bot 策略与拟人流量共同构成训练集，秒级完成训练。
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.defense.features import SessionFeatureExtractor
from core.defense.traffic_gen import generate_dataset
from core.models.discriminator import AUC_GATE, save_model, train_discriminator

# 训练集配比：human 多给一些（真实业务 human 占多数），bot 五档均衡
TRAIN_COUNTS = {
    "human": 40,
    "bot_fast": 20,
    "bot_slow": 20,
    "bot_jitter": 20,
    "bot_cold": 20,
    "bot_full": 25,
}


def main() -> int:
    print(f"[+] 离线生成训练流量: {TRAIN_COUNTS}")
    samples = generate_dataset(None, TRAIN_COUNTS, seed=20261202)
    print(f"    总样本数: {len(samples)}，会话数: "
          f"{len(set(s['session_id'] for s in samples))}")

    print("[+] 提取特征...")
    sessions: dict[int, list] = {}
    for s in samples:
        sessions.setdefault(s["session_id"], []).append(s)

    features: list[dict] = []
    labels: list[int] = []
    groups: list[int] = []
    tags: list[str] = []
    for sid, sess in sessions.items():
        ext = SessionFeatureExtractor()
        for s in sess:
            feats = ext.feed(s["ts"], s["headers"], s["path"], s.get("page"))
            features.append(feats)
            labels.append(s["label"])
            groups.append(sid)
            tags.append(s.get("strategy", "unknown"))
    print(f"    特征维度: {len(features[0])}")

    print("[+] 训练 XGBoost 判别器...")
    model, report = train_discriminator(features, labels, groups, tags=tags)

    print("\n" + "=" * 62)
    print("判别器训练报告")
    print("=" * 62)
    print(f"  AUC:            {report['auc']}  (门禁 ≥{AUC_GATE})")
    print(f"  门禁通过:       {'是 ✓' if report['gate_passed'] else '否 ✗'}")
    print(f"  Bot 精确率:     {report['precision_bot']}")
    print(f"  Bot 召回率:     {report['recall_bot']}")
    print(f"  误杀率(human):  {report['false_block_rate_human']}")
    print(f"  训练会话数:     {report['n_train_sessions']}")
    print(f"  测试会话数:     {report['n_test_sessions']}")
    print("  逐策略识别率（测试集被正确判为 bot 的比例）:")
    for name, v in report.get("per_strategy", {}).items():
        bar = "█" * int(v["recall"] * 20)
        print(f"    {name:<12s} {v['recall']:.0%} {bar} (n={v['n']})")
    print("  Top 特征:")
    for i, f in enumerate(report["top_features"][:8], 1):
        print(f"    {i:2d}. {f['feature']:<22s} {f['importance']:.4f}")
    print("=" * 62)

    save_model(model, report)
    print("[+] 模型已保存: data/model/discriminator.json")
    return 0 if report["gate_passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
