# Sentinel

> **面向防守方的反爬风控体检与攻防对抗验证平台**
> Anti-Crawl Defense Audit & Adversarial Validation Toolkit

![version](https://img.shields.io/badge/version-1.0.0-22d3ee)
![python](https://img.shields.io/badge/python-3.10%2B-3776ab)
![license](https://img.shields.io/badge/license-MIT-green)

Sentinel 是一套**给防守方用的**反爬风控工具：既能一键对任意授权目标做防御力体检、输出可视化报告，也能在本地靶场里跑「攻击 Agent ↔ 防守 Agent」的自动对抗，用可量化指标验证防守到底顶不顶用。

---

## 为什么做这个

大多数反爬工具都是站在攻击方视角。这个项目反过来——**站在防守方视角**，回答三个问题：

1. 我的网站现在防得住什么级别的爬虫？
2. 哪些防护层是形同虚设的？
3. 换更强的对手，我还剩几道防线？

不靠嘴说，靠数据：**AUC、四维毒性、误杀率**。

---

## 核心能力

### 1. 四层防守栈体检

| 层 | 探测内容 |
|---|---|
| **L1 传输** | UA 过滤、频率限制、请求头指纹、Header 顺序 |
| **L2 环境** | `sec-ch-*` / `sec-fetch-*` / `accept-language` 一致性与存在性 |
| **L3 行为** | 间隔变异系数、顺序翻页、路径多样性、详情覆盖率 |
| **L4 数据** | 分页切割、毒数据注入、水印溯源、时效性 |

输出：**0~100 防御力评分 + A~E 等级 + 逐项修复建议**，自包含 HTML 报告。

### 2. XGBoost 行为判别器

18+ 维特征，会话级切分防泄漏，AUC ≥ 0.90 硬门禁。实测：

```
AUC 0.9986 · 误杀率 3.0%
bot_fast / bot_slow / bot_jitter / bot_cold  100% 识别
bot_full（列表+详情全量采集）                  92% 识别
```

Top 特征：`seq_page_ratio`、`interval_cv`、`detail_ratio`——**行为特征主导，不是靠 UA 黑名单躺赢**。

### 3. 混合防守内核

规则快路径 + ML 慢路径 + 两道兜底：

- **冷启动规则**：新会话样本不足时，靠「顺序翻页 + 间隔变异系数趋零 + 单一接口」机械判据兜底
- **集体指纹**：30 秒窗口内 ≥3 个身份且 ≥6 次详情请求 → 判定为分片采集，全部投毒

处置档位：`BLOCK / CHALLENGE / POISON / PASS`（POISON 返回污染数据而非直接封禁，误伤成本最低）

### 4. 毒数据引擎

- **幽灵条目**：蜜罐商品，只有爬虫会采到
- **价格投毒**：`±10%` 扰动，脏数据不可用于比价
- **身份水印**：`±3 分` 微扰，正常用户无感，泄露数据可反查
- **过期缓存**：可疑身份只拿到 7 天前的陈旧数据

即使防守方**认不出这是人还是机器**，数据照样废掉——这是不依赖识别的最后护城河。

### 5. 攻防自博弈

攻击 Agent 沿 `L1_naked → L2_spoof → L3_human → L4_shard → L5_poison` 策略阶梯自动演进，防守方实时应对，回合制记录四维指标：

```bash
[R1] L1_naked   bypass=0%   poison=0%
[R2] L4_shard   bypass=42%  poison=67%
[R3] L4_shard   bypass=0%   poison=100%   ← 集体指纹生效
[R4~R8] L5_poison              poison=100%
四维验收：拼不全 ✓ 不敢用 ✓ 时效不足 ✓ 可溯源 ✓
```

---

## 桌面客户端

内置 **pywebview 原生窗口 + FastAPI 后端**，暗色科技风控制台：

- **仪表盘** — 防御力评分环、模型状态、历史报告
- **目标扫描** — 实时 SSE 日志流 + 进度条
- **发现** — 按风险分级的问题卡片与修复建议
- **攻防对抗** — 回合演进表格 + 四维验收条形图
- **模型训练** — 一键重训 + AUC 门禁 + 特征重要性
- **报告中心** — 历史报告归档与打开

---

## 快速开始

### 方式一：直接运行 exe

下载 `Sentinel.exe`，双击即可（Windows 10/11，需 WebView2 运行时，系统一般自带）。

### 方式二：源码运行

```bash
# 1. 安装依赖
pip install -r requirements.txt

# 2. 启动桌面客户端
python app/desktop.py

# 3. 或只起 Web 服务，浏览器访问 http://127.0.0.1:8787
python app/server.py
```

### 命令行工具（可选）

```bash
python tools/train_discriminator.py               # 离线训练 + AUC 门禁（秒级）
python tools/health_check.py <目标URL>             # 一键体检出 HTML 报告
python tools/run_adversary.py --rounds 8 --no-llm  # 攻防互搏
python tools/daemon_watch.py <目标URL>             # 值守巡检
```

### 本地靶场

项目自带一个 Django 商品站作为对抗沙箱：

```bash
python sandbox/manage.py runserver 127.0.0.1:8300
```

然后在客户端里扫描 `http://127.0.0.1:8300`。

---

## 架构

```
┌─────────────────────────────────────────────┐
│          桌面客户端 / Web 控制台              │
│      Dashboard · Scan · Findings · Arena     │
└──────────────────┬──────────────────────────┘
                   │ FastAPI + SSE
┌──────────────────▼──────────────────────────┐
│              编排层 Orchestrator             │
│    攻击 Agent ←→ 防守 Agent（回合制自博弈）    │
└───────┬──────────────────────┬──────────────┘
        │                      │
┌───────▼────────┐    ┌────────▼─────────────┐
│  攻击 / 体检    │    │     防守内核          │
│  HealthProbe   │    │  DefenseKernel        │
│  AttackAgent   │    │  规则 + ML + 集体指纹  │
│  curl_cffi     │    │  PoisonEngine 毒数据   │
└───────┬────────┘    └────────┬─────────────┘
        │    TargetAdapter 契约  │
        └──────────┬────────────┘
                   ▼
          ┌────────────────┐
          │  目标系统 / 靶场  │
          │  Django 中间件   │
          └────────────────┘
```

---

## 项目结构

```
Sentinel/
├── app/                    # 桌面客户端
│   ├── desktop.py          # pywebview 入口
│   ├── server.py           # FastAPI 后端
│   └── web/                # 前端（HTML/CSS/JS）
├── core/
│   ├── adapter/            # 目标适配层契约
│   ├── attack/             # 攻击 Agent / 体检探测器
│   ├── defense/            # 防守内核 / 特征 / 毒数据
│   ├── models/             # XGBoost 判别器
│   ├── orchestrator/       # 攻防编排
│   └── report/             # HTML 报告
├── sandbox/                # Django 对抗靶场
├── config/                 # YAML 配置
├── tools/                  # CLI 工具
└── data/                   # 运行时产物（模型/报告/日志）
```

---

## 技术栈

`Python 3.10` · `FastAPI` · `pywebview` · `XGBoost` · `scikit-learn` · `Django` · `httpx`

---

## 已知局限

- TLS/JA3 指纹层尚未落地（当前靶场的 `X-JA3-Hash` 仅为占位，生产需在 ASGI 层解析真实 ClientHello）
- LLM 策略大脑代码路径完整，但需配置 API Key 才启用
- 单会话低样本（≤3 请求）时行为判定不稳，依赖冷启动规则兜底
- 当前仅面向本地靶场与授权目标，未对任何第三方站点做过测试

---

## 免责声明

本项目**仅用于授权范围内的安全评估与防护研究**。

请勿对未授权的目标执行任何探测或对抗测试。使用者需自行承担因不当使用产生的全部法律责任。

---

## License

[MIT](LICENSE)
