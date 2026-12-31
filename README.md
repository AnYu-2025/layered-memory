# 分层记忆（Layered Memory）

[![ci](https://github.com/ohGGBob/layered-memory/actions/workflows/ci.yml/badge.svg)](https://github.com/ohGGBob/layered-memory/actions/workflows/ci.yml)

> ## 学迹（StudyLedger）· 第二十届全国大学生软件创新大赛（赛题 1）30 秒评审导航
>
> **一句话定位**：面向大学生的**离线可信学习账本与端侧 AI 记忆护栏 Android 应用**（可飞行模式运行的 **Java 17 原生 Android 宿主 + Chaquopy（CPython 3.12）+ Google ML Kit 离线中文 OCR** 独立 APK + 零外部依赖本地 PWA），解决 AI 学习助手中“OCR 错字永久污染、过期勘误混淆与盲目代答”三大痛点。
>
> **六步端侧离线闭环**：
> 1. **离线多模态感知**：Android 端 Google ML Kit 中文 OCR 拍板书/PPT + 离线优先语音输入 + `ACTION_SEND` 分享入库；
> 2. **本地脱敏与错字检测**：外发前正则脱敏密钥/手机号/学号/反思行，启发式检测常见中文专业课 OCR 错字；
> 3. **双栏纠错保原证**：修正摘要时强制保留 `observed` 原文与 `correction_logs` 审计，勘误按证据覆盖；
> 4. **护栏主动回忆防假会**：独立 `1d / 3d / 7d` 主动回忆检验通过后才允许钉 `permanent`，敏感反思走 5 秒内存票据；
> 5. **离线声明核验（Grounding）**：只读核对笔记或答案声明为 `supported` / `weakly_supported` / `contradicted` / `ungrounded`；
> 6. **跨端安全接力与双库备份**：原生 SAF 离线 JSON 同步包（`sync_bundle.py`）+ Argon2id / AES-256-GCM `.lmb` 双库加密备份（与桌面端互通校验）。
>
> **AI 架构分层声明（回应“AI 含金量”）**：本作品采用**双层分工**——上层负责**端侧神经/多模态感知与可选无状态 LLM**（Google ML Kit 离线中文 OCR、端侧语音、可选 HTTPS+SSRF 校验的 `OpenAICompatibleStatelessProvider`）；下层负责**确定性可信记忆治理护栏**（`study_guardrail` / `grounding` / `packer` / `consolidate` / `policy`）。核验与防污染护栏**故意不使用黑盒大模型自检**，以杜绝二次幻觉、保障手机端可预测延迟与可审计溯源。
>
> **30 秒体验入口**：
> - **Android 独立离线 APK**：构建与安装说明见 [`android-standalone/README.md`](android-standalone/README.md)（支持原生 SAF 离线同步与 `.lmb` 加密导出）
> - **桌面/浏览器一键体验 PWA**：`layered-memory-study --ephemeral --seed-demo --open-browser`（默认折叠高级实验与压测工具）
> - **全量工程门禁复现**：`python scripts/verify_all.py --require-types --packaging`
>
> | 评审文档 | 作用 |
> | --- | --- |
> | [`docs/STUDYLEDGER.md`](docs/STUDYLEDGER.md) | 方案 B 模块总览、AI 分层边界与诚实声明 |
> | [`docs/PROVENANCE.md`](docs/PROVENANCE.md) | 原创溯源（`upstream/` 为团队早期原型）、Git 贡献者占位与依赖许可 |
> | [`docs/EXPERIMENTS-GUIDE.md`](docs/EXPERIMENTS-GUIDE.md) | 实验一/二/三采集模板、配额校验与真机压测步骤 |
> | [`android-standalone/README.md`](android-standalone/README.md) | Chaquopy + ML Kit 离线独立 APK 构建与安全边界 |
> | [`docs/PRINCIPLES.md`](docs/PRINCIPLES.md) | Schema v4 分层记忆原理说明（论文体） |
>
> **当前进度诚实徽章**：软件工程、端侧离线 APK、跨端同步与双端 CI 闭环**已完成**；真实专业课对照语料（实验一）、物理 OPPO 真机压测（实验二）与校园 48h 闭卷试点（实验三）**尚未回填实测数据**，模板保持 `template_unfilled`、`p_value: null`，绝不虚构任何指标。

---

## 底层引擎与开发者总览

Schema v4 的本地分层记忆库：对话观测点、可确认的摘要与字段、带票读详情、证据裁决、领养关系，以及按 owner 执行的分阶段衰减。

- **原理说明（论文体）**：[docs/PRINCIPLES.md](docs/PRINCIPLES.md)
- **StudyLedger（学迹）可选模块指南**：[docs/STUDYLEDGER.md](docs/STUDYLEDGER.md)
- **MCP stdio 服务**：[docs/MCP.md](docs/MCP.md)
- **设计细节**：[DESIGN.md](DESIGN.md) · **权限表**：[PERMISSIONS.md](PERMISSIONS.md) · **变更**：[CHANGELOG.md](CHANGELOG.md)
- **许可**：MIT（Copyright 2026 ohGGBob）— 见 [LICENSE](LICENSE) · [NOTICE](NOTICE)
- **贡献**：见 [CONTRIBUTING.md](CONTRIBUTING.md)
- **安全备忘**：见 [SECURITY.md](SECURITY.md)
- **发布清单（暂缓）**：仓库维护文档 `RELEASING.md`（提交包默认排除）
- **引用**：见 [CITATION.cff](CITATION.cff)
- **版本**：0.4.2

本树由修复版单文件实现包装而来。原始基线保存在 `upstream/`（勿删）。现行 `src/layered_memory/service.py` 在 0.4.1 起相对基线有**有意分歧**（摘要权限、`observed` 保留、拒绝确认过期字段、过期票驱逐）；0.4.2 增加默认不变的可选 API。

> 维护者审查索引：仓库文档 `REVIEW-INDEX.md`（与 `ACCEPTANCE-DRAFT.md` 同属开发过程文档，评审提交包默认排除）。云端若曾重写 `MemoryService`，以本地树与 `upstream/` 为准。

## 安装与测试

需要 Python 3.10+。包内含 `py.typed`（Typing :: Typed）。

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
./run_tests.sh
# 或：
.venv/bin/python -m unittest discover -s tests -v
```

也可以直接运行 `PYTHONPATH=src python3 -m unittest discover -s tests -v`。缺少加密扩展时跳过加密测试。

用户交付的原始 9 项回归在 `tests/test_layered_memory.py`；另有 invariants、CLI、session REPL、durability、batch、并发衰减、search levels、跨平台门禁、可选本地验收控制台、StudyLedger 学迹模块/前端框架、可选 MCP stdio 服务、只读 doctor 诊断、检索质量基准、多进程压力、对抗 fuzz、记忆图谱多跳召回、防篡改审计日志、可验证快照包、确定性记忆去重/冲突整合、确定性 token 预算上下文打包、幂等结构化导入/L1 Markdown 导出、情景时间线/会话摘要/衰减预测、声明式策略/保留配额/密钥卫生、可验证多智能体交接包、本地 Web 工作台、可解释召回调试、受保护记忆暂存审阅、只读多库联邦召回、确定性记忆监视告警、声明溯源/主张接地与零依赖离线同步包等表征测试。全量 **1041** 项（分文件表见仓库维护文档 `ACCEPTANCE-DRAFT.md`）。

跨平台统一一门闸（支持 Windows / macOS / Linux，无需 Bash）：

```bash
python scripts/verify_all.py --require-types --packaging
```

POSIX 一门闸：

```bash
bash scripts/check_morning.sh
```

<details>
<summary><strong>展开：底层通用分层记忆引擎与开发者参考（CLI / MCP / 图谱 / 审计 / 备份运维）</strong></summary>

## 命令行概览

`Access` 必须由可信操作者通过参数构造，不要把客户端传来的权限对象直接反序列化进来。

```bash
layered-memory --db memory.db --owner u --session s --project p record \
  --question meal --answer '猪脚饭' --source-key meal \
  --summary '猪脚饭' --field address=新港西路

layered-memory --db memory.db --owner u --session s --project p search 猪脚饭
layered-memory --db memory.db --owner u --session s --project p confirm <memory-id> \
  --version 1 --field address --fields-only
layered-memory --db memory.db --owner u --session s --project p forget <memory-id>
layered-memory --db memory.db --owner u --session s --project p forget <memory-id> --erase-text
layered-memory --db memory.db --owner u --session s --project p decay
layered-memory --db memory.db --owner u --session s --project p decay --only-project p
layered-memory --db memory.db --owner u --session s --project p session
```

CLI 子命令：`version`、`doctor`、`snapshot`（含 `create` / `verify` / `restore` / `diff`）、`record`、`search`、`link`、`unlink`、`neighbors`、`graph-recall`、`pack`、`federated-recall`、`federated-pack`、`consolidate`（含 `plan` / `apply`）、`ingest`、`export-md`、`export-sync`、`import-sync`、`timeline`、`digest`、`policy`（含 `check` / `scan`）、`handoff`（含 `export` / `verify` / `import`）、`explain-recall`、`why-not`、`ground-claim`、`provenance`、`propose`、`proposals`、`review-proposal`、`watch-add`、`watch-list`、`watch-remove`、`watch-check`、`confirm`、`permanent-read`、`forget`、`decay`、`catalog`、`open-details`、`read-fields`、`attest`、`adopt`、`erase-point`、`classify`、`append`、`audit`（含 `list` / `verify` / `export`）、`session`、`correct-detail`、`correct-summary`、`import`、`export`。

`--perm` 可重复指定权限；省略时使用本地完整操作者权限集。`decay` 默认对该 owner 名下**所有** project/session 执行，需要 `memory:decay_owner`（旧名 `memory:decay` 无效）。也可 `python -m layered_memory ...`。

```bash
layered-memory version          # 不需要 --db/--owner/--session
layered-memory -V
```

退出码：**0** 成功；**1** 目标未命中或操作未生效；**2** 参数/权限错误或无法打开数据库。

### 记忆图谱与有界多跳召回

`src/layered_memory/graph.py` 在同一 SQLite 库中维护 companion 表 `memory_links`，不改 Schema v4 或 `service.py`。关系类型仅允许 `supports`、`contradicts`、`supersedes`、`relates_to`、`derived_from`。链接两端必须对当前 `Access` 可见；跨 owner、过期、遗忘或不可见作用域一律拒绝，且不泄露外部 ID 是否存在。`graph-recall` 先走公开 `search`，再沿可见边扩展最多 2 跳，分数按 `seed_score * weight * decay_factor**hop` 衰减，并保留 L1 摘要剥离。

```bash
layered-memory --db memory.db --owner u --session s --project p link \
  --src <id-a> --dst <id-b> --relation supports
layered-memory --db memory.db --owner u --session s --project p neighbors <id-a>
layered-memory --db memory.db --owner u --session s --project p graph-recall 猪脚饭 --hops 1
```

本地控制台提供 `POST /api/graph/link`、`POST /api/graph/unlink`、`GET /api/graph/neighbors`、`GET /api/graph/recall`（需操作者令牌与同源校验）。MCP 工具为 `memory_link`、`memory_unlink`、`memory_neighbors`、`memory_graph_recall`；`--read-only` 拒绝写工具，客户端不能覆盖 `owner` / permissions / `now`。`doctor` 仅在图谱表已存在时报告边数与孤儿边数，不打印记忆正文或 note。

### 防篡改审计日志与合规导出

`src/layered_memory/audit.py` 在同一 SQLite 库中维护 companion 表 `memory_audit_log`，不改 Schema v4 或 `service.py`。每条事件用 SHA-256 哈希链衔接（创世哈希为 64 个 `0`），写入使用 `BEGIN IMMEDIATE`，避免并发追加分叉。`detail_json` 只接受有界元数据（计数、关系、原因码、`dry_run`、状态等），拒绝记忆正文、字段值、note 与密钥。查询与导出严格按 `--owner` 隔离。

```bash
layered-memory --db memory.db --owner u --session s --project p audit list
layered-memory --db memory.db --owner u --session s --project p audit verify
layered-memory --db memory.db --owner u --session s --project p audit export --out audit.jsonl
```

既有 `audit --memory-id` 仍是 owner 级原始只读视图。本地控制台提供 `GET /api/audit/events`、`GET /api/audit/verify`、`GET /api/audit/export`（需操作者令牌与同源校验）。MCP 只读工具为 `memory_audit_events`，资源为 `memory://audit`；写工具与 `--read-only` 拒绝会记入审计，且不记录正文。`doctor` 仅在审计表已存在时校验哈希链，报告只含 `checked` 与 `first_broken_seq`。

### 数据库健康检查（doctor）

`layered-memory doctor` 对现有 SQLite 库做只读诊断：完整性、schema/索引、WAL 与旁路文件、以及不含正文的积压计数。默认人类可读输出；`--json` 输出机器可读报告。`--deep` 使用 `PRAGMA integrity_check`。`--strict` 把 `warn` 视为失败。报告不含记忆正文、字段值、StudyLedger `reflection` 或凭据。

```bash
layered-memory doctor --db memory.db
layered-memory doctor --db memory.db --owner u --deep --json
```

退出码：`ok` 为 0；`warn` 默认为 0，`--strict` 时为 1；`error`（库缺失、无法打开或损坏）为 2。本地控制台提供 `GET /api/health/doctor`（需操作者令牌，可选 `?deep=1`）。MCP 只读资源为 `memory://health`。

### 确定性 token 预算上下文打包

`src/layered_memory/packer.py` 把当前 `Access` 可见的摘要装进不超过 `budget_tokens` 的提示词。估算器是纯 Python、确定性的：空白为 0，非空至少 1 个 token；CJK 一字一 token，其余非空白字符按每 4 字 1 token 向上取整。打包只读，不写库，也不创建 `memory_links` 或 `memory_audit_log`。默认只输出摘要，不返回 L2 字段值或密钥；检索 L1 命中保持摘要剥离。可选 `--include-graph` 沿可见边扩展；若存在 `supersedes` 边，被更新候选默认抑制且不改图谱。

```bash
layered-memory --db memory.db --owner u --session s --project p pack \
  --query '猪脚饭' --budget-tokens 800 --format markdown
layered-memory --db memory.db --owner u --session s --project p pack \
  --query '猪脚饭' --format xml --json
```

不带 `--json` 时，stdout 直接打印 `rendered`，便于管道送入提示词。本地控制台提供需鉴权的只读 `POST /api/pack`（校验 `budget_tokens` / `format` / `max_hops`，JSON `allow_nan=False`）。MCP 只读工具为 `memory_pack_context`；`--read-only` 下仍可用，客户端不能覆盖 `owner` / permissions / `now`。

### 确定性去重、冲突检测与受保护整合

`src/layered_memory/consolidate.py` 对当前 `Access` 可见的活跃记忆做只读规划：CJK 用字 unigram/bigram、英文用小写词，计算 Jaccard 与 TF cosine 的确定性相似度；在同一 `(owner, scope, project, session)` 内按阈值聚类近重复，并按确认状态、证据数、更新时间与 id 选出规范赢家。冲突来自可见的 `contradicts` 边，以及同 key/topic 的值冲突或否定极性冲突。计划只返回 id、分数、原因码与计数，不含 L2 正文或密钥。`consolidate apply` 默认 dry-run，不创建 `memory_links` 或 `memory_audit_log`；`--execute` 才写入 `supersedes` 边，可选 `--forget-duplicates`，并追加一条仅含计数的 `consolidate` 审计事件。

```bash
layered-memory --db memory.db --owner u --session s --project p consolidate plan --threshold 0.75 --limit 50
layered-memory --db memory.db --owner u --session s --project p consolidate apply
layered-memory --db memory.db --owner u --session s --project p consolidate apply --execute
```

本地控制台提供只读 `GET /api/consolidate/plan` 与需鉴权的 `POST /api/consolidate/apply`（默认 `dry_run: true`，JSON `allow_nan=False`）。MCP 工具为只读 `memory_consolidate_plan` 与 `memory_consolidate_apply`；后者默认 dry-run，`--read-only` 拒绝执行并记拒绝审计，客户端不能覆盖 `owner` / permissions / `now`。

### 幂等结构化导入与 L1 Markdown 导出

`src/layered_memory/ingest.py` 解析 Markdown 或 JSONL 为规范化候选，默认 dry-run：不写库，也不创建 `memory_links` 或 `memory_audit_log`。Markdown 把 `##` / `###` 标题当作可选主题，把 `- ` / `* ` 条目（及随后的 `key: value` 行）收成摘要；跳过空行、代码围栏与空条目。JSONL 每行一个对象，要求非空 `summary`，坏行记入 `errors` 而不中断整批。重复检测使用规范化 key 或摘要指纹，因此同一输入重跑是幂等的。`--execute` 才写入，并把每条新记忆绑定到当前 `Access` 的 owner / project / session，同时追加一条只含计数的 `ingest` 审计事件。`export-md` 只读导出当前可见 L1 摘要，按 scope 分组并稳定排序，不含 L2 字段值。

```bash
layered-memory --db memory.db --owner u --session s --project p ingest \
  --input MEMORY.md --format markdown
layered-memory --db memory.db --owner u --session s --project p ingest \
  --input MEMORY.md --format markdown --execute
layered-memory --db memory.db --owner u --session s --project p export-md --limit 200
```

本地控制台提供需鉴权的 `POST /api/ingest`（只接受内联 `content` + `format`，拒绝服务器路径；默认 `dry_run: true`）与只读 `GET /api/export/markdown`（默认 `text/markdown; charset=utf-8`，`?json=1` 时返回 JSON）。MCP 工具为 `memory_ingest_text`（仅内联 content，默认 dry-run；`dry_run=false` 时 `--read-only` 拒绝并记审计）与只读 `memory_export_markdown`（`--read-only` 下可用）。客户端不能覆盖 `owner` / permissions / `now`。

### 情景时间线、会话摘要与衰减预测

`src/layered_memory/timeline.py` 对当前 `Access` 可见的记忆做只读扫描：不写库，也不创建 `memory_links` 或 `memory_audit_log`。`timeline` 把可见记忆按 UTC 日（`YYYY-MM-DD`）或 ISO 周（`YYYY-Www`）分桶，给出 scope/status 计数与 L1 预览（id、key、scope、status、时间戳、摘要），不含 L2 字段值。`digest` 汇总可见计数、确定性 CJK+English 关键词、即将过期记忆、只读图谱枢纽度数，以及 owner 范围内的审计动作计数；`--json` 以外打印 Markdown。`since`/`until`/`now` 必须是有限时间戳，且拒绝 `since > until`。

```bash
layered-memory --db memory.db --owner u --session s --project p timeline --bucket day --limit 200
layered-memory --db memory.db --owner u --session s --project p digest --expiring-days 7
layered-memory --db memory.db --owner u --session s --project p digest --json
```

本地控制台提供需鉴权的只读 `GET /api/timeline` 与 `GET /api/digest`（默认 JSON，`?format=markdown` 返回 `text/markdown; charset=utf-8`，JSON `allow_nan=False`）。MCP 只读工具为 `memory_timeline` 与 `memory_digest`；`--read-only` 下仍可用，客户端不能覆盖 `owner` / permissions / `now`。

### 声明式策略、保留配额与密钥卫生

`src/layered_memory/policy.py` 对当前 `Access` 可见的记忆做只读评估：不写库，也不创建 `memory_links` 或 `memory_audit_log`。`scan_text` 用纯 Python 正则检测常见泄漏凭据，返回 `ScanMatch(rule, start, end)`，**从不**带回匹配到的原始密钥；`redact_text` 确定性替换为 `[REDACTED:<rule>]`。输入上限 1 MiB，自定义规则数量与长度有界，非法正则以 `ValueError` 拒绝。`evaluate_policy` 检查可见活跃记忆配额、分 scope 配额、未确认比例、必填 `expires_at`、最大 TTL、L1 摘要/key 中的密钥模式，以及可选的只读审计哈希链（表不存在时直接通过，且不会建表）。报告只含规则、严重级别、计数与 memory id，不含 L2 字段值或原始密钥。

```bash
layered-memory --db memory.db --owner u --session s --project p policy check --json
layered-memory --db memory.db --owner u --session s --project p policy check \
  --policy-file policy.json --fail-on warning
layered-memory --db memory.db --owner u --session s --project p policy scan \
  --text 'token example' --redact
```

本地控制台提供需鉴权的只读 `POST /api/policy/check`（只接受内联 `policy` 对象，拒绝服务器路径）与 `POST /api/policy/scan`（只接受内联 `text`，返回 `findings` + `redacted_text`，JSON `allow_nan=False`）。MCP 只读工具为 `memory_policy_check` 与 `memory_policy_scan`；`--read-only` 下仍可用，客户端不能覆盖 `owner` / permissions / `now`。

### 可验证多智能体交接包

`src/layered_memory/handoff.py` 把当前 `Access` 可见的 L1 摘要打成确定性 JSON 包（`schema: layered-memory.handoff.v1`）。导出只读：不写库，也不创建 `memory_links` 或 `memory_audit_log`；跨 owner / project / session、过期与遗忘记忆一律排除，且永不导出 L2 字段或证据正文。可选 `--query` / `--scope`，并用 `packer.estimate_tokens` 限制在 `--budget-tokens` 内；若存在 `supersedes` 边，被更新记忆默认抑制。默认对摘要与 note 调用 `policy.redact_text()`，避免凭据跨智能体泄漏。包内只包含两端都入选的内部图谱边，并用规范化 SHA-256 `integrity_sha256` 校验。`handoff verify` 拒绝篡改、坏 schema、NaN/Inf、NUL 与超过 1 MiB 的载荷。`handoff import` 先验包，默认 dry-run；`--execute` 才按调用方 `Access` 写入，按内容指纹幂等跳过重复，可选重建内部边，并追加一条只含计数的 `handoff_import` 审计事件。

```bash
layered-memory --db memory.db --owner u --session s --project p handoff export \
  --budget-tokens 4000 --title agent-a --output packet.json --json
layered-memory handoff verify --input packet.json --json
layered-memory --db dest.db --owner v --session s2 --project p2 handoff import \
  --input packet.json
layered-memory --db dest.db --owner v --session s2 --project p2 handoff import \
  --input packet.json --execute
```

本地控制台提供需鉴权的只读 `POST /api/handoff/export` 与 `POST /api/handoff/verify`（只接受内联 packet，JSON `allow_nan=False`），以及 `POST /api/handoff/import`（默认 `dry_run: true`；`dry_run: false` 需要写权限；拒绝服务器路径）。MCP 工具为只读 `memory_handoff_export` / `memory_handoff_verify`，以及 `memory_handoff_import`（默认 dry-run；`dry_run=false` 时 `--read-only` 拒绝）。客户端不能覆盖 `owner` / permissions / `now`。

### 受保护记忆暂存、变更提案与批量审阅

`src/layered_memory/staging.py` 把 create / correct_summary / forget / link 变更先写入旁路表 `memory_proposals`，审阅通过后才落到活记忆。表仅在 `propose` 或执行审阅时懒创建；`list_proposals` / `get_proposal` / `doctor` / dry-run 审阅在表不存在时返回空结果且零写入。提案对文本字段跑只读 `policy.scan_text`，卫生报告只保留规则 ID 与计数，不回显原始密钥。相同 pending 指纹幂等去重。`review_proposal` 默认 `dry_run=True`；批准时若有密钥/PII 命中且未显式 `allow_secrets`，以结构化错误拒绝。执行批准会原子应用 `remember` / `correct_summary` / `forget` / `graph.link`，并写只含元数据的审计事件。

```bash
layered-memory --db memory.db --owner u --session s --project p propose \
  --action create --kind fact --summary '猪脚饭' --json
layered-memory --db memory.db --owner u --session s --project p proposals --json
layered-memory --db memory.db --owner u --session s --project p review-proposal \
  --proposal-id <id> --decision approve --json
layered-memory --db memory.db --owner u --session s --project p review-proposal \
  --proposal-id <id> --decision approve --execute --json
```

本地控制台提供需鉴权的只读 `GET /api/staging/proposals`、`POST /api/staging/propose` 与 `POST /api/staging/review`（默认 dry-run；JSON `allow_nan=False`）。`--read-only` 拒绝 propose 与执行审阅（403）。MCP 工具为只读 `memory_list_proposals`、写工具 `memory_propose`，以及默认 dry-run 的 `memory_review_proposal`（`dry_run=false` 时 `--read-only` 拒绝）。客户端不能覆盖 `owner` / permissions / `now`。`doctor` 在表不存在时报告 pending=0 且不建表。

### 只读多库联邦召回与打包

`src/layered_memory/federation.py` 以只读方式打开主库与预注册副库（SQLite `mode=ro`），缺失文件永不创建。`federated-recall` 支持 `rrf` / `weighted` 融合、确定性并列打破与跨源近重复折叠；`federated-pack` 复用 token 估算并保证 `used_tokens <= budget_tokens`，每条结果带来源别名。Web/MCP 只接受启动时 `--federated-source alias=path[:weight]` 注册的别名，拒绝原始路径且响应不回显主机路径。

```bash
layered-memory --db memory.db --owner u --session s --project p federated-recall \
  --query '猪脚饭' --source archive=/data/archive.db:1.5 --json
layered-memory --db memory.db --owner u --session s --project p federated-pack \
  --query '猪脚饭' --source archive=/data/archive.db --budget-tokens 800 --format markdown
```

本地控制台提供需鉴权的只读 `GET /api/federation/sources`、`GET /api/federation/recall` 与 `POST /api/federation/pack`。MCP 工具为只读 `memory_federated_sources` / `memory_federated_recall` / `memory_federated_pack`（`--read-only` 可用）。客户端不能覆盖 `owner` / permissions / `now`，也不能传入原始路径。

### 确定性记忆监视列表与主动告警

`src/layered_memory/watch.py` 把命名监视规则写入旁路表 `memory_watches`。表仅在 `add_watch` / `remove_watch` 时懒创建；`list_watches` / `evaluate_watches` / `doctor` 在表不存在时返回空结果且零写入。规则类型为 `query_match`、`expiring_soon`、`unconfirmed_ratio`、`pending_proposals`、`secret_hygiene`。评估严格按调用方 `(owner, project, session)` 读取 L1，不泄露 L2、跨作用域、过期或遗忘内容；密钥卫生只报告计数与规则 ID。同一作用域内按 `name` 幂等 upsert，重复添加返回 `updated: true`。

```bash
layered-memory --db memory.db --owner u --session s --project p watch-add \
  --name meal-query --rule-type query_match --query '猪脚饭' --severity warning
layered-memory --db memory.db --owner u --session s --project p watch-check --json
```

本地控制台提供需鉴权的 `GET /api/watches`、`POST /api/watches`、`POST /api/watches/remove`、`DELETE /api/watches` 与只读 `GET /api/watches/evaluate`。`--read-only` 拒绝添加与删除（403）。MCP 工具为只读 `memory_list_watches` / `memory_evaluate_watches`，以及写工具 `memory_add_watch` / `memory_remove_watch`。客户端不能覆盖 `owner` / permissions / `now`。`doctor` 在表不存在时报告 enabled/total=0 且不建表。

### 确定性记忆溯源与主张接地

`src/layered_memory/grounding.py` 对当前 `Access` 可见的活跃 L1 记忆做只读主张核对与单条溯源：不写库，也不创建 `memory_links` 或 `memory_audit_log`。`ground-claim` 可用 `--claim` 或把 `--text` 按中英文句读切开；判定为 `supported` / `weakly_supported` / `contradicted` / `ungrounded`，并返回匹配词、缺失词、结构化原因码与 L1 引用。否定极性（`not`/`never`/`disabled`/`不是`/`禁止` 等）以及共享主题上的数字/版本/端口/日期冲突会记为 `contradicted`。`provenance` 对范围内记忆返回 L1 摘要、确认状态、时间戳、证据计数与类型、已有图谱边与审计计数；缺失、遗忘、过期或越权 id 只返回 `found: false`。

```bash
layered-memory --db memory.db --owner u --session s --project p ground-claim \
  --claim '午饭选猪脚饭' --json
layered-memory --db memory.db --owner u --session s --project p provenance --id <memory-id> --json
```

本地控制台提供需鉴权的只读 `POST /api/grounding/verify` 与 `GET /api/grounding/provenance`。`GET /api/workbench/capabilities` 报告 `"grounding": true`，不增加工作台面板数。MCP 只读工具为 `memory_ground_claim` 与 `memory_provenance`；`--read-only` 下仍可用，客户端不能覆盖 `owner` / permissions / `now`。

### 零依赖离线同步包

`src/layered_memory/sync_bundle.py` 在不改 Schema v4、`service.py` 的前提下，把当前 `Access` 可见、未遗忘、未过期的 L1 记忆导出为确定性 JSON 信封（`format_version: 1`，`schema_version: 4`，`sha256` 覆盖 canonical `items`）。`export-sync` 只读，可写 `--out` 或 stdout。`import-sync` 默认 `--dry-run` 预览，把每条来件标成 `identical` / `new` / `conflict`，并标明本地是否已确认/永久。`--apply` 支持 `--conflict-policy skip|keep_local|record_as_point`，永不覆盖已确认的本地记忆；同一包二次导入写入数为 0。MCP 只读工具为 `memory_export_sync_bundle` 与 `memory_preview_sync_import`。Android standalone 通过 `mobile_runtime.export_sync_bundle` / `export_sync_bundle_json` / `preview_sync_import` / `apply_sync_import` 使用同一套 stdlib 实现。独立 APK 的 **Recall & Decay** 页用系统文件选择器（`ACTION_CREATE_DOCUMENT` / `ACTION_OPEN_DOCUMENT`）导出或打开同步包：导出写入 Python 生成的原始 JSON 文本，避免 `org.json` 把 `1798565094.0` 改写成 `1798565094` 后触发 SHA-256 失败。导入先做只读预览（new / identical / conflict），冲突策略默认 `skip`，用户确认后才写入。读取按 1 MiB 上限流式进行，拒绝非法 UTF-8 与被篡改的包。

StudyLedger 工作台提供 token 保护的 `POST /api/study/sync/export`、`POST /api/study/sync/preview` 与 `POST /api/study/sync/apply`（同样走 CSRF + Origin / `Sec-Fetch-Site` 守卫）。导出与预览只读；预览返回 `{counts: {new, identical, conflict}, items}`；导入校验 SHA-256 与 `conflict_policy`（`skip` / `keep_local` / `record_as_point`），永不覆盖已确认/永久的本地记忆。账本页提供「手机↔电脑离线同步包（Sync Bundle）」面板：一键导出 `.json`、只读预览差异、选择冲突策略后幂等导入。导出接口额外返回 `bundle_json`（Python `dump_sync_bundle` 原文）；面板下载与导入都走这段原文，预览/导入把 JSON 字符串交给后端解析，避免浏览器 `JSON.parse`/`JSON.stringify` 改写整数浮点时间戳。对象形态的旧调用方仍可用。导入内容、课程或新文件变化时会作废当前预览；切换课程会清空同步状态；选文件前先检查体积上限；请求进行中禁止重复提交。若 pretty-print 后超过 1 MiB，导出回退为紧凑 JSON，保证仍可再导入。

StudyLedger 工作台提供同样只读的 `POST /api/study/ground-claim`（`X-LM-Operator-Token` + CSRF + Origin / `Sec-Fetch-Site` 守卫），以及检索页上的「声明核验（Grounding）」卡片。换课会清空旧核验结果；空声明或超过 2000 字的输入会在提交前被拒绝；请求进行中不能重复提交。响应经 StudyLedger 脱敏，不返回 `reflection`。桌面与 Android 独立 APK 均可粘贴笔记或勘误声明，查看 `supported` / `weakly_supported` / `contradicted` / `ungrounded` 与 L1 证据摘录。可选 MCP 桥在 `--enable-study` 下提供只读 `study_verify_claim`（`claim` 或 `text`，`limit` 1..20），课程作用域由启动参数绑定。核心操作延迟可用 `PYTHONPATH=src python3 scripts/bench_core_ops.py --counts 100,500 --json` 在隔离临时库上实测。

### Android 伴侣与 APK

可选 `android/` 目录提供无 Gradle 的调试 APK（`com.layeredmemory.app`，minSdk 24 / targetSdk 33）。`bash android/build_apk.sh` 使用本机 Android SDK 33 的 `aapt2` / `javac` / `d8` / `zipalign` / `apksigner` 生成 `android/out/layered-memory-debug.apk`。应用包含工作台 WebView、原生快速记录/检索、离线 SQLite 队列（pending/synced 计数、Inspect pending、Clear synced、Retry failed）与 **Sync to Server**，以及 `ACTION_SEND` 文本分享入口。连接配置会持久化服务器 URL 与操作者令牌，并可一键切换 `127.0.0.1`（ADB reverse / Termux）、`10.0.2.2`（模拟器）与自定义 LAN IP。`.github/workflows/android-apk.yml` 可在 GitHub Actions 下载最新调试 APK。详见 [`android/README.md`](android/README.md)。

可选 `android-standalone/` 目录提供 Gradle + Chaquopy 独立离线 APK（`com.layeredmemory.standalone`，minSdk 24 / targetSdk 34，ABI `arm64-v8a` + `x86_64`）。它把仓库 `src/layered_memory/` 真引擎打进 APK，在手机内部存储创建 Schema v4 数据库，并在本机 loopback 启动 `layered-memory-web`，无需电脑或 `adb reverse`。`ACTION_SEND` 仍写入 Capture，也可一键送入 StudyLedger 草稿；**Verify Claim (Grounding)** 在本机只读核对主张。**Recall & Decay** 可用系统文件选择器离线导出或打开同步包，预览差异并在确认后导入。详见 [`android-standalone/README.md`](android-standalone/README.md)。

在独立版的 **Recall & Decay → Export encrypted backup** 中输入并确认口令，再用系统文件选择器保存 `.lmb`。备份覆盖所有用户，含已配对的 StudyLedger 学习记录。应用会回读文件，确认保存完整。请单独保管口令，丢失后无法重置。桌面端在仓库根目录运行以下命令，用实际文件名替换 `phone.lmb`，恢复目录须尚不存在。

```bash
python -m pip install ".[backup]"
layered-memory-backup verify phone.lmb --encrypt
layered-memory-backup restore phone.lmb --encrypt --to recovered-phone
```

旧版独立 APK 生成的同名后缀文件可能是明文单库快照。请按[旧快照说明](android-standalone/README.md#legacy-snapshots)处理。独立版暂未提供在手机上覆盖还原的操作。

### 本地 Web 工作台

可选 `layered-memory-web` 单页控制台在保留原有 remember / recall / confirm / forget / scopes / search 验收功能的同时，提供 10 个离线工作台标签页：Overview & Health（`GET /api/health/doctor`、`GET /api/audit/verify`）、Context Packer（`POST /api/pack`）、Timeline & Digest（`GET /api/timeline`、`GET /api/digest`）、Policy & Secret Scan（`POST /api/policy/check`、`POST /api/policy/scan`）、Graph & Consolidate（`GET /api/graph/recall`、`GET /api/graph/neighbors`、只读 `GET /api/consolidate/plan`）、Handoff & Export（`POST /api/handoff/export`、`POST /api/handoff/verify`、`GET /api/export/markdown`）、Explain / Why-Not（`GET /api/recall/explain`、`GET /api/recall/why-not`）、Staging Review Queue（`GET /api/staging/proposals`、`POST /api/staging/propose`、默认 dry-run 的 `POST /api/staging/review`）、Federation（`GET /api/federation/sources`、`GET /api/federation/recall`、`POST /api/federation/pack`）、Watchlist & Alerts（`GET /api/watches`、`POST /api/watches`、`POST /api/watches/remove`、`DELETE /api/watches`、`GET /api/watches/evaluate`）。`--read-only` 时隐藏提案提交、执行审阅与监视增删，仍可列出与 dry-run 预演。页面零 CDN / 外部字体 / 外部脚本，动态内容经 `textContent` / `document.createElement` 渲染。只读 `GET /api/workbench/capabilities` 需操作者令牌，不访问数据库，JSON `allow_nan=False`，返回 10 个模块、路由清单、服务器 `read_only` 模式与已注册 `federated_sources` 计数。

### 可验证快照包与原子恢复

`src/layered_memory/snapshots.py` 用 SQLite Online Backup API 生成一致的时间点副本，再打包为只含 `manifest.json` 与 `memory.sqlite` 的 `.tar.gz`。清单只保存哈希、大小、companion 表、审计链头和隐私安全计数，不含记忆正文、摘要、note 或密钥。校验会拒绝路径穿越、符号链接、多余成员和超大成员；恢复前必须先通过校验，并可用 `--overwrite` 覆盖已有库（默认先做 `<db>.pre-restore.<ts>.sqlite` 在线备份）。

```bash
layered-memory snapshot create --db memory.db --out memory.tar.gz --label before-decay
layered-memory snapshot verify --bundle memory.tar.gz
layered-memory snapshot restore --bundle memory.tar.gz --db restored.db
layered-memory snapshot diff --a before.tar.gz --b after.tar.gz
```

本地控制台提供 `GET /api/snapshots`、`POST /api/snapshots/create`、`POST /api/snapshots/verify`（需操作者令牌与同源校验）。包名不得含路径分隔符或 `..`，且只能落在服务器配置的 `snapshots_dir`（默认 `<db_parent>/snapshots`）。MCP 只读资源为 `memory://snapshot-readiness`，报告库大小、WAL 状态、companion 表与审计链头，不暴露任意路径。

单库 `snapshot` 使用明文归档，仅保留主库。恢复学迹数据时需要同一次联合提交的旁路库。建议使用下方双库备份命令。

### 备份与衰减预演

主库与学迹旁路库可以在线一起备份。安装加密扩展后，使用 `--encrypt` 安全输入口令。归档包含所有用户的私密数据，包括已隐藏的对话。请把口令与归档分开保管。

```bash
python -m pip install -e '.[backup]'
layered-memory-backup create --db memory.db -o before.lmb --encrypt
layered-memory-backup verify before.lmb --encrypt
layered-memory --db memory.db --owner u --session s decay --only-project p --dry-run
```

自动化任务可改用 `--password-file /secure/backup.key` 或 `--password-file -`。为兼容旧脚本，`create` 省略两种口令选项时仍创建明文归档并提示警告。要求加密时，缺少依赖、口令错误或认证失败都会中止操作。

学迹采集、纠错、复习、遗忘及导入在一个 SQLite 事务中提交。双库的提交标记不一致时，工具会拒绝混用两份数据。可运行 `layered-memory doctor --db memory.db --json` 检查默认旁路库。

核对操作列表后，用返回的 `now` 和 `plan_id`，保持范围不变，执行 `--now "$at" decay --only-project p --expect-plan "$plan"`。计划发生变化时整次拒绝。两套本地 Web 界面也支持预演、取消和确认。

**恢复前核对删除与权限变化。** 当现用库仍可读取时，先对比两份数据库。预检只返回汇总数量和风险项。核对差异后，将报告中的 `plan_id` 赋给 `approved` 再执行恢复。

```bash
layered-memory-backup plan before.lmb --against memory.db --encrypt --fail-on-risk
layered-memory-backup restore before.lmb --to recovered --encrypt \
  --against memory.db --expect-plan "$approved"
```

两步之间数据发生变化，或者恢复会带回已遗忘的内容时，工具会拒绝发布。恢复只写入新目录。现用库已丢失时可使用 `restore before.lmb --to recovered --encrypt`，此时只能验证归档本身。

使用 `layered-memory-backup rekey before.lmb --encrypt -o rotated.lmb` 轮换口令。为旧明文归档加密时省略 `--encrypt`，新归档始终使用加密。原归档保持不变。详见[备份、恢复与衰减操作手册](docs/OPERATIONS.md)。

### 自动备份与旧归档清理

```bash
# 到期时创建并回读验证加密备份。可交给定时任务反复运行，或加 --watch 在前台持续运行。
layered-memory-backup auto --db memory.db --dir backups --password-file /secure/backup.key
# 只预览保留原因、删除候选和候选总字节数。
layered-memory-backup prune --dir backups --password-file /secure/backup.key
```

默认每 24 小时备份一次，保留最近 7 份、最近 7 个有备份的日、4 个周和 6 个月各自的最新一份，以及不足 24 小时的全部备份。按 UTC 计算，取并集。默认不删除。手动执行 `prune` 要求同时提供 `--execute --expect-plan <plan_id>`。也可显式使用 `auto --prune`，在新备份成功后自动清理。手工旧归档需用 `retire` 核验加密替代件。详见[调度、保留和清理指南](docs/OPERATIONS.md#自动备份与保留策略)。

### 选择自动备份恢复点

```bash
layered-memory-backup points --dir backups --password-file /secure/backup.key --limit 5
layered-memory-backup recover --dir backups --password-file /secure/backup.key \
  --against memory.db --to recovered
```

`points` 逐份验证列出的归档，保留缺失或损坏的记录。`recover` 默认预演恢复最新登记点。也可用 `--point-id` 指定一份，或用 `--at-or-before` 选择指定时刻及以前的最新一份。选中点无法验证时停止。核对报告后以相同参数加上 `--execute --expect-plan '<顶层 plan_id>'`，只会发布到新目录。详见[选择和恢复托管备份](docs/OPERATIONS.md#选择和恢复托管备份)。

### 备份健康检查、恢复演练与告警

```bash
# 每份新备份都在私有临时目录执行一次真实恢复，演练通过后才允许自动清理
layered-memory-backup auto --db memory.db --dir backups --password-file /secure/backup.key \
  --watch --drill --prune --alert-dir alerts

# 在另一项定时任务中独立检查，备份进程停止后也能发现过期
layered-memory-backup health --dir backups --password-file /secure/backup.key \
  --max-age-hours 30 --require-drill --alert-dir alerts
```

`health` 会逐份验证归档，发现异常输出 JSON 并返回 1。可通过 `--min-copies`、`--min-free-mib` 和 `--require-study` 增加要求。用 `drill --dir backups --password-file /secure/backup.key` 强制重做最新归档的恢复演练，包含双库读写和回滚验证。告警默认写到标准错误，示例同时保存本地事件。外部投递仅在指定 `--alert-webhook-file` 时开启。详见[监控与演练指南](docs/OPERATIONS.md#健康检查恢复演练与失败告警)。

### 持续监控与恢复通知

```bash
layered-memory-backup monitor --dir backups --state-dir monitor-state \
  --password-file /secure/backup.key --alert-dir notices --require-drill --watch
layered-memory-backup monitor-status --state-dir monitor-state
```

第一条命令在前台每小时检查一次，第二条可在另一终端查看上次结果和待投递通知。用定时任务时省略 `--watch`。默认连续两次异常才告警，持续故障每 24 小时提醒一次，连续两次正常后通知恢复。各通道独立重试，跨进程保留状态。请使用独立的私有状态目录。详见[持续监控与恢复通知](docs/OPERATIONS.md#持续监控与恢复通知)。

建议用独立任务检查巡检是否按时运行。以下命令在上次巡检已超过 90 分钟或最老的待发通知已超过 120 分钟时返回 1。加 `--fail-on-error` 可让故障或任何积压也返回 1，加 `--format prometheus` 可导出指标。

```bash
layered-memory-backup monitor-status --state-dir monitor-state \
  --max-check-age-minutes 90 --max-pending-age-minutes 120 --lock-wait-seconds 10
layered-memory-backup monitor-retry --dir backups --state-dir monitor-state \
  --alert-dir notices --require-drill
```

第二条命令只预览积压。核对目标后加 `--execute` 即可按原顺序补发，无需备份口令。详见[超时检查与补发](docs/OPERATIONS.md#超时检查与补发)。

### 批量导入与预演

下面的例子先预演两条操作，再一起提交。预演执行真实的权限、版本与字段校验，使用临时 SQLite 快照，结束后删除快照。目标库尚不存在时，预演不会创建它。

```bash
cat > lunch.jsonl <<'JSONL'
{"op":"record","source_key":"lunch-1","question":"午饭","answer":"猪脚饭","summary":"午饭选猪脚饭","alias":"meal"}
{"op":"confirm","memory_id":"$meal_memory_id","version":"$meal_version"}
JSONL
layered-memory --db memory.db --owner u --session s import lunch.jsonl --dry-run --continue-on-error
layered-memory --db memory.db --owner u --session s import lunch.jsonl --atomic
layered-memory --db memory.db --owner u --session s export --all-owner -o visible.jsonl
```

| 模式 | 提交行为 |
| --- | --- |
| 默认逐行 | 遇错停止，保留已完成的行。单条 `record` 的摘要处理抛出异常时，同一行新建的观测点也回滚。 |
| `--atomic` | 整批一起提交。任一行出错、版本未命中、准入被拒或写操作返回失败时全部回滚。 |
| `--dry-run` | 按整批模式校验，始终回滚。预演产生的 ID 只在本次预演中有效。 |

三种模式都可加 `--continue-on-error` 收集后续错误。输出中的 `errors` 是错误行数，`ok` 是未报错的行数。请用 `rolled_back` 和 `applied` 判断是否提交，回滚时 `applied` 为 0。空行和以 `#` 开头的注释不计入结果，错误行号对应源文件。导出的 JSONL 是可见内容快照；导入要求每行有 `op` 的操作脚本。

本地控制台在“底层 SQLite 审计与 JSONL 批处理”页提供相同的三种操作。Python 调用见 [事务与导入约定](DESIGN.md#事务与导入约定)。

### 票据与修正（要点）

- 详情票在进程内存，5 秒（`time.monotonic`）过期，绑定 location，不写库；查找时删除当前过期票，签发时清理积压的过期票。跨进程请用 `read-fields` 或同进程 `session`；`--token=值`（票可能以 `-` 开头）。
- `correct-summary` / `attest` 在摘要设了 `permission` 时必须持有该权限；省略 `--observed-at` 时**保留**已有 `observed`。
- `confirm` 拒绝已过期字段。`expires` 仍压过已钉住的 `permanent`（衰减可清）。
- 按 ID 或 `--all-owner` 导出时直接调用 `get_memory`，指定 `--query` 时仅检索一次，保留 L1 摘要隐藏规则。有效选择器无匹配时输出为空。详情读取失败时检查每行的 `fields_error`。
- `export -o` 在目标目录中写完临时文件后再替换，拒绝写入当前数据库及其 WAL、SHM 和回滚日志，也拒绝符号链接和多硬链接文件。


## 库用法（摘录）

```python
from layered_memory import Access, Draft, MemoryService

access = Access("u", "s", "p", frozenset({
    "conversation:write", "memory:write", "memory:forget", "conversation:erase",
}))
svc = MemoryService("memory.db")
point = svc.record_point(access, "meal", "猪脚饭", source_key="meal")
adm = svc.consolidate(access, point, Draft("猪脚饭", "meal"), admission_score=1)
hit = svc.get_memory(access, adm.memory_id)  # level == "ID" when summary-live
svc.forget_memory(access, adm.memory_id)  # default leaves point text
# svc.forget_memory(access, adm.memory_id, erase_text=True)  # needs conversation:erase
```

## 关键语义（详见 DESIGN.md / PRINCIPLES.md）

- 证据挂在 `summary_revision` 上。改字段、字段过期、确认不作废证据；`correct_summary` 会。
- 未确认、带更新证据的事实可以赢过已确认的旧事实。
- 遗忘默认隐藏并 tombstone，**不**擦 point 文案；`--erase-text` 可选清空。
- 衰减时钟从摄入 `started` 起算，不是 `valid_from`。
- 检索 L3/L2/L1；**L1 的 `Hit.summary` 为 `null`**。`append` 在 `started+75d` 起失败，摘要约可搜到 90d。
- 默认非 WAL；可在库外 `PRAGMA journal_mode=WAL`。

## 持续集成

GitHub Actions：[`.github/workflows/ci.yml`](.github/workflows/ci.yml) 在 Python 3.10–3.13 上跑 `scripts/ci.sh`（upstream 基线 SHA 检查 + unittest + `py_compile`）。3.12 额外跑 mypy、shellcheck、`examples/run_all.sh` 与 `scripts/check_packaging.sh`。**不**依赖作者机上的 morning snapshot 路径。

本地等价：

```bash
./scripts/ci.sh
RUN_EXAMPLES=1 RUN_PACKAGING=1 ./scripts/ci.sh
RUN_TYPES=1 RUN_SHELLCHECK=1 ./scripts/ci.sh   # 可选 mypy / shellcheck
# 作者机钉扎 live service SHA（可选）：
VERIFY_SERVICE_SHA=1 ./scripts/ci.sh
```

作者机一门闸（含 snapshot 卫生）仍是 `bash scripts/check_morning.sh`。

## 检索质量基准

零第三方依赖的可复现 CJK + English 检索评测在 `scripts/eval_retrieval.py`。语料覆盖英文技术记忆、中文笔记、中英混合查询、代码标识符、分阶段衰减/确认排序，以及多 owner / 多 project 作用域隔离。默认报告 `nDCG@k`、`MRR`、`Recall@k`、`Precision@k` 与 `scope_leakage_rate`（必须为 `0.0`）。当前确定性夹具在 `--k 10` 下的回归门禁结果为：nDCG@10 **1.000000**，MRR **1.000000**，Recall@10 **1.000000**，Precision@10 **0.105556**，scope_leakage_rate **0.000000**。`Precision@k` 使用经典定义（top-k 中相关条数 / k）；多数查询只有一条相关记忆，因此 P@10 接近 0.10。该夹具是合成语料，不是线上流量分数。

```bash
PYTHONPATH=src python3 scripts/eval_retrieval.py
PYTHONPATH=src python3 scripts/eval_retrieval.py --json --k 10 --assert-thresholds
```

多进程 SQLite 压力默认保持数秒级；加重本地压力可设 `LAYERED_MEMORY_STRESS_SCALE`（上限 32）。

## 示例与覆盖率

```bash
bash examples/run_all.sh   # walkthrough + batch + footgun + optin_042 + api_optin_042
.venv/bin/coverage run --source=layered_memory -m unittest discover -s tests -q
.venv/bin/coverage report --include='*/layered_memory/service.py,*/layered_memory/batch.py,*/layered_memory/cli.py'
```

报告目录：`coverage-report/`（html 被 gitignore；`summary.txt` 可提交）。

## 仓库布局

```
upstream/                 # 基线原件（保留）
src/layered_memory/       # service / cli / batch / doctor / web / study_* / mcp_stdio / mcp_study (可选本地控制台、学迹模块与 MCP)
tests/                    # 回归 + 表征
docs/PRINCIPLES.md        # 原理说明（本文）
DESIGN.md PERMISSIONS.md
examples/ scripts/          # 含 scripts/eval_retrieval.py 检索质量基准
```

## 明确边界

核心库不内置 Web 或机器人集成（`layered_memory.web` / `layered-memory-web` 与 `layered_memory.study_web` / `layered-memory-study` 均为独立可选的本地回环附加入口，默认仅绑 `127.0.0.1` 并严格校验 `Host`/`Origin`/`Sec-Fetch-Site` 与启动令牌；`layered_memory.mcp_stdio` / `layered-memory-mcp` 为可选 MCP JSON-RPC stdio 入口。核心 `service.py` 零外部依赖且不引入 Web/MCP 耦合）。`Access` 须由可信侧构造。语义变更应先写表征测试。更多操作者威胁模型见 [SECURITY.md](SECURITY.md)。

### StudyLedger（学迹）可选学习模块（方案 B）

在不改动 `upstream/`、`service.py` 及 Schema v4 主库的前提下，通过旁路 SQLite 文件（`<db_stem>.study.db`）提供面向专业课学习周期的可选扩展（完整说明见 [docs/STUDYLEDGER.md](docs/STUDYLEDGER.md)）：

- `study_glossary.py`：课程作用域双语术语索引、可解释混合检索（保留 L1 摘要剥离）与 JSON 全量接力包；
- `study_guardrail.py`：双栏纠错（保留 `observed`）、确定性勘误证据裁决、独立 `1d/3d/7d` 护栏回忆复习、5s 票据反思字段、30–90 天衰减预测与双库物理擦除；
- `study_relay.py`：增量 Delta 接力包（SHA-256 覆盖元数据、严格 `course_id` 校验、部分失败可重试、导出游标）、防软链原子传输与 Markdown 导出；
- `study_eval.py`（`layered-memory-eval`）：可控对照评测（内置语料显式标 `synthetic_smoke`）与 SQLite `delete` vs `WAL` 规模/冷启动微基准（支持 `--device-*` 机型元数据）；
- `study_ingest.py`：无状态 OCR/ASR/LLM 协议层、隐私脱敏闸门、离线草稿抽取与 OCR 错字检测、HTTPS+SSRF 校验可选客户端及防泄密 L1–L3 苏格拉底提示；
- `study_pilot.py`（`layered-memory-pilot`）：实验三随机盐 HMAC-SHA256 脱敏试点与 48h 闭卷 A/B 统计（`p_value=None` 仅描述统计）；
- `study_web.py` + `study_ui.html`（`layered-memory-study`）：零 CDN/Node 移动端优先 PWA 工作台（`/manifest.webmanifest`、课程切换/新建、勘误并排对比、游标增量接力、纯草稿 `localStorage` 离线队列与显式部署模式徽章）。

```bash
# 可选本地验收台（独立入口，默认回环）：
layered-memory-web --ephemeral --seed-demo --open-browser
# 可选 StudyLedger（学迹）移动端优先 PWA 工作台（默认回环）：
layered-memory-study --ephemeral --seed-demo --open-browser
# 可选 StudyLedger 可控对照评测与 delete/WAL 规模基准：
layered-memory-eval --format markdown --bench-counts 50,200
# 可选 StudyLedger 实验三脱敏试点报告/冒烟：
layered-memory-pilot --smoke --format json
# 可选 MCP stdio 服务（Access 由启动参数绑定；客户端不能提权）：
layered-memory-mcp --db memory.db --owner u --session s --project p
# 只读：
layered-memory-mcp --db memory.db --owner u --session s --project p --read-only
# 可选 StudyLedger MCP 桥（默认关闭）：
layered-memory-mcp --db memory.db --owner student --session Lec08 --enable-study --course CS-OS
# 打印客户端配置后退出：
layered-memory-mcp --db memory.db --owner student --session Lec08 --enable-study --course CS-OS --print-client-config cursor
```

保留默认行为（勿随手改）：衰减时钟用 `started`；默认非 WAL；L1 `Hit.summary is None`；默认 `forget` 留文案；默认 `run_decay` 为 owner 全局。

</details>
