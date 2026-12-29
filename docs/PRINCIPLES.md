# 固定分层记忆：权限、证据与分阶段衰减的本地持久化模型

**Fixed Layered Memory: A Local Persistence Model with Permissions, Evidence, and Staged Decay**

| 项 | 内容 |
| --- | --- |
| 版本 | 0.4.2（schema v4） |
| 日期 | 2026-12-05（Asia/Shanghai） |
| 作者 | ohGGBob（实现与包装）；设计语义源自仓库内 `upstream/` 基线 |
| 实现 | `src/layered_memory/service.py` |
| 基线 | `upstream/layered_memory.py`（SHA-256 `9be6b577…`，晨间脚枪修复前） |
| 许可 | MIT |

---

## 摘要

智能体与长期对话系统需要一种**可本地审计、可权限约束、可衰减**的记忆层，而不是把所有观测永久写入无界向量库。本文给出**固定分层记忆（Layered Memory）**的原理说明：以 SQLite 文件为真源，将对话**观测点（points）**与可确认的**记忆摘要及字段（memories / fields）**分离；用作用域与可选权限字符串控制可见性；用进程内短时**票据**读非永久详情；用挂在 `summary_revision` 上的**证据（attestations）**允许未确认但更新的事实覆盖已确认旧事实；并用从摄入时刻 `started` 起算的 **30/45/60/75/90 天分阶段衰减**回收存储。0.4.1 起对若干脚枪做了语义收紧（摘要改写与作证的权限检查、省略 `observed_at` 时保留观测时间、拒绝确认已过期字段、过期票据查找时驱逐）；0.4.2 增加可选 API（`forget --erase-text`、`get_memory`、decay 的 project/session 过滤）而**不改变**默认行为。全文论断均锚定于当前实现与仓库文档（`DESIGN.md`、`PERMISSIONS.md`），不引入未实现的行为。

**关键词：** 分层记忆；权限；确认与永久；票据；证据；衰减；SQLite

---

## 1. 引言与动机

对话系统若把每一次观测都当成不可撤销的长期事实，会同时遭遇三类失败模式：

1. **隐私与权限失控**：任意调用方读到不该见的字段或摘要；
2. **冲突无法裁决**：同一事实键下新旧表述并存，缺少确认、证据与作用域规则；
3. **存储与噪声无限增长**：无衰减策略时，过期细节与已遗忘来源仍占据检索表面。

固定分层记忆的目标不是“更大的向量索引”，而是一套**封闭、可测的操作语义**：摄入与巩固分离、摘要与详情分离、确认与证据可叠加、遗忘与擦除可区分、衰减阶段可重入且幂等。实现刻意保持单文件 SQLite、无网络服务、无嵌入模型依赖，以便回归测试与操作者 CLI 能对行为做字节级表征。

本文其余部分：§2 给出相关概念与数据模型；§3 半形式化陈述不变量与关键算法；§4 说明实现要点；§5 用当前测试套件做表征性评估；§6 讨论已知限制与刻意未改的设计选择；§7 结论。

---

## 2. 相关模型与概念

### 2.1 两层对象：points 与 memories

```mermaid
flowchart LR
  subgraph intake [摄入层]
    P[points<br/>question/answer]
  end
  subgraph longterm [长期层]
    M[memories<br/>summary + fields]
    F[fields]
    A[attestations]
    AD[adopted]
  end
  P -->|membership| M
  P -->|adopted| M
  M --> F
  M --> A
  M --> AD
```

- **Point**：一次对话观测。带 `owner/session/project` 位置、`source_hash`（对 `(owner, source_key)` 指纹，全局唯一）、`question`/`answer`、`created`、`hidden`。进入 `tombstones` 的哈希禁止重放。
- **Memory**：长期记忆行。含作用域（`user` / `project` / `session`）、可选 `fact_key` / `canonical_key`、`kind`（如 `fact`、`constraint`）、`summary`、可选 `permission`、时间窗（`expires`、`valid_from`/`valid_to`）、摄入 `started`、业务观测 `observed`、确认信息、`permanent` / `forgotten`，以及三个版本计数：`version`（对外乐观锁）、`revision`（结构修订）、`summary_revision`（仅摘要文本被 `correct_summary` 改写时递增；**证据挂在此列**）。
- **Fields**：挂在 memory 上的详情键值，最多 64（含已删），`depth` 1–10，可独立 `permission` / `expires` / `permanent`。键一旦占用（含已删）不可再插入。
- **Membership / Adopted**：一个 point 至多作为一条 memory 的 membership 来源；adopted 允许把可见 point 挂到某条 memory 的某个 `revision`。遗忘时对 membership ∪ adopted 的 point 写 tombstone 并隐藏。

### 2.2 权限与 Access

`Access` 必须由可信操作者构造（CLI/`--perm`），包含 `owner`、`session`、可选 `project`，以及权限字符串的 `frozenset`。不得直接反序列化客户端权限对象。核心权限见 `PERMISSIONS.md`，摘要如下：

| 权限 | 典型用途 |
| --- | --- |
| `conversation:write` / `read` / `erase` | 写/读 point；擦除文本 |
| `memory:write` | 巩固、改摘要、确认、领养等写入前置 |
| `memory:manage_fields` | 与 write 一起管理字段 |
| `memory:confirm` | 钉永久；改已永久摘要/字段 |
| `memory:read_pinned` | 发详情票、读永久字段 |
| `memory:forget` | 逻辑遗忘 |
| `memory:decay_owner` | 对该 owner 预演或执行衰减（旧名 `memory:decay` **无效**） |
| `memory:evidence` ∧ `memory:attest` | 作证（二者缺一不可） |

赋权规则：给摘要或字段设置 `permission` 时，调用方必须**已持有**该字符串（不能下放自己没有的锁）。检索与持票打开详情**不**依赖单独的“read”权限：可见性由作用域 + `_summary_live`（含摘要 permission 与过期）决定；票是能力凭证。

### 2.3 确认、永久与过期

- `confirm_memory` 需要 `memory:write` + `memory:confirm`。可确认摘要和/或字段为 `permanent`。
- **`expires` 压过 `permanent`**：绝对过期时，即使已确认，衰减仍清空摘要或删除字段。
- 0.4.1 起：对**已经不 `_field_live`** 的字段，`confirm` 返回 `None`，不可再钉永久。

### 2.4 票据（tickets）

`field_catalog`（需 `memory:read_pinned`，摘要当时 live 且 version 匹配）签发进程内票：覆盖**非永久**、调用方可见、`depth ≤ max_depth` 的字段。票：

- 存于 `MemoryService._tickets`（带锁），**不写库**，跨进程无效；
- TTL = `time.monotonic() + 5` 秒（**不**跟随业务 `now=`）；
- 绑定 `access.location`，不绑定权限集合；打开时复核 `_summary_live` 与字段 permission；
- 5 秒内可反复打开子集键（非一次性消费）；
- 0.4.1 起：查找过期票时从 map **驱逐**（兼容行为，抑制缓慢增长）。

永久字段走 `permanent_field_catalog` / `read_permanent_details`，不靠短时票。

### 2.5 证据与冲突组

同一 `(scope, scope_ref, session_project, kind, canonical_key)` 在检索时只选出一条赢家。对事实类：

1. 若有已确认成员，先按 `(confirmed_seq, state_time, score)` 选确认赢家；
2. 若存在**未确认**、摘要可见、且带有当前 `summary_revision` 证据的成员，其 `verified_at` **严格晚于**确认赢家的 `state_time`，则证据更新方胜出；
3. 若无人确认，按“有摘要、state_time、score”挑选。

`state_time`：当前修订的 `verified_at` → `observed` → `-∞`。
因此：改字段、字段过期、确认（不加 `summary_revision`）**不作废**证据；`correct_summary`（`summary_revision + 1`）**会**脱离旧证据。

### 2.6 衰减与保留时钟

`preview_decay` 和 `run_decay` 都需要 `memory:decay_owner`。默认对该 owner **全部**未遗忘记忆执行；0.4.2 可选 `--only-project` / `--only-session`（过滤时不含 user scope；session 必须带 project）。

保留时钟从 **`started`（摄入）** 起算，**不是** `valid_from`。阶段边界（天）：

| 阶段 | 行为 |
| --- | --- |
| 30、45 | 各删 1 个非永久未删字段（depth 大优先） |
| 60 | 使已删非永久字段数达到 ⌈初始非永久数 × 0.75⌉ |
| 75 | 删尽剩余非永久字段 |
| 90 | 若未 `permanent`，清空摘要 |

另先处理绝对 `expires`。每阶段写入 `retention_jobs` 防重入。90 天后若摘要已空且无未删字段，则 `_forget`。

### 2.7 检索等级 L1 / L2 / L3

对 `_summary_live` 的非 constraint 记忆：

- `relevance(query, summary) < 0.30`：丢弃；
- `score = 0.70·relevance + 0.15·retention + 0.15`（`permanent` 时 retention = 1）；
- `score ≥ 0.65` → **L3**；`≥ 0.50` → **L2**；否则 **L1**；
- **L1 仍返回 id/version/score，但 `Hit.summary = None`**（实现行为，非权限门）。

另：`append_details` 在 `now ≥ started + 75d` 返回 `None`，而摘要检索可延续至约 90d。

### 2.8 遗忘、擦除与按 id 读取

- 默认 `forget_memory`：隐藏相关 point、写 tombstone、清空记忆键与摘要并标 `forgotten`，**保留** point 的 `question`/`answer`。
- 0.4.2：`erase_text=True` / CLI `--erase-text`（另需 `conversation:erase`）同步清空 membership/adopted 文案。
- 独立 API `erase_point_text` 亦可擦除单点。
- 0.4.2：`get_memory(access, id)` 在摘要 live 时按 id 返回 `Hit(level="ID")`；export 的 `--all-owner` 对 live 摘要不再依赖匹配 query。

---

## 3. 不变量与算法（半形式化）

下列陈述为**实现必须保持**的性质（见 `DESIGN.md` §6 与表征测试），编号与设计文档对齐并补充 0.4.1/0.4.2 收紧项。

### 3.1 身份与防重放

**(I1)** Point 主键为 `INTEGER PRIMARY KEY AUTOINCREMENT`；删除最大 id 后新 id 仍严格更大，绝不复用。
**(I2)** `source_hash ∈ tombstones` ⇒ `record_point` 失败。
**(I3)** 库身份：`PRAGMA application_id = 0x4D454D33`（ASCII 解释为 MEM3 系列），`user_version = 4`；拒绝 `:memory:` 与身份不符的文件。v3→v4 迁移时 `summary_revision` 回填为当时的 `revision`。

### 3.2 作用域与领养

**(I4)** `_scoped`：同 owner、未遗忘；project 作用域在 `access.project is None` 时不可见；`(scope_ref, session_project)` 必须匹配当前 access。
**(I5)** 遗忘记忆 A（若 A 领养了 B 的来源 point）会隐藏并 tombstone 该 point，但不得删除 B 的 membership，也不得删除 B 的摘要。
**(I6)** 相同 `canonical_key` 出现在不同 scope 时不得合并。

### 3.3 版本与证据

**(I7)** 字段值修改只加 `version`，不加 `revision` / `summary_revision`。确认、衰减清摘要/字段、遗忘、改摘要等结构变化加 `revision`；**仅** `correct_summary` 改文本时加 `summary_revision`。
**(I8)** 字段过期/维护不得增加 `summary_revision`，不得使已有摘要证据失效。
**(I9)** 晚摄入但 `observed_at` 更早的新事实，不能仅凭摄入顺序覆盖已确认事实；须挂上更晚证据。
**(I10)** 纠正旧约束措辞，不得使其在约束列表中赢过已确认的更新约束。

### 3.4 权限与确认（含 0.4.1）

**(I11)** 设置摘要/字段 `permission` 时调用方必须已持有该权限。
**(I12)** `memory:decay` 不得代替 `memory:decay_owner`。
**(I13)** `correct_summary` / `attest`：若摘要设有 `permission`，调用方必须持有之；否则分别返回 `None` / `False`。
**(I14)** `correct_summary` 省略 `observed_at` 时**保留**已有 `observed`；显式传入才替换；文本不变则不升 `version`、不改 `observed`。
**(I15)** `confirm_memory` 对已过期（非 `_field_live`）字段返回 `None`。

### 3.5 检索与衰减

**(I16)** 短时 point 窗口仅含当前 location、未隐藏、`created ≤ now` 的 point；无 `conversation:read` 则为空（不阻止摘要检索）。
**(I17)** 确认字段（不确认摘要）后，90 天外摘要不可检索，但永久字段仍可通过 `read_permanent_details` 读取；衰减不得把仍有永久字段的记忆直接 forget。
**(I18)** L1 命中必须剥离 `summary` 文本。
**(I19)** 衰减阶段无论是否改数据都写入 `retention_jobs`；绝对 `expires` 优先于 `permanent`。

### 3.6 票据

**(I20)** 票仅进程内；跨进程 `open_details` 失败。
**(I21)** 过期票在 `_ticket_for` 查找时从字典移除（0.4.1）。
**(I22)** 导致 `version` 变化的操作使既有票在打开时因 version 校验失败。

### 3.7 赢家选择（伪代码）

```
for each summary-live non-constraint memory m:
    r ← relevance(query, m.summary)
    if r < 0.30: continue
    retention ← 1 if m.permanent else ladder(age from started)
    score ← 0.70*r + 0.15*retention + 0.15
    level ← L3|L2|L1 by thresholds 0.65 / 0.50
    emit Hit(..., summary = None if L1 else m.summary)

group by (scope, scope_ref, session_project, kind, canonical_key)
if group has permanent:
    preferred ← max permanent by (confirmed_seq, state_time, score)
    if some non-permanent with live summary and verified_at > preferred.state_time:
        preferred ← max those by (state_time, score)
else:
    preferred ← max by (has_summary, state_time, score)
```

约束类单独按作用域特异性（session > project > user）再按 `confirmed_seq` 决胜。

---

## 4. 实现要点

### 4.1 存储与事务

- 每次 API 调用经 `_transaction` 打开短连接，默认 journal 通常为 `delete`，`timeout=10`。
- **默认不启用 WAL**；调用方可在库外一次性 `PRAGMA journal_mode=WAL` 与 `busy_timeout`（见 `DESIGN.md` §8）。票据与 journal 模式无关。
- 拒绝 `:memory:`，保证可审计的文件真源。

### 4.2 包装边界

| 路径 | 角色 |
| --- | --- |
| `upstream/layered_memory.py` | 用户交付基线（勿删） |
| `src/layered_memory/service.py` | 现行实现（0.4.1 起相对基线分歧） |
| `backup.py` | [受信操作者的双库备份、校验与隔离恢复](OPERATIONS.md) |
| `cli.py` / `batch.py` | 操作者 CLI 与 JSONL 导入导出（只走公开 API） |
| `tests/` | 原 9 项回归 + 表征 / CLI / 并发 / 压力 |

晨间检查 `scripts/check_morning.sh` 断言：upstream 哈希不变；`service.py` **故意**不等于 upstream，且匹配期望分歧哈希。

### 4.3 0.4.1 / 0.4.2 语义差分摘要

| 版本 | 变更 |
| --- | --- |
| 0.4.1 | 摘要 permission 检查于 `correct_summary`/`attest`；保留 `observed`；confirm 拒过期字段；票驱逐 |
| 0.4.2 | 可选 `forget(..., erase_text=)`；`get_memory`；`run_decay(..., project=, session=)` |

---

## 5. 评估与表征

本库不以在线基准为主，而以**可复现表征测试**锁定语义。当前验证范围如下。

- 单元测试 **953** 项全部通过（`unittest discover -s tests`）；
- `bash scripts/check_morning.sh` → **MORNING CHECKS OK**（含 examples、packaging 冒烟）；
- 公开 CI：`.github/workflows/ci.yml` → `scripts/ci.sh`（Python 3.10–3.13；不依赖 morning snapshot）；
- 覆盖率（历史报告）：`service.py` ≈ 99%（残留主要为 decay stage-60 单线程不可达 `break`），`batch.py` / `cli.py` ≈ 100%。

测试分布概览：原 zip 回归 9；invariants（含晨间权限/observed/confirm）31；CLI/session/edges；durability；subprocess tickets；batch/fuzz；concurrent decay；search levels（L1 剥离、append@75d）；more_edges（version 短接、packaging 防护等）。详见 `ACCEPTANCE-DRAFT.md`。

这不是统计显著性评估，而是**契约锁定**：任何语义变更应先改表征测试，再改 `service.py`。

---

## 6. 限制与未改设计选择

下列行为经文档与测试表征后，**刻意保持**（或仅提供非默认可选开关）：

1. **保留时钟用 `started` 而非 `valid_from`**：远期 `valid_from` 的记忆可能在对外可见前就被阶段衰减清除，甚至被 forget。
2. **默认 forget 留文案**：隐藏 + tombstone；擦除需 `--erase-text` 或 `erase_point_text`。
3. **默认 `run_decay` 为 owner 全局**：可选 project/session 过滤；过滤路径不含 user scope。
4. **默认非 WAL**：外部 PRAGMA 可开。
5. **L1 `Hit.summary is None`**：低分命中不交付摘要原文。
6. **`append_details` 与 search 时钟不一致**：+75d 起不可 append，摘要可搜到约 +90d。
7. **票跨进程无效**：一次性 shell 应使用 `read-fields` 或同进程 `session` REPL；`--token=` 附加形式以支持以 `-` 开头的票。
8. **`audit` 为 owner 级 raw 视图**：可看见 hidden 文案与 forgotten 行，绕过 `--perm`/scope；不写库、不发票。
9. **约束类不得带 `observed_at`**；确认约束不进入普通命中列表。

0.4.1 已收紧、不再列为“未修脚枪”的项：摘要改写/作证权限、`observed` 保留策略、拒绝确认过期字段、过期票驱逐。0.4.2 已用 `get_memory` 填补 export 对 live 摘要的按 id 可见性缺口（权限/过期/作用域不可见时仍报 `not_visible_via_public_api`）。

---

## 7. 结论

固定分层记忆把“对话观测—可确认摘要—带票详情—证据裁决—分阶段衰减”收成一套可本地部署的 SQLite 语义。其价值不在模型规模，而在**可测试的边界**：权限不能下放自己没有的锁、证据挂在摘要修订而非字段修订、过期压过永久、遗忘默认可审计地保留来源文本、衰减从摄入时钟起算。0.4.1/0.4.2 在不破坏 upstream 基线可对照性的前提下，收紧了操作者最容易踩到的脚枪，并提供默认不变的可选 API。后续工作若要改保留时钟或默认擦除策略，应先扩展表征测试并显式版本化。

---

## 附录 A. 文档地图

| 文档 | 用途 |
| --- | --- |
| `DESIGN.md` | 数据模型、衰减表、票据、不变量 |
| `PERMISSIONS.md` | API ↔ 权限对照 |
| `CHANGELOG.md` | 0.4.0→0.4.2 变更 |
| `REVIEW-QWEN.md` / `REVIEW-INDEX.md` | 审查与晨间索引 |
| `ACCEPTANCE-DRAFT.md` | 验收与测试计数 |
| `examples/optin_042.sh` | 0.4.2 可选 API 冒烟（erase-text / export-by-id / decay 过滤） |
| `examples/api_optin_042.py` | 同上，走 Python API（纳入 `run_all.sh`） |
| `docs/MIGRATION.md` | 单文件基线 → 包装包迁移说明 |
| `.github/workflows/ci.yml` | 公开 CI（无 morning snapshot 依赖） |
| `SECURITY.md` | 本地操作者威胁模型备忘 |
| `upstream/` | 语义基线原件 |

## 附录 B. 最小使用片段

```python
from layered_memory import Access, MemoryService, Draft, Detail

svc = MemoryService("memory.db")
access = Access(
    "owner", "session", "project",
    frozenset({
        "conversation:write", "conversation:read", "conversation:erase",
        "memory:write", "memory:manage_fields", "memory:confirm",
        "memory:read_pinned", "memory:forget", "memory:decay_owner",
        "memory:evidence", "memory:attest",
    }),
)
pid = svc.record_point(access, "meal", "午餐吃什么", "猪脚饭")
# consolidate / search / confirm / field_catalog / open_details / run_decay ...
# 0.4.2: hit = svc.get_memory(access, memory_id)
#        svc.forget_memory(access, memory_id, erase_text=True)  # opt-in
#        svc.run_decay(access, project="p", session="s")       # opt-in filter
```

CLI 概览与安装见仓库根目录 `README.md`。公开 CI 见 `.github/workflows/ci.yml`（3.12 含 mypy/shellcheck）；0.4.2 可选开关示例见 `examples/optin_042.sh` / `examples/api_optin_042.py`；类型/文档闸门见 `scripts/check_types.sh` 等。

## 参考文献（仓库内）

1. `DESIGN.md` — schema v4 设计说明.
2. `PERMISSIONS.md` — 权限与公开 API 表.
3. `CHANGELOG.md` — 0.4.1 / 0.4.2 语义差分.
4. `upstream/layered_memory.py` — 修复版单文件基线实现.
5. `tests/` — 表征与回归测试套件.
