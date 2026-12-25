# 分层记忆（Layered Memory）设计说明

本文描述用户交付的修复版实现（基线 `upstream/layered_memory.py`，schema v4）的既有语义，以及通宵/晨间开发 backlog。现行实现为 `src/layered_memory/service.py`：0.4.1 起相对基线有有意语义收紧；0.4.2 增加默认不变的可选 API。除非表征测试与产品确认，不得擅自改保留默认语义。

---

## 1. 数据模型

存储为单个 SQLite 文件（拒绝 `:memory:`）。库身份：`PRAGMA application_id = 0x4D454D33`，`user_version = 4`。v3 库在打开时迁移：新增 `memories.summary_revision`，并以当时的 `revision` 回填。其它非空或不匹配身份的文件一律拒绝。

### 1.1 `points`（对话观测点）

| 列 | 含义 |
| --- | --- |
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT`，删除后不复用 |
| `owner, session, project` | 位置三元组，对应 `Access.location`（`project is None` 时存空字符串） |
| `source_hash` | `sha256(len(owner):owner + source_key)`，全局 UNIQUE |
| `question, answer` | 观测文本 |
| `created` | 写入时间 |
| `hidden` | 0/1。隐藏后普通读取与短时窗口都不可见 |

同一 `source_hash`：若位置与文本完全相同且未隐藏，则幂等返回旧 id；否则报错。进入 `tombstones` 的哈希禁止重放。

### 1.2 `memories`（长期记忆）

| 列 | 含义 |
| --- | --- |
| `id` | `uuid4().hex`，主键。遗忘后行仍保留（`forgotten=1`），id 不回收 |
| `owner` | 所有者 |
| `scope` | `user` / `project` / `session` |
| `scope_ref` | user→owner，project→project 名，session→session id |
| `session_project` | 仅 session 作用域记录当时的 project（无 project 则为空串）；其它作用域为空串 |
| `fact_key` | 录入键，参与“完全相同事实”去重，不单独作为冲突组 |
| `canonical_key` | 可选冲突组键。相同 `(scope, scope_ref, session_project, kind, canonical_key)` 在检索时只选出一条赢家 |
| `kind` | 如 `fact`、`constraint`。约束类不得带 `observed_at` |
| `summary` | 对外摘要；为 NULL 则摘要不可检索 |
| `permission` | 可选，读摘要所需权限。NULL 表示只要作用域匹配即可 |
| `expires` | 摘要绝对过期（比较为 `at < expires`，开区间） |
| `valid_from` / `valid_to` | 生效窗口：`valid_from <= at <= valid_to`（闭区间）。与 `expires` 边界约定不同 |
| `started` | 摄入时间。**衰减时钟从 `started` 起算**，不是 `valid_from` |
| `observed` | 业务观测时间（不得晚于摄入时间） |
| `confirmed_at` / `confirmed_seq` | 确认时间与全局唯一序号（表级 UNIQUE，NULL 可重复） |
| `permanent` | 确认摘要后为 1，90 天衰减不再清空摘要 |
| `forgotten` | 逻辑删除 |
| `version` | 对外乐观版本，字段/摘要/确认/衰减凡改可见状态都会 +1 |
| `revision` | 结构性修订（确认、衰减清摘要/字段、遗忘、改摘要时 +1）。**改单个字段值只加 version，不加 revision** |
| `summary_revision` | 仅在摘要文本被 `correct_summary` 改写时 +1。证据挂在这一列上 |

`membership`：一个 point 只能属于一条 memory（`point_id` 主键）。一条 memory 可有多个 point。

`fields`：挂在 memory 上的详情。`(memory_id, key)` 主键。键一旦占用（含已 `deleted`）不可再插入。最多 64 个字段（含已删）。`depth` 1–10。字段也可有独立的 `permission`、`expires`、`permanent`。

`adopted`：把可见 point 领养到某条 memory 的某个 `revision`。遗忘该 memory 时会隐藏这些 point 并写入 tombstone，即使该 point 仍是另一条 memory 的 membership 来源。

`attestations`：`(memory_id, revision, evidence_hash)`。这里的 `revision` 实际写入的是 **`summary_revision`**，不是 `memories.revision`。

`retention_jobs`：`(memory_id, stage)`，记录 30/45/60/75/90 天阶段是否已执行，避免重复打。

`tombstones`：被遗忘或擦除的 `source_hash`，禁止再录入。

---

## 2. 权限模型

表格化对照见仓库根目录 `PERMISSIONS.md`。

`Access` 必须由可信服务端构造，禁止直接反序列化客户端权限。构造时校验 owner/session/project 无首尾空白，权限为非空字符串的 `frozenset`。

| 权限 | 用途 |
| --- | --- |
| `conversation:write` | `record_point` |
| `conversation:read` | `read_point`；以及检索里的短时 point 窗口。无此权限时短时 id 为空，但不阻止摘要检索 |
| `conversation:erase` | `erase_point_text`（清空文本、隐藏、写 tombstone） |
| `memory:write` | `consolidate`、`correct_summary`、`confirm_memory`、`record_adoption`；字段管理的前置之一 |
| `memory:manage_fields` | 与 `memory:write` 一起：`classify_details` / `append_details` / `correct_detail` |
| `memory:confirm` | 确认摘要或字段为永久；修正**已永久**的摘要或字段时也要此权限 |
| `memory:read_pinned` | 发详情票、读永久字段目录/值；摘要已不活跃时修正永久字段还要再持有此权限 |
| `memory:forget` | `forget_memory`（作用域匹配即可；`erase_text=True` 另需 `conversation:erase`） |
| `memory:decay_owner` | `preview_decay` 和 `run_decay`。默认对**该 owner 名下全部记忆**预演或执行衰减，不限当前 project/session。旧权限名 `memory:decay` **不能**代替 |
| `memory:evidence` **且** `memory:attest` | `attest`，两者缺一不可 |

权限传播：

- 给摘要或字段赋 `permission` 时，调用者必须已经持有该权限（不能“下放自己没有的锁”）。
- `search` / `open_details` / `retrieve_locked` **不检查**专门的 read 权限。检索可见性完全由作用域 + `_summary_live`（含摘要 permission 与过期）决定。票是能力凭证：持票且 location 一致即可读票面允许的非永久字段。

### 检索打分与 L1/L2/L3（表征；等级阈值与 L1 剥离摘要的默认行为未改）

对每条 `_summary_live` 的非 constraint 记忆：

- `relevance(query, summary) < 0.30`：丢弃。
- `score = 0.70 * relevance + 0.15 * retention + 0.15`，其中 `retention` 由记忆年龄相对 30/45/60/75/90 天阶梯取值（已 `permanent` 则为 1.0）。
- 等级：`score ≥ 0.65` → **L3**；`≥ 0.50` → **L2**；否则 **L1**。
- **L1 命中仍返回 `memory_id` / `version` / `score`，但 `Hit.summary` 被置为 `None`（摘要原文不交给调用方）。** 这是实现行为，不是权限门。

另：`append_details` 在 `now >= started + 75d` 时直接返回 `None`，即使摘要在 90d 前仍可被 `search` 命中。字段非永久存活同样以 75d 为界（见衰减表）。

`get_memory(access, memory_id)`（**0.4.2**）：在 `_summary_live` 时按 id 返回 `Hit(level="ID", score=1.0, summary=…)`，不依赖 query tokens。供 export `--all-owner` 与操作者按 id 读取；权限/过期/作用域不可见时返回 `None`（export 则报 `not_visible_via_public_api`）。

- 字段 permission 在 `_field_rows` 中过滤。

作用域匹配（`_scoped`）：必须同 owner、未遗忘；project 作用域在 `access.project is None` 时不可见；`(scope_ref, session_project)` 必须等于当前 access 算出的范围。

---

## 3. 证据与 `summary_revision`

检索同一 `canonical_key` 组的赢家规则（事实类）：

1. 若组内有已确认（permanent）成员，先按 `(confirmed_seq, state_time, score)` 选出确认赢家。
2. 若存在**未确认**、摘要可见、且带有当前 `summary_revision` 证据的成员，其 `verified_at`（该修订上 attestation 的最大 `observed`）**严格晚于**确认赢家的 `state_time`，则证据更新的一方胜出。
3. 若组内无人确认，则按“有摘要、state_time、score”挑选。

`state_time` 优先级：当前 `summary_revision` 的 `verified_at` → `observed` → `-inf`。

因此：

- **不会**因字段追加/改值、字段过期、确认（这些只加 `version`，确认还加 `revision`，但不加 `summary_revision`）而作废摘要证据。
- **会**因 `correct_summary`（`summary_revision + 1`）而脱离旧证据。
- 衰减把 `summary` 置 NULL 时也不加 `summary_revision`；此时 `_summary_live` 已失败，证据暂不参与检索。之后若用 `correct_summary` 写回新摘要，会进入新的 `summary_revision`。

约束类（`kind == "constraint"` 且已确认）不走普通命中列表，进入 `constraints`。同组（`kind` + `canonical_key`，无 canonical 时用自身 id）按作用域特异性（session > project > user）再按 `confirmed_seq` 决胜。事后改旧约束的措辞不会让它赢过已确认的更新约束。

---

## 4. 衰减（decay）

调用：`run_decay`，权限 `memory:decay_owner`；默认作用范围为该 owner 所有未遗忘记忆。0.4.2 可选 `project=` / `session=` 过滤（不含 user scope；session 须带 project）。

### 预演与提交

`preview_decay` 与 `run_decay` 共享同一个阶段计算器和权限检查。预演在读事务中按固定顺序读取版本、时钟、过期时间、字段键、深度及永久标志，不读取正文。用 `MemoryService(path, read_only=True)` 可阻止初始化、迁移和写事务。CLI 预演要求已有的 v4 数据库。

计划 ID 绑定 owner、时间、筛选范围、待处理记忆的版本、动作和阶段，包括没有删除动作的到期阶段。对于将遗忘的记忆，计划同时记录关联和采纳的观测点 ID、隐藏状态及证据数量的摘要。仅修改其他范围的数据不影响计划。

传入 `expected_plan_id` 时，执行器在 `BEGIN IMMEDIATE` 取得写锁后重算，匹配后应用同一批结果。若已在 `atomic()` 块内，则使用已有写事务。失配抛出 `ValueError`，不写入阶段或删除数据。未传计划时保持原先直接执行的语义。调用示例见[维护手册](docs/OPERATIONS.md)。

### 执行顺序

先处理绝对过期：

- 记忆 `expires <= at` 且摘要非空：摘要置 NULL，`version`/`revision` +1，动作 `expire/summary`。**即使该记忆已确认也会发生。**
- 字段 `expires <= at` 且未 deleted：**不区分是否 permanent**，值清空并标记 deleted，动作 `expire/field`，然后统一加 version/revision。

再按 `started + N * 86400` 到达的阶段（点正好等于边界时执行；摘要存活条件是 `at < started + 90d`，字段非永久存活是 `at < started + 75d`）：

| 阶段 | 行为 |
| --- | --- |
| 30、45 | 各删除 1 个非永久且未删字段（depth 大者优先，再按 key） |
| 60 | 使非永久字段的已删数量达到 `ceil(初始非永久字段数 * 0.75)`（初始计数含已删） |
| 75 | 删除全部剩余非永久字段 |
| 90 | 若记忆**未** `permanent`，将摘要置 NULL（`external/summary`） |

每个阶段无论是否改到数据，都会写入 `retention_jobs`，避免重入。阶段若改了数据则 `version`/`revision` +1，**不加** `summary_revision`。

从第 90 天起，每次执行衰减都重新判断是否需要遗忘，即使第 90 天的任务已记录。若摘要已是 NULL 且没有任何 `deleted IS NULL` 的字段（永久字段若还在会阻止这一步），则调用 `_forget`，动作 `forget/memory`。

要点：

- 永久**摘要**可抗 90 天清空，但抗不过自己的 `expires`。
- 永久**字段**可抗 75/90 天阶段删除，但抗不过字段自己的 `expires`。
- 衰减时钟从 `started`（摄入时刻）起算。若 `valid_from` 设在很久以后，记忆可能在尚未对外可见时就被阶段衰减清掉。这是当前实现的真实行为，见 backlog。
- `_forget` 会：对 membership ∪ adopted 的所有 point 写 tombstone 并 `hidden=1`，**不**清空 `question`/`answer`；删除 adopted/membership/fields/attestations/retention_jobs；记忆行改为 `kind='forgotten'`、摘要与键清空、`forgotten=1`。文本擦除是独立的 `erase_point_text`；0.4.2 起 `forget_memory(..., erase_text=True)` 可在遗忘时同步清空 membership/adopted 文案。

---

## 5. 票据（tickets）

- `field_catalog` 同时返回短期点与约束，`issue_detail_ticket` 只签发票据。两者都需要 `memory:read_pinned`、当前可见的摘要与匹配的 version。
- 票只覆盖**非永久**且调用者可见、depth ≤ `max_depth` 的字段。永久字段走 `permanent_field_catalog` / `read_permanent_details`。
- 票存在**进程内内存**（`MemoryService._tickets`），带 `threading.Lock`。不写库，多进程/多实例不共享。
- 过期用 `time.monotonic() + 5` 秒，**不**使用业务时间 `now=`。用 `now=` 把业务时钟拨到未来，票仍可能有效。
- 绑定 `access.location`（owner, session, project），不绑定权限集合。打开时会再次检查 `_summary_live` 与字段 permission。
- 当前实现：**不一次性消费**；5 秒内可反复打开子集键。查找失败（过期、location 不符、键超出票面）时返回 None；签发时在锁内按顺序清理已到期票据，查找时也会移除命中的过期票。
- 确认或其它导致 `version` 变化的操作会使票失效（`_open_ticket` 校验 version）。
- `open_details` / `retrieve_locked` 不再要求 `memory:read_pinned`，持票即可。`retrieve_locked` 在票无效时仍返回短时 point 与约束。

---

### 事务与导入约定

```python
from layered_memory import Access, Draft, MemoryService

svc = MemoryService("memory.db")
access = Access("u", "s", None, frozenset({"conversation:write", "memory:write"}))
with svc.atomic() as tx:
    point = tx.record_point(access, "午饭", "猪脚饭", source_key="lunch-1")
    admission = tx.consolidate(access, point, Draft("午饭选猪脚饭", "lunch-1"), admission_score=1)
    if admission.status == "rejected":
        raise ValueError("摘要未获准入")
```

- 只有通过 `tx` 调用的操作参加本次 SQLite 写事务。块正常退出时提交，异常退出时回滚。服务返回的 `None`、`False`、`rejected` 不会自动抛异常，调用者可以像上例一样决定是否回滚。
- `tx.atomic()` 用保存点支持嵌套。事务句柄只在创建线程和当前块内有效，拥有独立票据池，退出后票据失效。事务期间会占用 SQLite 写锁，避免在块内等待外部输入或通过原句柄另开写事务。
- `batch.import_jsonl(svc, access, stream, atomic=True)` 统一将写入失败、准入拒绝和版本未命中视为错误，搜索无匹配仍然成功。加 `stop_on_error=False` 可继续检查，其余行只看到成功行的写入和占位符。默认逐行模式保留原有服务返回值语义。
- `dry_run=True` 优先于 `atomic`，始终回滚。Python 和 Web 直接在事务中预演。CLI 先用 SQLite backup 创建临时副本，避免初始化时创建或升级目标库，需要可容纳副本的临时空间。预演与正式导入之间数据库可能变化，执行时会重新校验。
- `POST /api/batch/import` 接受字符串 `jsonl` 和可选布尔值 `atomic`、`dry_run`、`continue_on_error`。HTTP 200 仅表示请求处理完成，请检查 `errors`、`rolled_back`、`applied` 和各行结果。

## 6. 已知不变量（实现必须保持）

1. Point id 使用 AUTOINCREMENT，删除最大 id 后新 id 仍严格更大，绝不复用。
2. 被 tombstone 的 `source_hash` 不能再 `record_point`。
3. 遗忘记忆 A（若 A 领养了 B 的来源 point）会隐藏该 point 并 tombstone，但不得删掉 B 的 membership，也不得删掉 B 的摘要。
4. `memory:decay` 不得被当成 `memory:decay_owner`。
5. 字段过期/维护不得增加 `summary_revision`，不得让已有摘要证据失效。
6. 相同 `canonical_key` 出现在不同 scope 时不得合并；其它 project 只能看到 user 级及该 project 自己的记忆。
7. 纠正旧约束的措辞，不得让它在约束列表里赢过已确认的更新约束。
8. 晚摄入但 `observed_at` 更早的新事实，不能仅凭摄入顺序覆盖已确认事实；只有挂上更晚的证据后才能赢。
9. v3→v4 迁移后，`summary_revision` 等于迁移前的 `revision`。
10. 确认字段（不确认摘要）后，90 天外摘要不可检索，但永久字段仍可通过 `read_permanent_details` 读取；衰减不得把仍有永久字段的记忆直接 forget。
11. 给字段或摘要设置 permission 时，调用方必须已持有该权限。
12. 检索短时窗口只含当前 location、未隐藏、`created <= now` 的 point；无 `conversation:read` 则为空。

---


## 7. 本夜工作 backlog

优先级从高到低：

1. **设计文档与独立审查**（本文 + `REVIEW-QWEN.md`）：权限、ID、衰减/证据、票据、SQLite 并发、forget/adopt。结合本机细读与 qwen4-max 复核。
2. **包装骨架**：`pyproject.toml` + `src/layered_memory/` + `tests/`，不改变记忆语义；原 9 项回归必须继续通过。
3. **补回归测试**（先测后改，能文档化的先文档化）：
   - 权限：缺权、赋权升级、跨 owner、search 与票的权限边界、decay 跨 project。
   - 票据：monotonic 过期、location 隔离、确认后作废、不能用票读永久字段。
   - 并发：多线程同时 `record_point` / `confirm_memory`，确认序号不冲突，point id 不重复。
   - 遗忘 vs 领养：隐藏与 tombstone 发生后，point 文本是否仍留在库内（当前实现会保留，直到 erase）。
   - 衰减阶段 30/45/60/75/90 的动作序列；永久与 `expires` 的优先级；`valid_from` 在未来时衰减是否提前清除。
   - 证据：confirm / 改字段后证据仍有效；`correct_summary` 后旧证据不再计分。
4. **语义缺陷（历史 backlog；部分已在 0.4.1/0.4.2 处理）**：仅在测试证明且审查同意时才改代码。
   - `valid_from` 远期记忆被摄入时钟衰减 — **仍未改**（文档化）；
   - `_forget` 默认不擦除 point 文本 — **默认仍如此**；0.4.2 可选 `erase_text` / `--erase-text`；
   - ~~`correct_summary` observed / 权限~~ — **0.4.1 已修**：省略 `observed_at` 保留；需持有摘要 permission；
   - ~~已过期字段仍可 confirm~~ — **0.4.1 已修**：返回 `None`；`expires` 仍压过已钉 permanent；
   - ~~票据字典不清理~~ — **0.4.1 已修**：查找时驱逐过期票。
5. **小型 CLI**：已实现（含 session / import / export 等），只作为本机工具，不引入 Web 或机器人集成。
6. **README** / **docs/PRINCIPLES.md**：安装、权限、原理说明、如何跑测试。
7. 明确**边界**：不删 `upstream/`、不写 Web/Bot；公开仓库发布须用户显式授权。

验收入口：`/workspace/layered-memory`，完整测试命令与计数写入 `NIGHTLOG.md`。

## 8. 推荐的外部 opener（不改 MemoryService）

当前 `MemoryService._transaction` 使用默认 journal（通常是 `delete`），每次调用新建连接，`timeout=10`。第二班**故意不**在 `service.py` 内启用 WAL，以免改变默认行为与既有测试假设。

调用方若需要更好的多读者并发，可在打开同一 SQLite 文件后自行执行（一次即可，库级持久）：

```python
import sqlite3
db = sqlite3.connect(path)
db.execute("PRAGMA journal_mode=WAL")
db.execute("PRAGMA busy_timeout = 5000")
db.close()
```

`tests/test_durability.py` 验证：默认模式不是 WAL；外部打开 WAL 后，再构造 `MemoryService` 仍可读写既有记忆。票据仍只在进程内存中，与 journal 模式无关。

## Packaging / typing notes (non-semantic)

- `py.typed` ships with the package; `scripts/check_types.sh` runs mypy over `src/layered_memory`.
- `service.py` stays lightly annotated (upstream heritage + SHA pin). Do not rewrite annotations just to chase strict mypy.
- Public CI (Python 3.12 job) also runs shellcheck and packaging/sdist content checks.

