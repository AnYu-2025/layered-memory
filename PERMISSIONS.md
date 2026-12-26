# 权限与公开 API 对照表

`Access` 必须由可信服务端/操作者构造。CLI 的 `--perm` 若出现任意一次，则**替换**默认完整权限集。

| API / CLI | 所需权限 | 备注 |
| --- | --- | --- |
| `record_point` / `record` | `conversation:write` | |
| `read_point` | `conversation:read` | 短时检索窗口也要此权限才返回 point id |
| `erase_point_text` / `erase-point` | `conversation:erase` | 清空文本 + 隐藏 + tombstone |
| `consolidate` / `record --summary` | `memory:write` | |
| `correct_summary` / `correct-summary` | `memory:write` + 摘要 `permission`（若有；永久摘要另需 `memory:confirm`） | 省略 `--observed-at` **保留**已有 `observed`；显式传入才替换。文本不变则不升 version、不改 `observed` |
| `classify_details` / `classify` | `memory:write` + `memory:manage_fields` | |
| `append_details` / `append` | `memory:write` + `memory:manage_fields` | 不能复用已占用键；**`now >= started+75d` → `None`/`null` version**，即使摘要 search 在 ~90d 前仍可命中 |
| `correct_detail` / `correct-detail` | 同上；永久字段另需 `memory:confirm`（摘要不活跃时还要 `memory:read_pinned`） | CLI 已封装 |
| `confirm_memory` / `confirm` | `memory:write` + `memory:confirm` | 过期或不可见字段 → `None`/`null` version（不可再 pin）；不存在的键同样 → `None` |
| `issue_detail_ticket` / `field_catalog` / `catalog` | `memory:read_pinned` | 签发进程内 5s 票（monotonic）；**过期票在查找时从进程字典驱逐**（0.4.1）；跨进程无效 |
| `open_details` / `open-details` | （无额外 `_require`） | 持票 + location；跨进程无效 |
| `read-fields` / `session` | 同 catalog | 同进程兑现 |
| `read_permanent_details` / `permanent-read` | `memory:read_pinned` | |
| `search` / `search` | （无专门读权限） | 靠作用域 + 摘要 permission；**L1 命中 `summary` 为 null**（仍有 memory_id/level/score；见 DESIGN） |
| `attest` / `attest` | `memory:evidence` **且** `memory:attest` + 摘要 `permission`（若有） | 无权读摘要则作证失败（返回 false） |
| `record_adoption` / `adopt` | `memory:write` | |
| `forget_memory` / `forget` | `memory:forget`（`--erase-text` 另需 `conversation:erase`） | 默认隐藏/tombstone、**保留**文案；`--erase-text` 同步清空 question/answer |
| `preview_decay` / `decay --dry-run` | `memory:decay_owner` | 范围与执行一致。可见记忆 ID、动作与字段键，不返回字段值或摘要 |
| `run_decay` / `decay` | `memory:decay_owner` | 默认 owner 全局。可选 `--only-project` 和 `--only-session` 排除 user scope。会话筛选需要项目。计划 ID 不授予权限 |
| `layered-memory-backup plan` | 对归档和参照库均具有读取权限的受信任操作者 | 所有用户的汇总差异。计划 ID 只校验数据与风险项，不授予权限 |
| `layered-memory-backup` | 受信任的本地文件操作者 | 原始 SQLite 文件级操作，包含所有 owner 及旁路库，忽略业务权限和可见性。仅 CLI / Python，未开放 Web 路由 |
| `audit` | （只读打开 SQLite） | **owner 级 raw**：只按 `--owner` 过滤，绕过 `--perm`/scope；可见 hidden 文案与 forgotten 行；不写库、不发票 |
| `get_memory` | （无专门读权限；靠作用域 + 摘要 permission） | 按 id 取 summary-live `Hit`（level=`ID`）；export 对 live 摘要走此路径 |
| `export` | search / `get_memory` / `memory:read_pinned`；`--all-owner` raw-audit 只发现 id | 非 summary-live 且无永久字段 → `not_visible_via_public_api`；字段值仍走公开 API |
| `import` | 各 op 所需权限见上表 | 逐行、`--atomic` 与 `--dry-run` 执行相同权限检查 |
| `MemoryService.atomic()` | 块内每次调用仍检查其所需权限 | 独立事务句柄和票据池，离开块后失效 |

给摘要或字段赋 `permission` 时，调用方必须已持有该权限字符串。

操作者备忘：衰减时钟从摄入 `started` 起算（不是 `valid_from`）；`expires` 压过 `permanent`。详见 `DESIGN.md` / `ACCEPTANCE-DRAFT.md` §4。
