# 学迹（StudyLedger）可选模块与架构说明

本文档说明基于团队自研 `layered-memory`（0.4.2，Schema v4）构建的 **学迹（StudyLedger，第二十届全国大学生软件创新大赛 · 赛题 1 · 方案 B）** 全部可选模块、命令行入口、安全边界与真实性声明。

> **核心不变式**：`upstream/layered_memory.py` 保持原样，现行服务与原始基线的 SHA-256 分别记录在 `scripts/baseline_hashes.sh`；`MemoryService` Schema v4 核心表结构不变。联合写入按需为主库和旁路库增加一行提交标记。学迹运行仅依赖标准库，加密备份需安装 `.[backup]`。学习内容与复习数据的扩展表均存放在独立的旁路 SQLite 文件 `<db_stem>.study.db` 中。

---

## 一、模块总览（全部已落仓实现）

| 模块路径 | 对应方案 B 能力 | 主要职责与核心表（`<db_stem>.study.db`） |
| --- | --- | --- |
| `src/layered_memory/study_glossary.py` | 课程作用域术语索引与混合检索 | 维护双语/同义术语 `study_terms`；`hybrid_search` 在不破坏 `Access`、作用域与 L1 摘要剥离的前提下做术语扩展；提供课程作用域 JSON 全量接力包导出与 `record`-only 严格导入。 |
| `src/layered_memory/study_guardrail.py` | 采集、双栏纠错、勘误裁决、教学护栏、偏好设置、预测与擦除 | 维护 `study_cards`、`correction_logs`、`review_schedule`（独立 `1d/3d/7d`）、`review_attempts`、`study_preferences`（非敏感个性化设置）；支持双栏修订保留 `observed`、确定性勘误证据覆盖、无剧透主动回忆检验后才钉 `permanent`、5s 单调时钟票据展开敏感 `reflection`、30–90 天衰减预测以及双库物理擦除。 |
| `src/layered_memory/study_relay.py` | 跨端增量接力、完整性校验与 Markdown 导出 | 维护 `relay_history`；提供 `studyledger.delta.v1` 增量包导出/导入（SHA-256 覆盖 `packet_id`/`source_device` 等元数据、`course_id` 严格匹配、自动登记目标端 `study_cards`/`review_schedule` 并派生回退测验要点、部分失败跳过历史可重试、墓碑跳过计数）、`get_last_export_cursor()` 游标、`FileRelayTransport`（拒软链 + 原子 `os.replace`）与表格安全转义的 Markdown 导出。 |
| `src/layered_memory/study_eval.py` | 实验一可控对照评测 & 实验二规模微基准 | 在隔离临时目录运行 `NaiveFlatRagBaseline` vs StudyLedger 对照（OCR 复发率、勘误命中率、跨课 Precision@5、90 天衰减前后 Prompt Token），以及 SQLite `delete` vs `WAL` 压测（含同进程热页缓存下的应用层重开初始化 `cold_start_ms`、写入、检索 P50/P95、衰减耗时与体积，支持 `--device-*` 机型元信息标注及非 UTF-8 终端安全输出）。 |
| `src/layered_memory/study_ingest.py` | 无状态 AI 边界、隐私脱敏、草稿抽取与苏格拉底提示 | `sanitize_for_stateless_api` 在抽取/外发前脱敏密钥、邮箱、手机号、身份证、学号与反思行且不回显原值；定义 `OcrProvider` / `AsrProvider` / `LlmDraftProvider` 协议；默认提供零依赖离线 `LocalHeuristicDraftProvider`（含常见中文 CS OCR 错字检测）；可选 `OpenAICompatibleStatelessProvider` 强制 HTTPS、SSRF IP/DNS/IPv4-mapped IPv6 拦截、禁用重定向、响应上限与密钥脱敏；L1–L3 苏格拉底提示强制走 `get_memory` 可见性检查、元数据脱敏与防泄密回退。 |
| `src/layered_memory/study_pilot.py` | 实验三脱敏校园试点与 48h 闭卷 A/B 统计 | 维护 `study_pilot_meta`（每库随机盐）、`study_pilot_participants`、`study_pilot_events`、`study_pilot_quizzes`；参与者代号即时 HMAC-SHA256 匿名化，闭卷作答原文不落库；按未舍入秒差判定 `>= 48.0 * 3600.0` 资格；输出诚实描述统计与样本量 `n`（`p_value=None`，绝不伪造显著性）。 |
| `src/layered_memory/study_web.py` + `src/layered_memory/study_ui.html` | 移动端优先零依赖 PWA 前端工作台 | 六大视图（课程与采集含关键词搜索/筛选标签/一键应用 OCR 纠错建议、双栏纠错与实时字数差异提示/勘误并排对比、护栏复习台含到期排序/掌握度进度条/Ctrl+Enter/原地 L1–L3 提示与 5s 票据倒计时、术语与混合检索含快捷别名标签与原地编辑、透明账本/游标增量接力/复制下载导入 JSON/评测与试点面板、**个性化设置**标签页支持浅色/深色/纸张护眼/高对比主题、字号、密度、动效、手势/FAB、复习及格阈值、自动确认、默认来源/课次、设备名与导出范围）；内置 `StudyNet` 在/离线状态徽章、内联 SVG 六栏底栏与复习角标、快速采集悬浮按钮 FAB、可折叠离线队列、滑动切页、安全区适配与 `44px` 触控热区、顶栏课程切换/新建、`/manifest.webmanifest` 与严格必填字符串/拒布尔/`NaN`/`Inf` 校验。账本页同步包面板在导入内容、课程或新文件变化时作废预览，切换课程清空同步状态，选文件前检查 1 MiB 上限，请求进行中禁止重复提交。独立 Android APK 另提供原生 SAF 导出/打开/预览/确认导入。 |

---

### 纠错、复习与旧库升级

在“双栏纠错与勘误”中修正摘要时，可以同时更新复习要点。例如把 `DNS 54` 改成 `DNS 53`，自动提取模式下评分将使用 `DNS` 和 `53`。如需自己指定要点，在复习要点框内用逗号分隔多项。清空后随新摘要恢复自动提取。

- `correct_note` 和 `POST /api/study/correct` 在摘要实际变化时接受 `key_concepts`。省略时保留原有模式，已有自定义要点继续使用。传入非空列表会改用自定义要点，传入空列表会恢复自动提取。仅修改要点不会创建新版本。
- 在学迹中更正摘要或详情后，复习计划从一天后重新开始。累计次数与历史成绩保留。普通确认要求当前记忆版本有通过记录。即使在核心服务中直接更正摘要，旧成绩也不能用于确认新版本。已经钉住的记忆仍遵循主库规则。
- `POST /api/study/quiz/submit` 可携带出题时的 `version`，工作台自动发送。版本过期时请求返回 400，不计分，请重新出题。并发提交使用旁路库写事务更新成绩与计划，避免次数丢失。
- 首次打开旧旁路库时会新增 `study_cards.concepts_auto` 和 `review_attempts.memory_version`。旧要点与最早已知摘要的自动提取结果完全相同才推断为自动生成。手工填写但恰好相同的要点也会被归入自动模式。旧成绩没有可验证的版本号，再次确认前需要重新自测。
- 主库和旁路库应使用不同文件。升级前请一并备份。采集、纠错、勘误、复习、确认和遗忘将两库写入放在同一个事务中，数据库错误使两边一起回滚。若某个详情更新返回未命中，已完成的修订仍写日志并返回 `partial_error`。课程包和增量接力的成功行、术语、卡片、复习计划及适用的历史记录一起提交，行级校验错误保留既有的部分成功与重试规则。

全量包和增量接力按卡片独立筛选可公开字段，排除个人反思、权限字段及已过期字段。Markdown 仅请求永久字段。导出使用公开 API 读取值，保留原有作用域和版本检查。

### 预演课程衰减与恢复

工作台按当前课程预演衰减。展开“查看影响范围”可逐项检查卡片、字段和摘要，取消会丢弃计划。只有确认后才处理到期阶段。若其他页面推进了时钟，或相关记忆已被修改，请刷新并重新预演。衰减只作用于记忆主库，旁路库仍可能保存原始笔记和复习记录。

本版本支持在线双库备份。安装 `.[backup]` 后运行 `layered-memory-backup create --db memory.db -o before.lmb --encrypt`。工作台和测验从同一份双库快照读取。WAL 模式断电可能只提交一边，提交标记不一致时需检查文件配对或恢复同一份双库备份。检查 `files` 是否包含 `memory.study.db`。归档含所有用户的原文、个人反思及作答，请勿作为课程包分发。详见[操作手册](OPERATIONS.md)。

---

## 二、命令行入口（零新增第三方依赖）

```bash
# 1. 启动 StudyLedger 移动端优先本地 PWA 工作台（默认仅绑 127.0.0.1）
layered-memory-study --ephemeral --seed-demo --open-browser

# 如初赛联调需局域网访问（UI 自动显式标注为「初赛局域网受控 Bridge，非纯离线端侧」）：
layered-memory-study --db study.db --host 0.0.0.0 --allow-remote --allowed-host study.lan

# 2. 运行可控对照评测与 SQLite delete vs WAL 基准（默认内置 synthetic_smoke 语料）
layered-memory-eval --format markdown --bench-counts 50,200 \
  --device-model "Pixel-Ref" --device-soc "Snapdragon" --device-ram "12GB" --device-os "Android 15"

# 3. 运行实验三脱敏试点聚合报告或隔离合成冒烟
layered-memory-pilot --smoke --format json
layered-memory-pilot --db study.db --owner student --course CS-OS-2026Fall --format markdown

# 4. 可选 StudyLedger MCP 桥（默认关闭；详见 docs/MCP.md）
layered-memory-mcp --db study.db --owner student --session Lec08 --enable-study --course CS-OS-2026Fall
```

---

## 三、数据诚实与待办真机/校园工作边界

1. **软件侧能力**：方案 B 的全部可自动化软件模块、安全护栏、可复现实验协议脚本与本地 PWA 原型均已在仓库内实现并通过 `scripts/verify_all.py --require-types --packaging` 与跨平台 5/5 Cloud CI。
2. **诚实标注**：内置的 `study_eval` 默认语料与 `study_pilot --smoke` 均显式标注 `synthetic_smoke`（非真实学生数据）；`study_pilot` 报告保持 `p_value=None`（仅输出描述统计与样本量 `n`）；`--allow-remote` 模式显式标注为 `lan_bridge_preliminary`（非纯离线端侧）。
3. **非代码现实任务（按方案 B 规划线下推进）**：真实专业课脱敏 OCR/勘误语料采集、真实 Android 机型压测回填、10–15 名同学 5–7 天校园试点与 48h 闭卷小测、区域复赛阶段全离线 SQLite/OPPO 互联开放能力 SDK 封装与官方申报材料归档。

---

## 四、安全边界摘要

详见仓库根目录 [SECURITY.md](../SECURITY.md)。核心防护包括：

- `Host` / `Origin` / 单值 `Sec-Fetch-Site` 防 DNS rebinding 与 CSRF；常时间非 ASCII 安全的 `X-LM-Operator-Token`；严禁 `Transfer-Encoding`、负数/重复 `Content-Length`、超限请求体与 JSON 布尔值强转绕过。
- 敏感 `reflection` 字段 fail-closed 权限校验、5 秒内存票据展示、全旁路表物理擦除、`localStorage` 离线队列拒绝持久化 `reflection`。
- 外部无状态 HTTPS 提供方强制 SSRF 校验（含 IPv4-mapped IPv6）、禁用重定向、响应体上限与密钥脱敏；苏格拉底提示先脱敏元数据再经防泄密检查，违背则确定性回退至离线提示。
