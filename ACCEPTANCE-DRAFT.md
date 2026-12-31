# 分层记忆 — 早间验收草稿（2026-12-05）

> 内部草稿，不是发给用户的消息。第二十一班结束后刷新；**public-prep 小时（~11:06–12:00）**已补 CI / `optin_042` / docs；**收尾四十分钟（~13:23–14:02）**已补 mypy/shellcheck 钩子、issue 模板、batch 类型收紧 +3 表征（permanent-only export、py.typed、baseline hash pins）。

## 1. 路径与身份

| 项 | 值 |
| --- | --- |
| 本地树（**验收真源**） | `/workspace/layered-memory` |
| 用户原件 | `upstream/`（勿删） |
| 实现 | `src/layered_memory/service.py` — **已相对 upstream 分歧**（0.4.1 脚枪修复 + 0.4.2 可选 API）；upstream SHA `9be6b577…`，service SHA `6a697e8e…` |
| 包装 | `pyproject.toml`、`src/layered_memory/`（`cli.py`、`batch.py`、`py.typed`） |
| 设计 / 审查 / 权限 / 索引 / 原理 | `DESIGN.md`、`REVIEW-QWEN.md`、`PERMISSIONS.md`、`REVIEW-INDEX.md`、`docs/PRINCIPLES.md` |
| 变更摘要 | `CHANGELOG.md` |
| 示例 | `examples/operator_walkthrough.sh`、`batch_roundtrip.sh`、`correct_summary_footgun.sh`、`optin_042.sh`、`api_optin_042.py` |
| 可选闸门 | `scripts/check_types.sh`、`check_shell.sh`、`check_doc_counts.sh`；发布清单 `RELEASING.md`（暂缓） |
| 日志 | `NIGHTLOG.md` |
| 覆盖率 | `coverage-report/` |

**Cloud / Origin：**草稿 `tmp-8744c8a0a7aaa777`（agent `bc-c95bd224-…`）曾重写 MemoryService，随后已恢复原件（SHA-256 `9be6b577160eea93c81e575ce1316dbec7a9be92204cb9890b40a9eb8ac306bb`）与原 9 测，并移植本地套件（cloud run 5：79 OK）。**勿再把重写盖过本地**；本地仍是验收真源。事故保留在 `REVIEW-INDEX.md` 历史说明中。

验收第一步：

```bash
# upstream 原件仍在；service 已故意分歧（permission / observed / confirm-expired）
sha256sum upstream/layered_memory.py src/layered_memory/service.py
# 期望：
# 9be6b577160eea93c81e575ce1316dbec7a9be92204cb9890b40a9eb8ac306bb  upstream/...
# 6a697e8eaefd74a4b5f65fd12d635cff7ea938aba82da097b5e4965d6d6644b8  src/.../service.py
bash scripts/check_morning.sh
```

## 2. 如何跑测试

```bash
cd /workspace/layered-memory
bash scripts/check_morning.sh   # upstream intact + expected service divergence + tests + examples + snapshot + doc/version gates + packaging
./run_tests.sh
# 或：
.venv/bin/python -m unittest discover -s tests -v
# 可选覆盖率：
RUN_COVERAGE=1 ./scripts/ci.sh
```

当前计数：**1041 tests, 0 failures, 0 errors**（含 35 项可选 MCP stdio 回归与 17 项 StudyLedger MCP / 客户端配置回归；本轮主线新增 61 项，分布见下表。晨间小时：`correct_summary`/`attest` 权限、`observed` 保留、`confirm` 拒过期字段；+1 attest 权限测试；+2 跨平台 `verify_all.py` 门禁测试；+18 本地 Web 验收控制台安全/IPv6 与时钟校验回归测试；+23 StudyLedger 术语缓存/混合检索/批量快照/幂等采集/全量包剥离与自动入表/遗忘同步/个性化设置持久化校验/部分失败日志/阈值校验与教学护栏测试；+24 StudyLedger 前端服务/PWA/移动端框架升级/个性化设置标签页/严格字符串校验/重启幂等演示课与端到端测试；+17 增量课程接力/SHA-256 校验/游标/目标端自动入表与回退要点/批量字段/Markdown 导出测试；+8 可控对照评测与 WAL/初始化/UTF-8 基准测试；+6 无状态多模态草稿抽取/脱敏与苏格拉底提示测试；+6 实验三脱敏试点与 48h 闭卷小测测试；+10 Phase 8 提交包导出加固 / StudyLedger 资源单次替换 / 离线同步接地端到端测试；+5 P1 术语回忆评分 / 可选本地缩略图 / Android 中文精简；+6 Phase 9 `study_verify_claim` 与声明核验换课/防重复提交/课程隔离/反思脱敏测试；+5 Phase 10 提交包校验完备性 / 原生缩略图草稿复位 / 短 ASCII 术语词边界 / Android EXIF 缩略图与加载遮罩；+4 Phase 11 提交包实时导出校验门禁与跨设备同步后 MCP `study_verify_claim` 端到端测试；+3 prelim-rc1 收口优化：Android 主帧失败锁存与重试/后台 OCR 解码/通用工作台懒启动/备份同步卡片层级与提交包零死链测试。包版本 **0.4.2**）。

| 数量 | 文件 |
| --- | --- |
| 9 | `tests/test_layered_memory.py`（用户 zip 回归） |
| 31 | `tests/test_invariants.py`（含晨间权限/observed/confirm-expired） |
| 9 | `tests/test_cli.py` |
| 6 | `tests/test_session.py`（session REPL，mock input） |
| 10 | `tests/test_cli_edges.py`（含 L1 null summary / append@75d CLI JSON + footgun help lock） |
| 5 | `tests/test_durability.py` |
| 2 | `tests/test_field_ops.py` |
| 2 | `tests/test_subprocess_tickets.py` |
| 19 | `tests/test_batch.py`（import/export + gaps + miss branches + fuzz） |
| 6 | `tests/test_api_edges.py` |
| 7 | `tests/test_service_validation.py`（公开 API 校验/幂等） |
| 9 | `tests/test_service_branches.py`（残留分支表征） |
| 4 | `tests/test_concurrent_decay.py`（多句柄 decay 压力 / owner-global） |
| 1 | `tests/test_stress_seeded.py`（seeded writer/search/decay storm） |
| 2 | `tests/test_search_levels.py`（L1 摘要剥离 + append@75d） |
| 1 | `tests/test_main_module.py`（`python -m layered_memory`） |
| 24 | `tests/test_more_edges.py`（0.69/0.70 阈值、no-op observed、CLI/session 警告诚实性、version/-V、runpy `__main__`、audit 只读失败、bench 形状、version --help、不完整父级旗标后的 version、`cli.py` `__main__`、短接助手、未知/畸形旗标拒绝、pyproject 版本钉扎、audit 路径含 `?`/`#`、`version` 尾部参数拒绝、`--now` 负数启发式、packaging 临时目录防护、`-V --` / `version --` 拒绝、packaging realpath/TMPDIR 树防护、`--token=` 开头 `-` 的票） |
| 5 | `tests/test_verify_all.py`（跨平台校验脚本、并行测试运行器、目录防护、仓库门禁与 CI 失败定位） |
| 20 | `tests/test_web_console.py`（可选本地 React Web 验收控制台：DNS rebinding `Host` 拦截、`Origin`/重复 `Sec-Fetch-Site`、`GET /api/state` 鉴权/拒 `NaN`/`Inf` 与只读无副作用、`POST /api/clock` 拒 `NaN`/`Inf`/布尔值、非 ASCII 令牌、`Content-Length` 非法/负数/413 上限、错误参数类型 400、请求体读取超时 408、`--allowed-host` 规则、IPv6 监听与 URL 格式化、5s 票据与 6 大剧本） |
| 28 | `tests/test_study_ledger.py`（StudyLedger 学迹模块：Schema v4 零侵入旁路库、课程作用域隔离、双栏纠错保留 `observed`/部分失败保日志、幂等去重采集、勘误证据覆盖、教学护栏防剧透/阈值校验与检验后钉永久、5s 票据反思字段、`forget --erase-text` 全旁路表物理擦除、主库遗忘状态同步、个性化设置持久化/严格校验/重置、反思 fail-closed 权限校验、受保护字段纠错日志脱敏、双语术语混合检索与 L1 摘要剥离、批量快照/衰减预测/复合索引/WAL+文件头缓存一致性、课程全量包受保护字段剥离/自动入表与回退要点/严格 `course_id` 校验与 `record`-only 导入校验、模块化子模块向后兼容重导出、主动回忆双语术语等价评分与跨课隔离、短 ASCII 术语别名词边界匹配、可选板书缩略图严格校验/擦除/迁移与防导出泄露） |
| 41 | `tests/test_study_web.py`（StudyLedger 本地前端框架服务：CSP/`manifest.webmanifest`/Host/Origin/重复 `Sec-Fetch-Site`/非 ASCII 令牌/只读 `state` 拒 `NaN`/`Inf`/400/413/408/`--allowed-host` 安全对齐、反思缺权限 403、恶意接力包 400、局部倒计时与二次确认元素、增量 Delta/SHA-256 篡改拒绝/游标导出/Markdown 导出/隔离评测冒烟、隔离端侧 `delete` vs `WAL` 压测接口与校验、草稿脱敏抽取/苏格拉底提示/实验三试点 API、个性化设置接口与严格校验、必填字符串与检索上限校验、演示课跨重启幂等与课程回传、严格拒布尔参数、课程列表、部署模式标注、移动端微框架升级/设置标签页与交互元素、只读 `POST /api/study/ground-claim` 鉴权/校验/supported·contradicted·ungrounded 与声明核验卡片、空/超长声明 400、课程隔离与 `reflection` 不回传、换课清空核验结果/防重复提交、`POST /api/study/sync/{export,preview,apply}` 鉴权/篡改 SHA-256/非法 policy/布尔 limit 拒绝、导出与预览只读、双库 HTTP 往返与永久记忆保护、同步面板预览失效/换课清空/体积上限/防重复提交、`bundle_json` 原文往返与整数/小数时间戳、模块化 `study_assets/` 内联与高级实验工具区默认折叠、可选板书缩略图偏好/SVG 拒绝与 UI 钩子、原生输入无缩略图时复位 `pendingThumbnailDataUrl`、`render_index_html()` 对 `/*__STUDY_UI_CSS__*/` / `/*__STUDY_UI_JS__*/` 只替换一次） |
| 15 | `tests/test_submission_bundle.py`（评审纯净提交包导出器：排除内部草稿 `NIGHTLOG.md`/`REVIEW-QWEN.md`/`ACCEPTANCE-DRAFT.md`/`REVIEW-INDEX.md`/`RELEASING.md`/`notes/`/`coverage-report/` 与默认排除旧版 `android/`、基线哈希与零密钥校验、生成 `.zip` 归档与 SHA-256 清单验证、目录导出拒绝仓库根/父目录/`.git`、非空目录需 `--force`、`.env.*` 排除并保留 `.env.example`/`.env.sample`、扩展 `SECRET_RE`、`htmlcov` 与普通 `html/` 分流、`--verify` 按清单重哈希、`--verify --json` 回传清单统计、拒绝未列入清单的多余文件；`verify_all.check_submission_bundle` 实时导出校验、导出器非零退出与 `verified: false` 失败传播；`README.md`/`docs/README.md` 零排除文件死链） |
| 3 | `tests/test_e2e_sync_grounding_flow.py`（StudyLedger 采集 → SyncBundle 导出/篡改拒绝/预览导入/幂等重放 → `ground_claim` 与 provenance 引用；`mobile_runtime` JSON 导出/预览/导入在整数浮点时间戳 `1798565094.0` 下往返；跨设备同步后 MCP `study_verify_claim` 的 `supported` 裁决、L1 引用、`reflection` 脱敏与课程隔离） |
| 17 | `tests/test_study_relay.py`（StudyLedger 增量接力与导出：`scope='user'` 与敏感 `reflection`/受保护字段剔除、增量 `since_ts` 过滤与 `get_last_export_cursor` 游标、批量无锁字段导出、导入后自动登记目标端 `study_cards`/`review_schedule` 并派生回退测验要点、SHA-256 覆盖 `packet_id`/`source_device` 完整性校验与篡改拒绝、严格 `course_id` 匹配、部分失败跳过历史可重试、幂等重放、`tombstone` 跳过计数、`FileRelayTransport` 路径穿越/软链防护与原子发布、Markdown 表格转义导出） |
| 12 | `tests/test_study_eval.py`（StudyLedger 可控对照评测与规模基准：`synthetic_smoke` 诚实标注、OCR 复发率/勘误命中率/跨课 P@5/90d Token 缩减指标、语料校验、`external_corpus` 加载、delete vs WAL 与热页缓存重开初始化/机型元数据基准、Markdown 反引号/换行净化、非 UTF-8 终端输出回退及 CLI 输出） |
| 6 | `tests/test_study_ingest.py`（StudyLedger 无状态草稿抽取与苏格拉底提示：敏感密钥/PII/反思行脱敏不回显、术语匹配与 OCR 错字检测、OCR/ASR 媒体适配器校验、L1–L3 无剧透提示与 `lecture_id`/`source_ref` 脱敏及越权/防泄密回退、HTTPS/SSRF 含 IPv4-mapped IPv6/禁重定向/限流/密钥零泄露） |
| 8 | `tests/test_study_pilot.py`（StudyLedger 实验三脱敏试点与 48h 闭卷小测：随机盐 HMAC-SHA256 匿名化与缓存一致性、均衡分组、事件白名单与未舍入秒差 48h 资格过滤、原始答卷零落库、`p_value=None` 诚实描述统计、非 UTF-8 终端输出回退、课程双语术语别名等价评分、短 ASCII 别名词边界防误命中与隔离 `synthetic_smoke` CLI） |
| 15 | `tests/test_batch_atomic.py`（整批提交、失败回滚、预演、占位符隔离、CLI 与 Web、嵌套事务与 WAL） |
| 11 | `tests/test_batch_export.py`（检索次数、字段分流、并发版本、导出文件原子替换与路径保护） |
| 7 | `tests/test_retention_tickets.py`（末阶段后到期、票据回收、并发签发与权限） |
| 10 | `tests/test_study_revision.py`（版本化自测、要点更新、并发计数、旧旁路库迁移与录入失败回滚） |
| 3 | `tests/test_study_transfer.py`（逐卡筛选、过期字段和接力导出的读取范围） |
| 6 | `tests/test_oppo_device_bench.py`（OPPO/Android 真机压测脚本解析、`host_pc_reference` 诚实标注、转发接口 `<=12` 键 `device_meta` 精简、`1..5` 规模条数上限校验、`LM_STUDY_TOKEN` 环境变量回退与 CLI 输出） |
| 17 | `tests/test_backup.py`（双库备份、并发快照、校验、隔离恢复与路径保护） |
| 10 | `tests/test_decay_preview.py`（衰减计划、影响计数、范围、事务和只读打开） |
| 6 | `tests/test_decay_web.py`（双控制台预演、权限、时钟和过期计划） |
| 5 | `tests/test_maintenance_cli.py`（备份恢复与按计划执行的 CLI 验收） |
| 35 | `tests/test_mcp_stdio.py`（可选 MCP JSON-RPC stdio：initialize/ping/tools/resources/prompts、NDJSON 与 CRLF Content-Length 帧、record/search/get、L1 摘要剥离、`--read-only`、工具/资源参数不得改 owner/permissions/now、作用域/过期/权限隔离、forget/`erase_text`、畸形/超大报文、通知无响应、干净 EOF、真实子进程生命周期） |
| 18 | `tests/test_mcp_study.py`（可选 StudyLedger MCP 桥：`--enable-study` 关闭时工具/资源不可见、record→due→hint→version-aware review→Markdown 导出与只读资源、`reflection`/锁定字段脱敏、owner/permissions/now/course 提权拒绝、只读 `study_verify_claim` 的 supported/contradicted/ungrounded 与中英多句 `text`、课程隔离、校验错误、`--print-client-config` 覆盖 cursor/claude-desktop/qwen-code/codex/generic） |
| 8 | `tests/test_doctor.py`（只读 doctor：健康库、`--deep`/`--json`/`--strict`、缺失/损坏库、缺索引与过大 WAL、CLI/Web/MCP 隐私金丝雀、非有限 `--now` 拒绝） |
| 5 | `tests/test_retrieval_bench.py`（CJK+English 检索质量基准：指标数学、夹具覆盖、确定性与回归门禁、CLI `--json`/`--assert-thresholds`） |
| 4 | `tests/test_stress_concurrency.py`（多进程 SQLite 混合读写/预演/doctor、WAL 快照与崩溃恢复、截断 JSONL 原子回滚与增量保留完整行） |
| 7 | `tests/test_security_fuzz.py`（确定性对抗 fuzz：检索查询、MCP 帧/提权/学迹金丝雀、doctor 坏路径与非有限时钟、Web 路径穿越与畸形参数） |
| 13 | `tests/test_graph.py`（记忆图谱：typed link CRUD/校验、跨 owner/作用域/过期/遗忘隔离、有界路径与循环安全、多跳召回与 L1 剥离、CLI/Web/MCP `--read-only` 与提权拒绝、doctor 静默/孤儿边隐私计数） |
| 11 | `tests/test_audit.py`（防篡改审计日志：哈希链创建/校验、字段篡改/删行/伪造哈希、线程与多进程 `BEGIN IMMEDIATE` 不分叉、跨 owner 隔离与隐私金丝雀、确定性导出与 manifest SHA-256、CLI/Web/MCP `--read-only` 拒绝写入审计与提权拒绝、doctor 静默/断链隐私报告） |
| 12 | `tests/test_snapshots.py`（可验证快照包：WAL 在线备份一致性、create/verify/restore/diff 往返、库字节/清单哈希/审计行篡改检测、路径穿越/绝对路径/符号链接/多余成员/超大成员拒绝、覆盖保护与 pre-restore 备份、WAL/SHM 清理、隐私金丝雀、CLI/Web 路径穿越拒绝与 MCP `memory://snapshot-readiness`） |
| 11 | `tests/test_consolidate.py`（确定性去重/冲突/受保护整合：CJK+English 近重复聚类与赢家选择、图谱 contradicts 与 key/极性冲突、跨 owner/project/session/过期/遗忘隔离、dry-run 零副作用、execute 写 supersedes/可选遗忘与隐私审计金丝雀、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 11 | `tests/test_packer.py`（确定性 token 预算打包：CJK+English 估算、三格式 `used_tokens <= budget`、XML 逃逸、supersedes 抑制与无 `memory_links` 零写入、图谱扩展隔离、跨 owner/project/session/过期/遗忘/L1 与 L2 字段隔离、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 7 | `tests/test_ingest.py`（幂等 Markdown/JSONL 导入与 L1 Markdown 导出：CJK+English 解析、坏行/NUL/体积拒绝、重复导入幂等、dry-run 零副作用、execute 计数审计金丝雀、跨 owner/project/session/过期/遗忘隔离与 round-trip、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 7 | `tests/test_timeline.py`（情景时间线/会话摘要/衰减预测：日/周分桶、since/until 与非有限时间戳拒绝、CJK+English 关键词、即将过期预测、只读图谱枢纽与审计计数、新库零写入、跨 owner/project/session/过期/遗忘/L2 隔离、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 8 | `tests/test_policy.py`（声明式策略/保留配额/密钥卫生：内置检测器与脱敏、报告金丝雀不回显原始密钥、配额/未确认比例/必填过期/最大 TTL、只读审计链完整与篡改、新库零写入、跨 owner/project/session/过期/遗忘/L1 隔离、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 7 | `tests/test_handoff.py`（可验证多智能体交接包：导出只读与新库零附加表、L1/跨 owner/project/session/过期/遗忘隔离、密钥脱敏金丝雀、篡改/坏 schema/超大包拒绝、dry-run 零写入、跨库 round-trip 与内部边保留、幂等重导入、计数审计、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 7 | `tests/test_web_workbench.py`（本地 Web 工作台：离线 HTML 与安全头、10 个工作台标签/面板标记、XSS 卫生、`GET /api/workbench/capabilities` 鉴权/只读模式/`federated_sources` 计数/零写入、doctor/pack/timeline/digest/policy/consolidate/handoff/export/audit 冒烟、Explain/Why-Not、Staging 列表/提案/dry-run/批准/拒绝与 `--read-only` 守卫、Federation 别名/召回/打包、Watchlist 列表/添加/评估/删除与 `--read-only` 守卫、新库只读 list 不建懒表） |
| 8 | `tests/test_explain.py`（可解释召回调试与分数拆解：CJK+English 词项与排序、精确排除原因、why-not 命中/排除/零泄露、只读指纹与非有限时钟、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 8 | `tests/test_staging.py`（受保护记忆暂存/变更提案/批量审阅：新库只读 list/doctor 零建表、幂等去重、密钥金丝雀默认拦截且不回显、create/correct_summary/forget/link 全生命周期、dry-run 零写入、批量审阅、跨 owner/project/session 隔离、非有限 `now` 拒绝、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 11 | `tests/test_federation.py`（只读多库联邦召回/打包：RRF 与 weighted 融合、权重与确定性并列打破、跨源去重 `also_in_sources`、Windows 盘符路径解析、主库与副库只读指纹/缺失副库永不建文件、`strict` 降级与失败、跨 owner/project/session/过期/遗忘/L2 隔离、token 预算打包与 XML 逃逸/来源标注、非有限 `now` 与非法权重拒绝、CLI/Web/MCP 别名白名单/路径不泄露/`--read-only` 与提权拒绝） |
| 6 | `tests/test_watch.py`（确定性记忆监视列表/保存查询/主动告警：新库只读 list/evaluate/doctor 零建表、五类规则与密钥金丝雀不回显、add/upsert/remove 生命周期与元数据审计、跨 owner/project/session/过期/遗忘/L2 隔离、非有限 `now` 与非法阈值拒绝、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 7 | `tests/test_backup_pairing.py`（双库备份并发快照、文件错配、旧库升级及诊断） |
| 10 | `tests/test_encrypted_backup.py`（加密归档、口令、篡改检测与恢复） |
| 6 | `tests/test_study_import_atomic.py`（全量课程、增量接力与历史记录联合提交） |
| 11 | `tests/test_study_paired.py`（学迹联合事务、并发读写和故障回滚） |
| 15 | `tests/test_backup_rekey.py`（明文归档升级、口令轮换、写入失败与防覆盖） |
| 11 | `tests/test_recovery.py`（双库差异、隐私边界、旧库兼容及只读行为） |
| 19 | `tests/test_restore_plan.py`（恢复预检、计划校验、WAL 并发和 CLI 退出码） |
| 18 | `tests/test_backup_auto.py`（调度与保留联动、过期计划、数据库替换、清理中断与旧归档命令） |
| 8 | `tests/test_backup_auto_cli.py`（自动备份参数、加密双库 WAL 恢复、口令与目录绑定） |
| 10 | `tests/test_backup_files.py`（跨进程锁、隔离复核、文件置换与中断保全） |
| 10 | `tests/test_backup_retention.py`（日周月保留、时间边界、并集及参数校验） |
| 13 | `tests/test_backup_retire.py`（手工旧归档替代件验证与受保护清理） |
| 13 | `tests/test_backup_health.py`（全目录验证、可用副本、时效、空间、目录异常与隐私） |
| 13 | `tests/test_backup_drill.py`（加密双库隔离恢复、深度诊断、写入回滚、临时清理与文件替换） |
| 11 | `tests/test_backup_alerts.py`（私有告警文件、HTTPS 安全、投递失败与敏感信息保护） |
| 16 | `tests/test_backup_monitoring.py`（自动演练、重试和清理顺序、回执绑定、告警和 CLI 退出码） |
| 14 | `tests/test_backup_incident.py`（故障阈值、重复抑制、恢复和提醒时间边界） |
| 15 | `tests/test_backup_monitor_store.py`（私有状态、互斥锁、文件替换与原子更新） |
| 10 | `tests/test_backup_monitor_cli.py`（跨进程监控、双库演练、查询与配置隔离） |
| 17 | `tests/test_backup_delivery.py`（投递重试、队列满载、断点恢复、幂等与隐私） |
| 11 | `tests/test_backup_lock_wait.py`（备份目录锁限时等待、竞争与源文件替换） |
| 11 | `tests/test_backup_metrics.py`（巡检和投递时限、时钟回退、Prometheus 指标格式） |
| 9 | `tests/test_backup_monitor_access.py`（监控状态访问权限、锁等待与并发更新） |
| 8 | `tests/test_backup_retry_cli.py`（独立补发、跨进程恢复、通道限额和目标隔离） |
| 10 | `tests/test_backup_status_cli.py`（巡检超时、投递积压、退出码、指标输出与隐私） |
| 6 | `tests/test_backup_monitor_safety.py`（常驻巡检锁竞争、提醒顺序和策略一致性） |
| 19 | `tests/test_backup_points.py`（恢复点列表、时区选择、归档验证和目录复核） |
| 18 | `tests/test_backup_publish.py`（跨平台排他重命名、目录竞争与临时文件清理） |
| 19 | `tests/test_backup_recover.py`（恢复计划绑定、双库与 WAL 变化、文件替换及中断保护） |
| 9 | `tests/test_backup_recover_cli.py`（命令行恢复、损坏点处理、删除保护和告警脱敏） |
| 11 | `tests/test_android_scaffold.py`（Android 伴侣脚手架：Manifest/分享入口、网络安全配置、构建脚本 `bash -n`、连接配置/离线队列、`android-apk.yml` 工作流、移动端 viewport 与 loopback/`10.0.2.2` API 冒烟） |
| 14 | `tests/test_android_standalone_scaffold.py`（Chaquopy 独立 APK 脚手架：Gradle/`../src` 引擎接入、`mobile_runtime` Schema v4 桥与懒启动通用工作台 `ensure_workbench_server`、Manifest/分享入口、`build-standalone-apk` 工作流、隔离端侧压测、Share-to-StudyLedger 与本机 `verify_claim`、中文 `values-zh-rCN` 资源、折叠式调试顶栏、启动加载页/主帧失败锁存与重试回退、硬件加速、端侧 OCR 缩略图传递、EXIF 旋转与 `InputImage.fromFilePath` 后台化、`Recall` 卡片层级与文档 `Java 17` 口径） |
| 2 | `tests/test_repo_hygiene.py`（`.gitattributes` LF 规则与已跟踪 `.py`/`.java`/`.md`/`.sh`/`.yml` 源文件无 CRLF；SHA 钉扎文件保持原 CRLF 字节） |
| 8 | `tests/test_android_backup_runtime.py`（私有暂存、跨端双库还原、失败清理、并发与快照重名保护） |
| 6 | `tests/test_web_private_ui.py`（嵌入式页面鉴权、重复令牌、来源校验与桌面兼容） |
| 11 | `tests/test_grounding.py`（确定性主张接地与记忆溯源：supported/weakly_supported/contradicted/ungrounded、中英文否定/数字/版本冲突、双语日期/百分比归一、中文并非/不再/禁用/停用/改用极性、CJK 近邻专名消歧、stdlib-only 导入、中英文句读批量与 grounded_ratio、跨 owner/project/session/过期/遗忘/L2 隔离、provenance 范围内/越权零泄露、可选图谱/审计表与新库零建表、CLI/Web/MCP `--read-only` 与提权拒绝） |
| 5 | `tests/test_invariants_fuzz.py`（确定性属性/不变量 fuzz：随机多步 record/confirm/edit/forget/ticket/attest/decay 后 Schema v4 与 doctor `ok`、跨 principal/scope 的 search/ground_claim/provenance 隔离、30/45/60/75/90 衰减单调与永久钉扎、票据/证据重放拒绝、grounding 只读零建表） |
| 3 | `tests/test_concurrency_and_scale.py`（多线程 `record_point`/`consolidate`/`search`/`ground_claim`/`preview_decay`/`doctor` 在 DELETE 与 WAL 下无未处理 locked、`integrity_check=ok`、`application_id=0x4D454D33`、`user_version=4`；`scripts/bench_core_ops.py` 隔离临时库实测冒烟） |
| 13 | `tests/test_sync_bundle.py`（零依赖离线同步包：export/verify 往返、篡改/坏 sha256 拒绝、作用域/权限/遗忘/过期不泄露、export/preview 只读零建表、identical/new/conflict 分类、二次导入幂等、永久记忆保护、CLI `export-sync`/`import-sync`、MCP 只读工具、Android `mobile_runtime` 导出/预览/导入包装与 StudyLedger HTTP 双库往返、整数浮点时间戳原文与超限 pretty-print 回退） |
| 5 | `tests/test_android_sync_ui.py`（独立 APK 原生离线同步：SAF `ACTION_CREATE_DOCUMENT`/`ACTION_OPEN_DOCUMENT`、无外置存储权限、有界 UTF-8 读取、取消/旋转生命周期、禁止记录包内容、宿主 `SyncBundleIo` 超限/非法 UTF-8/NUL 拒绝、篡改包预览失败、`export_sync_bundle_json` 整数/小数时间戳往返） |

## 3. 相对用户 zip 本夜改了什么

**晨间已改记忆语义（0.4.1，用户授权）**：摘要权限检查、`observed` 保留、拒绝确认过期字段、过期票驱逐。**0.4.2** 另加可选 API（`--erase-text` / `get_memory` / decay 过滤）。`upstream/` 原件未动。

**新增：** 包布局与 venv、设计/审查/索引文档、权限表、CLI（一次性命令 + `session` REPL）、JSONL import/export、表征测试、覆盖率报告、验收草稿、示例脚本、CI。

**CLI 命令一览：** `version` `doctor` `snapshot`（`create` / `verify` / `restore` / `diff`） `record` `search` `link` `unlink` `neighbors` `graph-recall` `pack` `federated-recall` `federated-pack` `consolidate`（`plan` / `apply`） `ingest` `export-md` `export-sync` `import-sync` `timeline` `digest` `policy`（`check` / `scan`） `handoff`（`export` / `verify` / `import`） `explain-recall` `why-not` `ground-claim` `provenance` `propose` `proposals` `review-proposal` `watch-add` `watch-list` `watch-remove` `watch-check` `confirm` `permanent-read` `forget` `decay` `catalog` `open-details` `read-fields` `attest` `adopt` `erase-point` `classify` `append` `audit`（`list` / `verify` / `export`） `session` `correct-detail` `correct-summary` `import` `export`。

`layered-memory version` 与父级 `-V` / `--package-version` 打印 `layered-memory <__version__>`（与 `pyproject.toml` `[project].version` 钉扎一致），退出 0，**不需要** `--db`/`--owner`/`--session`。只带其中一部分合法父级旗标（例如 `--db x.db version`，或 `--now -1` / `--now -0.5` / `--now -.5 version`）同样打印版本。`version --help` / `-h` 优先显示用法、不打印版本字符串。未知父级旗标（`--bogus version`）、`--package-version=值`、缺值的 `--db --owner version`、写在其他子命令后面的 `-V`/`--package-version`，以及 `version` 后的多余参数（`version --oops`、`version extra`、`-V extra`），不会短接，交给 argparse（通常退出 2）。`--now -1x` / 分开写的 `--now -1e5` 按 argparse 负数规则视为选项，不短接；附加形式 `--now=-1e5` 因 `float()` 可解析仍可短接。不要增加父级 `--version`（会与各子命令的记忆 version 冲突）。父级 `--help` 仍把 `--db`/`--owner`/`--session` 标成 required（argparse 展示限制）；实际 `version`/-V 会短接绕过。`audit` 的 SQLite `file:` URI 会百分号编码路径，文件名含 `?` / `#` 仍可只读打开。`scripts/check_packaging.sh` 在 `rm -rf` 前检查 `WHEEL_DIR`/`VENV_DIR`（必须在 `$TMPDIR`/`/tmp` 下且 basename 为 `lm-wheel` 或 `lm-wheel-*`），并用已安装 `__version__` 钉扎 wheel 文件名。

**退出码：** 0 成功（含 `version` / `--help`）；1 目标未命中或操作未生效（如 version miss，JSON `version` 为 null）；2 参数/权限错误，或无法打开数据库（`audit` 只读失败时 stderr 含 `cannot open` / `read-only`）。

## 4. 表征结论（已知行为，本夜未“修好”）

见 `REVIEW-QWEN.md`。口头确认即可：

1. 远期 `valid_from` 相对 `started` 衰减，可能永不生效甚至被 forget
2. `forget` 默认隐藏+tombstone、不擦文案；可选 `--erase-text`（0.4.2）
3. ~~`correct_summary`/`attest` 不检查摘要 permission / 省略 observed_at 清空~~ → **已修（0.4.1）**：需持有摘要 permission；省略 `observed_at` 保留已有 `observed`
4. ~~过期字段仍可 confirm~~ → **已修（0.4.1）**：过期字段 confirm 返回 `None`；`expires` 仍压过已钉住的 permanent（衰减仍可清）
5. 票据仍仅进程内；**过期会在查找时驱逐**（0.4.1）；跨进程 `open-details` 必失败 → 用 `read-fields` 或 `session`
6. `run_decay` 默认 owner 全局；可选 `--only-project`/`--only-session`（0.4.2）
7. 默认非 WAL；可库外 `PRAGMA journal_mode=WAL`
8. **`correct-summary` CLI**：省略 `--observed-at` 时警告“preserves existing observed”；示例 `examples/correct_summary_footgun.sh` 现演示权限拒绝 + observed 保留
9. 真跨进程：`catalog` 票无法在另一进程 `open-details --token` 兑现；请用 `--token=VALUE` 附着写法，避免票以 `-` 开头被 argparse 吃掉
10. Export 已用 `get_memory`：summary-live 即可导出；仅权限/过期/作用域不可见时仍报 `not_visible_via_public_api`
11. **检索 L1 命中会把 `Hit.summary` 置 `None`**（仍有 memory_id/score）；弱相关 + 老化 retention 可触发（`tests/test_search_levels.py`）
12. **`append_details` 在 `started+75d` 起返回 `None`**，但摘要 `search` 在 90d 前仍可能命中

## 5. CLI 速查

```bash
DB=/tmp/lm-accept.db; rm -f "$DB"; NOW=8640000
.venv/bin/layered-memory --db "$DB" --owner u --session s --project p --now $NOW \
  record --question meal --answer '猪脚饭' --source-key meal --summary '猪脚饭' --field address=新港西路
# 记下 memory_id / version 后：
.venv/bin/layered-memory --db "$DB" --owner u --session s --project p --now $NOW \
  read-fields <mid> --version 1 --field address --query 猪脚饭
.venv/bin/layered-memory --db "$DB" --owner u --session s --project p --now $NOW \
  classify <mid> --version 1 --field address=新港西路 --field phone=1
.venv/bin/layered-memory --db "$DB" --owner u --session s --project p --now $NOW \
  append <mid> --version 1 --field phone=1
.venv/bin/layered-memory --db "$DB" --owner u --session s --project p --now $NOW \
  audit --memory-id <mid>
.venv/bin/layered-memory --db "$DB" --owner u --session s --project p --now $NOW session
# lm> catalog <mid> --version 1
# lm> open --field address
# lm> quit
# batch:
.venv/bin/layered-memory --db "$DB" --owner u --session s --project p --now $NOW \
  export --query 猪脚饭 -o /tmp/out.jsonl
.venv/bin/layered-memory --db "$DB" --owner u --session s --project p --now $NOW \
  import /tmp/ops.jsonl
```

或直接：`examples/run_all.sh`（壳脚本四例 + `api_optin_042.py`）、`examples/operator_walkthrough.sh`、`examples/correct_summary_footgun.sh`、`examples/batch_roundtrip.sh`、`examples/optin_042.sh`、`examples/api_optin_042.py`；`RUN_EXAMPLES=1 ./scripts/ci.sh`。包装冒烟：`bash scripts/check_packaging.sh`（已接入 `check_morning.sh`；公开 CI 在 py3.12 上直接跑 examples + packaging，不依赖 morning snapshot）。`examples/bench_record_search_decay.py` 不进 `run_all.sh`。

`--now` / `--db` / `--owner` / `--perm` **必须写在子命令之前**。任意 `--perm` 会替换默认完整权限集。

## 5b. 覆盖率（第十班）

- `service.py` **~99%**（余 1：decay stage-60 空字段 break，单线程不可达），`batch.py` **100%**，`cli.py` ~99%，合计 **~99%**
- 无 `.venv` 快照：`/workspace/layered-memory-morning-snapshot`（`SNAPSHOT.md`）
- Session REPL 已用 mock `input` 覆盖主要命令与错误路径
- `--all-owner`：summary-live 记忆经 `get_memory` 可导出（0.4.2）；仅权限/过期/作用域不可见时仍报 `not_visible_via_public_api`（含 `hint`）
- 详见 `coverage-report/summary.txt` 与 `coverage-report/NOTES.md`

## 6. 剩余风险与下一班 / cloud agent

- 公开 GitHub 发布须用户显式授权；勿删 `upstream/`、勿 Web/Bot；勿把 Token Plan key 写进仓库或 raw 脚本。公开 CI：`.github/workflows/ci.yml` + `scripts/ci.sh`（不依赖 morning snapshot）。
- 原理说明：`docs/PRINCIPLES.md`。
- 勿在无明确同意前改 `service.py` 语义问题；勿把 cloud 重写的 service 盖过本地原件。
- 若产品要求再收紧 audit 的 scope/perm（当前刻意 raw）。batch 可见性规则已表征并文档化。
- 公开预发布小时（~11:06–12:00 Asia/Shanghai）：CI / examples / docs drift；不改默认记忆语义、不推 remote。

## 7. 建议验收口述顺序

1. `python scripts/verify_all.py --require-types --packaging`（跨平台统一门禁）或 `bash scripts/check_morning.sh`
2. `./run_tests.sh`（或 `python -m unittest discover -s tests -v`）→ **1041 OK**
3. 翻 `REVIEW-INDEX.md` + `REVIEW-QWEN.md` 严重项
4. 跑 §5 或 `examples/operator_walkthrough.sh` / `batch_roundtrip.sh`
5. 决定表征项哪些立项修改、哪些仅文档化

## 8. Public-prep hour deliverables（2026-12-05 ~11:06–12:00）

- 公开 CI：`.github/workflows/ci.yml` + 修好的 `scripts/ci.sh`（upstream SHA；允许 service 分歧；无 morning snapshot 依赖）
- `scripts/baseline_hashes.sh` 共享钉扎
- `examples/optin_042.sh` 进入 `run_all.sh`；`batch_roundtrip.sh` 覆盖无 query 的 `--all-owner`
- `CONTRIBUTING.md` / `SECURITY.md` / `NOTICE` / `Makefile` / `docs/MIGRATION.md` / `.editorconfig`
- 文档漂移修正（ACCEPTANCE 计数、PERMISSIONS 表、REVIEW-QWEN 状态头、DESIGN `get_memory`）
- 包版本仍 **0.4.2**；**未**推 GitHub/Origin remote；**未**改保留默认语义

