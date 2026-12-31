# 原创溯源、团队贡献与第三方依赖说明（Provenance）

本文档用于配合第二十届全国大学生软件创新大赛《附件 4 团队参赛证明表》《附件 5 参赛者声明》及《附件 7 AI 辅助编程交互记录文档》，清晰说明 **学迹（StudyLedger / `layered-memory`）** 的自研演化脉络、Git 提交者归属占位与第三方依赖许可边界。

> **诚实声明**：本文件不包含任何虚构的姓名、学号或分工。表中 `TODO_FILL_*` 占位符须由团队在正式提交前对照《附件 4》《附件 5》实名填写并签章确认。

---

## 一、自研核心底座演化脉络（回应 `upstream/` 目录疑问）

仓库根目录保留的 `upstream/layered_memory.py`（SHA-256 `9be6b577...`）**并非第三方开源项目**，而是本团队早期完成的单文件 Schema v4 分层记忆原型，仅作只读基线用于回归对比、迁移验证与 CI 哈希校验。

| 文件 / 目录 | SHA-256 前缀 | 行数 | 角色与冻结原因 |
| --- | --- | --- | --- |
| `upstream/layered_memory.py` | `9be6b577160eea93...` | — | 团队早期单文件原型（只读归档，CI 门禁强制防篡改；`test_repo_hygiene.py` 保留 CRLF `-text`） |
| `src/layered_memory/service.py` | `6a697e8eaefd74a4...` | 1,434 | 现行 Schema v4 核心引擎（0.4.1 修复权限/过期票/保留 `observed` 后的故意分歧版，故意 SHA 钉扎冻结，不拆文件以免破坏基线哈希约束） |
| `src/layered_memory/study_*.py` + `study_assets/` | — | 模块化 | 学迹（StudyLedger）旁路模块与移动端优先 PWA，全部通过 `<db_stem>.study.db` 零侵入挂载 |
| `android-standalone/` | — | — | 独立离线 Chaquopy Android APK 工程，直接打包仓库 `src/layered_memory/` 真引擎（不拷贝第二份引擎副本） |

此前根目录残留的 `upstream-fixed-layered-memory.zip`（早期打包副本）已移除，保留 `upstream/layered_memory.py` 与 `scripts/baseline_hashes.sh` 作为唯一可复现基线。

---

## 二、Git 提交者与团队实名映射（待正式签章前补填）

以下提交计数来自 `git shortlog -sn HEAD`（基线 `219f524`，不含合并提交与 Co-authored-by；待 PR #53 合入后同步补入 `huangheshichai`）：

| Git 作者标识 | 提交数 | 真实姓名 | 院校 / 院系 | 参赛角色与主要模块 |
| --- | --- | --- | --- | --- |
| `AnYu-2025` | 44 | `TODO_FILL_REAL_NAME` | `TODO_FILL_SCHOOL` | `TODO_FILL_ROLE`（如 StudyLedger 模块、评测模板、CI 提速、模块化重构） |
| `ohGGBob` | 44 | `TODO_FILL_REAL_NAME` | `TODO_FILL_SCHOOL` | `TODO_FILL_ROLE`（如 Schema v4 核心引擎、双库加密备份、离线同步包与 Android 原生 UI） |
| `liee Qin` | 11 | `TODO_FILL_REAL_NAME` | `TODO_FILL_SCHOOL` | `TODO_FILL_ROLE` |

### AI 辅助编程工具协作边界

- 部分 PR（如 PR #44、PR #46、PR #48、PR #50、PR #51、PR #52）的提交说明包含 `Co-authored-by: Cursor Agent <cursoragent@cursor.com>`，且研发过程中使用了 AI 编码/审查助手进行代码草拟、审查复核与测试用例补充。
- 全部架构设计、需求决策、安全边界确认、PR 审查与最终合入均由团队成员人工决策并承担责任；相关交互记录与 Agent 轨迹将按《附件 7》与《大赛上传附件指南：常见Agent轨迹导出方法》另行归档提交。

---

## 三、第三方依赖与开源许可透明清单

### 3.1 Python 侧（核心库与 StudyLedger 零第三方运行时依赖）

| 依赖 | 范围 | 许可证 | 用途 |
| --- | --- | --- | --- |
| Python 标准库（3.10+） | 运行时核心 & StudyLedger 全模块 | PSF | SQLite3、HTTP/Loopback 工作台、CLI、MCP stdio、评测/试点、并发测试运行器 |
| `cryptography>=44.0.1` | 可选扩展 `[backup]` / `[dev]` | Apache-2.0 / BSD-3-Clause | 桌面端 Argon2id + AES-256-GCM `.lmb` 双库加密备份校验与恢复 |
| `mypy>=1.8`、`build` | 仅开发 `[dev]` | MIT | 静态类型检查与离线 `sdist` 打包校验 |

### 3.2 Android 独立离线 APK（`android-standalone/`）

| 依赖 | 版本 | 用途 |
| --- | --- | --- |
| Chaquopy (`com.chaquo.python`) | Gradle 插件（内置 CPython 3.12） | 在 Android 端侧离线运行仓库 `src/layered_memory/` 真引擎 |
| `com.google.mlkit:text-recognition-chinese` | `16.0.1` | 端侧离线中文 + 拉丁板书/PPT 图片 OCR 识别 |
| `org.bouncycastle:bcprov-jdk15to18` | `1.87` | 端侧 Argon2id + 流式 AES-256-GCM `.lmb` 双库加密导出（与桌面端 `cryptography` 互通校验） |
| `androidx.core:core` | `1.13.1` | 私有相机抓拍缓存的 `FileProvider` 安全共享 |
