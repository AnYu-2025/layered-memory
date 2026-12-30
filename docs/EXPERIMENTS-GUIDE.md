# 方案 B 实验执行手册（实验一 / 二 / 三）

> **零造假与隐私红线**：在真实语料、真实 OPPO 手机压测和校园试用完成之前，所有申报材料与报告表均须保持「待实测」。严禁把 `synthetic_smoke` 或 PC `host_pc_reference` 冒充为真机/真实用户数据。

---

## 一、实验一：真实专业课语料对照纯 RAG（建议 12.31 前备齐语料）

1. 复制模板文件 [study_corpus_template.json](../examples/study_corpus_template.json) 到私有本地目录（例如 `exp1_os_corpus.json`，**切勿将未脱敏课程资料或学生隐私提交到 Git**）。
2. 按方案 B 6.2 节最低配额填实真实脱敏专业课样本：
   - `ocr_cases`：**≥ 20 条**真实拍板书/PPT OCR 或语音转写错字样本（保留原错字与修正后摘要）
   - `errata_cases`：**≥ 15 组**新旧版本/教师勘误冲突样本
   - `distractor_notes`：**≥ 100 条**来自 **≥ 2 门其他课程**的干扰笔记
   - `target_course_notes`：**≥ 5 条**目标课程笔记；`cross_course_queries`：**≥ 5 条**跨课查询
   - `decay_notes`：**≥ 6 条**（至少包含 1 条 `permanent: true` 与 1 条 `permanent: false`）
3. 先跑**配额、占位符与隐私卫生门禁**（发现未替换 `TODO_` 或手机号/邮箱/学号/密钥时退出码为 `1`，不回显原文）：
   ```powershell
   layered-memory-eval --corpus exp1_os_corpus.json --check-quotas
   ```
4. 门禁返回 `READY`（退出码 `0`）后，执行真实对照评测并导出报告：
   ```powershell
   layered-memory-eval --corpus exp1_os_corpus.json --no-bench --output exp1_report.md
   ```

---

## 二、实验二：OPPO 真机端侧性能压测

### 方式 A（推荐，手机端一键实测 `delete` vs `WAL`）
1. 从 GitHub Actions 最新 `android-apk` 绿色运行下载并安装 `layered-memory-standalone-debug-apk` 到 OPPO 测试机。
2. 打开 **学迹 StudyLedger → 账本 → 展开「高级 / 实验与压测工具」→ 端侧规模压测（delete vs WAL）**，选择「**方案B全量 (100 / 500 / 2000)**」并点击运行（在隔离临时库执行，绝不修改手机里的课程数据）。
3. 点击「**复制 Markdown 压测表**」保存真实数据。

### 方式 B（ADB 采集真实机型信息、APK/DB 体积与 5 次冷启动）
1. 手机开启 USB 调试并连接电脑，确认 `adb devices` 可见。
2. 运行：
   ```powershell
   python scripts/oppo_device_bench.py --mode device --cold-runs 5 --markdown-out exp2_oppo.md --json-out exp2_oppo.json
   ```
3. 如需经 `adb forward` 同步触发手机端 `100 / 500 / 2000` 压测，建议先通过环境变量 `LM_STUDY_TOKEN` 传入令牌（避免命令行参数暴露在进程列表中），再传入 `--study-port <手机回环端口>`（亦兼容 `--study-token <令牌>`，仅限本机临时使用，切勿写入文档或日志）。
4. 如需在电脑上单独跑一份**对照参考基线**（报告会强制标注 `host_pc_reference`）：
   ```powershell
   python scripts/oppo_device_bench.py --mode host-baseline --counts 100,500,2000 --markdown-out exp2_host_ref.md
   ```

---

## 三、实验三：10–15 名校园真实用户试点与 48h 闭卷小测（5–7 天）

1. 复制 [study_pilot_template.json](../examples/study_pilot_template.json) 作为现场执行清单（切勿在模板中提交真实学号/姓名到 Git）。
2. 通过 `StudyLedger` 界面「账本 → 实验三」或 `layered-memory-pilot` CLI 登记参与者（原始代号即时经随机盐 HMAC-SHA256 脱敏，绝不落库明文）：
   - 均衡分入 `control_direct_summary`（对照组：直接看摘要）与 `treatment_guardrail_recall`（实验组：护栏主动回忆）。
   - 记录纠错耗时、检验后确认与物理擦除事件。
   - **学习完成至少 48 小时后**录入闭卷小测（自由文本作答即时打分后丢弃原文）。
3. 导出的报告强制保留 `p_value = null`（仅诚实报告描述统计与真实样本量 `n`）。
4. 至少汇总 1 轮真实用户反馈并完成可核验的 Before/After UI/体验修复，归档至《用户测试报告》。
